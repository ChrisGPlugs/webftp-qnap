// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	cookieName  = "webftp_session"
	sessionLife = 12 * time.Hour
)

type session struct {
	user string
	seen time.Time
}

// Auth signs people in with their QTS administrator account. QTS itself checks
// the password, over the loopback interface.
type Auth struct {
	mu       sync.Mutex
	sessions map[string]*session
	fails    map[string][]time.Time
	dir      string
	urls     []string
	client   *http.Client
}

func getcfg(section, field, def string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/sbin/getcfg", section, field, "-d", def).Output()
	v := strings.TrimSpace(string(b))
	if err != nil || !regexp.MustCompile(`^\d{1,5}$`).MatchString(v) {
		return def
	}
	return v
}

func newAuth(dir, qtsURL string) *Auth {
	a := &Auth{sessions: map[string]*session{}, fails: map[string][]time.Time{}, dir: dir}
	if qtsURL != "" {
		a.urls = []string{qtsURL}
	} else {
		a.urls = []string{
			"http://127.0.0.1:" + getcfg("System", "Web Access Port", "8080"),
			"https://127.0.0.1:" + getcfg("Stunnel", "Port", "443"),
		}
	}
	a.client = &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		// Loopback only: the QTS certificate never names 127.0.0.1.
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	return a
}

type qtsReply struct {
	Passed  string `xml:"authPassed"`
	Admin   string `xml:"isAdmin"`
	User    string `xml:"username"`
	User2   string `xml:"user"`
	Need2SV string `xml:"need_2sv"`
}

var errNeedCode = errors.New("need code")
var errNotAdmin = errors.New("That account works, but only QTS administrators can use WebFTP.")

func (a *Auth) askQTS(form url.Values) (*qtsReply, error) {
	last := errors.New("no reply")
	for _, u := range a.urls {
		resp, err := a.client.PostForm(u+"/cgi-bin/authLogin.cgi", form)
		if err != nil {
			last = err
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		var r qtsReply
		if err != nil || resp.StatusCode != 200 || xml.Unmarshal(b, &r) != nil || (r.Passed == "" && r.Need2SV == "") {
			last = fmt.Errorf("unexpected reply (HTTP %d)", resp.StatusCode)
			continue
		}
		return &r, nil
	}
	return nil, fmt.Errorf("The NAS login service did not answer: %v", last)
}

func (a *Auth) qtsPassword(user, pw, code, ip string) error {
	form := url.Values{"user": {user}, "pwd": {base64.StdEncoding.EncodeToString([]byte(pw))},
		"serviceKey": {"1"}, "force_to_check_2sv": {"1"}, "remote_ip": {ip}}
	if code != "" {
		form.Set("security_code", code)
	}
	r, err := a.askQTS(form)
	if err != nil {
		return err
	}
	if strings.TrimSpace(r.Passed) != "1" {
		if strings.TrimSpace(r.Need2SV) == "1" && code == "" {
			return errNeedCode
		}
		if code != "" {
			return errors.New("QTS did not accept that password and code.")
		}
		return errors.New("QTS did not accept that user name and password.")
	}
	if strings.TrimSpace(r.Admin) != "1" {
		return errNotAdmin
	}
	return nil
}

// qtsSession accepts the session of someone already signed in to the QTS desktop.
func (a *Auth) qtsSession(sid, ip string) (string, error) {
	if !regexp.MustCompile(`^[A-Za-z0-9]{6,64}$`).MatchString(sid) {
		return "", errors.New("no QTS session")
	}
	r, err := a.askQTS(url.Values{"sid": {sid}, "remote_ip": {ip}})
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(r.Passed) != "1" || strings.TrimSpace(r.Admin) != "1" {
		return "", errors.New("no administrator session")
	}
	for _, u := range []string{r.User, r.User2} {
		if u = strings.TrimSpace(u); u != "" {
			return u, nil
		}
	}
	return "administrator", nil
}

func clientIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return strings.TrimPrefix(h, "::ffff:")
}

// throttled allows five wrong passwords per address every ten minutes.
func (a *Auth) throttled(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := a.fails[ip][:0]
	for _, t := range a.fails[ip] {
		if time.Since(t) < 10*time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(a.fails, ip)
	} else {
		a.fails[ip] = keep
	}
	return len(keep) >= 5
}

func (a *Auth) failed(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fails[ip] = append(a.fails[ip], time.Now())
}

func (a *Auth) start(w http.ResponseWriter, r *http.Request, user string) {
	id := randomID() + randomID()
	a.mu.Lock()
	for k, s := range a.sessions {
		if time.Since(s.seen) > sessionLife {
			delete(a.sessions, k)
		}
	}
	a.sessions[id] = &session{user, time.Now()}
	delete(a.fails, clientIP(r))
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

func (a *Auth) user(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[c.Value]
	if s == nil || time.Since(s.seen) > sessionLife {
		delete(a.sessions, c.Value)
		return ""
	}
	s.seen = time.Now()
	return s.user
}

func (a *Auth) end(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}
