// SPDX-License-Identifier: GPL-2.0-or-later

// WebFTP: a two-pane FTP, FTPS and SFTP client that runs on a QNAP NAS.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/index.html
var indexHTML []byte

var version = "dev"

// ---- message log ----

type logLine struct {
	N    int    `json:"n"`
	Time string `json:"t"`
	Text string `json:"s"`
}

type Log struct {
	mu    sync.Mutex
	n     int
	lines []logLine
}

func (l *Log) printf(f string, a ...any) {
	s := strings.Map(func(r rune) rune {
		if r < 32 {
			return ' '
		}
		return r
	}, fmt.Sprintf(f, a...))
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n++
	l.lines = append(l.lines, logLine{l.n, time.Now().Format("15:04:05"), s})
	if len(l.lines) > 600 {
		l.lines = append([]logLine(nil), l.lines[len(l.lines)-400:]...)
	}
}

func (l *Log) after(n int) []logLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, x := range l.lines {
		if x.N > n {
			return append([]logLine{}, l.lines[i:]...)
		}
	}
	return []logLine{}
}

// ---- the connection behind the right-hand pane ----

type browseConn struct {
	mu     sync.Mutex
	server Server
	siteID string
	c      Remote
	used   time.Time
}

type App struct {
	store *Store
	fs    *Local
	queue *Queue
	auth  *Auth
	log   *Log
	mu    sync.Mutex
	conns map[string]*browseConn
}

// do runs fn on a live connection, reconnecting if the server hung up.
func (a *App) do(b *browseConn, retry bool, fn func(Remote) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c != nil && time.Since(b.used) > 15*time.Second && b.c.Ping() != nil {
		b.c.Kill()
		b.c = nil
	}
	for try := 0; ; try++ {
		if b.c == nil {
			c, err := connect(b.server, a.store, a.log.printf)
			if err != nil {
				return err
			}
			b.c = c
		}
		err := fn(b.c)
		b.used = time.Now()
		if err == nil || isProtocolError(err) {
			return err
		}
		b.c.Kill()
		b.c = nil
		if !retry || try > 0 {
			return err
		}
	}
}

func (a *App) sweep() {
	for {
		time.Sleep(time.Minute)
		a.mu.Lock()
		for id, b := range a.conns {
			if !b.mu.TryLock() {
				continue
			}
			idle := time.Since(b.used)
			if b.c != nil && idle > 5*time.Minute {
				b.c.Kill()
				b.c = nil
			}
			if idle > sessionLife {
				delete(a.conns, id)
			}
			b.mu.Unlock()
		}
		a.mu.Unlock()
	}
}

func (a *App) conn(id string) (*browseConn, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if b := a.conns[id]; b != nil {
		return b, nil
	}
	return nil, errors.New("not connected to a server")
}

// ---- HTTP ----

type request struct {
	Conn     string   `json:"conn"`
	Path     string   `json:"path"`
	To       string   `json:"to"`
	Names    []string `json:"names"`
	Local    string   `json:"local"`
	Remote   string   `json:"remote"`
	Upload   bool     `json:"upload"`
	Policy   string   `json:"policy"`
	Entries  []Entry  `json:"entries"`
	SiteID   string   `json:"siteId"`
	Site     Server   `json:"site"`
	ClearKey bool     `json:"clearKey"`
	Action   string   `json:"action"`
	IDs      []string `json:"ids"`
	Key      string   `json:"key"`
	Print    string   `json:"fingerprint"`
	User     string   `json:"user"`
	Password string   `json:"password"`
	Code     string   `json:"code"`
	Method   string   `json:"method"`
	After    int      `json:"after"`
	Max      int      `json:"max"`
}

type obj = map[string]any

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *App) security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		// The QTS desktop shows apps in a frame from the same host, other port.
		anc := "'self'"
		if !strings.ContainsAny(host, " ;,'\"") {
			if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
				host = "[" + host + "]"
			}
			anc += " http://" + host + ":* https://" + host + ":*"
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors "+anc)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (a *App) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("POST /api/{name}", a.api)
	return a.security(mux)
}

func (a *App) api(w http.ResponseWriter, r *http.Request) {
	// Other sites cannot send this header without a CORS approval we never give.
	if r.Header.Get("X-WebFTP") != "1" {
		reply(w, 403, obj{"error": "forbidden"})
		return
	}
	var q request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&q); err != nil {
		reply(w, 400, obj{"error": "bad request"})
		return
	}
	name := r.PathValue("name")
	switch name {
	case "login":
		a.login(w, r, q)
		return
	case "sso":
		c, err := r.Cookie("NAS_SID")
		if err == nil {
			var user string
			if user, err = a.auth.qtsSession(c.Value, clientIP(r)); err == nil {
				a.auth.start(w, r, user)
				reply(w, 200, obj{"user": user})
				return
			}
		}
		reply(w, 200, obj{"user": ""})
		return
	}
	user := a.auth.user(r)
	if user == "" {
		reply(w, 401, obj{"error": "Please sign in", "appPassword": hasAppPassword(a.store.dir)})
		return
	}
	if name == "logout" {
		a.auth.end(w, r)
		reply(w, 200, obj{})
		return
	}
	res, err := a.call(name, q, user)
	var ue *UntrustedError
	switch {
	case errors.As(err, &ue):
		reply(w, 409, obj{"error": ue.Error(), "untrusted": ue})
	case err != nil:
		if name != "state" {
			a.log.printf("Error: %v", err)
		}
		reply(w, 422, obj{"error": strings.TrimSpace(err.Error())})
	default:
		if res == nil {
			res = obj{}
		}
		reply(w, 200, res)
	}
}

func (a *App) login(w http.ResponseWriter, r *http.Request, q request) {
	ip := clientIP(r)
	if a.auth.throttled(ip) {
		reply(w, 429, obj{"error": "Too many wrong passwords. Wait ten minutes and try again."})
		return
	}
	var err error
	if q.Method == "app" {
		q.User = "app password"
		if !checkAppPassword(a.store.dir, q.Password) {
			err = errors.New("That app password is not right.")
		}
	} else {
		err = a.auth.qtsPassword(q.User, q.Password, q.Code, ip)
	}
	if errors.Is(err, errNeedCode) {
		reply(w, 200, obj{"needCode": true})
		return
	}
	if err != nil {
		a.auth.failed(ip)
		reply(w, 403, obj{"error": err.Error()})
		return
	}
	a.auth.start(w, r, q.User)
	reply(w, 200, obj{"user": q.User})
}

func cleanRemote(p string) string { return path.Clean("/" + p) }

func (a *App) call(name string, q request, user string) (any, error) {
	switch name {
	case "init":
		return obj{"user": user, "version": version, "sites": a.store.sites(), "maxTransfers": a.store.maxTransfers(), "localRoot": a.fs.root}, nil
	case "state":
		return obj{"queue": a.queue.view(), "log": a.log.after(q.After)}, nil

	case "connect":
		s := q.Site
		if q.SiteID != "" {
			var ok bool
			if s, ok = a.store.site(q.SiteID); !ok {
				return nil, errors.New("that site no longer exists")
			}
		} else {
			s.ID = ""
			if err := s.normalise(); err != nil {
				return nil, err
			}
		}
		b := &browseConn{server: s, siteID: q.SiteID, used: time.Now()}
		dir := s.RemoteDir
		var es []Entry
		err := a.do(b, false, func(c Remote) error {
			var err error
			if dir == "" {
				if dir, err = c.Home(); err != nil {
					return err
				}
			}
			dir = cleanRemote(dir)
			es, err = c.List(dir)
			return err
		})
		if err != nil {
			if b.c != nil {
				b.c.Kill()
			}
			return nil, err
		}
		id := randomID()
		a.mu.Lock()
		a.conns[id] = b
		a.mu.Unlock()
		a.log.printf("Status: Connected to %s", s.label())
		return obj{"conn": id, "path": dir, "entries": es, "label": s.label(), "localDir": s.LocalDir, "site": s.public()}, nil
	case "disconnect":
		a.mu.Lock()
		b := a.conns[q.Conn]
		delete(a.conns, q.Conn)
		a.mu.Unlock()
		if b != nil {
			b.mu.Lock()
			if b.c != nil {
				b.c.Kill()
				b.c = nil
			}
			b.mu.Unlock()
			a.log.printf("Status: Disconnected from %s", b.server.label())
		}
		return nil, nil
	case "trust":
		if !(strings.HasPrefix(q.Key, "tls:") || strings.HasPrefix(q.Key, "ssh:")) || !strings.HasPrefix(q.Print, "SHA256:") {
			return nil, errors.New("bad request")
		}
		return nil, a.store.trust(q.Key, q.Print)

	case "local-list":
		es, err := a.fs.list(q.Path)
		return obj{"path": path.Clean("/" + q.Path), "entries": es}, err
	case "local-mkdir":
		p, err := a.fs.writable(q.Path)
		if err == nil {
			if err = os.Mkdir(p, 0777); err == nil {
				adopt(p)
			}
		}
		return nil, err
	case "local-rename":
		from, err := a.fs.writable(q.Path)
		if err != nil {
			return nil, err
		}
		to, err := a.fs.writable(q.To)
		if err != nil {
			return nil, err
		}
		if _, err := os.Lstat(to); err == nil {
			return nil, errors.New("that name is already in use")
		}
		return nil, os.Rename(from, to)
	case "local-delete":
		for _, n := range q.Names {
			if !safeName(n) {
				return nil, errors.New("bad name")
			}
			p, err := a.fs.writable(filepath.Join(q.Path, n))
			if err != nil {
				return nil, err
			}
			if err := os.RemoveAll(p); err != nil {
				return nil, err
			}
		}
		return nil, nil

	case "remote-list", "remote-mkdir", "remote-rename", "remote-delete":
		b, err := a.conn(q.Conn)
		if err != nil {
			return nil, err
		}
		p := cleanRemote(q.Path)
		var es []Entry
		err = a.do(b, name == "remote-list", func(c Remote) error {
			switch name {
			case "remote-list":
				var err error
				es, err = c.List(p)
				return err
			case "remote-mkdir":
				return c.Mkdir(p)
			case "remote-rename":
				return c.Rename(p, cleanRemote(q.To))
			}
			for _, e := range q.Entries {
				if !safeName(e.Name) {
					return errors.New("bad name")
				}
				t := path.Join(p, e.Name)
				var err error
				if e.Dir && !e.Link {
					err = removeTree(c, t, 0)
				} else {
					err = c.Remove(t)
				}
				if err != nil {
					return err
				}
			}
			return nil
		})
		return obj{"path": p, "entries": es}, err

	case "transfer":
		b, err := a.conn(q.Conn)
		if err != nil {
			return nil, err
		}
		switch q.Policy {
		case "overwrite", "newer", "resume", "rename", "skip":
		default:
			return nil, errors.New("unknown choice for existing files")
		}
		b.mu.Lock()
		server, siteID := b.server, b.siteID
		b.mu.Unlock()
		remote := cleanRemote(q.Remote)
		if !q.Upload {
			if _, err := a.fs.writable(filepath.Join(q.Local, "x")); err != nil {
				return nil, errors.New("open a shared folder on the NAS side first")
			}
		}
		var items []*Item
		for _, e := range q.Entries {
			if !safeName(e.Name) {
				return nil, fmt.Errorf("this name cannot be transferred: %q", e.Name)
			}
			it := &Item{Upload: q.Upload, Dir: e.Dir, Link: e.Link, SiteID: siteID, server: server, Policy: q.Policy,
				Local: filepath.Join(q.Local, e.Name), Remote: path.Join(remote, e.Name), Size: e.Size, Mtime: e.Mtime}
			if e.Link && !e.Dir {
				it.Size = -1
			}
			if _, err := a.fs.path(it.Local); err != nil {
				return nil, err
			}
			items = append(items, it)
		}
		a.queue.add(items...)
		return obj{"added": len(items)}, nil
	case "queue":
		return nil, a.queue.action(q.Action, q.IDs)

	case "site-save":
		s, err := a.store.putSite(q.Site, q.ClearKey)
		return obj{"id": s.ID, "sites": a.store.sites()}, err
	case "site-save-conn":
		return a.saveConn(q)
	case "site-delete":
		err := a.store.deleteSite(q.SiteID)
		return obj{"sites": a.store.sites()}, err
	case "settings":
		return nil, a.store.setMaxTransfers(q.Max)
	}
	return nil, errors.New("unknown request")
}

// saveConn turns a working quick connection into a saved site. The password
// comes from the live connection, so what is saved is what was tested.
// With SiteID it updates that site and keeps its other settings.
func (a *App) saveConn(q request) (any, error) {
	b, err := a.conn(q.Conn)
	if err != nil {
		return nil, err
	}
	// Prove that the connection still works before saving it.
	if err := a.do(b, true, func(c Remote) error { return c.Ping() }); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.siteID != "" {
		return nil, errors.New("this site is already saved")
	}
	s := b.server
	s.ID, s.Name = q.SiteID, strings.TrimSpace(q.Site.Name)
	if s.ID != "" {
		old, ok := a.store.site(s.ID)
		if !ok {
			return nil, errors.New("that site no longer exists")
		}
		if old.Protocol != s.Protocol || old.Host != s.Host || old.Port != s.Port || old.User != s.User {
			return nil, errors.New("that saved site is for a different server or user")
		}
		s.RemoteDir, s.LocalDir, s.Legacy = old.RemoteDir, old.LocalDir, old.Legacy
	}
	if s, err = a.store.putSite(s, false); err != nil {
		return nil, err
	}
	b.server, b.siteID = s, s.ID
	a.log.printf("Status: Saved %s as %q", s.label(), s.Name)
	return obj{"id": s.ID, "sites": a.store.sites()}, nil
}

// ---- start-up ----

// serverCert reuses the certificate QTS serves, or makes one.
func serverCert(dir, qts string) (tls.Certificate, error) {
	if c, err := tls.LoadX509KeyPair(qts, qts); err == nil {
		return c, nil
	}
	own := filepath.Join(dir, "tls.pem")
	if c, err := tls.LoadX509KeyPair(own, own); err == nil {
		return c, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "WebFTP on this NAS"}, NotBefore: time.Now().Add(-24 * time.Hour),
		NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writeFileAtomic(own, append(pemBlock("CERTIFICATE", der), pemBlock("PRIVATE KEY", kb)...)); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(own, own)
}

func main() {
	dir := flag.String("data", "./data", "folder for sites and settings")
	root := flag.String("root", "/share", "top of the NAS side")
	addr := flag.String("listen", ":8490", "HTTP address")
	tlsAddr := flag.String("tls-listen", ":8491", "HTTPS address, empty to disable")
	cert := flag.String("cert", "/etc/stunnel/stunnel.pem", "certificate and key file")
	qts := flag.String("qts", "", "QTS address for sign-in (found automatically)")
	setPw := flag.Bool("set-password", false, "read an app password from standard input and store it")
	showVer := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVer {
		fmt.Println(version)
		return
	}
	debug.SetMemoryLimit(200 << 20) // the NAS has little memory to spare

	st, err := openStore(*dir)
	if err != nil {
		log.Fatal(err)
	}
	if *setPw {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if err := setAppPassword(*dir, strings.TrimRight(line, "\r\n")); err != nil {
			log.Fatal(err)
		}
		fmt.Println("App password saved.")
		return
	}
	fs, err := newLocal(*root)
	if err != nil {
		log.Fatal(err)
	}
	lg := &Log{}
	a := &App{store: st, fs: fs, log: lg, auth: newAuth(*dir, *qts), conns: map[string]*browseConn{}}
	a.queue = newQueue(st, fs, lg.printf)
	go a.sweep()

	fail := make(chan error, 2)
	newServer := func(ad string) *http.Server {
		return &http.Server{Addr: ad, Handler: a.handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	}
	go func() { fail <- newServer(*addr).ListenAndServe() }()
	if *tlsAddr != "" {
		if c, err := serverCert(*dir, *cert); err != nil {
			log.Printf("HTTPS is off: %v", err)
		} else {
			s := newServer(*tlsAddr)
			s.TLSConfig = &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12}
			go func() { log.Printf("HTTPS stopped: %v", s.ListenAndServeTLS("", "")) }()
		}
	}
	log.Printf("WebFTP %s listening on %s and %s", version, *addr, *tlsAddr)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	select {
	case err := <-fail:
		log.Fatal(err)
	case <-stop:
		a.queue.mu.Lock()
		a.queue.dirty = true
		a.queue.mu.Unlock()
		a.queue.save()
	}
}
