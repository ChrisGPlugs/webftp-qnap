// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jlaffaye/ftp"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	_ "golang.org/x/crypto/x509roots/fallback" // the NAS's own CA list is years old
)

const (
	dialTimeout  = 20 * time.Second
	stallTimeout = 60 * time.Second
)

// Entry is one file or folder in either pane.
type Entry struct {
	Name  string `json:"name"`
	Dir   bool   `json:"dir"`
	Link  bool   `json:"link,omitempty"`
	Size  int64  `json:"size"`
	Mtime int64  `json:"mtime"` // unix seconds, 0 when unknown
}

// Remote is what the browser and the queue need from a server.
type Remote interface {
	Home() (string, error)
	List(dir string) ([]Entry, error)
	Stat(p string) (Entry, bool, error)
	Fetch(p string, off int64, w io.Writer) error
	Store(p string, off int64, r io.Reader) error
	Mkdir(p string) error
	Rename(from, to string) error
	Remove(p string) error
	RemoveDir(p string) error
	SetTime(p string, t time.Time) error
	Ping() error
	Kill() // drop the connection at once; safe from any goroutine
	// ResumeBack is how far to step back when continuing an upload.
	ResumeBack() int64
}

// UntrustedError asks the user to confirm a certificate or host key.
type UntrustedError struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"`
	Host        string `json:"host"`
	Fingerprint string `json:"fingerprint"`
	Detail      string `json:"detail"`
	Changed     bool   `json:"changed"`
}

func (e *UntrustedError) Error() string {
	if e.Changed {
		return "the " + e.Kind + " of " + e.Host + " has changed; connect again to review it"
	}
	return "the " + e.Kind + " of " + e.Host + " is not trusted yet; connect to it once to review it"
}

func connect(s Server, st *Store, logf func(string, ...any)) (Remote, error) {
	logf("Status: Connecting to %s:%d", s.Host, s.Port)
	if s.Protocol == "sftp" {
		return dialSFTP(s, st, logf)
	}
	c, err := dialFTP(s, st, logf, s.Protocol, false)
	if err != nil && strings.Contains(err.Error(), "protocol version") {
		logf("Status: Server wants TLS 1.3, retrying")
		c, err = dialFTP(s, st, logf, s.Protocol, true)
	}
	var pe *textproto.Error
	if err != nil && s.Protocol == "auto" && errors.As(err, &pe) && errors.Is(err, errAuthTLS) {
		logf("Warning: Server does not offer TLS. Password and files are sent unencrypted.")
		c, err = dialFTP(s, st, logf, "ftp", false)
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// isProtocolError reports whether the server answered with a refusal, so the
// connection itself is still good and retrying would not help.
func isProtocolError(err error) bool {
	var pe *textproto.Error
	if errors.As(err, &pe) {
		return pe.Code >= 500
	}
	var se *sftp.StatusError
	var ue *UntrustedError
	return errors.As(err, &se) || errors.As(err, &ue) || errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, os.ErrPermission) || errors.Is(err, errFatal) || errors.Is(err, ftp.ErrInvalidCommand)
}

var errFatal = errors.New("")

func fatalf(f string, a ...any) error { return fmt.Errorf(f+"%w", append(a, errFatal)...) }

// ---- FTP and FTPS ----

var errAuthTLS = errors.New("TLS was refused")

type ftpClient struct {
	c      *ftp.ServerConn
	mu     sync.Mutex
	conns  map[net.Conn]bool
	killed bool
}

// trackedConn fails a transfer that stalls instead of hanging for ever.
type trackedConn struct {
	net.Conn
	owner *ftpClient
}

func (t *trackedConn) Read(b []byte) (int, error) {
	_ = t.Conn.SetReadDeadline(time.Now().Add(stallTimeout))
	return t.Conn.Read(b)
}
func (t *trackedConn) Write(b []byte) (int, error) {
	_ = t.Conn.SetWriteDeadline(time.Now().Add(stallTimeout))
	return t.Conn.Write(b)
}
func (t *trackedConn) Close() error {
	t.owner.mu.Lock()
	delete(t.owner.conns, t.Conn)
	t.owner.mu.Unlock()
	return t.Conn.Close()
}

func dialFTP(s Server, st *Store, logf func(string, ...any), mode string, tls13 bool) (*ftpClient, error) {
	f := &ftpClient{conns: map[net.Conn]bool{}}
	var cfg *tls.Config
	if mode != "ftp" {
		cfg = tlsConfig(s, st)
		if tls13 {
			cfg.MaxVersion = tls.VersionTLS13
		}
	}
	first := true
	dial := func(network, addr string) (net.Conn, error) {
		control := first
		first = false
		d := net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
		raw, err := d.Dial(network, addr)
		if err != nil {
			return nil, err
		}
		f.mu.Lock()
		if f.killed {
			f.mu.Unlock()
			raw.Close()
			return nil, net.ErrClosed
		}
		f.conns[raw] = true
		f.mu.Unlock()
		tc := &trackedConn{raw, f}
		// Explicit TLS upgrades the control connection itself later on.
		if cfg == nil || (control && mode != "ftps") {
			return tc, nil
		}
		return tls.Client(tc, cfg), nil
	}
	opts := []ftp.DialOption{ftp.DialWithDialFunc(dial), ftp.DialWithDebugOutput(&protoLog{logf: logf})}
	if mode == "ftps" {
		opts = append(opts, ftp.DialWithTLS(cfg))
	} else if cfg != nil {
		opts = append(opts, ftp.DialWithExplicitTLS(cfg))
	}
	c, err := ftp.Dial(net.JoinHostPort(s.Host, strconv.Itoa(s.Port)), opts...)
	if err != nil {
		f.Kill()
		var pe *textproto.Error
		if mode != "ftps" && cfg != nil && errors.As(err, &pe) && pe.Code != 421 {
			return nil, fmt.Errorf("%w: %w", errAuthTLS, err)
		}
		return nil, err
	}
	f.c = c
	if err := c.Login(s.User, s.Password); err != nil {
		f.Kill()
		return nil, err
	}
	return f, nil
}

func fingerprint(b []byte) string {
	h := sha256.Sum256(b)
	return "SHA256:" + hex.EncodeToString(h[:])
}

func tlsConfig(s Server, st *Store) *tls.Config {
	key := fmt.Sprintf("tls:%s:%d", strings.ToLower(s.Host), s.Port)
	cfg := &tls.Config{
		ServerName: s.Host,
		// Many servers insist that the data connection resumes the control
		// connection's session. That is only dependable with TLS 1.2 tickets.
		ClientSessionCache: tls.NewLRUClientSessionCache(4),
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		// Verification is done below, where a certificate can also be
		// accepted because the user has already approved its fingerprint.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the server sent no certificate")
			}
			leaf := cs.PeerCertificates[0]
			fp, known := fingerprint(leaf.Raw), st.trusted(key)
			if known == fp {
				return nil
			}
			pool := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				pool.AddCert(c)
			}
			_, err := leaf.Verify(x509.VerifyOptions{DNSName: s.Host, Intermediates: pool})
			if err == nil {
				return nil
			}
			return &UntrustedError{Key: key, Kind: "certificate", Host: s.Host, Fingerprint: fp, Changed: known != "",
				Detail: fmt.Sprintf("Issued to %s by %s, valid until %s. %s", leaf.Subject, leaf.Issuer, leaf.NotAfter.Format("2 Jan 2006"), err)}
		},
	}
	if s.Legacy {
		cfg.MinVersion = tls.VersionTLS10
		for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			cfg.CipherSuites = append(cfg.CipherSuites, c.ID)
		}
	}
	return cfg
}

func (f *ftpClient) Kill() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killed = true
	for c := range f.conns {
		c.Close()
	}
}

func (f *ftpClient) ResumeBack() int64     { return 0 }
func (f *ftpClient) Home() (string, error) { return f.c.CurrentDir() }
func (f *ftpClient) Ping() error           { return f.c.NoOp() }

func (f *ftpClient) List(dir string) ([]Entry, error) {
	// CWD then a bare listing copes with spaces and leading dashes on every server.
	if err := f.c.ChangeDir(dir); err != nil {
		return nil, err
	}
	es, err := f.c.List("")
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(es))
	for _, e := range es {
		if e.Name == "." || e.Name == ".." || e.Name == "" || strings.Contains(e.Name, "/") {
			continue
		}
		x := Entry{Name: e.Name, Dir: e.Type == ftp.EntryTypeFolder, Link: e.Type == ftp.EntryTypeLink, Size: int64(e.Size)}
		if e.Time.Unix() > 0 {
			x.Mtime = e.Time.Unix()
		}
		out = append(out, x)
	}
	return out, nil
}

func (f *ftpClient) Stat(p string) (Entry, bool, error) {
	if n, err := f.c.FileSize(p); err == nil {
		e := Entry{Name: path.Base(p), Size: n}
		if t, err := f.c.GetTime(p); err == nil {
			e.Mtime = t.Unix()
		}
		return e, true, nil
	} else if !isProtocolError(err) {
		return Entry{}, false, err
	}
	// SIZE is refused for a missing file, but also by servers without SIZE.
	es, err := f.List(path.Dir(p))
	if err != nil {
		return Entry{}, false, err
	}
	for _, e := range es {
		if e.Name == path.Base(p) {
			return e, true, nil
		}
	}
	return Entry{}, false, nil
}

func (f *ftpClient) Fetch(p string, off int64, w io.Writer) error {
	r, err := f.c.RetrFrom(p, uint64(off))
	if err != nil {
		return err
	}
	_, err = io.CopyBuffer(struct{ io.Writer }{w}, struct{ io.Reader }{r}, make([]byte, 256<<10))
	if err != nil {
		f.Kill()
		r.Close()
		return err
	}
	return r.Close()
}

func (f *ftpClient) Store(p string, off int64, r io.Reader) error {
	return f.c.StorFrom(p, r, uint64(off))
}
func (f *ftpClient) Mkdir(p string) error     { return f.c.MakeDir(p) }
func (f *ftpClient) Rename(a, b string) error { return f.c.Rename(a, b) }
func (f *ftpClient) Remove(p string) error    { return f.c.Delete(p) }
func (f *ftpClient) RemoveDir(p string) error { return f.c.RemoveDir(p) }
func (f *ftpClient) SetTime(p string, t time.Time) error {
	if !f.c.IsSetTimeSupported() {
		return nil
	}
	return f.c.SetTime(p, t)
}

// protoLog turns the FTP dialogue into log lines and hides the password.
type protoLog struct {
	logf func(string, ...any)
	mu   sync.Mutex
	buf  []byte
}

var reReply = regexp.MustCompile(`^\d{3}[ -]`)
var reCmd = regexp.MustCompile(`^(USER|PASS|AUTH|FEAT|TYPE|OPTS|PBSZ|PROT|EPSV|PASV|PRET|LIST|MLSD|MLST|CWD|PWD|SIZE|MDTM|MFMT|RETR|STOR|REST|DELE|RMD|MKD|RNFR|RNTO|NOOP|QUIT)( |$)`)

func (l *protoLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, b...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		s := strings.TrimRight(string(l.buf[:i]), "\r")
		l.buf = l.buf[i+1:]
		switch {
		case strings.HasPrefix(s, "PASS"):
			l.logf("Command: PASS ********")
		case reReply.MatchString(s):
			l.logf("Response: %s", s)
		case reCmd.MatchString(s):
			l.logf("Command: %s", s)
		}
	}
	if len(l.buf) > 64<<10 {
		l.buf = nil
	}
	return len(b), nil
}

// ---- SFTP ----

type sftpClient struct {
	raw net.Conn
	ssh *ssh.Client
	c   *sftp.Client
}

func dialSFTP(s Server, st *Store, logf func(string, ...any)) (*sftpClient, error) {
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	key := "ssh:" + strings.ToLower(addr)
	var auth []ssh.AuthMethod
	if s.Key != "" {
		signer, err := ssh.ParsePrivateKey([]byte(s.Key))
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(s.Key), []byte(s.Password))
			if err != nil {
				return nil, fatalf("the private key is protected: put its passphrase in the password box (%v)", err)
			}
		} else if err != nil {
			return nil, fatalf("the private key cannot be read: %v", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if s.Password != "" {
		auth = append(auth, ssh.Password(s.Password), ssh.KeyboardInteractive(
			func(_, _ string, qs []string, echo []bool) ([]string, error) {
				out := make([]string, len(qs))
				for i := range qs {
					if !echo[i] {
						out[i] = s.Password
					}
				}
				return out, nil
			}))
	}
	var untrusted *UntrustedError
	cfg := &ssh.ClientConfig{User: s.User, Auth: auth, Timeout: dialTimeout,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			fp, known := ssh.FingerprintSHA256(k), st.trusted(key)
			if known == fp {
				return nil
			}
			untrusted = &UntrustedError{Key: key, Kind: "host key", Host: s.Host, Fingerprint: fp, Changed: known != "", Detail: "Key type " + k.Type()}
			return untrusted
		}}
	// This Atom has no AES instructions, so ChaCha20 is much faster. Ask for it first.
	alg := ssh.SupportedAlgorithms()
	cfg.Ciphers = []string{"chacha20-poly1305@openssh.com"}
	for _, c := range alg.Ciphers {
		if c != cfg.Ciphers[0] {
			cfg.Ciphers = append(cfg.Ciphers, c)
		}
	}
	if s.Legacy {
		old := ssh.InsecureAlgorithms()
		cfg.Ciphers = append(cfg.Ciphers, old.Ciphers...)
		cfg.KeyExchanges = append(alg.KeyExchanges, old.KeyExchanges...)
		cfg.MACs = append(alg.MACs, old.MACs...)
		cfg.HostKeyAlgorithms = append(alg.HostKeys, old.HostKeys...)
	}
	raw, err := (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(dialTimeout))
	sc, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if err != nil {
		raw.Close()
		if untrusted != nil {
			return nil, untrusted
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, fatalf("the server rejected the user name, password or key")
		}
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	cl := ssh.NewClient(sc, chans, reqs)
	c, err := sftp.NewClient(cl, sftp.UseConcurrentWrites(true))
	if err != nil {
		cl.Close()
		return nil, err
	}
	logf("Status: SFTP session open (%s)", string(sc.ServerVersion()))
	x := &sftpClient{raw, cl, c}
	go x.keepAlive()
	return x, nil
}

func (x *sftpClient) keepAlive() {
	for {
		time.Sleep(20 * time.Second)
		if x.Ping() != nil {
			x.Kill()
			return
		}
	}
}

func (x *sftpClient) Ping() error {
	done := make(chan error, 1)
	go func() { _, _, err := x.ssh.SendRequest("keepalive@openssh.com", true, nil); done <- err }()
	select {
	case err := <-done:
		return err
	case <-time.After(stallTimeout):
		return errors.New("the server stopped responding")
	}
}
func (x *sftpClient) Kill()                 { x.raw.Close() }
func (x *sftpClient) Home() (string, error) { return x.c.RealPath(".") }

// Uploads run up to 64 writes of 32 KiB at once, so a broken one can have holes
// near its end. Step back further than that before continuing.
func (x *sftpClient) ResumeBack() int64 { return 4 << 20 }

func fileEntry(fi os.FileInfo) Entry {
	return Entry{Name: fi.Name(), Dir: fi.IsDir(), Link: fi.Mode()&os.ModeSymlink != 0, Size: fi.Size(), Mtime: fi.ModTime().Unix()}
}

func (x *sftpClient) List(dir string) ([]Entry, error) {
	fis, err := x.c.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(fis))
	for _, fi := range fis {
		e := fileEntry(fi)
		if e.Link {
			if t, err := x.c.Stat(path.Join(dir, fi.Name())); err == nil {
				e.Dir, e.Size, e.Mtime = t.IsDir(), t.Size(), t.ModTime().Unix()
			}
		}
		out = append(out, e)
	}
	return out, nil
}

func (x *sftpClient) Stat(p string) (Entry, bool, error) {
	fi, err := x.c.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return Entry{}, false, nil
	}
	if err != nil {
		return Entry{}, false, err
	}
	return fileEntry(fi), true, nil
}

func (x *sftpClient) Fetch(p string, off int64, w io.Writer) error {
	f, err := x.c.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return err
	}
	_, err = f.WriteTo(w)
	return err
}

func (x *sftpClient) Store(p string, off int64, r io.Reader) error {
	flags := os.O_WRONLY | os.O_CREATE
	if off == 0 {
		flags |= os.O_TRUNC
	}
	f, err := x.c.OpenFile(p, flags)
	if err != nil {
		return err
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	if _, err := f.ReadFromWithConcurrency(r, 64); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
func (x *sftpClient) Mkdir(p string) error     { return x.c.Mkdir(p) }
func (x *sftpClient) Rename(a, b string) error { return x.c.Rename(a, b) }
func (x *sftpClient) Remove(p string) error    { return x.c.Remove(p) }
func (x *sftpClient) RemoveDir(p string) error { return x.c.RemoveDirectory(p) }
func (x *sftpClient) SetTime(p string, t time.Time) error {
	return x.c.Chtimes(p, t, t)
}

// removeTree deletes a remote folder without following links.
func removeTree(c Remote, dir string, depth int) error {
	if depth > maxDepth {
		return fatalf("folders are nested too deeply")
	}
	es, err := c.List(dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		if !safeName(e.Name) {
			return fatalf("the server listed an unsafe name: %q", e.Name)
		}
		p := path.Join(dir, e.Name)
		if e.Dir && !e.Link {
			err = removeTree(c, p, depth+1)
		} else {
			err = c.Remove(p)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return c.RemoveDir(dir)
}
