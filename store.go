// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Server describes one remote server: a saved site or a quick connection.
type Server struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Protocol  string `json:"protocol"` // auto, ftpes, ftps, ftp, sftp
	Host      string `json:"host"`
	Port      int    `json:"port"`
	User      string `json:"user"`
	Password  string `json:"password,omitempty"`
	Key       string `json:"key,omitempty"`
	RemoteDir string `json:"remoteDir"`
	LocalDir  string `json:"localDir"`
	Legacy    bool   `json:"legacy"`
	HasPass   bool   `json:"hasPassword"`
	HasKey    bool   `json:"hasKey"`
}

func (s *Server) normalise() error {
	s.Host = strings.TrimSpace(s.Host)
	for _, p := range []struct{ pre, proto string }{{"sftp://", "sftp"}, {"ftps://", "ftps"}, {"ftpes://", "ftpes"}, {"ftp://", ""}} {
		if strings.HasPrefix(strings.ToLower(s.Host), p.pre) {
			s.Host = s.Host[len(p.pre):]
			if p.proto != "" {
				s.Protocol = p.proto
			}
		}
	}
	s.Host = strings.Trim(strings.TrimRight(s.Host, "/"), "[]")
	if s.Host == "" || strings.ContainsAny(s.Host, " /\\@\r\n\t") {
		return errors.New("enter a valid host name or IP address")
	}
	switch s.Protocol {
	case "":
		s.Protocol = "auto"
	case "auto", "ftpes", "ftps", "ftp", "sftp":
	default:
		return errors.New("unknown protocol")
	}
	if s.Port == 0 {
		s.Port = map[string]int{"sftp": 22, "ftps": 990}[s.Protocol]
		if s.Port == 0 {
			s.Port = 21
		}
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if s.User == "" && s.Protocol != "sftp" {
		s.User = "anonymous"
		if s.Password == "" {
			s.Password = "anonymous@"
		}
	}
	if s.Name == "" {
		s.Name = s.Host
	}
	return nil
}

func (s Server) label() string { return fmt.Sprintf("%s@%s:%d", s.User, s.Host, s.Port) }

// public strips the secrets before the record goes to the browser.
func (s Server) public() Server {
	s.HasPass, s.HasKey = s.Password != "", s.Key != ""
	s.Password, s.Key = "", ""
	return s
}

type storeData struct {
	Sites        map[string]Server `json:"sites"`
	Trust        map[string]string `json:"trust"`
	MaxTransfers int               `json:"maxTransfers"`
}

// Store keeps sites, passwords and trusted keys in one AES-GCM encrypted file.
type Store struct {
	mu   sync.Mutex
	dir  string
	aead cipher.AEAD
	d    storeData
}

func openStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0700)
	keyFile := filepath.Join(dir, "secret.key")
	key, err := os.ReadFile(keyFile)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
		err = writeFileAtomic(keyFile, key)
	}
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secret.key: %w", err)
	}
	s := &Store{dir: dir}
	if s.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "sites.enc"))
	if err == nil {
		n := s.aead.NonceSize()
		if len(raw) < n {
			return nil, errors.New("sites.enc is damaged")
		}
		plain, err := s.aead.Open(nil, raw[:n], raw[n:], nil)
		if err != nil {
			return nil, errors.New("sites.enc cannot be decrypted with secret.key")
		}
		if err := json.Unmarshal(plain, &s.d); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.d.Sites == nil {
		s.d.Sites = map[string]Server{}
	}
	if s.d.Trust == nil {
		s.d.Trust = map[string]string{}
	}
	if s.d.MaxTransfers < 1 || s.d.MaxTransfers > maxWorkers {
		s.d.MaxTransfers = 2
	}
	return s, nil
}

func writeFileAtomic(name string, b []byte) error {
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

func (s *Store) saveLocked() error {
	plain, err := json.Marshal(s.d)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return writeFileAtomic(filepath.Join(s.dir, "sites.enc"), s.aead.Seal(nonce, nonce, plain, nil))
}

func (s *Store) sites() []Server {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Server{}
	for _, v := range s.d.Sites {
		out = append(out, v.public())
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func (s *Store) site(id string) (Server, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.d.Sites[id]
	return v, ok
}

// putSite saves a site. An empty password or key keeps the stored one, unless
// the address or user changed: a stored secret never goes to a different server.
func (s *Store) putSite(v Server, clearKey bool) (Server, error) {
	if err := v.normalise(); err != nil {
		return v, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.ID == "" {
		v.ID = randomID()
	} else {
		old, ok := s.d.Sites[v.ID]
		if !ok {
			return v, errors.New("that site no longer exists")
		}
		if old.Host == v.Host && old.Port == v.Port && old.User == v.User {
			if v.Password == "" {
				v.Password = old.Password
			}
			if v.Key == "" && !clearKey {
				v.Key = old.Key
			}
		}
	}
	s.d.Sites[v.ID] = v
	return v, s.saveLocked()
}

func (s *Store) deleteSite(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.d.Sites, id)
	return s.saveLocked()
}

func (s *Store) trusted(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.Trust[key]
}

func (s *Store) trust(key, fp string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.Trust[key] = fp
	return s.saveLocked()
}

func (s *Store) maxTransfers() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.MaxTransfers
}

func (s *Store) setMaxTransfers(n int) error {
	if n < 1 || n > maxWorkers {
		return fmt.Errorf("choose between 1 and %d", maxWorkers)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.d.MaxTransfers = n
	return s.saveLocked()
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- optional app password, set over SSH ----

const pwIter = 210000

func setAppPassword(dir, pw string) error {
	if len(pw) < 10 {
		return errors.New("use at least 10 characters")
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	h, err := pbkdf2.Key(sha256.New, pw, salt, pwIter, 32)
	if err != nil {
		return err
	}
	line := base64.StdEncoding.EncodeToString(salt) + ":" + base64.StdEncoding.EncodeToString(h)
	return writeFileAtomic(filepath.Join(dir, "app-password"), []byte(line))
}

func hasAppPassword(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "app-password"))
	return err == nil
}

func checkAppPassword(dir, pw string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "app-password"))
	if err != nil {
		return false
	}
	a, c, ok := strings.Cut(strings.TrimSpace(string(b)), ":")
	salt, e1 := base64.StdEncoding.DecodeString(a)
	want, e2 := base64.StdEncoding.DecodeString(c)
	if !ok || e1 != nil || e2 != nil || len(want) != 32 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, pwIter, 32)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}
