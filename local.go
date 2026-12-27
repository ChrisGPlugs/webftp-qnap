// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Local is the NAS side. Everything stays below root (/share), including
// whatever a symbolic link points at.
type Local struct{ root, real string }

func newLocal(root string) (*Local, error) {
	root = filepath.Clean(root)
	real, err := filepath.EvalSymlinks(root)
	return &Local{root, real}, err
}

func safeName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, "/\x00\r\n")
}

func under(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

var errOutside = errors.New("that folder is outside the NAS shared folders")

// path checks a path from the browser. The item may not exist yet, but its
// parent folder must.
func (l *Local) path(p string) (string, error) {
	if strings.ContainsRune(p, 0) {
		return "", errOutside
	}
	p = filepath.Clean("/" + p)
	if !under(p, l.root) {
		return "", errOutside
	}
	real, err := filepath.EvalSymlinks(p)
	if errors.Is(err, os.ErrNotExist) {
		if _, e := os.Lstat(p); e == nil {
			return "", errors.New("that is a broken link")
		}
		real, err = filepath.EvalSymlinks(filepath.Dir(p))
	}
	if err != nil {
		return "", err
	}
	if !under(real, l.real) {
		return "", errOutside
	}
	return p, nil
}

// writable also refuses the top level, which holds the shares themselves.
func (l *Local) writable(p string) (string, error) {
	p, err := l.path(p)
	if err != nil {
		return "", err
	}
	if p == l.root || filepath.Dir(p) == l.root {
		return "", errors.New("shared folders themselves can only be managed in Control Panel; open one first")
	}
	return p, nil
}

func (l *Local) list(p string) ([]Entry, error) {
	p, err := l.path(p)
	if err != nil {
		return nil, err
	}
	des, err := os.ReadDir(p)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(des))
	for _, d := range des {
		if d.Name() == ".@__thumb" || d.Name() == ".streams" {
			continue
		}
		fi, err := d.Info()
		if err != nil {
			continue
		}
		e := fileEntry(fi)
		if e.Link {
			t, err := os.Stat(filepath.Join(p, d.Name()))
			if err != nil {
				continue
			}
			e.Dir, e.Size, e.Mtime = t.IsDir(), t.Size(), t.ModTime().Unix()
		}
		// QTS shares are links in /share; the raw volumes beside them are not shares.
		if p == l.root && (!e.Link || !e.Dir) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// adopt gives a new item the owner and read/write bits of its folder, so it
// behaves like a file saved over the network.
func adopt(p string) {
	fi, err := os.Stat(filepath.Dir(p))
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Lchown(p, int(st.Uid), int(st.Gid))
	}
	me, err := os.Lstat(p)
	if err != nil {
		return
	}
	mode := fi.Mode().Perm() | 0600
	if me.IsDir() {
		mode |= 0700
	} else {
		mode &= 0666
	}
	_ = os.Chmod(p, mode)
}
