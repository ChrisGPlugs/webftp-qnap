// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxWorkers   = 5
	maxDepth     = 100
	maxAttempts  = 3
	keepFinished = 300
	partSuffix   = ".webftp-part"
)

const (
	stQueued = "queued"
	stActive = "active"
	stDone   = "done"
	stFailed = "failed"
)

// Folders QTS keeps for itself; skipped inside a folder upload.
var qnapInternal = map[string]bool{"@Recycle": true, "@Recently-Snapshot": true, ".@__thumb": true, ".streams": true, "@eaDir": true}

type Item struct {
	ID       string `json:"id"`
	Upload   bool   `json:"upload"`
	Dir      bool   `json:"dir"`
	SiteID   string `json:"siteId"`
	Label    string `json:"server"`
	Local    string `json:"local"`
	Remote   string `json:"remote"`
	Size     int64  `json:"size"` // -1 when unknown
	Mtime    int64  `json:"mtime"`
	Policy   string `json:"policy"` // overwrite, newer, resume, rename, skip
	Status   string `json:"status"`
	Err      string `json:"error,omitempty"`
	Note     string `json:"note,omitempty"`
	Attempts int    `json:"-"`
	Depth    int    `json:"depth"`
	Started  bool   `json:"started"` // we have begun writing the target
	Link     bool   `json:"link"`
	Append   bool   `json:"append"` // continuing a file that was already there

	server   Server
	dst      *Entry // target as seen when its folder was scanned
	dstSeen  bool
	done     atomic.Int64
	last     int64
	speed    float64
	notUntil time.Time
	client   Remote
	cancel   bool
}

type itemView struct {
	*Item
	Done  int64   `json:"done"`
	Speed float64 `json:"speed"`
}

type Queue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  []*Item
	paused bool
	dirty  bool
	st     *Store
	fs     *Local
	logf   func(string, ...any)
	file   string
}

func newQueue(st *Store, fs *Local, logf func(string, ...any)) *Queue {
	q := &Queue{st: st, fs: fs, logf: logf, file: filepath.Join(st.dir, "queue.json")}
	q.cond = sync.NewCond(&q.mu)
	q.load()
	for i := 0; i < maxWorkers; i++ {
		go q.worker(i)
	}
	go q.tick()
	return q
}

func (q *Queue) load() {
	b, err := os.ReadFile(q.file)
	if err != nil {
		return
	}
	var saved struct {
		Paused bool
		Items  []*Item
	}
	if json.Unmarshal(b, &saved) != nil {
		return
	}
	q.paused = saved.Paused
	for _, it := range saved.Items {
		s, ok := q.st.site(it.SiteID)
		if !ok {
			continue
		}
		it.server = s
		if it.Status == stActive {
			it.Status = stQueued
		}
		q.items = append(q.items, it)
	}
}

// save keeps unfinished transfers that belong to a saved site. Quick
// connections are left out because their password is never written to disk.
func (q *Queue) save() {
	q.mu.Lock()
	if !q.dirty {
		q.mu.Unlock()
		return
	}
	q.dirty = false
	saved := struct {
		Paused bool
		Items  []*Item
	}{Paused: q.paused}
	for _, it := range q.items {
		if it.SiteID != "" && it.Status != stDone {
			saved.Items = append(saved.Items, it)
		}
	}
	b, err := json.Marshal(saved)
	q.mu.Unlock()
	if err == nil {
		err = writeFileAtomic(q.file, b)
	}
	if err != nil {
		q.logf("Error: Could not save the queue: %v", err)
	}
}

func (q *Queue) tick() {
	for n := 1; ; n++ {
		time.Sleep(time.Second)
		q.mu.Lock()
		for _, it := range q.items {
			if it.Status == stActive {
				d := it.done.Load()
				if delta := float64(d - it.last); delta >= 0 {
					it.speed = it.speed*0.6 + delta*0.4
				}
				it.last = d
			}
		}
		q.cond.Broadcast() // retry delays may have passed
		q.mu.Unlock()
		if n%5 == 0 {
			q.save()
		}
	}
}

func (q *Queue) add(items ...*Item) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, it := range items {
		it.ID, it.Status, it.Label = randomID(), stQueued, it.server.label()
		q.items = append(q.items, it)
	}
	q.dirty = true
	q.cond.Broadcast()
}

func (q *Queue) next(worker int) *Item {
	limit := q.st.maxTransfers()
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.paused || worker >= limit {
		return nil
	}
	now := time.Now()
	for _, it := range q.items {
		if it.Status == stQueued && now.After(it.notUntil) {
			it.Status, it.Err, it.cancel, it.speed = stActive, "", false, 0
			it.last = it.done.Load()
			q.dirty = true
			return it
		}
	}
	return nil
}

func (q *Queue) worker(n int) {
	var c Remote
	var owner Server
	var idle time.Time
	drop := func() {
		if c != nil {
			c.Kill()
			c = nil
		}
	}
	for {
		it := q.next(n)
		if it == nil {
			if c != nil && time.Since(idle) > 15*time.Second {
				drop()
			}
			q.mu.Lock()
			q.cond.Wait() // woken at least once a second
			q.mu.Unlock()
			continue
		}
		if c != nil && (owner != it.server || (time.Since(idle) > 5*time.Second && c.Ping() != nil)) {
			drop()
		}
		var err error
		if c == nil {
			owner = it.server
			c, err = connect(it.server, q.st, q.logf)
			if err != nil {
				c = nil
			}
		}
		if err == nil {
			q.mu.Lock()
			it.client = c
			stop := it.cancel || q.paused
			q.mu.Unlock()
			if stop {
				err = errors.New("stopped")
			} else {
				err = q.run(it, c)
			}
		}
		if err != nil && !isProtocolError(err) {
			drop()
		}
		idle = time.Now()
		q.finish(it, err)
	}
}

func (q *Queue) finish(it *Item, err error) {
	q.mu.Lock()
	it.client, it.speed, it.dst, it.dstSeen = nil, 0, nil, false
	q.dirty = true
	name := it.Remote
	switch {
	case it.cancel:
		q.removeLocked(it)
		q.mu.Unlock()
		q.dropPart(it)
		return
	case err == nil && it.Dir:
		q.removeLocked(it)
		q.mu.Unlock()
		return
	case err == nil:
		it.Status = stDone
		q.trimLocked()
		q.mu.Unlock()
		if it.Note == "" {
			q.logf("Status: Finished %s", name)
		} else {
			q.logf("Status: %s: %s", name, it.Note)
		}
		return
	case q.paused:
		it.Status = stQueued
		q.mu.Unlock()
		return
	}
	it.Attempts++
	it.Err = strings.TrimSpace(err.Error())
	if !isProtocolError(err) && it.Attempts < maxAttempts {
		it.Status = stQueued
		it.notUntil = time.Now().Add(time.Duration(it.Attempts*5) * time.Second)
		q.mu.Unlock()
		q.logf("Error: %s: %v. Trying again shortly.", name, err)
		return
	}
	it.Status = stFailed
	q.mu.Unlock()
	q.logf("Error: %s: %v", name, err)
}

func (q *Queue) removeLocked(x *Item) {
	for i, it := range q.items {
		if it == x {
			q.items = append(q.items[:i], q.items[i+1:]...)
			return
		}
	}
}

func (q *Queue) trimLocked() {
	n := 0
	for _, it := range q.items {
		if it.Status == stDone {
			n++
		}
	}
	if n <= keepFinished {
		return
	}
	for i, it := range q.items {
		if it.Status == stDone {
			q.items = append(q.items[:i], q.items[i+1:]...)
			return
		}
	}
}

func (q *Queue) dropPart(it *Item) {
	if !it.Upload && !it.Dir && !it.Append && it.Started {
		if p, err := q.fs.writable(it.Local + partSuffix); err == nil {
			_ = os.Remove(p)
		}
	}
}

// action handles the buttons under the queue. ids limits it to those items.
func (q *Queue) action(what string, ids []string) error {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.dirty = true
	switch what {
	case "pause":
		q.paused = true
		for _, it := range q.items {
			if it.client != nil {
				go it.client.Kill()
			}
		}
	case "resume":
		q.paused = false
	case "retry":
		for _, it := range q.items {
			if it.Status == stFailed && (len(ids) == 0 || want[it.ID]) {
				it.Status, it.Err, it.Attempts, it.notUntil = stQueued, "", 0, time.Time{}
				if s, ok := q.st.site(it.SiteID); ok {
					it.server = s // pick up a corrected password
				}
			}
		}
	case "remove", "clear-queued", "clear-failed", "clear-done":
		keep := q.items[:0:0]
		for _, it := range q.items {
			hit := want[it.ID]
			switch what {
			case "clear-queued":
				hit = it.Status == stQueued || it.Status == stActive
			case "clear-failed":
				hit = it.Status == stFailed
			case "clear-done":
				hit = it.Status == stDone
			}
			if hit && it.Status == stActive {
				it.cancel = true
				if it.client != nil {
					go it.client.Kill()
				}
				hit = false
			}
			if hit {
				if it.Status != stDone {
					go q.dropPart(it)
				}
			} else {
				keep = append(keep, it)
			}
		}
		q.items = keep
	default:
		return errors.New("unknown action")
	}
	q.cond.Broadcast()
	return nil
}

type queueView struct {
	Paused bool                  `json:"paused"`
	Counts map[string]int        `json:"counts"`
	Items  map[string][]itemView `json:"items"`
	Speed  float64               `json:"speed"`
}

// view sends at most 200 rows per tab, active transfers first.
func (q *Queue) view() queueView {
	q.mu.Lock()
	defer q.mu.Unlock()
	v := queueView{Paused: q.paused, Counts: map[string]int{}, Items: map[string][]itemView{stActive: {}, stQueued: {}, stDone: {}, stFailed: {}}}
	for i := range q.items {
		it := q.items[i]
		if it.Status == stDone {
			it = nil
		}
		if it != nil {
			q.viewAdd(&v, it)
		}
	}
	for i := len(q.items) - 1; i >= 0; i-- { // newest finished first
		if q.items[i].Status == stDone {
			q.viewAdd(&v, q.items[i])
		}
	}
	return v
}

func (q *Queue) viewAdd(v *queueView, it *Item) {
	v.Counts[it.Status]++
	v.Speed += it.speed
	if len(v.Items[it.Status]) < 200 {
		cp := &Item{ID: it.ID, Upload: it.Upload, Dir: it.Dir, Label: it.Label, Local: it.Local, Remote: it.Remote, Size: it.Size, Status: it.Status, Err: it.Err, Note: it.Note}
		v.Items[it.Status] = append(v.Items[it.Status], itemView{cp, it.done.Load(), it.speed})
	}
}

// ---- doing the work ----

func (q *Queue) run(it *Item, c Remote) error {
	if it.Depth > maxDepth {
		return fatalf("folders are nested too deeply")
	}
	switch {
	case it.Dir && it.Upload:
		return q.expandUpload(it, c)
	case it.Dir:
		return q.expandDownload(it, c)
	case it.Upload:
		return q.upload(it, c)
	}
	return q.download(it, c)
}

func (q *Queue) child(it *Item, name string, e Entry) *Item {
	return &Item{Upload: it.Upload, Dir: e.Dir, Link: e.Link, SiteID: it.SiteID, server: it.server, Policy: it.Policy, Depth: it.Depth + 1,
		Local: filepath.Join(it.Local, name), Remote: path.Join(it.Remote, name), Size: e.Size, Mtime: e.Mtime}
}

func (q *Queue) expandDownload(it *Item, c Remote) error {
	es, err := c.List(it.Remote)
	if err != nil {
		return err
	}
	dir, err := q.fs.writable(it.Local)
	if err != nil {
		return fatalf("%v", err)
	}
	if err := os.Mkdir(dir, 0777); err == nil {
		adopt(dir)
	} else if fi, e2 := os.Stat(dir); e2 != nil || !fi.IsDir() {
		return err
	}
	var kids []*Item
	for _, e := range es {
		if !safeName(e.Name) {
			q.logf("Error: Skipped a file with an unsafe name in %s: %q", it.Remote, e.Name)
			continue
		}
		if e.Dir && e.Link {
			q.logf("Status: Skipped linked folder %s", path.Join(it.Remote, e.Name))
			continue
		}
		if e.Link {
			e.Size, e.Mtime = -1, 0
		}
		kids = append(kids, q.child(it, e.Name, e))
	}
	q.add(kids...)
	return nil
}

func (q *Queue) expandUpload(it *Item, c Remote) error {
	es, err := q.fs.list(it.Local)
	if err != nil {
		return err
	}
	mkErr := c.Mkdir(it.Remote)
	there, err := c.List(it.Remote)
	if err != nil {
		if mkErr != nil && isProtocolError(mkErr) {
			return mkErr
		}
		return err
	}
	seen := map[string]Entry{}
	for _, e := range there {
		seen[e.Name] = e
	}
	var kids []*Item
	for _, e := range es {
		if qnapInternal[e.Name] || strings.HasSuffix(e.Name, partSuffix) || (e.Dir && e.Link) {
			q.logf("Status: Skipped %s", filepath.Join(it.Local, e.Name))
			continue
		}
		k := q.child(it, e.Name, e)
		k.dstSeen = true
		if d, ok := seen[e.Name]; ok {
			k.dst = &d
		}
		kids = append(kids, k)
	}
	q.add(kids...)
	return nil
}

func (q *Queue) skip(it *Item, note string) error {
	q.edit(func() { it.Note = note })
	return nil
}

// edit changes fields that the status view and the saver also read.
func (q *Queue) edit(fn func()) {
	q.mu.Lock()
	defer q.mu.Unlock()
	fn()
	q.dirty = true
}

// numbered turns "a.txt" into "a (2).txt".
func numbered(p string, n int) string {
	ext := path.Ext(p)
	if ext == path.Base(p) {
		ext = ""
	}
	return fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(p, ext), n, ext)
}

func (q *Queue) download(it *Item, c Remote) error {
	if it.Size < 0 || it.Mtime == 0 {
		e, ok, err := c.Stat(it.Remote)
		if err != nil {
			return err
		}
		if !ok {
			return fatalf("the file is no longer on the server")
		}
		if (it.Link || e.Link) && !e.Dir { // FTP cannot say what a link points at, so try to open it
			if _, err := c.List(it.Remote); err == nil {
				e.Dir = true
			} else if !isProtocolError(err) {
				return err
			}
		}
		if e.Dir {
			return q.skip(it, "Skipped, a link to a folder")
		}
		q.edit(func() {
			if !e.Link {
				it.Size = e.Size
			}
			it.Mtime = e.Mtime
		})
	}
	if _, err := q.fs.writable(it.Local); err != nil {
		return fatalf("%v", err)
	}
	if fi, err := os.Stat(it.Local); err == nil && !it.Started {
		if fi.IsDir() {
			return fatalf("a folder with this name already exists on the NAS")
		}
		switch it.Policy {
		case "skip":
			return q.skip(it, "Skipped, already on the NAS")
		case "newer":
			if it.Mtime != 0 && it.Mtime <= fi.ModTime().Unix() {
				return q.skip(it, "Skipped, the NAS copy is up to date")
			}
		case "resume":
			if it.Size >= 0 && fi.Size() == it.Size {
				return q.skip(it, "Skipped, already complete")
			}
			q.edit(func() { it.Append = it.Size < 0 || fi.Size() < it.Size })
		case "rename":
			for n := 2; ; n++ {
				p := numbered(it.Local, n)
				if _, err := os.Lstat(p); err != nil {
					q.mu.Lock()
					it.Local = p
					q.mu.Unlock()
					break
				}
			}
		}
	}
	out := it.Local
	if !it.Append {
		out += partSuffix
	}
	flags := os.O_WRONLY | os.O_CREATE
	if !it.Started && !it.Append {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(out, flags, 0666)
	if err != nil {
		return fatalf("%v", err)
	}
	defer f.Close()
	off, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if it.Size >= 0 && off > it.Size { // the server's file changed under us
		off = 0
	}
	q.edit(func() { it.Started = true })
	for {
		if err := f.Truncate(off); err != nil {
			return err
		}
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return err
		}
		it.done.Store(off)
		if off > 0 && off == it.Size {
			break
		}
		w := &countWriter{w: f, n: &it.done}
		err = c.Fetch(it.Remote, off, w)
		if err != nil && off > 0 && it.done.Load() == off && isProtocolError(err) {
			q.logf("Status: The server cannot resume, starting %s again", it.Remote)
			off = 0
			continue
		}
		if w.err != nil {
			return fatalf("cannot write on the NAS: %v", w.err)
		}
		if err != nil {
			if it.done.Load() == 0 && !it.Append {
				_ = os.Remove(out) // nothing worth continuing
			}
			return err
		}
		break
	}
	if n := it.done.Load(); it.Size >= 0 && n < it.Size {
		return fmt.Errorf("the transfer ended early (%d of %d bytes)", n, it.Size)
	}
	if err := f.Close(); err != nil {
		return fatalf("cannot write on the NAS: %v", err)
	}
	adopt(out)
	if it.Mtime > 0 {
		t := time.Unix(it.Mtime, 0)
		_ = os.Chtimes(out, t, t)
	}
	if out != it.Local {
		if err := os.Rename(out, it.Local); err != nil {
			return fatalf("%v", err)
		}
	}
	return nil
}

func (q *Queue) upload(it *Item, c Remote) error {
	src, err := q.fs.path(it.Local)
	if err != nil {
		return fatalf("%v", err)
	}
	f, err := os.Open(src)
	if err != nil {
		return fatalf("%v", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fatalf("only ordinary files can be sent")
	}
	if it.Started && (fi.Size() != it.Size || fi.ModTime().Unix() != it.Mtime) {
		// changed since the first attempt: send all of it again
		q.edit(func() { it.Started, it.Policy = false, "overwrite" })
	}
	q.edit(func() { it.Size, it.Mtime = fi.Size(), fi.ModTime().Unix() })

	dst, exists := Entry{}, false
	if it.dstSeen {
		if it.dst != nil {
			dst, exists = *it.dst, true
		}
	} else if dst, exists, err = c.Stat(it.Remote); err != nil {
		return err
	}
	if exists && dst.Dir {
		return fatalf("a folder with this name already exists on the server")
	}
	var off int64
	if exists && it.Started {
		if dst.Size <= it.Size {
			off = dst.Size - c.ResumeBack()
		}
	} else if exists {
		switch it.Policy {
		case "skip":
			return q.skip(it, "Skipped, already on the server")
		case "newer":
			if dst.Mtime != 0 && it.Mtime <= dst.Mtime {
				return q.skip(it, "Skipped, the server copy is up to date")
			}
		case "resume":
			if dst.Size == it.Size {
				return q.skip(it, "Skipped, already complete")
			}
			if dst.Size < it.Size {
				off = dst.Size
			}
		case "rename":
			for n := 2; ; n++ {
				p := numbered(it.Remote, n)
				_, taken, err := c.Stat(p)
				if err != nil {
					return err
				}
				if !taken {
					q.mu.Lock()
					it.Remote = p
					q.mu.Unlock()
					break
				}
			}
		}
	}
	off = max(off, 0)
	q.edit(func() { it.Started = true })
	for {
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return err
		}
		it.done.Store(off)
		err = c.Store(it.Remote, off, &countReader{r: f, n: &it.done})
		if err != nil && off > 0 && it.done.Load() == off && isProtocolError(err) {
			q.logf("Status: The server cannot resume, starting %s again", it.Remote)
			off = 0
			continue
		}
		break
	}
	if err != nil {
		return err
	}
	if e, ok, err := c.Stat(it.Remote); err == nil && ok && !e.Link && e.Size != it.Size {
		q.edit(func() { it.Started, it.Policy = false, "overwrite" })
		return fmt.Errorf("the server has %d bytes, expected %d", e.Size, it.Size)
	}
	_ = c.SetTime(it.Remote, fi.ModTime())
	return nil
}

type countWriter struct {
	w   io.Writer
	n   *atomic.Int64
	err error
}

func (c *countWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n.Add(int64(n))
	if err != nil {
		c.err = err
	}
	return n, err
}

type countReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c *countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n.Add(int64(n))
	return n, err
}
