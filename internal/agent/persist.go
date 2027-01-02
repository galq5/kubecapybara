package agent

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/galq5/kubecapybara/internal/model"
)

// The state on disk is enough to answer "what happened at 3am" after an agent
// restart. Every minute the new rollup is appended to the segment file of its
// hour, so that little is written however long the history is, and with it the
// events since the one before, except connects and DNS queries. state.gob has
// the rest: crash reports, and when the agent stops also the fine windows and
// all events.

// persisted is the content of state.gob.
type persisted struct {
	Version int
	Saved   time.Time
	Node    string
	Fine    []*Window
	Coarse  []*Window // only written by versions without segment files
	Pending *Window
	Crashes []model.CrashReport
	Events  []loggedEvent
}

const stateVersion = 1

// segmentRecord is one rollup in a segment file, after its length (4 bytes,
// big endian). Each record is a gob stream of its own.
type segmentRecord struct {
	Node   string
	W      *Window
	Events []loggedEvent
}

// maxRecord is no limit in practice: a longer record means a damaged file.
const maxRecord = 256 << 20

func (a *Agent) segmentPath(t time.Time) string {
	return filepath.Join(a.cfg.StateDir, fmt.Sprintf("rollups-%d.gob", t.Truncate(time.Hour).Unix()))
}

// segments returns the segment files and the hour each of them starts at.
func (a *Agent) segments() map[string]time.Time {
	out := map[string]time.Time{}
	files, _ := filepath.Glob(filepath.Join(a.cfg.StateDir, "rollups-*.gob"))
	for _, f := range files {
		var unix int64
		if _, err := fmt.Sscanf(filepath.Base(f), "rollups-%d.gob", &unix); err == nil {
			out[f] = time.Unix(unix, 0)
		}
	}
	return out
}

// SaveRollups appends the rollups that are not on disk yet and removes the
// segment files of the hours that are no longer in memory.
func (a *Agent) SaveRollups() error {
	if a.cfg.StateDir == "" {
		return nil
	}
	a.saveMu.Lock()
	defer a.saveMu.Unlock()
	return a.saveRollupsLocked()
}

func (a *Agent) saveRollupsLocked() error {
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		return err
	}
	a.store.mu.RLock()
	coarse := append([]*Window(nil), a.store.coarse...)
	a.store.mu.RUnlock()
	for _, w := range coarse {
		if !w.Start.After(a.savedUntil) {
			continue
		}
		events, seq := a.rec.eventsAfter(a.savedEvent)
		var rec bytes.Buffer
		if err := gob.NewEncoder(&rec).Encode(segmentRecord{a.cfg.Node, w, events}); err != nil {
			return err
		}
		f, err := os.OpenFile(a.segmentPath(w.Start), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		err = appendRecord(f, rec.Bytes())
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		a.savedUntil, a.savedEvent = w.Start, seq
	}
	oldest := time.Now().Add(-a.store.keep)
	if len(coarse) > 0 && coarse[0].Start.After(oldest) {
		oldest = coarse[0].Start
	}
	for f, hour := range a.segments() {
		if hour.Add(time.Hour).Before(oldest) {
			_ = os.Remove(f)
		}
	}
	return nil
}

// segmentFile is what appendRecord needs of a file.
type segmentFile interface {
	io.Writer
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
}

// appendRecord writes a record after its length. What a failed write (a full
// disk) leaves behind is removed: the records after it could not be read.
func appendRecord(f segmentFile, rec []byte) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if _, err := f.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(rec))), rec...)); err != nil {
		return errors.Join(err, f.Truncate(st.Size()))
	}
	return nil
}

// loadSegment calls add for each record of this node in a segment file. What
// follows a record that was not written completely cannot be read: it is cut
// off, so that new records can be appended.
func (a *Agent) loadSegment(path string, add func(*segmentRecord)) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	var good int64
	for {
		var n [4]byte
		if _, err := io.ReadFull(r, n[:]); err == io.EOF {
			return nil
		} else if err != nil {
			break
		}
		size := binary.BigEndian.Uint32(n[:])
		if size > maxRecord {
			break
		}
		// decoding stops at the end of the record whatever its content says
		body := io.LimitReader(r, int64(size))
		var rec segmentRecord
		if err := gob.NewDecoder(body).Decode(&rec); err != nil || rec.W == nil {
			break
		}
		if _, err := io.Copy(io.Discard, body); err != nil {
			break
		}
		good += int64(len(n)) + int64(size)
		if rec.Node == "" || rec.Node == a.cfg.Node {
			add(&rec)
		}
	}
	a.log.Warn("history file is damaged, keeping what can be read", "file", path, "bytes", good)
	return f.Truncate(good)
}

func (a *Agent) statePath() string { return filepath.Join(a.cfg.StateDir, "state.gob") }

// SaveState writes everything that is not on disk yet. The fine windows and
// all events are many times larger than what is new: they are left out while
// the agent runs (not stopping).
func (a *Agent) SaveState(stopping bool) error {
	if a.cfg.StateDir == "" {
		return nil
	}
	a.saveMu.Lock()
	defer a.saveMu.Unlock()
	if err := a.saveRollupsLocked(); err != nil {
		return err
	}
	a.store.mu.RLock()
	st := persisted{Version: stateVersion, Saved: time.Now(), Node: a.cfg.Node}
	if stopping {
		st.Fine = append(st.Fine, a.store.fine...)
		st.Events = a.rec.allEvents()
	}
	if p := a.store.pending; p != nil {
		// the pending rollup keeps being merged into: encode a copy
		st.Pending = NewWindow(p.Start, p.End)
		st.Pending.Merge(p)
	}
	a.store.mu.RUnlock()
	st.Crashes = a.rec.Crashes(time.Time{}, time.Now())

	tmp, err := os.CreateTemp(a.cfg.StateDir, "state-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// encoding happens outside the store lock on the copied slices; windows
	// are immutable once added to the store
	if err := gob.NewEncoder(tmp).Encode(&st); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), a.statePath())
}

// LoadState restores the store, events and crash reports saved by a previous run
// on this node, dropping data older than the retention.
func (a *Agent) LoadState() error {
	if a.cfg.StateDir == "" {
		return nil
	}
	// left behind by an agent that was killed while it saved
	old, _ := filepath.Glob(filepath.Join(a.cfg.StateDir, "state-*.tmp"))
	for _, f := range old {
		_ = os.Remove(f)
	}
	now := time.Now()
	rollups := map[int64]*Window{} // by minute
	add := func(w *Window) {
		if w != nil && now.Sub(w.End) <= a.store.keep {
			rollups[w.Start.Truncate(a.store.rollEvery).Unix()] = w
		}
	}
	st, err := a.readState()
	events := map[uint64]model.Event{}
	for _, ev := range st.Events {
		events[ev.Seq] = ev.Event
	}
	for _, w := range st.Coarse {
		add(w)
	}
	for f, hour := range a.segments() {
		if now.Sub(hour.Add(time.Hour)) > a.store.keep {
			continue
		}
		err = errors.Join(err, a.loadSegment(f, func(rec *segmentRecord) {
			add(rec.W)
			if rec.W.Start.After(a.savedUntil) {
				a.savedUntil = rec.W.Start
			}
			for _, ev := range rec.Events {
				events[ev.Seq] = ev.Event
				a.savedEvent = max(a.savedEvent, ev.Seq)
			}
		}))
	}
	keep := func(ws []*Window, d time.Duration) []*Window {
		var out []*Window
		for _, w := range ws {
			if w != nil && now.Sub(w.End) <= d {
				out = append(out, w)
			}
		}
		return out
	}
	a.store.mu.Lock()
	if p := st.Pending; p != nil && rollups[p.Start.Truncate(a.store.rollEvery).Unix()] == nil {
		if now.Sub(p.End) < a.store.rollEvery {
			a.store.pending = p
		} else {
			add(p)
		}
	}
	a.store.coarse = slices.SortedFunc(maps.Values(rollups), func(x, y *Window) int { return x.Start.Compare(y.Start) })
	a.store.fine = keep(st.Fine, a.store.fineKeep)
	// They are of the last run that was stopped properly. When one came after
	// it there is a gap behind them, in which Query would not look for
	// rollups: these have everything.
	if f, c := a.store.fine, a.store.coarse; len(f) > 0 && len(c) > 0 && c[len(c)-1].Start.After(f[len(f)-1].End) {
		a.store.fine = nil
	}
	a.store.mu.Unlock()
	a.rec.restoreEvents(events)
	for _, c := range st.Crashes {
		a.rec.restoreCrash(c)
	}
	a.log.Info("restored state", "saved", st.Saved.Format(time.RFC3339), "rollups", len(rollups), "crashes", len(st.Crashes), "events", len(events))
	return err
}

// readState reads state.gob, which is empty for a node that has none.
func (a *Agent) readState() (persisted, error) {
	var st persisted
	f, err := os.Open(a.statePath())
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	defer f.Close()
	if err := gob.NewDecoder(f).Decode(&st); err != nil {
		return persisted{}, fmt.Errorf("decode %s: %w", a.statePath(), err)
	}
	if st.Version != stateVersion || (st.Node != "" && st.Node != a.cfg.Node) {
		return persisted{}, nil
	}
	return st, nil
}
