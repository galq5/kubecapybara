package agent

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/model"
)

func stateAgent(dir string) *Agent {
	return &Agent{cfg: Config{Node: "n1", StateDir: dir}, log: slogDiscard(), store: NewStore(2*time.Minute, 6*time.Hour), rec: NewRecorder(), clock: newClock()}
}

var abPair = model.Pair{Client: "a", Server: "b", Port: 80, Side: "client", Owner: "x", Connects: 1}

// minutes adds windows of 5s for n minutes that end d before now.
func (a *Agent) addMinutes(now time.Time, d time.Duration, n int) {
	start := now.Add(-d - time.Duration(n)*time.Minute)
	for i := 0; i < n*12; i++ {
		t := start.Add(time.Duration(i) * 5 * time.Second)
		w := NewWindow(t, t.Add(5*time.Second))
		w.AddPair(&abPair)
		a.store.Add(w)
	}
}

func (a *Agent) connects(now time.Time) uint64 {
	p := a.store.Query(now.Add(-6*time.Hour), now).Pairs[abPair.Key()]
	if p == nil {
		return 0
	}
	return p.Connects
}

func (a *Agent) size(t *testing.T, pattern string) (n int64) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(a.cfg.StateDir, pattern))
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		n += st.Size()
	}
	return n
}

// Each rollup is written once, and an agent that was killed knows all but the
// minute it was killed in.
func TestHistoryIsAppendedToDisk(t *testing.T) {
	now := time.Now().Truncate(time.Minute)
	a := stateAgent(t.TempDir())
	a.addMinutes(now, 10*time.Minute, 90)
	if err := a.SaveRollups(); err != nil {
		t.Fatal(err)
	}
	before := a.size(t, "*")
	a.addMinutes(now, 9*time.Minute, 1)
	if err := a.SaveRollups(); err != nil {
		t.Fatal(err)
	}
	if grown := a.size(t, "*") - before; grown <= 0 || grown > before/45 {
		t.Errorf("a minute added %d bytes to %d of 90 minutes", grown, before)
	}
	if err := a.SaveRollups(); err != nil || a.size(t, "*") == before {
		t.Error(err)
	}

	killed := stateAgent(a.cfg.StateDir)
	if err := killed.LoadState(); err != nil {
		t.Fatal(err)
	}
	if got := killed.connects(now); got != 90*12 {
		t.Errorf("%d connects after a kill, want those of 90 complete minutes", got)
	}

	// stopped properly, started, stopped and started: nothing is counted twice
	if err := a.SaveState(true); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		b := stateAgent(a.cfg.StateDir)
		if err := b.LoadState(); err != nil {
			t.Fatal(err)
		}
		if got := b.connects(now); got != 91*12 {
			t.Errorf("%d connects after restart %d, want %d", got, i+1, 91*12)
		}
		if err := b.SaveState(true); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHistoryOfAnOlderVersionIsKept(t *testing.T) {
	now := time.Now().Truncate(time.Minute)
	old := stateAgent(t.TempDir())
	old.addMinutes(now, 0, 30)
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(&persisted{Version: 1, Saved: now, Node: "n1", Fine: old.store.fine, Coarse: old.store.coarse, Pending: old.store.pending}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old.statePath(), b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the second one reads the new files
		a := stateAgent(old.cfg.StateDir)
		if err := a.LoadState(); err != nil {
			t.Fatal(err)
		}
		if got := a.connects(now); got != 360 {
			t.Errorf("start %d: %d connects, want 360", i+1, got)
		}
		if err := a.SaveState(true); err != nil {
			t.Fatal(err)
		}
	}
}

// The node went down in the middle of a write.
func TestDamagedHistoryFile(t *testing.T) {
	now := time.Now().Truncate(time.Hour).Add(-time.Hour) // one segment file
	a := stateAgent(t.TempDir())
	a.addMinutes(now, 0, 10)
	if err := a.SaveRollups(); err != nil {
		t.Fatal(err)
	}
	file := a.segmentPath(now.Add(-5 * time.Minute))
	whole, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"cut in a record":    whole[:len(whole)-7],
		"cut in a length":    append(whole[:len(whole):len(whole)], 0, 0),
		"garbage at the end": append(whole[:len(whole):len(whole)], bytes.Repeat([]byte{0xff}, 50)...),
		"zeros at the end":   append(whole[:len(whole):len(whole)], make([]byte, 4096)...),
	} {
		if err := os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
		b := stateAgent(a.cfg.StateDir)
		if err := b.LoadState(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		want := 9
		if name == "cut in a record" {
			want = 8
		}
		if n := len(b.store.coarse); n != want {
			t.Errorf("%s: %d rollups, want %d", name, n, want)
		}
		// what is added after it can be read again
		b.addMinutes(now, -2*time.Minute, 2)
		if err := b.SaveRollups(); err != nil {
			t.Fatal(err)
		}
		c := stateAgent(a.cfg.StateDir)
		if err := c.LoadState(); err != nil || len(c.store.coarse) != len(b.store.coarse) {
			t.Errorf("%s: %d rollups after another start, want %d (%v)", name, len(c.store.coarse), len(b.store.coarse), err)
		}
		_ = os.Remove(a.segmentPath(now))
	}
}

// The agent forgets the oldest minutes, in memory and on disk, instead of
// running into its memory limit.
func TestHistoryFitsIntoTheMemoryLimit(t *testing.T) {
	now := time.Now().Truncate(time.Minute)
	a := stateAgent(t.TempDir())
	a.addMinutes(now, 0, 300)
	if err := a.SaveRollups(); err != nil {
		t.Fatal(err)
	}
	all, files := len(a.store.coarse), len(a.segments())
	const limit = 300
	a.limitHistory(250, limit)
	a.limitHistory(250, limit)
	a.limitHistory(100, limit) // it was a large request
	a.limitHistory(250, limit)
	a.limitHistory(250, limit)
	a.limitHistory(250, math.MaxInt64) // no limit
	if len(a.store.coarse) != all {
		t.Fatal("history forgotten for a moment of high memory use")
	}
	for i := 0; i < 3; i++ {
		a.limitHistory(250, limit)
	}
	once := len(a.store.coarse)
	a.limitHistory(250, limit)
	a.limitHistory(250, limit) // as before: no garbage collection since
	if once >= all || len(a.store.coarse) != once {
		t.Errorf("%d rollups, then %d, then %d", all, once, len(a.store.coarse))
	}
	for i := 0; i < 36; i++ {
		a.limitHistory(250, limit)
	}
	if n := len(a.store.coarse); n > all/2 || n < minRollups {
		t.Errorf("%d of %d rollups left", n, all)
	}
	for i := 0; i < 300; i++ {
		a.limitHistory(250, limit)
	}
	if n := len(a.store.coarse); n != minRollups {
		t.Errorf("%d rollups left, want %d", n, minRollups)
	}
	if err := a.SaveRollups(); err != nil || len(a.segments()) >= files {
		t.Errorf("%d of %d files left, %v", len(a.segments()), files, err)
	}
}

// A port scan or a media server has a drop entry for every port.
func TestDropsPerWindowAreLimited(t *testing.T) {
	var want uint64
	fill := func(f func(i int) *model.Drop) *Window {
		want = 0
		w := NewWindow(time.Now(), time.Now())
		for i := 0; i < 5000; i++ {
			d := f(i)
			want += d.Count
			w.AddDrop(d)
		}
		return w
	}
	for name, f := range map[string]func(i int) *model.Drop{
		"ports": func(i int) *model.Drop {
			return &model.Drop{Src: "10.0.0.1", Dst: "10.0.0.2", Port: uint16(i), Proto: "udp", Reason: "SOCKET_RCVBUFF", Count: 3}
		},
		"sources": func(i int) *model.Drop {
			return &model.Drop{Src: fmt.Sprintf("9.9.%d.%d", i/250, i%250), Dst: "10.0.0.2", Port: uint16(i), Proto: "tcp", Reason: "NO_SOCKET", Count: 1}
		},
		"destinations": func(i int) *model.Drop {
			return &model.Drop{Src: "10.0.0.1", Dst: fmt.Sprintf("9.9.%d.%d", i/250, i%250), Port: 53, Proto: "udp", Reason: "NETFILTER_DROP", Count: 1}
		},
	} {
		w := fill(f)
		w.AddDrop(&model.Drop{Src: "10.0.0.7", Dst: "10.0.0.8", Port: 5432, Proto: "tcp", Reason: "NETFILTER_DROP", Count: 900})
		w.limitDrops(maxDrops)
		var got uint64
		for k, d := range w.Drops {
			if k != d.Key() {
				t.Fatalf("%s: %+v is stored as %+v", name, d, k)
			}
			got += d.Count
		}
		if len(w.Drops) > maxDrops || got != want+900 {
			t.Errorf("%s: %d entries with %d packets, want %d", name, len(w.Drops), got, want+900)
		}
		if w.Drops[model.DropKey{Src: "10.0.0.7", Dst: "10.0.0.8", Port: 5432, Proto: "tcp", Reason: "NETFILTER_DROP"}] == nil {
			t.Errorf("%s: the entry with the most packets is gone", name)
		}
	}
}

// A busy application connects and resolves names all the time. That must not
// hide the shell somebody opened in a pod half an hour ago.
func TestChatterDoesNotPushOutImportantEvents(t *testing.T) {
	r, now := NewRecorder(), time.Now()
	start := now.Add(-30 * time.Minute)
	r.Add(model.Event{Time: start, Entity: "pod:a", Type: model.EvExecSession, Message: "sh"})
	r.Add(model.Event{Time: start.Add(time.Second), Entity: "pod:a", Type: model.EvHTTPError, Message: "500"})
	for i := 0; i < 60000; i++ {
		typ := model.EvConnect
		if i%2 == 1 {
			typ = model.EvDNSQuery
		}
		r.Add(model.Event{Time: start.Add(time.Duration(i) * 30 * time.Millisecond), Entity: "pod:a", Type: typ, Message: fmt.Sprint(i)})
	}
	evs := r.Events(now.Add(-time.Hour), now, "", 5000)
	if len(evs) != 5000 || evs[0].Type != model.EvExecSession || evs[1].Type != model.EvHTTPError || evs[4999].Message != "59999" {
		t.Errorf("%d events, first %+v, last %+v", len(evs), evs[:2], evs[len(evs)-1])
	}
	for i := 3; i < len(evs); i++ {
		if evs[i].Time.Before(evs[i-1].Time) {
			t.Fatal("not in chronological order")
		}
	}
	if evs := r.Events(now.Add(-time.Hour), now, "pod:b", 0); len(evs) != 0 {
		t.Errorf("events of another pod: %d", len(evs))
	}
	if evs := r.Events(now.Add(-time.Hour), now, "", 0); len(evs) != 2+eventRings[chatter] {
		t.Errorf("%d events kept", len(evs))
	}
}

// Events are known after a restart: all of them when the agent was stopped,
// and all but the newest connects and lookups when it was killed.
func TestEventsSurviveARestart(t *testing.T) {
	now := time.Now().Truncate(time.Minute)
	dir := t.TempDir()
	note := func(a *Agent, typ, msg string) {
		a.rec.Add(model.Event{Time: now.Add(-time.Minute), Entity: "pod:a", Type: typ, Message: msg, Fields: map[string]string{"k": "v"}})
	}
	events := func(a *Agent) (out string) {
		for _, ev := range a.rec.Events(now.Add(-time.Hour), now, "", 0) {
			out += ev.Message + " "
		}
		return out
	}
	load := func() *Agent {
		t.Helper()
		a := stateAgent(dir)
		if err := a.LoadState(); err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := stateAgent(dir)
	note(a, model.EvExecSession, "shell")
	note(a, model.EvConnect, "connect")
	note(a, model.EvHTTPError, "500")
	a.addMinutes(now, 10*time.Minute, 3)
	if err := a.SaveRollups(); err != nil {
		t.Fatal(err)
	}
	note(a, model.EvOOM, "oom") // after the last write

	if got := events(load()); got != "shell 500 " {
		t.Errorf("killed: %s", got)
	}
	if err := a.SaveState(true); err != nil {
		t.Fatal(err)
	}
	b := load()
	if got := events(b); got != "shell connect 500 oom " {
		t.Errorf("stopped: %s", got)
	}
	// it goes on from there, and each event is there once
	note(b, model.EvExec, "exec")
	b.addMinutes(now, 5*time.Minute, 3)
	for i := 0; i < 2; i++ {
		if err := b.SaveRollups(); err != nil {
			t.Fatal(err)
		}
	}
	if got := events(load()); got != "shell connect 500 oom exec " {
		t.Errorf("stopped, started and killed: %s", got)
	}
	// while it runs, a crash report replaces the file with the connects
	if err := b.SaveState(false); err != nil {
		t.Fatal(err)
	}
	if got := events(load()); got != "shell 500 oom exec " {
		t.Errorf("killed after a crash was saved: %s", got)
	}
}

// A probe that runs a command every second does not fill the disk.
func TestEventsOnDiskAreLimited(t *testing.T) {
	r := NewRecorder()
	for i := 0; i < 10*maxLogged; i++ {
		r.Add(model.Event{Type: model.EvExec, Message: fmt.Sprint(i)})
		r.Add(model.Event{Type: model.EvConnect})
	}
	r.Add(model.Event{Type: model.EvShell, Message: "shell"})
	evs, seq := r.eventsAfter(0)
	if len(evs) != maxLogged+1 || evs[0].Message != fmt.Sprint(9*maxLogged) || evs[maxLogged].Message != "shell" {
		t.Errorf("%d events", len(evs))
	}
	if evs, next := r.eventsAfter(seq); len(evs) != 0 || next != seq {
		t.Errorf("%d events twice", len(evs))
	}
}

// A kill does not bring back the detailed windows of the run before: they
// would hide what came after them.
func TestHistoryAfterAStopAndAKill(t *testing.T) {
	now := time.Now().Truncate(time.Minute)
	dir := t.TempDir()
	a := stateAgent(dir)
	a.store = NewStore(15*time.Minute, 6*time.Hour)
	a.addMinutes(now, 10*time.Minute, 20)
	if err := a.SaveState(true); err != nil {
		t.Fatal(err)
	}
	b := stateAgent(dir)
	b.store = NewStore(15*time.Minute, 6*time.Hour)
	if err := b.LoadState(); err != nil {
		t.Fatal(err)
	}
	if got := b.connects(now); got != 20*12 || len(b.store.fine) == 0 {
		t.Fatalf("%d connects and %d detailed windows after a stop", got, len(b.store.fine))
	}
	b.addMinutes(now, time.Minute, 9)
	if err := b.SaveRollups(); err != nil { // the newest minute is not complete
		t.Fatal(err)
	}
	c := stateAgent(dir)
	c.store = NewStore(15*time.Minute, 6*time.Hour)
	if err := c.LoadState(); err != nil {
		t.Fatal(err)
	}
	if got := c.connects(now); got != 28*12 {
		t.Errorf("%d connects after a kill, want %d", got, 28*12)
	}
}

// fullDisk stores a part of what is written to it.
type fullDisk struct{ *os.File }

func (f fullDisk) Write(b []byte) (int, error) {
	n, _ := f.File.Write(b[:len(b)/2])
	return n, errors.New("no space left on device")
}

// What a full disk left of a record does not make the next ones unreadable.
func TestHistoryAfterAFullDisk(t *testing.T) {
	now := time.Now().Truncate(time.Hour).Add(-time.Hour) // one segment file
	a := stateAgent(t.TempDir())
	a.addMinutes(now, 10*time.Minute, 5)
	if err := a.SaveRollups(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(a.segmentPath(now.Add(-time.Minute)), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := appendRecord(fullDisk{f}, make([]byte, 1000)); err == nil {
		t.Fatal("no error")
	}
	_ = f.Close()
	a.addMinutes(now, 0, 5)
	if err := a.SaveRollups(); err != nil {
		t.Fatal(err)
	}
	b := stateAgent(a.cfg.StateDir)
	if err := b.LoadState(); err != nil || len(b.store.coarse) != len(a.store.coarse) {
		t.Errorf("%d rollups, want %d (%v)", len(b.store.coarse), len(a.store.coarse), err)
	}
}

// Neither do processes that are stopped all the time.
func TestSignalsDoNotPushOutExecSessions(t *testing.T) {
	r, now := NewRecorder(), time.Now()
	r.Add(model.Event{Time: now.Add(-time.Hour), Type: model.EvExecSession})
	for i := 0; i < 30000; i++ {
		r.Add(model.Event{Time: now, Type: model.EvSignal})
		r.Add(model.Event{Time: now, Type: model.EvShell})
	}
	if evs := r.Events(now.Add(-2*time.Hour), now, "", 0); evs[0].Type != model.EvExecSession {
		t.Errorf("first event: %+v", evs[0])
	}
}

// The samples of the last minute do not tell a leak: the older ones are sent
// along for what grows, from its last restart on, and how high it was before.
func TestMemTrend(t *testing.T) {
	r, now := NewRecorder(), time.Now()
	for i := 0; i < 120; i++ {
		at := now.Add(time.Duration(i-120) * 5 * time.Second)
		add := func(id string, mem, limit uint64) {
			r.Sample(id, model.ResourceSample{Time: at, MemCurrent: mem << 20, MemMax: limit << 20})
		}
		add("leak", uint64(100+i), 400)
		add("steady", 100, 400)
		add("unlimited", uint64(100+i), 0)
		if i < 60 {
			add("restarted", uint64(200+i), 400)
		} else {
			add("restarted", uint64(10+i), 400)
		}
	}
	got := r.MemTrend(now.Add(-time.Minute))
	if len(got) != 2 || len(got["leak"]) != 18 || len(got["restarted"]) != 9 ||
		got["restarted"][0].MemCurrent != 259<<20 || got["restarted"][1].MemCurrent != 70<<20 {
		t.Errorf("leak %d, restarted %d of %d", len(got["leak"]), len(got["restarted"]), len(got))
	}
}
