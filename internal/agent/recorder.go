package agent

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/galq5/kubecapybara/internal/model"
)

const (
	maxCrashes      = 100
	maxStartups     = 300
	startupWindow   = 3 * time.Minute
	maxStartupEvs   = 200
	seriesLen       = 120
	seriesIdle      = 15 * time.Minute
	crashLookback   = 2 * time.Minute
	maxDNSNames     = 20000
	dnsNameLifetime = 2 * time.Hour
)

// loggedEvent is an event with its number: that says which events are on disk
// already, and which of the files have the same one.
type loggedEvent struct {
	Seq uint64
	model.Event
}

// Recorder is the flight recorder: a bounded history of notable events,
// per-entity resource samples, crash reports and startup timelines.
type Recorder struct {
	mu        sync.Mutex
	events    [len(eventRings)]eventRing // by eventClass
	seq       uint64                     // of the newest event
	crashes   []model.CrashReport
	crashRev  int // changes with crashes
	startups  map[string]*model.Startup
	listens   map[string]*listenEntry
	closed    map[uint64]bool // sockets closed during the scan at the start
	series    map[string][]model.ResourceSample
	dnsNames  map[string]dnsName
	lastCrash map[string]time.Time
}

type listenEntry struct {
	model.Listen
	sockets map[uint64]bool // by inode
	unknown int             // sockets without one
}

type dnsName struct {
	name string
	seen time.Time
}

// eventRings are the numbers of events kept per class. A busy application
// connects and resolves names all the time: a shell somebody opened in a pod
// must not be forgotten for that within minutes, nor for the processes another
// one starts and stops all the time.
var eventRings = [...]int{1000, 2000, 8000, 10000}

func eventClass(typ string) int {
	switch typ {
	case model.EvExecSession, model.EvOOM:
		return 0
	case model.EvShell, model.EvSignal:
		return 1
	case model.EvConnect, model.EvDNSQuery:
		return chatter
	}
	return 2
}

// eventRing has the newest events of a class.
type eventRing struct {
	ev   []loggedEvent
	head int // the oldest one, once the ring is full
}

func (r *eventRing) add(ev loggedEvent, size int) {
	if len(r.ev) < size {
		r.ev = append(r.ev, ev)
		return
	}
	r.ev[r.head] = ev
	r.head = (r.head + 1) % size
}

// NewRecorder creates an empty recorder.
func NewRecorder() *Recorder {
	return &Recorder{
		startups:  map[string]*model.Startup{},
		listens:   map[string]*listenEntry{},
		series:    map[string][]model.ResourceSample{},
		dnsNames:  map[string]dnsName{},
		lastCrash: map[string]time.Time{},
	}
}

// Add records an event.
func (r *Recorder) Add(ev model.Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	if ev.Severity == "" {
		ev.Severity = model.SevInfo
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	r.addLocked(loggedEvent{r.seq, ev})
	if st, ok := r.startups[ev.Entity]; ok && ev.Time.Sub(st.FirstSeen) < startupWindow && len(st.Events) < maxStartupEvs {
		st.Events = append(st.Events, ev)
	}
}

func (r *Recorder) addLocked(ev loggedEvent) {
	c := eventClass(ev.Type)
	r.events[c].add(ev, eventRings[c])
}

// chatter is the event class of connects and DNS queries, maxLogged how many
// of the other events are written to disk a minute: probes that run a command
// make some all the time.
const (
	chatter   = 3
	maxLogged = 200
)

// eventsAfter returns the newest events after number seq for the disk, oldest
// first, and the number to go on from.
func (r *Recorder) eventsAfter(seq uint64) ([]loggedEvent, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []loggedEvent
	for c := range r.events {
		ring := &r.events[c]
		n := 0
		for i := len(ring.ev) - 1; c != chatter && i >= 0 && n < maxLogged; i-- {
			ev := ring.ev[(ring.head+i)%len(ring.ev)]
			if ev.Seq <= seq {
				break
			}
			out = append(out, ev)
			n++
		}
	}
	slices.SortFunc(out, func(a, b loggedEvent) int { return cmp.Compare(a.Seq, b.Seq) })
	return out, r.seq
}

// allEvents returns every event there is.
func (r *Recorder) allEvents() []loggedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []loggedEvent
	for c := range r.events {
		out = append(out, r.events[c].ev...)
	}
	return out
}

// restoreEvents adds the events of an earlier run, by number.
func (r *Recorder) restoreEvents(evs map[uint64]model.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, seq := range slices.Sorted(maps.Keys(evs)) {
		r.addLocked(loggedEvent{seq, evs[seq]})
		r.seq = max(r.seq, seq)
	}
}

// Events returns events in [from, to] in chronological order, optionally
// filtered by entity. With a limit the newest are returned, the important ones
// before connects and DNS queries.
func (r *Recorder) Events(from, to time.Time, entity string, limit int) []model.Event {
	var found []loggedEvent
	r.mu.Lock()
	for c := range r.events {
		ring := &r.events[c]
		for i := len(ring.ev) - 1; i >= 0 && (limit <= 0 || len(found) < limit); i-- {
			ev := ring.ev[(ring.head+i)%len(ring.ev)]
			if ev.Time.Before(from) || ev.Time.After(to) || entity != "" && ev.Entity != entity {
				continue
			}
			found = append(found, ev)
		}
	}
	r.mu.Unlock()
	slices.SortFunc(found, func(a, b loggedEvent) int { return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.Seq, b.Seq)) })
	out := make([]model.Event, len(found))
	for i, ev := range found {
		out[i] = ev.Event
	}
	return out
}

// BeginStartup starts collecting a startup timeline for a new entity.
func (r *Recorder) BeginStartup(entity string, firstSeen time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.startups[entity]; ok {
		return false
	}
	if len(r.startups) >= maxStartups {
		var oldest string
		var ot time.Time
		for k, v := range r.startups {
			if oldest == "" || v.FirstSeen.Before(ot) {
				oldest, ot = k, v.FirstSeen
			}
		}
		delete(r.startups, oldest)
	}
	r.startups[entity] = &model.Startup{Entity: entity, FirstSeen: firstSeen}
	return true
}

// IsStarting reports whether an entity is within its startup window.
func (r *Recorder) IsStarting(entity string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.startups[entity]
	return ok && now.Sub(st.FirstSeen) < startupWindow
}

// Startups returns startup timelines that began in [from, to].
func (r *Recorder) Startups(from, to time.Time) []model.Startup {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []model.Startup
	for _, st := range r.startups {
		if st.FirstSeen.Before(from.Add(-startupWindow)) || st.FirstSeen.After(to) {
			continue
		}
		c := *st
		c.Events = append([]model.Event(nil), st.Events...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen.Before(out[j].FirstSeen) })
	return out
}

// Listen records a listening socket. Sockets are reference counted per
// entity and port (SO_REUSEPORT, IPv4+IPv6 listeners).
func (r *Recorder) Listen(l model.Listen, inode uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := fmt.Sprintf("%s|%d", l.Entity, l.Port)
	if inode != 0 && r.closed[inode] {
		return
	}
	e, ok := r.listens[k]
	if !ok {
		e = &listenEntry{Listen: l, sockets: map[uint64]bool{}}
		r.listens[k] = e
	}
	if inode != 0 {
		e.sockets[inode] = true
	} else {
		e.unknown++
	}
}

// trackClosed remembers the sockets closed from now on, or forgets them: a
// scan of the existing ones can find a socket just before it is closed.
func (r *Recorder) trackClosed(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = nil
	if on {
		r.closed = map[uint64]bool{}
	}
}

// Unlisten records that a listening socket was closed.
func (r *Recorder) Unlisten(entity string, port uint16, inode uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := fmt.Sprintf("%s|%d", entity, port)
	if inode != 0 && r.closed != nil {
		r.closed[inode] = true
	}
	e, ok := r.listens[k]
	if !ok {
		return
	}
	if e.sockets[inode] {
		delete(e.sockets, inode)
	} else if e.unknown > 0 {
		e.unknown--
	} else if inode == 0 {
		for i := range e.sockets { // one of them
			delete(e.sockets, i)
			break
		}
	}
	if len(e.sockets)+e.unknown == 0 {
		delete(r.listens, k)
	}
}

// PruneListens drops listeners of entities that no longer exist.
func (r *Recorder) PruneListens(alive func(entity string) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, e := range r.listens {
		if !alive(e.Entity) {
			delete(r.listens, k)
		}
	}
}

// Listens returns all known listening sockets.
func (r *Recorder) Listens() []model.Listen {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.Listen, 0, len(r.listens))
	for _, l := range r.listens {
		out = append(out, l.Listen)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Entity != out[j].Entity {
			return out[i].Entity < out[j].Entity
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// Sample appends a resource sample for an entity.
func (r *Recorder) Sample(entity string, s model.ResourceSample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ser := append(r.series[entity], s)
	if len(ser) > seriesLen {
		ser = ser[len(ser)-seriesLen:]
	}
	r.series[entity] = ser
}

// Series returns resource samples taken in [from, to] per entity.
func (r *Recorder) Series(from, to time.Time) map[string][]model.ResourceSample {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string][]model.ResourceSample{}
	for e, ser := range r.series {
		for _, s := range ser {
			if !s.Time.Before(from) && !s.Time.After(to) {
				out[e] = append(out[e], s)
			}
		}
	}
	return out
}

// MemTrend returns samples from before from, 30s apart, of the entities whose
// memory grows towards a limit: a minute is too short to tell a leak. They
// begin where the memory was lowest, which is after a restart, or after
// garbage was collected: the highest before that comes first.
func (r *Recorder) MemTrend(from time.Time) map[string][]model.ResourceSample {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string][]model.ResourceSample{}
	for e, ser := range r.series {
		if len(ser) == 0 {
			continue
		}
		cur, limit := ser[len(ser)-1].Memory()
		low, start := cur, len(ser)-1
		for i, s := range ser {
			if m, _ := s.Memory(); m < low {
				low, start = m, i
			}
		}
		if limit == 0 || cur <= low+low/50 {
			continue
		}
		var peak model.ResourceSample
		for _, s := range ser[:start] {
			m, _ := s.Memory()
			if high, _ := peak.Memory(); m > high {
				peak = s
			}
		}
		if !peak.Time.IsZero() && peak.Time.Before(from) {
			out[e] = append(out[e], peak)
		}
		var last time.Time
		for _, s := range ser[start:] {
			if s.Time.Before(from) && s.Time.Sub(last) >= 30*time.Second {
				out[e] = append(out[e], s)
				last = s.Time
			}
		}
	}
	return out
}

// Crash freezes a crash report for an entity (deduplicated per 10s).
func (r *Recorder) Crash(entity, reason string, at time.Time) {
	r.mu.Lock()
	if last, ok := r.lastCrash[entity]; ok && at.Sub(last) < 10*time.Second {
		// merge reason into the latest report
		for i := len(r.crashes) - 1; i >= 0; i-- {
			if r.crashes[i].Entity == entity {
				if !strings.Contains(r.crashes[i].Reason, reason) {
					r.crashes[i].Reason += "; " + reason
					r.crashRev++
				}
				break
			}
		}
		r.mu.Unlock()
		return
	}
	r.lastCrash[entity] = at
	series := append([]model.ResourceSample(nil), r.series[entity]...)
	r.mu.Unlock()

	evs := r.Events(at.Add(-crashLookback), at.Add(5*time.Second), entity, 0)
	rep := model.CrashReport{Entity: entity, Time: at, Reason: reason, Events: evs, Series: series}
	r.mu.Lock()
	r.crashes = append(r.crashes, rep)
	r.crashRev++ // not earlier: whoever sees it sees the report
	if len(r.crashes) > maxCrashes {
		r.crashes = r.crashes[len(r.crashes)-maxCrashes:]
	}
	r.mu.Unlock()
}

// restoreCrash re-adds a crash report loaded from disk.
func (r *Recorder) restoreCrash(c model.CrashReport) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.crashes = append(r.crashes, c)
	if len(r.crashes) > maxCrashes {
		r.crashes = r.crashes[len(r.crashes)-maxCrashes:]
	}
	if c.Time.After(r.lastCrash[c.Entity]) {
		r.lastCrash[c.Entity] = c.Time
	}
}

// CrashRev is a number that changes when a crash report is added or changed.
func (r *Recorder) CrashRev() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.crashRev
}

// Crashes returns crash reports in [from, to].
func (r *Recorder) Crashes(from, to time.Time) []model.CrashReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []model.CrashReport
	for _, c := range r.crashes {
		if c.Time.Before(from) || c.Time.After(to) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// LearnName remembers that ip resolved from name.
func (r *Recorder) LearnName(ip, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if _, ok := r.dnsNames[ip]; !ok && len(r.dnsNames) >= maxDNSNames {
		r.evictNamesLocked(now)
	}
	r.dnsNames[ip] = dnsName{name: name, seen: now}
}

// evictNamesLocked drops expired names and then the oldest ones until the
// cache is at 90% capacity, so eviction work is amortised over many inserts.
func (r *Recorder) evictNamesLocked(now time.Time) {
	type kv struct {
		ip   string
		seen time.Time
	}
	all := make([]kv, 0, len(r.dnsNames))
	for ip, n := range r.dnsNames {
		if now.Sub(n.seen) > dnsNameLifetime {
			delete(r.dnsNames, ip)
			continue
		}
		all = append(all, kv{ip, n.seen})
	}
	target := maxDNSNames * 9 / 10
	if len(r.dnsNames) <= target {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seen.Before(all[j].seen) })
	for _, e := range all[:len(r.dnsNames)-target] {
		delete(r.dnsNames, e.ip)
	}
}

// Names returns the ip->name cache.
func (r *Recorder) Names() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(r.dnsNames))
	for ip, n := range r.dnsNames {
		out[ip] = n.name
	}
	return out
}

// Prune removes samples of inactive entities after their recent history expires.
// Frozen crash reports own copies of samples and are unaffected.
func (r *Recorder) Prune(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, samples := range r.series {
		if len(samples) == 0 || now.Sub(samples[len(samples)-1].Time) > seriesIdle {
			delete(r.series, id)
		}
	}
	for id, at := range r.lastCrash {
		if now.Sub(at) > seriesIdle {
			delete(r.lastCrash, id)
		}
	}
}
