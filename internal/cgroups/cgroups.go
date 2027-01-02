// Package cgroups maps cgroup v2 IDs (as returned by bpf_get_current_cgroup_id)
// to Kubernetes pods and containers by walking the cgroup filesystem.
package cgroups

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	// Static pods (the control plane of kubeadm clusters) have the hash of
	// their manifest as UID, without dashes.
	podRe       = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12}|[0-9a-f]{32}\b)`)
	containerRe = regexp.MustCompile(`^(?:cri-containerd-|crio-|docker-|containerd-|libpod-)?([0-9a-f]{64})(?:\.scope)?$`)
)

// Info describes one cgroup.
type Info struct {
	ID          uint64
	Path        string // relative to the cgroup2 root, starting with "/"
	PodUID      string
	PodPath     string // pod-level cgroup path (relative), if PodUID != ""
	ContainerID string
	Entity      string // "pod:<uid>" or "host:<path>"
	Created     time.Time
}

// ParsePath extracts pod UID, container ID and the pod-level path from a
// cgroup path. Works for both systemd and cgroupfs drivers and nested
// (kind/docker) layouts.
func ParsePath(p string) (podUID, containerID, podPath string) {
	loc := podRe.FindStringSubmatchIndex(p)
	if loc != nil {
		podUID = strings.ReplaceAll(p[loc[2]:loc[3]], "_", "-")
		end := strings.IndexByte(p[loc[1]:], '/')
		if end < 0 {
			podPath = p
		} else {
			podPath = p[:loc[1]+end]
		}
	}
	base := filepath.Base(p)
	if m := containerRe.FindStringSubmatch(base); m != nil {
		containerID = m[1]
	}
	return
}

// EntityFor returns the entity ID for a cgroup path.
func EntityFor(p string) string {
	if uid, _, _ := ParsePath(p); uid != "" {
		return "pod:" + uid
	}
	if p == "" {
		p = "/"
	}
	return "host:" + p
}

// Resolver resolves cgroup IDs. It is safe for concurrent use.
type Resolver struct {
	root string

	mu      sync.RWMutex
	byID    map[uint64]*Info
	unknown map[uint64]time.Time // ids a rescan did not find (deleted cgroups)
	// learned holds cgroups found by LookupPID since the scan in progress
	// began, which may have passed their place before they were created.
	learned map[uint64]bool
	// gone holds cgroups that were removed: counters and events of a
	// container that just exited still carry its id (ids are not reused).
	gone map[uint64]goneInfo

	scanMu sync.Mutex // one scan at a time
	scans  int        // rescans left for unknown ids, refilled over time
	refill time.Time
}

type goneInfo struct {
	info *Info
	at   time.Time
}

const (
	// goneKeep is how long a removed cgroup can still be looked up.
	goneKeep = 10 * time.Minute
	// scanBurst rescans for unknown ids may follow each other directly (a
	// few pods starting at once), then one every scanEvery: a scan walks
	// the whole hierarchy.
	scanBurst = 5
	scanEvery = time.Second
)

// negativeTTL is how long an id that a rescan did not find is not rescanned
// for again (cgroups of exited containers keep showing up in events).
const negativeTTL = 30 * time.Second

// DetectRoot finds the cgroup v2 mount point under prefix (e.g. "" or "/host").
func DetectRoot(prefix string) (string, error) {
	candidates := []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"}
	for _, c := range candidates {
		p := filepath.Join(prefix, c)
		if _, err := os.Stat(filepath.Join(p, "cgroup.controllers")); err == nil {
			return p, nil
		}
	}
	// fall back to mountinfo
	f, err := os.Open("/proc/self/mountinfo")
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			for i, fld := range fields {
				if fld == "-" && i+1 < len(fields) && fields[i+1] == "cgroup2" {
					return fields[4], nil
				}
			}
		}
	}
	return "", fmt.Errorf("no cgroup v2 hierarchy found (looked in %v under %q)", candidates, prefix)
}

// NewResolver creates a resolver rooted at the cgroup2 mount point.
func NewResolver(root string) *Resolver {
	r := &Resolver{root: root, byID: map[uint64]*Info{}, unknown: map[uint64]time.Time{}, gone: map[uint64]goneInfo{}, scans: scanBurst}
	r.Scan()
	return r
}

// Root returns the cgroup2 mount point.
func (r *Resolver) Root() string { return r.root }

func newInfo(rel string, st *syscall.Stat_t) *Info {
	uid, cid, podPath := ParsePath(rel)
	return &Info{
		ID: st.Ino, Path: rel, PodUID: uid, PodPath: podPath, ContainerID: cid, Entity: EntityFor(rel),
		Created: time.Unix(st.Ctim.Sec, st.Ctim.Nsec),
	}
}

// Scan walks the hierarchy and refreshes the ID map.
func (r *Resolver) Scan() {
	r.scanMu.Lock()
	defer r.scanMu.Unlock()
	r.scan()
}

// scan is Scan with scanMu held.
func (r *Resolver) scan() {
	byID := map[uint64]*Info{}
	r.mu.Lock()
	r.learned = map[uint64]bool{}
	r.mu.Unlock()
	_ = filepath.WalkDir(r.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		rel := strings.TrimPrefix(path, r.root)
		if rel == "" {
			rel = "/"
		}
		byID[st.Ino] = newInfo(rel, st)
		return nil
	})
	now := time.Now()
	r.mu.Lock()
	for id := range r.learned {
		if info := r.byID[id]; info != nil && byID[id] == nil {
			byID[id] = info // the next scan notices when it is gone
		}
	}
	r.learned = nil
	for id, info := range r.byID {
		if _, ok := byID[id]; !ok {
			r.gone[id] = goneInfo{info, now}
		}
	}
	for id, g := range r.gone {
		if _, ok := byID[id]; ok || now.Sub(g.at) > goneKeep {
			delete(r.gone, id)
		}
	}
	r.byID = byID
	for id := range r.unknown {
		if _, ok := byID[id]; ok {
			delete(r.unknown, id)
		}
	}
	r.mu.Unlock()
}

// find looks an id up among the existing cgroups, then the removed ones.
// skip reports that a recent rescan did not find it either.
func (r *Resolver) find(id uint64) (info *Info, skip bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if info, ok := r.byID[id]; ok {
		return info, false
	}
	if g, ok := r.gone[id]; ok {
		return g.info, false
	}
	missAt, missed := r.unknown[id]
	return nil, missed && time.Since(missAt) <= negativeTTL
}

// mayScan takes one rescan from the budget. Called with scanMu held.
func (r *Resolver) mayScan(now time.Time) bool {
	if n := int(now.Sub(r.refill) / scanEvery); n > 0 {
		r.scans, r.refill = min(r.scans+n, scanBurst), now
	}
	if r.scans == 0 {
		return false
	}
	r.scans--
	return true
}

// Lookup resolves an ID. An unknown one is usually a cgroup created since
// the last scan (a container starting), so it is rescanned for right away,
// within a budget shared by all callers. It never returns nil.
func (r *Resolver) Lookup(id uint64) *Info {
	unknown := &Info{ID: id, Entity: fmt.Sprintf("cg:%d", id)}
	if id == 0 {
		return unknown
	}
	info, skip := r.find(id)
	if info != nil {
		return info
	}
	if skip {
		return unknown
	}
	r.scanMu.Lock()
	defer r.scanMu.Unlock()
	// another caller may have scanned while this one waited
	if info, skip = r.find(id); info != nil {
		return info
	}
	if skip || !r.mayScan(time.Now()) {
		return unknown
	}
	r.scan()
	if info, _ = r.find(id); info != nil {
		return info
	}
	r.mu.Lock()
	if len(r.unknown) > 10000 {
		r.unknown = map[uint64]time.Time{}
	}
	r.unknown[id] = time.Now()
	r.mu.Unlock()
	return unknown
}

// LookupPID is Lookup for an id seen with a process in that cgroup. Its
// /proc entry leads there directly: containers that start faster than the
// hierarchy can be rescanned, and are gone a moment later, still resolve.
func (r *Resolver) LookupPID(id uint64, procRoot string, pid uint32) *Info {
	if info, _ := r.find(id); info != nil {
		return info
	}
	rel, st, err := r.procCgroup(procRoot, pid)
	if err != nil || st.Ino != id { // exited or moved since
		return r.Lookup(id)
	}
	info := newInfo(rel, st)
	r.mu.Lock()
	r.byID[id] = info
	if r.learned != nil {
		r.learned[id] = true
	}
	delete(r.unknown, id)
	r.mu.Unlock()
	return info
}

// Entity is a shorthand for Lookup(id).Entity.
func (r *Resolver) Entity(id uint64) string { return r.Lookup(id).Entity }

// Pods returns pod UID -> absolute pod-level cgroup directory.
func (r *Resolver) Pods() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := map[string]string{}
	for _, info := range r.byID {
		if info.PodUID != "" {
			out[info.PodUID] = filepath.Join(r.root, info.PodPath)
		}
	}
	return out
}

// Paths returns the cgroup paths (relative to the root) found by the last scan.
func (r *Resolver) Paths() map[string]bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]bool, len(r.byID))
	for _, info := range r.byID {
		out[info.Path] = true
	}
	return out
}

// IDsForEntity returns all cgroup IDs (pod and container level) of an entity.
func (r *Resolver) IDsForEntity(entity string) []uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var ids []uint64
	for id, info := range r.byID {
		if info.Entity == entity {
			ids = append(ids, id)
		}
	}
	return ids
}

// Containers returns container ID -> entity for all known containers.
func (r *Resolver) Containers() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := map[string]string{}
	for _, info := range r.byID {
		if info.ContainerID != "" {
			out[info.ContainerID] = info.Entity
		}
	}
	return out
}

// HostPath converts a cgroup path read from /proc/<pid>/cgroup inside a
// private cgroup namespace (e.g. "/../../kubepods.slice/x") into the path
// relative to the host cgroup2 root ("/kubepods.slice/x").
func HostPath(p string) string {
	for strings.HasPrefix(p, "/..") {
		p = strings.TrimPrefix(p, "/..")
	}
	if p == "" {
		return "/"
	}
	return p
}

// procCgroup returns the cgroup v2 directory (relative to the root) of a
// process from /proc/<pid>/cgroup.
func (r *Resolver) procCgroup(procRoot string, pid uint32) (string, *syscall.Stat_t, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, fmt.Sprint(pid), "cgroup"))
	if err != nil {
		return "", nil, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			rel := HostPath(p)
			var st syscall.Stat_t
			if err := syscall.Stat(filepath.Join(r.root, rel), &st); err != nil {
				return "", nil, err
			}
			return rel, &st, nil
		}
	}
	return "", nil, fmt.Errorf("no cgroup v2 entry for pid %d", pid)
}

// ProcCgroupID returns the cgroup v2 ID of a process.
func (r *Resolver) ProcCgroupID(procRoot string, pid uint32) (uint64, error) {
	_, st, err := r.procCgroup(procRoot, pid)
	if err != nil {
		return 0, err
	}
	return st.Ino, nil
}
