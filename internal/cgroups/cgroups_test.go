package cgroups

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
)

func TestParsePath(t *testing.T) {
	cases := []struct {
		path, uid, cid, podPath string
	}{
		{
			"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod8b5a2c1e_1234_4abc_9def_0123456789ab.slice/cri-containerd-" + hex64 + ".scope",
			"8b5a2c1e-1234-4abc-9def-0123456789ab", hex64,
			"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod8b5a2c1e_1234_4abc_9def_0123456789ab.slice",
		},
		{
			"/kubepods/besteffort/pod8b5a2c1e-1234-4abc-9def-0123456789ab/" + hex64,
			"8b5a2c1e-1234-4abc-9def-0123456789ab", hex64,
			"/kubepods/besteffort/pod8b5a2c1e-1234-4abc-9def-0123456789ab",
		},
		{
			"/kubepods/besteffort/pod8b5a2c1e-1234-4abc-9def-0123456789ab",
			"8b5a2c1e-1234-4abc-9def-0123456789ab", "",
			"/kubepods/besteffort/pod8b5a2c1e-1234-4abc-9def-0123456789ab",
		},
		{ // a static pod
			"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0123456789abcdef0123456789abcdef.slice/cri-containerd-" + hex64 + ".scope",
			"0123456789abcdef0123456789abcdef", hex64,
			"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0123456789abcdef0123456789abcdef.slice",
		},
		{"/system.slice/pod" + hex64 + ".scope", "", "", ""},
		{"/system.slice/kubelet.service", "", "", ""},
	}
	for _, c := range cases {
		uid, cid, pp := ParsePath(c.path)
		if uid != c.uid || cid != c.cid || pp != c.podPath {
			t.Errorf("ParsePath(%q) = %q %q %q, want %q %q %q", c.path, uid, cid, pp, c.uid, c.cid, c.podPath)
		}
	}
	if e := EntityFor("/system.slice/kubelet.service"); e != "host:/system.slice/kubelet.service" {
		t.Errorf("EntityFor: %s", e)
	}
}

func TestHostPath(t *testing.T) {
	if p := HostPath("/../../../kubepods.slice/pod.slice/x.scope"); p != "/kubepods.slice/pod.slice/x.scope" {
		t.Fatal(p)
	}
	if p := HostPath("/system.slice/kubelet.service"); p != "/system.slice/kubelet.service" {
		t.Fatal(p)
	}
	if p := HostPath("/.."); p != "/" {
		t.Fatal(p)
	}
}

const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// A cgroup created right after the last scan must not stay unresolved for
// the rescan throttle interval: new pods start while the agent starts.
func TestLookupResolvesNewCgroupImmediately(t *testing.T) {
	root := t.TempDir()
	podDir := filepath.Join(root, "kubepods.slice", "kubepods-burstable.slice",
		"kubepods-burstable-pod8b5a2c1e_1234_4abc_9def_0123456789ab.slice")
	r := NewResolver(root) // scans the empty root; lastScan just happened
	if err := os.MkdirAll(podDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(podDir)
	if err != nil {
		t.Fatal(err)
	}
	id := fi.Sys().(*syscall.Stat_t).Ino
	info := r.Lookup(id)
	if info.PodUID != "8b5a2c1e-1234-4abc-9def-0123456789ab" || info.Entity == "" || info.Entity[:4] != "pod:" {
		t.Fatalf("new cgroup not resolved: %+v", info)
	}
}

func ino(t *testing.T, dir string) uint64 {
	t.Helper()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

// Counters and events of a container still arrive after its cgroup is
// removed, and other containers starting meanwhile cause rescans.
func TestLookupRemembersRemovedCgroups(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "kubepods", "pod8b5a2c1e-1234-4abc-9def-0123456789ab", hex64)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	r := NewResolver(root)
	id := ino(t, dir)
	if err := os.RemoveAll(filepath.Dir(dir)); err != nil {
		t.Fatal(err)
	}
	r.Lookup(1 << 60) // unknown: rescans
	if e := r.Entity(id); e != "pod:8b5a2c1e-1234-4abc-9def-0123456789ab" {
		t.Fatalf("removed container resolved to %s", e)
	}
	if len(r.Pods()) != 0 || r.Paths()["/kubepods/pod8b5a2c1e-1234-4abc-9def-0123456789ab"] || len(r.IDsForEntity("pod:8b5a2c1e-1234-4abc-9def-0123456789ab")) != 0 {
		t.Fatal("a removed cgroup is listed as existing")
	}
}

// Many ids nobody knows must not cost a walk of the hierarchy each.
func TestUnknownIDsShareAScanBudget(t *testing.T) {
	r := NewResolver(t.TempDir())
	for i := 0; i < 200; i++ {
		r.Lookup(1<<60 + uint64(i))
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if n := len(r.unknown); n < 1 || n > scanBurst+1 { // ids given up on after a scan
		t.Fatalf("%d scans for 500 unknown ids", n)
	}
}

// More containers start per second than the hierarchy is rescanned: the
// process that was seen leads to its cgroup.
func TestLookupPIDNeedsNoScan(t *testing.T) {
	root, proc := t.TempDir(), t.TempDir()
	r := NewResolver(root)
	for i := 0; i < 3*scanBurst; i++ {
		rel := fmt.Sprintf("/kubepods/pod8b5a2c1e-1234-4abc-9def-0123456789ab/%064x", i)
		if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(proc, "42"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proc, "42", "cgroup"), []byte("0::"+rel+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		id := ino(t, filepath.Join(root, rel))
		if info := r.LookupPID(id, proc, 42); info.Path != rel || info.PodUID == "" {
			t.Fatalf("container %d: %+v", i, info)
		}
		if e := r.Entity(id); e != "pod:8b5a2c1e-1234-4abc-9def-0123456789ab" {
			t.Fatalf("not remembered: %s", e)
		}
	}
}

// A container that starts while another one causes a scan is not forgotten
// again by that scan.
func TestLookupPIDDuringAScan(t *testing.T) {
	root, proc := t.TempDir(), t.TempDir()
	mkdir := func(p string) {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 200; i++ {
		mkdir(filepath.Join(root, "z", fmt.Sprint(i)))
	}
	mkdir(filepath.Join(proc, "42"))
	r := NewResolver(root)
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			r.Scan()
		}
	}()
	for i := 0; i < 50; i++ {
		uid := fmt.Sprintf("8b5a2c1e-1234-4abc-9def-%012x", i)
		rel := "/kubepods/pod" + uid // walked before /z
		mkdir(filepath.Join(root, rel))
		if err := os.WriteFile(filepath.Join(proc, "42", "cgroup"), []byte("0::"+rel+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		r.LookupPID(ino(t, filepath.Join(root, rel)), proc, 42)
		for j := 0; j < 100; j++ {
			if r.Pods()[uid] == "" {
				t.Fatalf("pod %d is gone", i)
			}
		}
	}
	stop.Store(true)
	<-done
}
