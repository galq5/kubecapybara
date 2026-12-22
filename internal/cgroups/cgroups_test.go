package cgroups

import (
	"os"
	"path/filepath"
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
