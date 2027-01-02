package hub

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

func testMeta() *k8smeta.Meta {
	m := &k8smeta.Meta{
		Pods: map[string]*k8smeta.Pod{
			"a1": {UID: "a1", Namespace: "shop", Name: "api-1", IP: "10.0.0.1", Labels: map[string]string{"app": "api"}, OwnerKind: "ReplicaSet", OwnerName: "api-7d"},
			"a2": {UID: "a2", Namespace: "shop", Name: "api-2", IP: "10.0.0.2", Labels: map[string]string{"app": "api"}},
			"d1": {UID: "d1", Namespace: "data", Name: "pg-0", IP: "10.0.1.1", Labels: map[string]string{"app": "pg"}},
			"d2": {UID: "d2", Namespace: "data", Name: "pg-1", IP: "10.0.1.2", Labels: map[string]string{"app": "pg"}},
			"o1": {UID: "o1", Namespace: "other", Name: "x", IP: "10.0.2.1"},
		},
		Services: []*k8smeta.Service{
			{Namespace: "shop", Name: "api", ClusterIPs: []string{"10.96.0.1"}, Selector: map[string]string{"app": "api"}},
			{Namespace: "data", Name: "pg", ClusterIPs: []string{"10.96.0.2"}, Selector: map[string]string{"app": "pg"}},
			{Namespace: "other", Name: "x", ClusterIPs: []string{"10.96.0.3"}},
		},
		Nodes:       map[string]*k8smeta.Node{"n1": {Name: "n1"}, "n2": {Name: "n2"}},
		ReplicaSets: map[string]*k8smeta.ReplicaSet{"shop/api-7d": {Namespace: "shop", Name: "api-7d", Deployment: "api"}, "other/x-1": {Namespace: "other", Name: "x-1"}},
		Deployments: map[string]*k8smeta.Deployment{"shop/api": {Namespace: "shop", Name: "api"}, "other/x": {Namespace: "other", Name: "x"}},
	}
	m.Index()
	return m
}

func pair(c, s, side, owner string, bytes, errs uint64) *model.Pair {
	return &model.Pair{Client: c, Server: s, Port: 5432, Side: side, Owner: owner, BytesTx: bytes, Refused: errs}
}

func testSnaps() []*model.Snapshot {
	return []*model.Snapshot{
		{Node: "n1", Pairs: []*model.Pair{
			pair("10.0.0.1", "10.0.1.1", "client", "pod:a1", 100, 0), // shop -> data
			pair("10.0.2.1", "10.0.1.2", "client", "pod:o1", 900, 0), // other -> data
		}, Entities: map[string]*model.EntityStats{
			"pod:a1": {ID: "pod:a1", Sched: &model.SchedStats{OnCPUNs: 10}},
			"pod:o1": {ID: "pod:o1", Sched: &model.SchedStats{OnCPUNs: 1000}},
		}, Events: []model.Event{{Entity: "pod:a1"}, {Entity: "pod:o1"}},
			DNSNames: map[string]string{"10.0.1.1": "pg-0", "1.2.3.4": "unrelated"}},
		{Node: "n2", Pairs: []*model.Pair{
			pair("10.0.0.1", "10.0.1.1", "server", "pod:d1", 100, 0), // other side of shop -> data
			pair("10.0.2.1", "10.0.1.2", "server", "pod:d2", 900, 0),
			pair("10.0.2.1", "10.0.1.1", "server", "pod:d1", 1, 7), // small but failing
		}, Entities: map[string]*model.EntityStats{
			"pod:d1": {ID: "pod:d1", Sched: &model.SchedStats{OnCPUNs: 500}},
			"pod:d2": {ID: "pod:d2", Sched: &model.SchedStats{OnCPUNs: 5}},
		}},
	}
}

func count(snaps []*model.Snapshot) (pairs, ents int) {
	for _, s := range snaps {
		pairs += len(s.Pairs)
		ents += len(s.Entities)
	}
	return
}

func TestApplyNamespace(t *testing.T) {
	in := testSnaps()
	out := Apply(in, testMeta(), Scope{Namespace: "shop"})
	p, e := count(out)
	if p != 2 || e != 1 {
		t.Fatalf("want both sides of the shop flow and one entity, got %d pairs %d entities", p, e)
	}
	if len(out[0].Events) != 1 || out[0].Events[0].Entity != "pod:a1" {
		t.Fatalf("events %v", out[0].Events)
	}
	if len(out[0].DNSNames) != 1 || out[0].DNSNames["10.0.1.1"] != "pg-0" {
		t.Fatalf("dns names %v", out[0].DNSNames)
	}
	// input untouched (shared through the cache)
	if p, e := count(in); p != 5 || e != 4 || len(in[0].Events) != 2 {
		t.Fatal("input snapshots were modified")
	}
	if got := Apply(in, testMeta(), Scope{}); &got[0] != &in[0] {
		t.Fatal("inactive scope should return the input")
	}
}

func TestApplyTop(t *testing.T) {
	out := Apply(testSnaps(), testMeta(), Scope{Top: 1})
	flows := map[flowKey]int{}
	for _, s := range out {
		for _, p := range s.Pairs {
			flows[flowKey{client: p.Client, server: p.Server, port: p.Port}]++
		}
	}
	// busiest flow (both sides) + the failing one; the quiet healthy one goes
	if len(flows) != 2 || flows[flowKey{client: "10.0.2.1", server: "10.0.1.2", port: 5432}] != 2 || flows[flowKey{client: "10.0.2.1", server: "10.0.1.1", port: 5432}] != 1 {
		t.Fatalf("flows %v", flows)
	}
	_, e := count(out)
	if e != 1 || out[0].Entities["pod:o1"] == nil {
		t.Fatalf("want only the busiest entity, got %d", e)
	}
}

func TestPruneMeta(t *testing.T) {
	m := testMeta()
	snaps := Apply(testSnaps(), m, Scope{Namespace: "shop"})
	pm := PruneMeta(m, snaps, "shop")
	for _, uid := range []string{"a1", "a2", "d1", "d2"} { // ns pods, the peer, and the peer Service's backends
		if pm.Pods[uid] == nil {
			t.Errorf("pod %s missing", uid)
		}
	}
	if pm.Pods["o1"] != nil {
		t.Error("unrelated pod kept")
	}
	if pm.Service("shop", "api") == nil || pm.Service("other", "x") != nil {
		t.Errorf("services %v", pm.Services)
	}
	if pm.ReplicaSets["shop/api-7d"] == nil || pm.Deployments["shop/api"] == nil || pm.Deployments["other/x"] != nil {
		t.Error("workloads not pruned correctly")
	}
	if pm.PodByIP("10.0.1.1") == nil || len(pm.Nodes) != 2 {
		t.Error("pruned meta not indexed / nodes missing")
	}
}

// A deleted pod belongs to its namespace as it did before: its data is shown
// there and nowhere else, and so is its name.
func TestScopeOfDeletedPods(t *testing.T) {
	m, now := testMeta(), testMeta()
	delete(now.Pods, "a1")
	delete(now.Pods, "o1")
	now.Index()
	now.KeepGone(m, time.Hour)
	m.Pods["sys"] = &k8smeta.Pod{UID: "sys", Namespace: "system", Name: "noisy"}
	now.Pods["sys"] = m.Pods["sys"]
	snaps := []*model.Snapshot{{Node: "n1", Entities: map[string]*model.EntityStats{"pod:a1": {Sched: &model.SchedStats{Culprits: map[string]uint64{"pod:sys": 5}}}, "pod:o1": {}}}}
	got := Apply(snaps, now, Scope{Namespace: "shop"})
	if e := got[0].Entities; e["pod:a1"] == nil || e["pod:o1"] != nil {
		t.Errorf("entities of shop: %v", e)
	}
	for name, pm := range map[string]*k8smeta.Meta{"with data": PruneMeta(now, got, "shop"), "metadata only": PruneMeta(now, nil, "shop")} {
		if len(pm.Gone) != 1 || pm.Pod("a1") == nil || pm.Pods["a1"] != nil {
			t.Errorf("%s: deleted pods %v", name, pm.Gone)
		}
		if known := pm.Pod("sys") != nil; known != (name == "with data") {
			t.Errorf("%s: the pod that took the CPU is known: %v", name, known)
		}
	}
}

// Without metadata nobody can tell which namespace a pod is in: showing it
// anyway would present other namespaces' data as this one's.
func TestApplyNamespaceWithoutMetaShowsNothing(t *testing.T) {
	if p, e := count(Apply(testSnaps(), nil, Scope{Namespace: "shop"})); p != 0 || e != 0 {
		t.Fatalf("got %d pairs %d entities of unknown namespaces", p, e)
	}
}

// Every refresh of a dashboard asks for a new range: results must not pile
// up in the cache after their TTL.
func TestSnapshotCacheDropsExpiredResults(t *testing.T) {
	h, err := New(Config{AgentNamespace: "c", AgentSelector: "a=b", CacheTTL: 20 * time.Millisecond}, fake.NewClientset(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	for i := 0; i < 50; i++ {
		to := base.Add(time.Duration(i) * time.Second)
		h.Snapshots(context.Background(), to.Add(-time.Minute), to, false)
	}
	left := func() int { h.cacheMu.Lock(); defer h.cacheMu.Unlock(); return len(h.cache) }
	for i := 0; i < 200 && left() > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if n := left(); n != 0 {
		t.Fatalf("%d expired results still in memory", n)
	}
}

func TestRoundRangeCoversAtLeastOneBucket(t *testing.T) {
	h := &Hub{cfg: Config{CacheTTL: time.Minute}}
	from := time.Unix(600, 0)
	for _, to := range []time.Time{from, from.Add(30 * time.Second), from.Add(59 * time.Second)} {
		rf, rt := h.roundRange(from, to, false)
		if !rt.After(rf) || rt.Sub(rf) < time.Minute {
			t.Fatalf("range [%v, %v] became [%v, %v)", from, to, rf, rt)
		}
	}
}

// Once an address has another pod, it does not say anymore whose traffic that
// of the deleted pod was: its socket does.
func TestScopeOfAReusedAddress(t *testing.T) {
	now := time.Now()
	m := &k8smeta.Meta{
		Pods: map[string]*k8smeta.Pod{"new": {UID: "new", Namespace: "other", Name: "new", IP: "10.0.0.1", Created: now.Add(-10 * time.Minute)}},
		Gone: map[string]*k8smeta.GonePod{"old": {Pod: &k8smeta.Pod{UID: "old", Namespace: "shop", Name: "old", IP: "10.0.0.1", Created: now.Add(-time.Hour)}, At: now.Add(-20 * time.Minute)}},
	}
	m.Index()
	pair := &model.Pair{Client: "10.0.0.1", Server: "1.1.1.1", Port: 443, Side: "client", Owner: "pod:old"}
	from := now.Add(-30 * time.Minute)
	for ns, want := range map[string]int{"shop": 1, "other": 0} {
		got := Apply([]*model.Snapshot{{Node: "n1", From: from, To: now, Pairs: []*model.Pair{pair}}}, m, Scope{Namespace: ns})
		if n := len(got[0].Pairs); n != want {
			t.Errorf("%s: %d connections, want %d", ns, n, want)
		}
	}
	// the other end only knows the address, its owner is known from above
	far := &model.Pair{Client: "10.0.0.1", Server: "10.0.0.9", Port: 5432, Side: "server", Owner: "pod:pg"}
	for ns, want := range map[string]int{"shop": 2, "other": 0} {
		got := Apply([]*model.Snapshot{{Node: "n1", From: from, To: now, Pairs: []*model.Pair{pair, far}}}, m, Scope{Namespace: ns})
		if n := len(got[0].Pairs); n != want {
			t.Errorf("%s: %d connections with the other end, want %d", ns, n, want)
		}
	}
	// what one side alone has seen, before the address was given away
	pair = &model.Pair{Client: "10.0.0.1", Server: "1.1.1.1", Port: 443, Side: "server", Owner: "host:x"}
	snaps := Apply([]*model.Snapshot{{Node: "n1", From: from, To: now.Add(-25 * time.Minute), Pairs: []*model.Pair{pair}}}, m, Scope{Namespace: "shop"})
	if len(snaps[0].Pairs) != 1 {
		t.Fatal("connection of the deleted pod is missing")
	}
	if pm := PruneMeta(m, snaps, ""); pm.Gone["old"] == nil || pm.Pods["new"] != nil {
		t.Errorf("names sent along: pods %v, deleted %v", pm.Pods, pm.Gone)
	}
}

// A proxy of the node (Istio ambient) opens its sockets with the address of
// the pod it works for: they are connections of that pod.
func TestScopeOfAProxySocket(t *testing.T) {
	m := testMeta()
	m.Pods["zt"] = &k8smeta.Pod{UID: "zt", Namespace: "istio-system", Name: "ztunnel-x", IP: "10.0.9.9"}
	m.Index()
	snaps := []*model.Snapshot{{Node: "n1", Pairs: []*model.Pair{pair("10.0.0.1", "10.0.1.1", "client", "pod:zt", 1, 0)}}}
	for ns, want := range map[string]int{"shop": 1, "data": 1, "istio-system": 1, "other": 0} {
		if n, _ := count(Apply(snaps, m, Scope{Namespace: ns})); n != want {
			t.Errorf("%s: %d connections, want %d", ns, n, want)
		}
	}
}

// The revision of a version that is gone is that of its ReplicaSet.
func TestPruneMetaKeepsReplicaSetsOfDeletedPods(t *testing.T) {
	m := testMeta()
	m.Gone = map[string]*k8smeta.GonePod{"g": {Pod: &k8smeta.Pod{UID: "g", Namespace: "shop", Name: "old", OwnerKind: "ReplicaSet", OwnerName: "cart-1"}, At: time.Now()}}
	m.ReplicaSets["shop/cart-1"] = &k8smeta.ReplicaSet{Namespace: "shop", Name: "cart-1", Deployment: "cart", Revision: "4"}
	m.Index()
	pm := PruneMeta(m, []*model.Snapshot{{Entities: map[string]*model.EntityStats{"pod:g": {}}}}, "")
	if rs := pm.ReplicaSets["shop/cart-1"]; rs == nil || rs.Revision != "4" {
		t.Errorf("ReplicaSets: %v", pm.ReplicaSets)
	}
}

// Crashes are kept of every pod, and so are the names of these pods.
func TestPruneMetaNamesCrashedPods(t *testing.T) {
	m := testMeta()
	snaps := testSnaps()
	snaps[0].Crashes = []model.CrashReport{{Entity: "pod:a2"}}
	snaps[0].Startups = []model.Startup{{Entity: "pod:d2"}}
	snaps = Apply(snaps, m, Scope{Top: 1})
	pm := PruneMeta(m, snaps, "")
	if len(snaps[0].Crashes) != 1 || pm.Pods["a2"] == nil || pm.Pods["d2"] == nil {
		t.Errorf("crash %v, pods %v", snaps[0].Crashes, pm.Pods)
	}
}

// The baseline is shown with the metadata of the live data: it may know the
// pods of the other end before they were replaced.
func TestPruneMetaKeepsReplacedPods(t *testing.T) {
	m := testMeta()
	for _, uid := range []string{"d1", "d2"} {
		m.Pods[uid].Workload = "Deployment/pg"
	}
	m.Pods["d3"] = &k8smeta.Pod{UID: "d3", Namespace: "data", Name: "pg-3", IP: "10.0.1.3", Workload: "Deployment/pg"}
	m.Gone = map[string]*k8smeta.GonePod{
		"d0": {Pod: &k8smeta.Pod{UID: "d0", Namespace: "data", Name: "pg-old", IP: "10.0.1.9", Workload: "Deployment/pg"}, At: time.Now()},
		"o0": {Pod: &k8smeta.Pod{UID: "o0", Namespace: "other", Name: "y", IP: "10.0.2.9", Workload: "Deployment/y"}, At: time.Now()},
	}
	m.Services = nil
	m.Index()
	pm := PruneMeta(m, Apply(testSnaps(), m, Scope{Namespace: "shop"}), "shop")
	if pm.Gone["d0"] == nil || pm.Pods["d3"] == nil {
		t.Error("other pods of the peer are missing")
	}
	if pm.Gone["o0"] != nil {
		t.Error("unrelated pod kept")
	}
}

// A pod that fills its memory is as busy as one that uses the CPU.
func TestTopKnowsMemory(t *testing.T) {
	s := &model.Snapshot{Entities: map[string]*model.EntityStats{
		"pod:a1": {Res: &model.Resources{MemCurrent: 30 << 30}},
		"pod:a2": {Sched: &model.SchedStats{OnCPUNs: 1e9}},
	}}
	out := Apply([]*model.Snapshot{s}, testMeta(), Scope{Top: 1})[0]
	if out.Entities["pod:a1"] == nil || out.Truncated {
		t.Errorf("kept %v, truncated %v", out.Entities, out.Truncated)
	}
	if out := Apply(testSnaps(), testMeta(), Scope{Top: 1})[0]; !out.Truncated {
		t.Error("cut connections are not marked")
	}
}
