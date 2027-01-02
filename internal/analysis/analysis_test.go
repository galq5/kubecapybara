package analysis

import (
	"strings"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

func hist(us uint64, n int) model.Hist {
	var h model.Hist
	for i := 0; i < n; i++ {
		h.Observe(us)
	}
	return h
}

// fixture: frontend (zone a) calls payments via its Service (zone b),
// payments calls api.stripe.com; payments has two revisions.
func fixture(t *testing.T) ([]*model.Snapshot, *k8smeta.Meta) {
	t.Helper()
	now := time.Now()
	meta := &k8smeta.Meta{
		ClusterDomain: "cluster.local",
		Pods: map[string]*k8smeta.Pod{
			"fe-1": {UID: "fe-1", Namespace: "shop", Name: "frontend-abc", Node: "node-a", IP: "10.0.1.10",
				Labels: map[string]string{"app": "frontend", "pod-template-hash": "f1"}, OwnerKind: "ReplicaSet", OwnerName: "frontend-f1",
				TemplateHash: "f1", Workload: "Deployment/frontend", Phase: "Running", Created: now.Add(-time.Hour)},
			"pay-old": {UID: "pay-old", Namespace: "shop", Name: "payments-old", Node: "node-b", IP: "10.0.2.20",
				Labels: map[string]string{"app": "payments", "pod-template-hash": "p1"}, OwnerKind: "ReplicaSet", OwnerName: "payments-p1",
				TemplateHash: "p1", Workload: "Deployment/payments", Phase: "Running", Created: now.Add(-time.Hour),
				Conditions: map[string]time.Time{"Ready": now.Add(-time.Hour)},
				Containers: []k8smeta.Container{{Name: "app", Ports: []int32{8080}, Ready: true}}},
			"pay-new": {UID: "pay-new", Namespace: "shop", Name: "payments-new", Node: "node-b", IP: "10.0.2.21",
				Labels: map[string]string{"app": "payments", "pod-template-hash": "p2"}, OwnerKind: "ReplicaSet", OwnerName: "payments-p2",
				TemplateHash: "p2", Workload: "Deployment/payments", Phase: "Running", Created: now.Add(-5 * time.Minute),
				Conditions: map[string]time.Time{"PodScheduled": now.Add(-5 * time.Minute).Add(time.Second), "Ready": now.Add(-4 * time.Minute)},
				Containers: []k8smeta.Container{{Name: "app", Ports: []int32{8080}, Ready: true, Restarts: 4, StartedAt: now.Add(-290 * time.Second),
					LastReason: "OOMKilled", LastExitCode: 137, LastFinished: now.Add(-time.Minute),
					Probes: []k8smeta.Probe{{Kind: "readiness", Type: "http", Port: 8080, Period: 10, Delay: 30}}}}},
		},
		Services: []*k8smeta.Service{
			{Namespace: "shop", Name: "payments", ClusterIPs: []string{"10.96.0.50"}, Selector: map[string]string{"app": "payments"},
				Ports: []k8smeta.ServicePort{{Port: 80, TargetPort: "8080"}}},
		},
		Nodes: map[string]*k8smeta.Node{
			"node-a": {Name: "node-a", IPs: []string{"192.168.0.1"}, Zone: "zone-a"},
			"node-b": {Name: "node-b", IPs: []string{"192.168.0.2"}, Zone: "zone-b"},
		},
		ReplicaSets: map[string]*k8smeta.ReplicaSet{
			"shop/payments-p1": {Namespace: "shop", Name: "payments-p1", Deployment: "payments", Revision: "1", Hash: "p1"},
			"shop/payments-p2": {Namespace: "shop", Name: "payments-p2", Deployment: "payments", Revision: "2", Hash: "p2"},
		},
		Deployments: map[string]*k8smeta.Deployment{
			"shop/payments": {Namespace: "shop", Name: "payments", Selector: map[string]string{"app": "payments"}},
		},
	}
	meta.Index()

	from, to := now.Add(-time.Minute), now
	nodeA := &model.Snapshot{
		Node: "node-a", From: from, To: to,
		Pairs: []*model.Pair{
			// frontend -> payments Service (client side, before DNAT)
			{Client: "10.0.1.10", Server: "10.96.0.50", Port: 80, Side: "client", Owner: "pod:fe-1",
				RTT: hist(800, 100), Connect: hist(900, 600), Connects: 600, Closes: 600, LifetimeUs: 600 * 5000,
				BytesTx: 600 << 20, BytesRx: 1200 << 20},
		},
		Entities: map[string]*model.EntityStats{
			"pod:fe-1": {ID: "pod:fe-1", DNS: &model.DNSStats{Queries: 100, Responses: 100, NdotsWaste: 60,
				RCodes: map[string]uint64{"NXDOMAIN": 60, "NOERROR": 40}, Lat: hist(500, 100),
				Names: map[string]*model.DNSName{"api.stripe.com.shop.svc.cluster.local": {Count: 30, NXDomain: 30}}}},
		},
	}
	nodeB := &model.Snapshot{
		Node: "node-b", From: from, To: to,
		Pairs: []*model.Pair{
			// server side view at payments (after DNAT)
			{Client: "10.0.1.10", Server: "10.0.2.20", Port: 8080, Side: "server", Owner: "pod:pay-old", RTT: hist(800, 50), Connects: 300, BytesTx: 600 << 20, BytesRx: 300 << 20},
			{Client: "10.0.1.10", Server: "10.0.2.21", Port: 8080, Side: "server", Owner: "pod:pay-new", RTT: hist(800, 50), Connects: 300, BytesTx: 600 << 20, BytesRx: 300 << 20},
			// payments-new -> stripe, lots of refusals to a db
			{Client: "10.0.2.21", Server: "54.1.2.3", Port: 443, Side: "client", Owner: "pod:pay-new", RTT: hist(20000, 30), Connects: 10, BytesTx: 4096},
			{Client: "10.0.2.21", Server: "10.0.9.9", Port: 5432, Side: "client", Owner: "pod:pay-new", Refused: 25},
		},
		Entities: map[string]*model.EntityStats{
			"pod:pay-old": {ID: "pod:pay-old", HTTP: map[string]*model.HTTPEndpoint{
				"server POST /charge": {Role: "server", Method: "POST", Path: "/charge", Count: 1000, Status: map[string]uint64{"2xx": 1000}, Lat: hist(5000, 1000)}}},
			"pod:pay-new": {ID: "pod:pay-new", HTTP: map[string]*model.HTTPEndpoint{
				"server POST /charge": {Role: "server", Method: "POST", Path: "/charge", Count: 1000, Status: map[string]uint64{"2xx": 800, "5xx": 200}, Lat: hist(40000, 1000)}},
				Sched: &model.SchedStats{OnCPUNs: 1e9, OffNs: map[string]uint64{"runq": 300e6}, RunQ: hist(50000, 100),
					Culprits: map[string]uint64{"pod:pay-old": 200e6}}},
		},
		DNSNames: map[string]string{"54.1.2.3": "api.stripe.com"},
		Listens:  []model.Listen{{Entity: "pod:pay-new", Port: 6060, Addr: "0.0.0.0", Comm: "payments"}},
		Events: []model.Event{
			{Time: now.Add(-30 * time.Second), Entity: "pod:pay-new", Type: model.EvExecSession, Severity: model.SevWarn, Message: "interactive exec session: sh"},
		},
		Crashes: []model.CrashReport{{Entity: "pod:pay-new", Time: now.Add(-20 * time.Second), Reason: "OOM killed",
			Events: []model.Event{{Time: now.Add(-21 * time.Second), Message: "OOM killer selected pid 1"}}}},
		Startups: []model.Startup{{Entity: "pod:pay-new", FirstSeen: now.Add(-290 * time.Second), Events: []model.Event{
			{Time: now.Add(-289 * time.Second), Type: model.EvDNSFail, Severity: model.SevWarn, Message: "DNS A db.shop -> NXDOMAIN"},
			{Time: now.Add(-280 * time.Second), Type: model.EvListen, Message: "listening on 0.0.0.0:8080"},
		}}},
	}
	return []*model.Snapshot{nodeA, nodeB}, meta
}

// Findings that name workloads or nodes must carry their subjects so the
// controller stores them on the right workload instead of cluster-wide.
func TestDoctorFindingsCarrySubjects(t *testing.T) {
	snaps, meta := fixture(t)
	fs := Doctor(Build(snaps, meta, Options{}), nil)
	if len(fs) == 0 {
		t.Fatal("fixture produced no findings")
	}
	for _, f := range fs {
		if len(f.Subjects) == 0 {
			t.Errorf("finding rule %q (%s) has no subjects", f.Rule, f.Title)
		}
	}
}

func TestBuildResolvesServicesPodsAndExternal(t *testing.T) {
	snaps, meta := fixture(t)
	v := Build(snaps, meta, Options{})
	find := func(client, server string) *Edge {
		for _, e := range v.Edges {
			if e.Client.Display() == client && e.Server.Display() == server {
				return e
			}
		}
		return nil
	}
	if e := find("shop/frontend-abc", "svc/shop/payments"); e == nil || e.Stats.Connects != 600 {
		t.Fatalf("service edge missing or wrong: %+v", e)
	}
	e := find("shop/frontend-abc", "shop/payments-new")
	if e == nil || e.Side != "server" || !e.CrossZone {
		t.Fatalf("server side edge: %+v", e)
	}
	if e := find("shop/payments-new", "api.stripe.com"); e == nil || e.Server.Kind != KindExternal {
		t.Fatalf("external edge not resolved by DNS name: %+v", v.Edges)
	}
}

func TestDoctorFindings(t *testing.T) {
	snaps, meta := fixture(t)
	v := Build(snaps, meta, Options{})
	fs := Doctor(v, nil)
	want := map[string]bool{
		"crashed":               false,
		"ndots":                 false,
		"refused":               false,
		"connection churn":      false,
		"HTTP 5xx":              false,
		"waiting for CPU":       false,
		"interactive exec":      false,
		"undeclared listening":  false,
		"talk to the internet":  false,
		"restarting repeatedly": false,
	}
	for _, f := range fs {
		for k := range want {
			if strings.Contains(f.Title, k) {
				want[k] = true
			}
		}
	}
	for k, ok := range want {
		if !ok {
			var titles []string
			for _, f := range fs {
				titles = append(titles, f.Title)
			}
			t.Errorf("expected a finding containing %q; got:\n%s", k, strings.Join(titles, "\n"))
		}
	}
	if fs[0].Severity != SevCrit {
		t.Errorf("findings not sorted by severity: first is %v", fs[0].Severity)
	}
}

func TestCrossZoneCost(t *testing.T) {
	snaps, meta := fixture(t)
	v := Build(snaps, meta, Options{CostPerGB: 0.01})
	costs := CrossZoneCosts(v)
	if len(costs) == 0 {
		t.Fatal("expected cross-zone costs")
	}
	if costs[0].ClientZone != "zone-a" || costs[0].MonthlyUSD <= 0 {
		t.Fatalf("bad cost: %+v", costs[0])
	}
}

func TestRolloutComparison(t *testing.T) {
	snaps, meta := fixture(t)
	v := Build(snaps, meta, Options{})
	rep, err := Rollout(v, "shop", "payments")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Groups) != 2 || !rep.Groups[0].New || rep.Groups[0].Revision != "2" {
		t.Fatalf("bad groups: %+v", rep.Groups)
	}
	if rep.Healthy {
		t.Fatalf("new revision has 20%% 5xx and 8x latency but was reported healthy: %+v", rep.Rows)
	}
	bad := map[string]bool{}
	for _, r := range rep.Rows {
		if r.Bad {
			bad[r.Metric] = true
		}
	}
	for _, m := range []string{"HTTP 5xx rate", "HTTP p99 latency", "restarts"} {
		if !bad[m] {
			t.Errorf("expected %q to be flagged; rows: %+v", m, rep.Rows)
		}
	}
}

func TestNetworkPolicySuggestion(t *testing.T) {
	snaps, meta := fixture(t)
	v := Build(snaps, meta, Options{})
	y, err := SuggestNetworkPolicy(v, "shop", "Deployment/payments")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"kind: NetworkPolicy", "app: payments", "app: frontend", "54.1.2.3/32", "api.stripe.com", "port: 8080"} {
		if !strings.Contains(y, want) {
			t.Errorf("policy missing %q:\n%s", want, y)
		}
	}
}

func TestStartupReport(t *testing.T) {
	snaps, meta := fixture(t)
	v := Build(snaps, meta, Options{})
	rep := Startup(v, meta.Pods["pay-new"])
	if !rep.Traced || len(rep.Timeline) < 4 {
		t.Fatalf("timeline too short: %+v", rep.Timeline)
	}
	var sawDNS bool
	for _, a := range rep.Advice {
		if strings.Contains(a, "DNS") {
			sawDNS = true
		}
	}
	if !sawDNS {
		t.Errorf("expected DNS advice, got %v", rep.Advice)
	}
}

func TestRegressions(t *testing.T) {
	snaps, meta := fixture(t)
	base := Build(snaps, meta, Options{})
	cur := Build(snaps, meta, Options{})
	for _, e := range cur.Edges {
		if e.Server.Kind == KindService {
			e.Stats.RTT = hist(20000, 100)
		}
	}
	fs := Regressions(cur, base)
	if len(fs) == 0 || !strings.Contains(strings.Join(fs[0].Detail, "\n"), "network RTT") {
		t.Fatalf("expected RTT regression, got %+v", fs)
	}
}

// After a restart Kubernetes reports the start of the new container, which
// is later than the traced first start: no phase may be negative.
func TestStartupPhasesAfterRestart(t *testing.T) {
	snaps, meta := fixture(t)
	pod := meta.Pods["pay-new"]
	pod.Containers[0].StartedAt = time.Now().Add(-10 * time.Second) // restarted long after it first listened
	rep := Startup(Build(snaps, meta, Options{}), pod)
	if !rep.Traced || len(rep.Phases) == 0 {
		t.Fatalf("no startup trace: %+v", rep)
	}
	for _, ph := range rep.Phases {
		if ph.Duration < 0 {
			t.Errorf("phase %q is negative: %s", ph.Name, ph.Duration)
		}
	}
}

// Rollout metrics are per pod: a small canary must not hide behind the larger
// old ReplicaSet's totals, and a larger new revision must not look worse just
// because it has more pods.
func TestRolloutComparesPerPodCounts(t *testing.T) {
	row := func(rows []CompareRow, metric string) CompareRow {
		for _, r := range rows {
			if r.Metric == metric {
				return r
			}
		}
		t.Fatalf("row %q missing: %+v", metric, rows)
		return CompareRow{}
	}
	cases := []struct {
		metric       string
		oldM, newM   RolloutMetrics
		wantEarlyBad bool
	}{
		{"restarts", RolloutMetrics{Pods: 9, PodSeconds: 540, Restarts: 2}, RolloutMetrics{Pods: 1, PodSeconds: 60, Restarts: 1}, true},
		{"refused connections", RolloutMetrics{Pods: 9, PodSeconds: 540, Refused: 18}, RolloutMetrics{Pods: 1, PodSeconds: 60, Refused: 5}, true},
		{"connect timeouts", RolloutMetrics{Pods: 9, PodSeconds: 540, Timeouts: 18}, RolloutMetrics{Pods: 1, PodSeconds: 60, Timeouts: 5}, true},
		{"retransmits/s", RolloutMetrics{Pods: 9, PodSeconds: 540, Retrans: 90}, RolloutMetrics{Pods: 1, PodSeconds: 60, Retrans: 35}, true},
	}
	for _, tc := range cases {
		if r := row(compare(tc.oldM, tc.newM), tc.metric); r.Bad != tc.wantEarlyBad {
			t.Errorf("%s: early canary bad=%v, want %v (%+v)", tc.metric, r.Bad, tc.wantEarlyBad, r)
		}
		// late rollout: old is the small group, new the large one
		oldLate, newLate := RolloutMetrics{Pods: 1, PodSeconds: 60}, RolloutMetrics{Pods: 9, PodSeconds: 540}
		switch tc.metric {
		case "restarts":
			oldLate.Restarts, newLate.Restarts = 5, 9
		case "refused connections":
			oldLate.Refused, newLate.Refused = 5, 18
		case "connect timeouts":
			oldLate.Timeouts, newLate.Timeouts = 5, 18
		case "retransmits/s":
			oldLate.Retrans, newLate.Retrans = 35, 108
		}
		if r := row(compare(oldLate, newLate), tc.metric); r.Bad {
			t.Errorf("%s: larger new revision falsely worse: %+v", tc.metric, r)
		}
	}
	// A larger new ReplicaSet with the same per-pod problem must still flag:
	// the >20 retransmit floor is a total-count floor, not per pod.
	old9 := RolloutMetrics{Pods: 9, PodSeconds: 540, Retrans: 9}
	new9 := RolloutMetrics{Pods: 9, PodSeconds: 540, Retrans: 36}
	if r := row(compare(old9, new9), "retransmits/s"); !r.Bad {
		t.Fatalf("per-pod retransmit increase across equal groups not flagged: %+v", r)
	}
}

// An older agent recorded a failed startup lookup as both DNSFail and
// DNSQuery with the same latency: count the wait once.
func TestStartupFailedDNSCountsLatencyOnce(t *testing.T) {
	now := time.Now()
	fields := func() map[string]string {
		return map[string]string{"name": "db.shop", "rcode": "SERVFAIL", "latencyUs": "150000"}
	}
	v := &View{Startups: []StartupView{{
		Endpoint: Endpoint{ID: "pod:x", Kind: KindPod, Name: "x"},
		Startup: model.Startup{Entity: "pod:x", Events: []model.Event{
			{Time: now, Type: model.EvDNSFail, Message: "DNS A db.shop -> SERVFAIL (150ms)", Fields: fields()},
			{Time: now, Type: model.EvDNSQuery, Message: "DNS A db.shop -> SERVFAIL in 150ms", Fields: fields()},
		}},
	}}}
	rep := Startup(v, &k8smeta.Pod{UID: "x", Name: "x"})
	var advice string
	for _, a := range rep.Advice {
		if strings.Contains(a, "DNS lookup") {
			advice = a
		}
	}
	if !strings.Contains(advice, "(150ms spent in DNS)") {
		t.Fatalf("DNS latency counted wrong: %q", advice)
	}
}

// "Did my deploy break anything" is asked when the old pods are deleted
// already: they are compared with by what they did before.
func TestRolloutAfterTheOldPodsAreDeleted(t *testing.T) {
	snaps, before := fixture(t)
	_, meta := fixture(t)
	delete(meta.Pods, "pay-old")
	meta.Index()

	rep, err := Rollout(Build(snaps, meta, Options{}), "shop", "payments")
	if err != nil || len(rep.Groups) != 1 {
		t.Fatalf("without the deleted pods: %v %+v", err, rep)
	}
	meta.KeepGone(before, time.Hour)
	v := Build(snaps, meta, Options{})
	rep, err = Rollout(v, "shop", "payments")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Groups) != 2 || !rep.Groups[1].Gone || rep.Groups[1].Revision != "1" || rep.Groups[1].M.HTTPReq == 0 {
		t.Fatalf("groups %+v", rep.Groups)
	}
	if rep.Healthy || rep.Rows[0].Old != "deleted" || rep.Rows[1].Old == "-" {
		t.Errorf("rows %+v", rep.Rows)
	}

	// what they served counts for the objectives of the Service and workload
	for _, s := range []SLO{{Service: "shop/payments", Availability: 99}, {Workload: "shop/Deployment/payments", Availability: 99}} {
		n, _, _ := sloTraffic(v, s)
		if want := rep.Groups[0].M.HTTPReq + rep.Groups[1].M.HTTPReq; n != want {
			t.Errorf("%+v: %d requests, want %d", s, n, want)
		}
	}
}

// The old pods were only there for a part of the window: that the new ones
// did more in the rest of it does not make them worse.
func TestRolloutOfPodsReplacedEarly(t *testing.T) {
	to := time.Now()
	from := to.Add(-15 * time.Minute)
	pod := func(uid, hash string, created time.Time) *k8smeta.Pod {
		return &k8smeta.Pod{UID: uid, Namespace: "shop", Name: uid, IP: uid, Workload: "Deployment/web", TemplateHash: hash, Created: created}
	}
	stats := func(secs uint64, sampled bool) *model.EntityStats {
		e := &model.EntityStats{Sched: &model.SchedStats{OnCPUNs: secs * 5e8}}
		if sampled {
			e.Res = &model.Resources{WallUs: secs * 1e6}
		}
		return e
	}
	meta := &k8smeta.Meta{
		Pods: map[string]*k8smeta.Pod{"new": pod("new", "2", from.Add(2*time.Minute))},
		Gone: map[string]*k8smeta.GonePod{"old": {Pod: pod("old", "1", from.Add(-time.Hour)), At: from.Add(2 * time.Minute)}},
		ReplicaSets: map[string]*k8smeta.ReplicaSet{
			"shop/web-1": {Namespace: "shop", Name: "web-1", Deployment: "web", Revision: "1", Hash: "1"},
			"shop/web-2": {Namespace: "shop", Name: "web-2", Deployment: "web", Revision: "2", Hash: "2"},
		},
	}
	meta.Index()
	for _, sampled := range []bool{true, false} {
		rep, err := Rollout(Build([]*model.Snapshot{{Node: "n", From: from, To: to,
			Entities: map[string]*model.EntityStats{"pod:old": stats(120, sampled), "pod:new": stats(780, sampled)},
			Pairs: []*model.Pair{
				{Client: "old", Server: "1.1.1.1", Port: 443, Side: "client", Owner: "pod:old", Refused: 4, Retrans: 20},
				{Client: "new", Server: "1.1.1.1", Port: 443, Side: "client", Owner: "pod:new", Refused: 26, Retrans: 130},
			}}}, meta, Options{}), "shop", "web")
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Healthy {
			t.Errorf("sampled %v: %s %+v", sampled, rep.Verdict, rep.Rows)
		}
		for _, r := range rep.Rows {
			if r.Metric == "CPU cores per pod" && (r.Old != "0.500" || r.New != "0.500") {
				t.Errorf("sampled %v: %+v", sampled, r)
			}
			if r.Metric == "refused connections" && (r.Old != "2" || r.New != "2") {
				t.Errorf("sampled %v: %+v", sampled, r)
			}
		}
	}
}

// What is not among the busiest connections of the baseline may have been
// there: it is neither new nor a storm.
func TestTruncatedBaseline(t *testing.T) {
	snaps, meta := fixture(t)
	cur := Build(snaps, meta, Options{})
	empty := &model.Snapshot{Node: "n1", From: cur.From.Add(-time.Hour), To: cur.From}
	isNew := func() bool {
		for _, f := range Regressions(cur, Build([]*model.Snapshot{empty}, meta, Options{})) {
			if strings.Contains(f.Title, "new dependency") {
				return true
			}
		}
		return false
	}
	if !isNew() {
		t.Error("new dependencies not found")
	}
	empty.Truncated = true
	if isNew() {
		t.Error("new dependencies from a baseline that holds only some connections")
	}
}
