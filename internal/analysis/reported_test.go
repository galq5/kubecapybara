package analysis

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

// A finding lists only some of what it is about: that has to be the worst.
func TestFindingsListTheWorstFirst(t *testing.T) {
	f, to := lastMinute()
	s := &model.Snapshot{Node: "n", From: f, To: to, Entities: map[string]*model.EntityStats{}}
	for i := 0; i < 30; i++ { // the worst sorts last by name
		s.Entities[fmt.Sprintf("pod:%02d", i)] = &model.EntityStats{Res: &model.Resources{Periods: 1000, Throttled: uint64(400 + 10*i)}}
	}
	for _, fd := range Doctor(Build([]*model.Snapshot{s}, nil, Options{}), nil) {
		if fd.Rule != "cpu-throttling" {
			continue
		}
		if len(fd.Detail) == 0 || !strings.Contains(fd.Detail[0], "29") || fd.Subjects[0] != "pod:29" {
			t.Errorf("first is %q about %v", fd.Detail[0], fd.Subjects)
		}
		return
	}
	t.Fatal("no finding")
}

func TestRegressionsListTheWorstFirst(t *testing.T) {
	f, to := lastMinute()
	view := func(lat func(i int) uint64) *View {
		s := &model.Snapshot{Node: "n", From: f, To: to, Entities: map[string]*model.EntityStats{}}
		for i := 0; i < 30; i++ {
			id := fmt.Sprintf("pod:%02d", i)
			s.Entities[id] = &model.EntityStats{HTTP: map[string]*model.HTTPEndpoint{
				"server GET /": {Role: "server", Method: "GET", Path: "/", Count: 100, Status: map[string]uint64{"2xx": 100}, Lat: hist(lat(i), 100)}}}
		}
		return Build([]*model.Snapshot{s}, nil, Options{})
	}
	fs := Regressions(view(func(i int) uint64 { return 20000 << (i / 8) }), view(func(int) uint64 { return 5000 }))
	if len(fs) != 1 || len(fs[0].Detail) != 12 || !strings.Contains(fs[0].Detail[0], "2") || len(fs[0].Subjects) != 12 {
		t.Fatalf("%+v", fs)
	}
	for i, id := range fs[0].Subjects {
		if id < "pod:16" { // 24 to 29 got 32 times as slow, 16 to 23 16 times
			t.Errorf("%d: %s is listed, slower ones are not: %v", i, id, fs[0].Subjects)
		}
	}
}

// One bad replica of two is not normal because it is half of them.
func TestOneSlowDNSReplicaOfTwo(t *testing.T) {
	f, to := lastMinute()
	m := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{}}
	s := &model.Snapshot{Node: "n", From: f, To: to, Entities: map[string]*model.EntityStats{}}
	for i, lat := range []uint64{400, 90000} {
		uid := fmt.Sprintf("dns%d", i)
		m.Pods[uid] = &k8smeta.Pod{UID: uid, Namespace: "kube-system", Name: "coredns-" + uid, Node: "n", Workload: "Deployment/coredns", Phase: "Running"}
		s.Entities["pod:"+uid] = &model.EntityStats{DNSServer: &model.DNSStats{Queries: 500, Responses: 500, RCodes: map[string]uint64{"NOERROR": 500}, Lat: hist(lat, 500)}}
	}
	m.Index()
	for _, fd := range Doctor(Build([]*model.Snapshot{s}, m, Options{}), nil) {
		for _, id := range fd.Subjects {
			if id == "pod:dns1" && strings.Contains(fd.Rule, "dns") {
				return
			}
		}
	}
	t.Error("the slow replica is not reported")
}

// A price of zero is a price: within one availability zone, or on premises.
func TestTransferCanBeFree(t *testing.T) {
	snaps, meta := fixture(t)
	cs := CrossZoneCosts(Build(snaps, meta, Options{}))
	if len(cs) == 0 || cs[0].MonthlyUSD != 0 {
		t.Errorf("%+v", cs)
	}
}

// Addresses providers share between customers (RFC 6598): EKS pods, Tailscale.
func TestSharedAddressesAreNotTheInternet(t *testing.T) {
	v := Build(nil, nil, Options{})
	for ip, want := range map[string]Kind{"100.64.3.4": KindUnknown, "100.127.255.1": KindUnknown, "10.1.2.3": KindUnknown, "100.128.0.1": KindExternal, "100.63.0.1": KindExternal} {
		if got := v.IPEndpoint(ip, "").Kind; got != want {
			t.Errorf("%s is %v, want %v", ip, got, want)
		}
	}
}

// Evicted pods stay until someone deletes them, and those being stopped are
// not meant to be ready.
func TestRolloutCountsPodsThatStay(t *testing.T) {
	snaps, meta := fixture(t)
	add := func(uid string, change func(p *k8smeta.Pod)) {
		p := *meta.Pods["pay-new"]
		p.UID, p.Name, p.IP = uid, "payments-"+uid, ""
		p.Containers = []k8smeta.Container{{Name: "app", Ready: true}}
		change(&p)
		meta.Pods[uid] = &p
	}
	add("evicted", func(p *k8smeta.Pod) { p.Phase, p.Containers[0].Ready, p.Containers[0].Restarts = "Failed", false, 9 })
	add("stopping", func(p *k8smeta.Pod) { p.Deleting, p.Containers[0].Ready = true, false })
	meta.Index()
	rep, err := Rollout(Build(snaps, meta, Options{}), "shop", "payments")
	if err != nil {
		t.Fatal(err)
	}
	m := rep.Groups[0].M
	if len(rep.Groups[0].Pods) != 2 || m.Pods != 1 || m.Ready != 1 || m.Restarts != 4 {
		t.Errorf("%d pods, metrics %+v", len(rep.Groups[0].Pods), m)
	}
	// all of a revision being stopped, as at the end of a rollout
	for _, p := range meta.Pods {
		if p.TemplateHash == "p1" {
			p.Deleting = true
		}
	}
	rep, err = Rollout(Build(snaps, meta, Options{}), "shop", "payments")
	if err != nil {
		t.Fatal(err)
	}
	if m := rep.Groups[1].M; m.Pods != 1 || m.Ready != 1 {
		t.Errorf("the old revision: %+v", m)
	}
}

// The first revision has nothing to compare with: a few retransmits are
// normal.
func TestFirstRevisionMayRetransmit(t *testing.T) {
	bad := func(retrans uint64) bool {
		snaps, meta := fixture(t)
		delete(meta.Pods, "pay-old")
		meta.Index()
		snaps[1].Pairs[2].Retrans = retrans
		rep, err := Rollout(Build(snaps, meta, Options{}), "shop", "payments")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rep.Rows {
			if r.Metric == "retransmits/s" {
				return r.Bad
			}
		}
		t.Fatal("no row")
		return false
	}
	if bad(30) {
		t.Error("one every two seconds is called worse")
	}
	if !bad(600) {
		t.Error("ten a second are not reported")
	}
}

// A backend that is not ready gets no connections: that is not uneven.
func TestBalanceOfReadyBackends(t *testing.T) {
	snaps, meta := fixture(t)
	p := *meta.Pods["pay-old"]
	p.UID, p.Name, p.IP, p.Conditions = "pay-starting", "payments-starting", "10.0.2.99", nil
	meta.Pods[p.UID] = &p
	meta.Index()
	sbs := ServiceBalances(Build(snaps, meta, Options{}))
	if len(sbs) != 1 || sbs[0].Ready != 2 || len(sbs[0].Backends) != 3 || sbs[0].Imbalance != 1 || sbs[0].Backends[2].Ready {
		t.Fatalf("%+v", sbs)
	}
	meta.Pods["pay-old"].Conditions = nil
	if sbs := ServiceBalances(Build(snaps, meta, Options{})); len(sbs) != 0 {
		t.Errorf("one ready backend cannot be uneven: %+v", sbs)
	}
}

// What has ended does not run out of memory any more.
func TestNoOOMRiskAfterTheEnd(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		ended time.Duration // before the end of the window
		phase string
		want  int
	}{"running": {0, "Running", 1}, "deleted, no metadata": {10 * time.Minute, "", 0}, "finished job": {0, "Succeeded", 0}} {
		s := &model.Snapshot{Node: "n", From: now.Add(-time.Hour), To: now, Series: map[string][]model.ResourceSample{}}
		for i := 0; i < 60; i++ {
			s.Series["pod:x"] = append(s.Series["pod:x"], model.ResourceSample{Time: now.Add(-c.ended - time.Duration(60-i)*5*time.Second), MemCurrent: uint64(300+10*i) << 20, MemMax: 1 << 30})
		}
		m := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{}}
		if c.phase != "" {
			m.Pods["x"] = &k8smeta.Pod{UID: "x", Namespace: "shop", Name: "x", Phase: c.phase}
		}
		m.Index()
		if r := OOMRisks(Build([]*model.Snapshot{s}, m, Options{})); len(r) != c.want {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// Restarts count from when the pod was made: those of last month are no
// problem of today.
func TestControlPlaneRestarts(t *testing.T) {
	f, to := lastMinute()
	for _, c := range []struct {
		ago  time.Duration
		want bool
	}{{30 * 24 * time.Hour, false}, {5 * time.Minute, true}} {
		m := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{"e": {UID: "e", Namespace: "kube-system", Name: "etcd-a", Node: "a", Labels: map[string]string{"component": "etcd"}, Phase: "Running",
			Containers: []k8smeta.Container{{Name: "etcd", Restarts: 3, LastFinished: to.Add(-c.ago)}}}}}
		m.Index()
		cp := ControlPlane(Build([]*model.Snapshot{{Node: "a", From: f, To: to, Entities: map[string]*model.EntityStats{"pod:e": {}}}}, m, Options{}))
		if len(cp) != 1 || cp[0].Restarts != 3 || (len(cp[0].Problems) == 1) != c.want {
			t.Errorf("%s ago: %+v", c.ago, cp)
		}
	}
}

// What happens within the step that got worse can be its cause, and is not
// told to be before it.
func TestCauseWithinTheStep(t *testing.T) {
	to := time.Now()
	from := to.Add(-10 * time.Minute)
	ch := func(at time.Time) []k8smeta.Change {
		return []k8smeta.Change{{Time: at, Kind: "rollout", Namespace: "shop", Name: "Deployment/api", Text: "rollout"}}
	}
	for at, want := range map[time.Time]string{
		from.Add(-14 * time.Minute): "14m0s before: rollout",
		from.Add(2 * time.Minute):   "2m0s into this step: rollout",
		from.Add(-16 * time.Minute): "",
		to.Add(time.Second):         "",
	} {
		if got := correlate(ch(at), from, to, "shop", "shop/Deployment/api"); got != want {
			t.Errorf("%s after the start: %q, want %q", at.Sub(from), got, want)
		}
	}
}

// The traffic of pods that were replaced, and of peers that are gone, is as
// known as that of the others.
func TestNetpolOfReplacedPods(t *testing.T) {
	f, to := lastMinute()
	gone := func(uid, ip, workload string, labels map[string]string) *k8smeta.GonePod {
		return &k8smeta.GonePod{Pod: &k8smeta.Pod{UID: uid, Namespace: "shop", Name: uid, Node: "a", IP: ip, Workload: workload, Labels: labels}, At: to}
	}
	policy := func(job map[string]string) (string, error) {
		m := edgeMeta("8443")
		m.Gone = map[string]*k8smeta.GonePod{
			"api-old": gone("api-old", "10.0.1.6", "Deployment/api", map[string]string{"app": "api"}),
			"report":  gone("report", "10.0.1.7", "CronJob/report", job),
		}
		m.Index()
		return SuggestNetworkPolicy(Build([]*model.Snapshot{{Node: "a", From: f, To: to, Entities: map[string]*model.EntityStats{}, Pairs: []*model.Pair{
			{Client: "10.0.1.6", Server: "10.20.30.40", Port: 5432, Side: "client", Owner: "pod:api-old", Connects: 5},
			{Client: "10.0.1.7", Server: "10.0.1.5", Port: 8080, Side: "server", Owner: "pod:api", Connects: 5},
		}}}, m, Options{}), "shop", "Deployment/api")
	}
	y, err := policy(map[string]string{"app": "report"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.20.30.40/32", "port: 5432", "app: report", "port: 8080"} {
		if !strings.Contains(y, want) {
			t.Errorf("no %q in\n%s", want, y)
		}
	}
	if _, err := policy(nil); err == nil || !strings.Contains(err.Error(), "labels are not known") {
		t.Errorf("a peer nobody can select: %v", err)
	}
}

// The map colours nodes and Services that have a finding too.
func TestMapHealthOfNodesAndServices(t *testing.T) {
	snaps, meta := fixture(t)
	_, health := DependencyMap(Build(snaps, meta, Options{}), []Finding{{Severity: SevCrit, Subjects: []string{"node:node-a", "svc:shop/payments", "pod:fe-1"}}})
	for _, k := range []string{"node/node-a", "svc/shop/payments", "shop/Deployment/frontend"} {
		if _, ok := health[k]; !ok {
			t.Errorf("%s is missing in %v", k, health)
		}
	}
}

func TestTopDNSNamesAreStable(t *testing.T) {
	f, to := lastMinute()
	names := map[string]*model.DNSName{}
	for i := 0; i < 50; i++ {
		names[fmt.Sprintf("n%02d", i)] = &model.DNSName{Count: 5}
	}
	v := Build([]*model.Snapshot{{Node: "a", From: f, To: to, Entities: map[string]*model.EntityStats{"pod:a": {DNS: &model.DNSStats{Queries: 250, Names: names}}}}}, nil, Options{})
	if got := TopDNSNames(v, 3); len(got) != 3 || got[0].Name != "n00" || got[2].Name != "n02" || len(TopDNSNames(v, 0)) != 50 {
		t.Errorf("%+v", got)
	}
}

// A heap that is collected climbs and falls: where it has been before is not
// on the way to the limit. What ends at the limit every time is a leak.
func TestOOMRiskOfASawtooth(t *testing.T) {
	now := time.Now()
	const mib = 1 << 20
	for name, c := range map[string]struct {
		mem  func(i int) uint64 // MiB, one sample every 5s for 30 minutes
		want int
	}{
		"garbage collected": {func(i int) uint64 { return 370 + uint64(i%100)/4 }, 0},
		"killed each time":  {func(i int) uint64 { return 100 + uint64(i%100)*4 }, 1},
		"above its peaks": {func(i int) uint64 {
			if i >= 300 {
				return 370 + uint64(i-300)
			}
			return 370 + uint64(i%100)/4
		}, 1},
		"steady": {func(i int) uint64 { return 100 + uint64(i) }, 1},
	} {
		for _, window := range []int{12, 60, 360} { // samples in the window, the others are the trend
			s := &model.Snapshot{Node: "a", From: now.Add(-time.Duration(window) * 5 * time.Second), To: now,
				Series: map[string][]model.ResourceSample{}, MemTrend: map[string][]model.ResourceSample{}}
			for i := range 360 {
				x := model.ResourceSample{Time: now.Add(time.Duration(i-359) * 5 * time.Second), MemCurrent: c.mem(i) * mib, MemMax: 512 * mib}
				if i >= 360-window {
					s.Series["pod:x"] = append(s.Series["pod:x"], x)
				} else if i%6 == 0 {
					s.MemTrend["pod:x"] = append(s.MemTrend["pod:x"], x)
				}
			}
			if r := OOMRisks(Build([]*model.Snapshot{s}, nil, Options{})); len(r) != c.want {
				t.Errorf("%s, window of %d: %+v", name, window, r)
			}
		}
	}
}
