package analysis

import (
	"strings"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

func TestRightsize(t *testing.T) {
	snaps, meta := fixture(t)
	// payments requests 2 CPU / 2Gi per pod but uses ~100m / 200Mi
	for _, p := range meta.Pods {
		if strings.HasPrefix(p.Name, "payments") {
			p.Containers[0].CPURequestMilli = 2000
			p.Containers[0].MemRequest = 2 << 30
			p.Containers[0].MemLimit = 4 << 30
		}
	}
	now := time.Now()
	for _, uid := range []string{"pay-old", "pay-new"} {
		snaps[1].Entities["pod:"+uid].Res = &model.Resources{MemCurrent: 200 << 20, MemMax: 4 << 30, CPUUsageUs: 6e6, WallUs: 60e6, SampledAt: now}
		snaps[1].Series = map[string][]model.ResourceSample{}
	}
	snaps[1].Series["pod:pay-new"] = []model.ResourceSample{{Time: now, CPUMilli: 150, MemCurrent: 210 << 20}}
	v := Build(snaps, meta, Options{})
	rows := Rightsize(v, DefaultPricing)
	var pay *RightsizeRow
	for i := range rows {
		if rows[i].Workload == "shop/Deployment/payments" {
			pay = &rows[i]
		}
	}
	if pay == nil {
		t.Fatalf("no payments row: %+v", rows)
	}
	if pay.Verdict != "over" || pay.CPURec != 180 || pay.MonthlyUSD < 50 || !pay.PeakKnown {
		t.Fatalf("unexpected recommendation: %+v", *pay)
	}
}

func TestOOMRisk(t *testing.T) {
	snaps, meta := fixture(t)
	now := time.Now()
	var ser []model.ResourceSample
	for i := 0; i < 30; i++ { // 10MiB per 5s towards a 1GiB limit
		ser = append(ser, model.ResourceSample{Time: now.Add(time.Duration(i-30) * 5 * time.Second), MemCurrent: uint64(500<<20 + i*(10<<20)), MemMax: 1 << 30})
	}
	snaps[1].Series = map[string][]model.ResourceSample{"pod:pay-new": ser}
	v := Build(snaps, meta, Options{})
	risks := OOMRisks(v)
	if len(risks) != 1 || risks[0].Endpoint.Name != "payments-new" {
		t.Fatalf("risks: %+v", risks)
	}
	// left ≈ 1024-790 = 234MiB at 2MiB/s → ~117s
	if eta := risks[0].ETA; eta < 90*time.Second || eta > 150*time.Second {
		t.Fatalf("eta %s", eta)
	}
	var found bool
	for _, f := range Doctor(v, nil) {
		if strings.Contains(f.Title, "will hit its memory limit") && f.Severity == SevCrit {
			found = true
		}
	}
	if !found {
		t.Fatal("expected a CRIT OOM finding")
	}
}

func TestPolicyDenials(t *testing.T) {
	snaps, meta := fixture(t)
	snaps[0].Drops = []*model.Drop{
		{Src: "10.0.1.10", Dst: "10.0.2.21", Port: 5432, Proto: "tcp", Reason: "NETFILTER_DROP", Count: 7},
		{Src: "10.0.1.10", Dst: "10.0.2.21", Port: 80, Proto: "tcp", Reason: "QUEUE_PURGE", Count: 99},
	}
	v := Build(snaps, meta, Options{})
	ds := PolicyDenials(v)
	if len(ds) != 1 || ds[0].Src.Name != "frontend-abc" || ds[0].Dst.Name != "payments-new" || ds[0].Count != 7 {
		t.Fatalf("denials: %+v", ds)
	}
}

func TestNodeMatrixSlowNode(t *testing.T) {
	meta := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{}, Nodes: map[string]*k8smeta.Node{}}
	ips := map[string]string{}
	for i, n := range []string{"n1", "n2", "n3", "n4"} {
		uid := "p" + n
		ip := "10.0.0." + string(rune('1'+i))
		ips[n] = ip
		meta.Pods[uid] = &k8smeta.Pod{UID: uid, Namespace: "x", Name: uid, Node: n, IP: ip, Phase: "Running", Workload: "Pod/" + uid}
		meta.Nodes[n] = &k8smeta.Node{Name: n}
	}
	meta.Index()
	snap := &model.Snapshot{Node: "n1", From: time.Now().Add(-time.Minute), To: time.Now()}
	nodes := []string{"n1", "n2", "n3", "n4"}
	for _, a := range nodes {
		for _, b := range nodes {
			if a == b {
				continue
			}
			rtt := uint64(300)
			if a == "n4" || b == "n4" {
				rtt = 9000 // bad NIC on n4
			}
			snap.Pairs = append(snap.Pairs, &model.Pair{Client: ips[a], Server: ips[b], Port: 80, Side: "client", Owner: "pod:p" + a, RTT: hist(rtt, 20)})
		}
	}
	v := Build([]*model.Snapshot{snap}, meta, Options{})
	slow := BuildNodeMatrix(v).SlowNodes()
	if _, ok := slow["n4"]; !ok || len(slow) != 1 {
		t.Fatalf("slow nodes: %v", slow)
	}
}

func TestServiceBalance(t *testing.T) {
	snaps, meta := fixture(t)
	snaps[1].Pairs[0].Connects = 950 // pay-old
	snaps[1].Pairs[1].Connects = 50  // pay-new
	v := Build(snaps, meta, Options{})
	sbs := ServiceBalances(v)
	if len(sbs) != 1 || sbs[0].Imbalance < 1.8 || sbs[0].Backends[0].Pod.Name != "payments-old" {
		t.Fatalf("balance: %+v", sbs)
	}
}

func TestAddPodEvents(t *testing.T) {
	snaps, meta := fixture(t)
	v := Build(snaps, meta, Options{})
	pod := meta.Pods["pay-new"]
	rep := Startup(v, pod)
	t0 := pod.Created
	AddPodEvents(rep, []k8smeta.PodEvent{
		{Reason: "Scheduled", Message: "Successfully assigned", First: t0.Add(time.Second)},
		{Reason: "Pulling", Message: "Pulling image app:v2", First: t0.Add(4 * time.Second)},
		{Reason: "Pulled", Message: `Successfully pulled image "app:v2" in 41.5s (41.5s including waiting)`, First: t0.Add(46 * time.Second), Last: t0.Add(46 * time.Second)},
	})
	var pull, sandbox time.Duration
	for _, p := range rep.Phases {
		switch {
		case p.Name == "image pull":
			pull = p.Duration
		case strings.HasPrefix(p.Name, "sandbox"):
			sandbox = p.Duration
		}
	}
	if pull != 41500*time.Millisecond || sandbox != 3*time.Second {
		t.Fatalf("phases: %+v", rep.Phases)
	}
	if !strings.Contains(strings.Join(rep.Advice, "\n"), "image pulls took") {
		t.Fatalf("advice: %v", rep.Advice)
	}
}

func TestRightsizeNoCPUData(t *testing.T) {
	snaps, meta := fixture(t)
	meta.Pods["fe-1"].Containers = []k8smeta.Container{{Name: "app", CPURequestMilli: 2000}}
	// frontend only has DNS stats: no CPU measurement at all
	v := Build(snaps, meta, Options{})
	for _, r := range Rightsize(v, DefaultPricing) {
		if r.Workload == "shop/Deployment/frontend" {
			if r.Verdict != "no-data" || r.CPURec != 0 || r.MonthlyUSD != 0 {
				t.Fatalf("pod without CPU data got a recommendation: %+v", r)
			}
			return
		}
	}
	t.Fatal("frontend row missing")
}

func TestRightsizeUsesWindowPeak(t *testing.T) {
	snaps, meta := fixture(t)
	meta.Pods["pay-new"].Containers[0].CPURequestMilli = 2000
	meta.Pods["pay-old"].Containers[0].CPURequestMilli = 2000
	// a burst an hour ago survives in the rolled-up peak, not in the 10 minute series
	snaps[1].Entities["pod:pay-new"].Res = &model.Resources{CPUUsageUs: 3e6, WallUs: 60e6, CPUPeakMilli: 1500}
	v := Build(snaps, meta, Options{})
	for _, r := range Rightsize(v, DefaultPricing) {
		if r.Workload == "shop/Deployment/payments" {
			if r.CPUPeak != 1500 || r.CPURec != 1800 || r.Verdict == "over" {
				t.Fatalf("window peak ignored: %+v", r)
			}
			return
		}
	}
	t.Fatal("payments row missing")
}

func TestSlowNodeThreeNodes(t *testing.T) {
	m := NodeMatrix{Nodes: []string{"w1", "w2", "w3"}, RTT: map[string]map[string]*model.Hist{}}
	set := func(a, b string, us uint64) {
		if m.RTT[a] == nil {
			m.RTT[a] = map[string]*model.Hist{}
		}
		h := hist(us, 20)
		m.RTT[a][b] = &h
	}
	set("w1", "w2", 300)
	set("w1", "w3", 9000)
	set("w2", "w3", 9000)
	slow := m.SlowNodes()
	if _, ok := slow["w3"]; !ok || len(slow) != 1 {
		t.Fatalf("expected only w3 to be slow, got %v", slow)
	}
}

func TestServiceBalanceIgnoresTinyTraffic(t *testing.T) {
	snaps, meta := fixture(t)
	snaps[1].Pairs[0].Connects, snaps[1].Pairs[0].BytesTx, snaps[1].Pairs[0].BytesRx = 1, 200, 0
	snaps[1].Pairs[1].Connects, snaps[1].Pairs[1].BytesTx, snaps[1].Pairs[1].BytesRx = 0, 0, 0
	snaps[0].Pairs = nil
	v := Build(snaps, meta, Options{})
	if sbs := ServiceBalances(v); len(sbs) != 0 {
		t.Fatalf("200 bytes must not be judged: %+v", sbs)
	}
}

func TestMergeFoldsOverflowIntoOther(t *testing.T) {
	e := &model.EntityStats{}
	for i := 0; i < model.MaxDBQueries+5; i++ {
		e.Merge(&model.EntityStats{DB: map[string]*model.DBQuery{
			"2|q" + string(rune('A'+i%26)) + string(rune('a'+i/26)): {Proto: "postgres", Query: "q", Count: 1},
		}})
	}
	var total uint64
	for _, q := range e.DB {
		total += q.Count
	}
	if total != model.MaxDBQueries+5 || len(e.DB) > model.MaxDBQueries+1 {
		t.Fatalf("lost data on merge: total %d, %d keys", total, len(e.DB))
	}
}

// A nearly flat trend towards a huge limit projects centuries ahead; the
// ETA must not overflow into a negative ("imminent") duration.
func TestOOMRiskSlowTrendDoesNotOverflow(t *testing.T) {
	snaps, meta := fixture(t)
	now := time.Now()
	var ser []model.ResourceSample
	for i := 0; i < 30; i++ { // 1 byte per 5s towards a 1TiB limit
		ser = append(ser, model.ResourceSample{Time: now.Add(time.Duration(i-30) * 5 * time.Second), MemCurrent: uint64(500<<20 + i), MemMax: 1 << 40})
	}
	snaps[1].Series = map[string][]model.ResourceSample{"pod:pay-new": ser}
	v := Build(snaps, meta, Options{})
	risks := OOMRisks(v)
	if len(risks) != 1 || risks[0].ETA < 24*time.Hour {
		t.Fatalf("risks: %+v", risks)
	}
	for _, f := range Doctor(v, nil) {
		if strings.Contains(f.Title, "will hit its memory limit") {
			t.Fatalf("a flat trend must not raise an OOM finding: %s", f.Title)
		}
	}
}

// A Service with a named targetPort forwards to the backend's containerPort;
// the backend server-side edge is on that numbered port, not the Service
// port or a TargetPort string we can parse.
func TestServiceBalanceNamedTargetPort(t *testing.T) {
	snaps, meta := fixture(t)
	meta.Services[0].Ports[0].TargetPort = "http"
	for _, uid := range []string{"pay-old", "pay-new"} {
		meta.Pods[uid].Containers[0].PortNames = map[string]int32{"http": 8080}
	}
	snaps[1].Pairs[0].Connects = 900
	snaps[1].Pairs[1].Connects = 100
	v := Build(snaps, meta, Options{})
	sbs := ServiceBalances(v)
	if len(sbs) != 1 || sbs[0].Imbalance < 1.8 || sbs[0].Backends[0].Pod.Name != "payments-old" {
		t.Fatalf("named targetPort not analysed: %+v", sbs)
	}
}

// The node-network rule must not fire on rx_dropped alone: unhandled
// protocols such as LLDP are counted there on normal networks. Transmit
// drops have no such harmless cause.
func TestNodeNetworkIgnoresHarmlessNICDrops(t *testing.T) {
	now := time.Now()
	meta := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{}, Nodes: map[string]*k8smeta.Node{}}
	meta.Index()
	snap := &model.Snapshot{Node: "n1", From: now.Add(-time.Minute), To: now,
		NodeStats: model.NodeStats{NICs: map[string]*model.NICStats{"eth0": {RxDropped: 1234}}}}
	v := Build([]*model.Snapshot{snap}, meta, Options{})
	if fs := ruleNodeNetwork(v); len(fs) != 0 {
		t.Fatalf("harmless NIC drops flagged: %+v", fs)
	}
	// real ring errors still fire
	snap2 := &model.Snapshot{Node: "n1", From: now.Add(-time.Minute), To: now,
		NodeStats: model.NodeStats{NICs: map[string]*model.NICStats{"eth0": {RxMissed: 7}}}}
	v = Build([]*model.Snapshot{snap2}, meta, Options{})
	if fs := ruleNodeNetwork(v); len(fs) != 1 {
		t.Fatalf("NIC ring misses not reported: %+v", fs)
	}
	snap3 := &model.Snapshot{Node: "n1", From: now.Add(-time.Minute), To: now,
		NodeStats: model.NodeStats{NICs: map[string]*model.NICStats{"eth0": {TxDropped: 7}}}}
	if fs := ruleNodeNetwork(Build([]*model.Snapshot{snap3}, meta, Options{})); len(fs) != 1 {
		t.Fatalf("transmit drops not reported: %+v", fs)
	}
}

// A flow observed on both ends credits both endpoints with its bytes, and
// each node reports the retransmits its own socket saw.
func TestNodeReportsBothEndpoints(t *testing.T) {
	now := time.Now()
	m := &k8smeta.Meta{
		Pods: map[string]*k8smeta.Pod{
			"c": {UID: "c", Namespace: "ns", Name: "client", Node: "n1", IP: "10.0.0.1", Workload: "Deployment/client", Phase: "Running"},
			"s": {UID: "s", Namespace: "ns", Name: "server", Node: "n2", IP: "10.0.0.2", Workload: "Deployment/server", Phase: "Running"},
		},
		Nodes: map[string]*k8smeta.Node{"n1": {Name: "n1"}, "n2": {Name: "n2"}},
	}
	m.Index()
	ent := func(id string) *model.EntityStats {
		return &model.EntityStats{ID: id, Sched: &model.SchedStats{OnCPUNs: 1e9}}
	}
	s1 := &model.Snapshot{Node: "n1", From: now.Add(-time.Minute), To: now,
		Entities: map[string]*model.EntityStats{"pod:c": ent("pod:c")},
		Pairs: []*model.Pair{{Client: "10.0.0.1", Server: "10.0.0.2", Port: 80, Side: "client", Owner: "pod:c",
			BytesTx: 1000, BytesRx: 500, Retrans: 5}}}
	s2 := &model.Snapshot{Node: "n2", From: now.Add(-time.Minute), To: now,
		Entities: map[string]*model.EntityStats{"pod:s": ent("pod:s")},
		Pairs: []*model.Pair{{Client: "10.0.0.1", Server: "10.0.0.2", Port: 80, Side: "server", Owner: "pod:s",
			BytesTx: 500, BytesRx: 1000, Retrans: 7}}}
	v := Build([]*model.Snapshot{s1, s2}, m, Options{})
	if len(v.Edges) != 1 || v.Edges[0].Side != "both" {
		t.Fatalf("expected one edge observed on both sides: %+v", v.Edges)
	}
	reps := map[string]NodeReport{}
	for _, r := range NodeReports(v) {
		reps[r.Node.Name] = r
	}
	for _, tc := range []struct {
		node     string
		retrans  uint64
		netBytes uint64
	}{{"n1", 5, 1500}, {"n2", 7, 1500}} {
		r := reps[tc.node]
		if len(r.Entities) != 1 {
			t.Fatalf("%s entities: %+v", tc.node, r.Entities)
		}
		e := r.Entities[0]
		if r.Retrans != tc.retrans || e.NetBytes != tc.netBytes {
			t.Errorf("%s: retrans=%d netBytes=%d, want %d/%d", tc.node, r.Retrans, e.NetBytes, tc.retrans, tc.netBytes)
		}
	}
}

// Memory that grows while a process starts is no leak: it levels off. A
// straight line fits the samples of both.
func TestOOMRiskIgnoresStartup(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		n    int
		mem  func(i int) int // MiB, every 5s
		want int
	}{
		"start of a database": {36, func(i int) int { return min(40+i*20, 400) + i/4 }, 0},
		"first minute":        {12, func(i int) int { return 40 + i*20 }, 0},
		"leak":                {36, func(i int) int { return 40 + i*12 }, 1},
		"leak after a start":  {36, func(i int) int { return min(40+i*20, 200) + i*8 }, 1},
	} {
		snaps, meta := fixture(t)
		var ser []model.ResourceSample
		for i := 0; i < c.n; i++ {
			ser = append(ser, model.ResourceSample{Time: now.Add(time.Duration(i-c.n) * 5 * time.Second), MemCurrent: uint64(c.mem(i)) << 20, MemMax: 512 << 20})
		}
		snaps[1].Series = map[string][]model.ResourceSample{"pod:pay-new": ser}
		if r := OOMRisks(Build(snaps, meta, Options{})); len(r) != c.want {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// Requests that wait for something to happen are not slow, and the errors of
// requests that only ask what the server supports are not failures.
func TestStatementsThatWaitOrProbe(t *testing.T) {
	slow := func(proto, q string) *model.DBQuery {
		d := &model.DBQuery{Proto: proto, Query: q, Count: 100}
		for i := 0; i < 100; i++ {
			d.Lat.Observe(5e6)
		}
		return d
	}
	failing := func(q string) *model.DBQuery {
		return &model.DBQuery{Proto: "redis", Query: q, Count: 100, Errors: 100, ErrorKinds: map[string]uint64{"ERR": 100}}
	}
	for _, c := range []struct {
		q    *model.DBQuery
		want int
	}{
		{slow("kafka", "Fetch (long poll) client=c1"), 0},
		{slow("kafka", "JoinGroup client=c1"), 0},
		{slow("kafka", "Produce client=c1"), 1},
		{slow("redis", "BRPOP"), 0},
		{slow("redis", "GET"), 1},
		{slow("mongodb", "hello 1"), 0},
		{slow("mongodb", "find orders"), 1},
		{failing("CLIENT SETINFO"), 0},
		{failing("HELLO"), 0},
		{failing("INCR"), 1},
	} {
		snaps, meta := fixture(t)
		snaps[1].Entities["pod:pay-new"].DB = map[string]*model.DBQuery{"q": c.q}
		if fs := ruleDB(Build(snaps, meta, Options{})); len(fs) != c.want {
			t.Errorf("%s %s: %+v", c.q.Proto, c.q.Query, fs)
		}
	}
}

// With the default window of a minute the older samples make the forecast.
func TestOOMRiskOfAShortWindow(t *testing.T) {
	now := time.Now()
	sample := func(ago time.Duration) model.ResourceSample { // 2 MiB every 5s
		return model.ResourceSample{Time: now.Add(-ago), MemCurrent: (700 - uint64(ago/(5*time.Second))*2) << 20, MemMax: 1 << 30}
	}
	s := &model.Snapshot{Node: "a", From: now.Add(-time.Minute), To: now, Series: map[string][]model.ResourceSample{}, MemTrend: map[string][]model.ResourceSample{}}
	for d := 55 * time.Second; d >= 0; d -= 5 * time.Second {
		s.Series["pod:x"] = append(s.Series["pod:x"], sample(d))
	}
	if r := OOMRisks(Build([]*model.Snapshot{s}, nil, Options{})); len(r) != 0 {
		t.Fatalf("a minute is enough: %+v", r)
	}
	for d := 9 * time.Minute; d > time.Minute; d -= 30 * time.Second {
		s.MemTrend["pod:x"] = append(s.MemTrend["pod:x"], sample(d))
	}
	v := Build([]*model.Snapshot{s}, nil, Options{})
	r := OOMRisks(v)
	if len(r) != 1 || r[0].ETA < 12*time.Minute || r[0].ETA > 15*time.Minute {
		t.Errorf("%+v", r)
	}
	if n := len(v.Series["pod:x"]); n != 12 {
		t.Errorf("%d samples in the window", n)
	}
}
