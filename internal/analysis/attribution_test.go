package analysis

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

func lastMinute() (time.Time, time.Time) { n := time.Now(); return n.Add(-time.Minute), n }

// edgeMeta: shop/api on node a, and edge/ing, a hostNetwork pod on node b
// behind a Service.
func edgeMeta(targetPort string, extra ...*k8smeta.Pod) *k8smeta.Meta {
	m := &k8smeta.Meta{
		Pods: map[string]*k8smeta.Pod{
			"api": {UID: "api", Namespace: "shop", Name: "api-1", Node: "a", IP: "10.0.1.5", Labels: map[string]string{"app": "api"}, Workload: "Deployment/api", Phase: "Running"},
			"ing": {UID: "ing", Namespace: "edge", Name: "ing-b", Node: "b", IP: "192.168.0.2", HostNetwork: true, Labels: map[string]string{"app": "ing"}, Workload: "DaemonSet/ing", Phase: "Running",
				Containers: []k8smeta.Container{{Name: "c", Ports: []int32{8443, 9000}, PortNames: map[string]int32{"https": 8443, "metrics": 9000}}}},
		},
		Nodes: map[string]*k8smeta.Node{"a": {Name: "a", IPs: []string{"192.168.0.1"}}, "b": {Name: "b", IPs: []string{"192.168.0.2"}}},
		Services: []*k8smeta.Service{{Namespace: "edge", Name: "ing", ClusterIPs: []string{"10.96.0.9"}, Selector: map[string]string{"app": "ing"},
			Ports: []k8smeta.ServicePort{{Port: 443, TargetPort: targetPort}}}},
	}
	for _, p := range extra {
		m.Pods[p.UID] = p
	}
	m.Index()
	return m
}

func apiCallsIngress() []*model.Snapshot {
	f, to := lastMinute()
	return []*model.Snapshot{{Node: "a", From: f, To: to, Entities: map[string]*model.EntityStats{},
		Pairs: []*model.Pair{{Client: "10.0.1.5", Server: "10.96.0.9", Port: 443, Side: "client", Owner: "pod:api", Connects: 5}}}}
}

func TestNetpolHostNetworkBackends(t *testing.T) {
	pending := &k8smeta.Pod{UID: "p", Namespace: "edge", Name: "ing-pending", HostNetwork: true, Labels: map[string]string{"app": "ing"}, Workload: "DaemonSet/ing", Phase: "Pending"}
	y, err := SuggestNetworkPolicy(Build(apiCallsIngress(), edgeMeta("https", pending), Options{}), "shop", "Deployment/api")
	if err != nil {
		t.Fatalf("a pending replica stops the policy: %v", err)
	}
	if !strings.Contains(y, "cidr: 192.168.0.2/32") || !strings.Contains(y, "port: 8443") || strings.Contains(y, "port: https") {
		t.Fatalf("an address block needs the port number:\n%s", y)
	}
	if _, err := SuggestNetworkPolicy(Build(apiCallsIngress(), edgeMeta("nope"), Options{}), "shop", "Deployment/api"); err == nil {
		t.Fatal("unknown port name accepted")
	}
}

func TestNetpolRefusesToBlockKnownTraffic(t *testing.T) {
	voice := apiCallsIngress()
	voice[0].Entities["pod:api"] = &model.EntityStats{RTP: &model.RTPStats{PacketsIn: 9000, PacketsOut: 9000}}
	second := &k8smeta.Pod{UID: "api2", Namespace: "shop", Name: "api-2", Node: "c", IP: "10.0.3.5", Labels: map[string]string{"app": "api"}, Workload: "Deployment/api", Phase: "Running"}
	for want, v := range map[string]*View{
		"SIP/RTP traffic of pod/api-1": Build(voice, edgeMeta("8443"), Options{}),
		"agent on node c":              Build(apiCallsIngress(), edgeMeta("8443", second), Options{}),
	} {
		if _, err := SuggestNetworkPolicy(v, "shop", "Deployment/api"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error about %q, got %v", want, err)
		}
		y, err := SuggestPartialNetworkPolicy(v, "shop", "Deployment/api")
		if err != nil || !strings.Contains(y, "# WOULD BE BLOCKED: ") || !strings.Contains(y, want) || !strings.Contains(y, "kind: NetworkPolicy") {
			t.Errorf("partial policy: %v\n%s", err, y)
		}
	}
}

// The same unit has the same name on every node, wherever it is shown.
func TestHostNamesAreTheSameOnEveryNode(t *testing.T) {
	f, to := lastMinute()
	names := map[string]string{
		"host:/":                                           "host",
		"host:/init.scope":                                 "init",
		"host:/system.slice/kubelet.service":               "kubelet",
		"host:/system.slice/dbus.service":                  "dbus",
		"host:/user.slice/user-1000.slice/session-3.scope": "session-3",
		"host:/user.slice/user-1000.slice/user@1000.service/init.scope":                 "user@1000/init",
		"host:/user.slice/user-1000.slice/user@1000.service/session.slice/dbus.service": "user@1000/dbus",
		"host:/user.slice/user-1001.slice/user@1001.service/session.slice/dbus.service": "user@1001/dbus",
	}
	var snaps []*model.Snapshot
	for _, n := range []string{"a", "b", "c"} {
		ents := map[string]*model.EntityStats{}
		for id := range names {
			ents[id] = &model.EntityStats{}
		}
		snaps = append(snaps, &model.Snapshot{Node: n, From: f, To: to, Entities: ents})
	}
	v := Build(snaps, nil, Options{})
	for _, n := range []string{"a", "b", "c"} {
		for id, name := range names {
			if got := v.Entities[id+"@"+n].Endpoint.Display(); got != name+"@"+n || v.EntityEndpoint(id, n).Display() != got {
				t.Errorf("%s on %s is %q, want %q", id, n, got, name+"@"+n)
			}
		}
	}
}

// A process refused at the node's port 8080 did not talk to a pod that
// listens on 8080 in its own network namespace.
func TestRefusedOnTheNodeIsNotAPodsFault(t *testing.T) {
	f, to := lastMinute()
	v := Build([]*model.Snapshot{{Node: "b", From: f, To: to,
		Listens: []model.Listen{{Entity: "pod:api", Port: 8080}, {Entity: "pod:ing", Port: 8443}},
		Pairs: []*model.Pair{
			{Client: "127.0.0.1", Server: "127.0.0.1", Port: 8080, Side: "client", Owner: "host:/system.slice/backup.service", Refused: 20},
			{Client: "127.0.0.1", Server: "127.0.0.1", Port: 8443, Side: "client", Owner: "host:/system.slice/backup.service", Refused: 20},
		}}}, edgeMeta("8443"), Options{})
	for _, e := range v.Edges {
		want := map[uint16]Kind{8080: KindLocal, 8443: KindPod}[e.Port] // hostNetwork: that one is reachable
		if e.Server.Kind != want {
			t.Errorf("port %d resolved to %s", e.Port, e.Server.Display())
		}
	}
}

func TestServiceTrafficIsCountedOnce(t *testing.T) {
	snaps, meta := fixture(t)
	want := map[string]uint64{}
	for _, s := range snaps {
		for _, p := range s.Pairs {
			want[p.Owner] += p.BytesTx + p.BytesRx
		}
	}
	for _, r := range NodeReports(Build(snaps, meta, Options{})) {
		for _, e := range r.Entities {
			if e.NetBytes != want[e.Endpoint.ID] {
				t.Errorf("%s: %d bytes, its sockets moved %d", e.Endpoint.Display(), e.NetBytes, want[e.Endpoint.ID])
			}
		}
	}

	// the API server's own node sees the same connections again
	m := edgeMeta("8443")
	m.APIServerIPs = []string{"192.168.0.2"}
	m.Services = append(m.Services, &k8smeta.Service{Namespace: "default", Name: "kubernetes", ClusterIPs: []string{"10.96.0.1"}, Ports: []k8smeta.ServicePort{{Port: 443, TargetPort: "6443"}}})
	m.Index()
	f, to := lastMinute()
	fs := ruleAPIServer(Build([]*model.Snapshot{
		{Node: "a", From: f, To: to, Pairs: []*model.Pair{{Client: "10.0.1.5", Server: "10.96.0.1", Port: 443, Side: "client", Owner: "pod:api", Connects: 600}}},
		{Node: "b", From: f, To: to, Pairs: []*model.Pair{{Client: "10.0.1.5", Server: "192.168.0.2", Port: 6443, Side: "server", Owner: "host:/system.slice/k3s.service", Connects: 600}}},
	}, m, Options{}))
	if len(fs) != 1 || !strings.Contains(fs[0].Detail[0], ": 10 connections/s") {
		t.Errorf("600 connections in 60s: %+v", fs)
	}
}

func TestFinishedPodsCostNothing(t *testing.T) {
	f, to := lastMinute()
	m := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{}}
	ents := map[string]*model.EntityStats{}
	for i, phase := range []string{"Succeeded", "Failed", "Running"} {
		uid := fmt.Sprint(i)
		m.Pods[uid] = &k8smeta.Pod{UID: uid, Namespace: "batch", Name: uid, Node: "n", Workload: "CronJob/report", Phase: phase,
			Containers: []k8smeta.Container{{Name: "c", CPURequestMilli: 1000}}}
		ents["pod:"+uid] = &model.EntityStats{Res: &model.Resources{WallUs: 60e6, CPUUsageUs: 6e5}}
	}
	m.Index()
	v := Build([]*model.Snapshot{{Node: "n", From: f, To: to, Entities: ents}}, m, Options{})
	price := Pricing{CorePerHour: 1}
	if g := CostByGroup(v, "", price, 0); len(g) != 1 || g[0].Pods != 1 || g[0].RequestUSD != 730 {
		t.Errorf("cost %+v", g)
	}
	if r := Rightsize(v, price); len(r) != 1 || r[0].Pods != 3 || r[0].MonthlyUSD > 730 {
		t.Errorf("rightsizing %+v", r)
	}
}

func TestRightsizeNeverShrinksAnOOMKilledPod(t *testing.T) {
	f, to := lastMinute()
	m := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{"p": {UID: "p", Namespace: "shop", Name: "api-0", Node: "n", Workload: "StatefulSet/api", Phase: "Running",
		Containers: []k8smeta.Container{{Name: "c", MemRequest: 1 << 30, MemLimit: 1 << 30, CPURequestMilli: 100}}}}}
	m.Index()
	for name, ctr := range map[string]map[string]*model.ContainerRes{
		"pod level": nil, "container level": {"c1": {MemMax: 1 << 30, MemPeak: 200 << 20}}} {
		v := Build([]*model.Snapshot{{Node: "n", From: f, To: to, Entities: map[string]*model.EntityStats{"pod:p": {
			Res: &model.Resources{SampledAt: to, MemCurrent: 200 << 20, MemPeak: 200 << 20, MemMax: 1 << 30, OOMKills: 4, WallUs: 60e6, CPUUsageUs: 3e6, Containers: ctr}}}}}, m, Options{})
		if r := Rightsize(v, DefaultPricing)[0]; r.Verdict != "under" || r.MemRec <= 1<<30 || r.OOMKills != 4 {
			t.Errorf("%s: killed 4 times at 1GiB: %s, recommended %s", name, r.Verdict, Bytes(float64(r.MemRec)))
		}
	}
}

// Rules look at the container that is in trouble, not at the pod's sum.
func TestContainerLevelFindings(t *testing.T) {
	f, to := lastMinute()
	m := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{"p": {UID: "p", Namespace: "shop", Name: "api-0", Node: "n", Workload: "Deployment/api", Phase: "Running",
		Containers: []k8smeta.Container{{Name: "app", ID: "c1"}, {Name: "proxy", ID: "c2"}}}}}
	m.Index()
	var ser []model.ResourceSample
	for i := 0; i < 20; i++ {
		ser = append(ser, model.ResourceSample{Time: to.Add(time.Duration(i-20) * 5 * time.Second), MemCurrent: 600 << 20,
			Container: "c1", ContainerMem: uint64(300+i*5) << 20, ContainerMax: 512 << 20})
	}
	v := Build([]*model.Snapshot{{Node: "n", From: f, To: to, Series: map[string][]model.ResourceSample{"pod:p": ser}, Entities: map[string]*model.EntityStats{"pod:p": {
		Res: &model.Resources{SampledAt: to, MemCurrent: 600 << 20, Containers: map[string]*model.ContainerRes{
			"c1":  {SampledAt: to, MemCurrent: 500 << 20, MemMax: 512 << 20, Periods: 100, Throttled: 90, CPUQuotaMilli: 100},
			"c2":  {SampledAt: to, MemCurrent: 10 << 20, MemMax: 512 << 20, Periods: 100},
			"old": {SampledAt: f, MemCurrent: 512 << 20, MemMax: 512 << 20}, // replaced since
		}}}}}}, m, Options{})
	for rule, fs := range map[string][]Finding{"memory": ruleOOMAndMemory(v), "throttle": ruleThrottle(v)} {
		if len(fs) != 1 || !strings.HasPrefix(fs[0].Detail[0], "shop/api-0 container app: ") {
			t.Errorf("%s: %+v", rule, fs)
		}
	}
	if r := OOMRisks(v); len(r) != 1 || r[0].Name() != "shop/api-0 container app" || r[0].Limit != 512<<20 || r[0].ETA > 5*time.Minute {
		t.Errorf("oom risk %+v", r)
	}
}

// Everybody serves "POST /": only a client connected to the failing server
// has its errors explained by it.
func TestHTTPErrorsOfExternalAPIAreReported(t *testing.T) {
	f, to := lastMinute()
	wh := &k8smeta.Pod{UID: "wh", Namespace: "tools", Name: "webhook-1", Node: "b", IP: "10.0.2.9", Labels: map[string]string{"app": "wh"}, Workload: "Deployment/webhook", Phase: "Running"}
	ep := func(role string, bad uint64) map[string]*model.HTTPEndpoint {
		return map[string]*model.HTTPEndpoint{"k": {Role: role, Method: "POST", Path: "/", Count: 100, Status: map[string]uint64{"2xx": 100 - bad, "5xx": bad}}}
	}
	for server, connected := range map[string]bool{"52.1.2.3": false, "10.0.2.9": true, "10.96.0.77": true} {
		m := edgeMeta("8443", wh)
		m.Services = append(m.Services, &k8smeta.Service{Namespace: "tools", Name: "webhook", ClusterIPs: []string{"10.96.0.77"}, Selector: map[string]string{"app": "wh"}})
		m.Index()
		v := Build([]*model.Snapshot{{Node: "a", From: f, To: to,
			Pairs:    []*model.Pair{{Client: "10.0.1.5", Server: server, Port: 443, Side: "client", Owner: "pod:api", Connects: 5}},
			Entities: map[string]*model.EntityStats{"pod:api": {HTTP: ep("client", 50)}, "pod:wh": {HTTP: ep("server", 2)}}}}, m, Options{})
		out := strings.Join(ruleHTTP(v)[0].Detail, "\n")
		if own, blamed := strings.Contains(out, "shop/Deployment/api calls to POST / fail"), strings.Contains(out, "callers affected"); own == connected || blamed != connected {
			t.Errorf("calls %s (connected to the webhook: %v):\n%s", server, connected, out)
		}
	}
}

func TestMapIgnoresRecommendations(t *testing.T) {
	snaps, meta := fixture(t)
	v := Build(snaps, meta, Options{})
	sub := []string{"pod:pay-old"}
	if _, h := DependencyMap(v, []Finding{{Severity: SevInfo, Subjects: sub}, {Severity: SevWarn, Category: "cost", Subjects: sub}}); len(h) != 0 {
		t.Errorf("recommendations colour the map: %v", h)
	}
	if _, h := DependencyMap(v, []Finding{{Severity: SevWarn, Subjects: sub}}); h["shop/Deployment/payments"] != HealthWarn {
		t.Errorf("health %v", h)
	}
}
