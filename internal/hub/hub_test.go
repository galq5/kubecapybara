package hub_test

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/galq5/kubecapybara/internal/client"
	"github.com/galq5/kubecapybara/internal/hub"
	"github.com/galq5/kubecapybara/internal/model"
)

const token = "s3cret"

type fakeAgent struct {
	node      string
	snapshots atomic.Int64
}

func (a *fakeAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(hub.TokenHeader) != token {
		http.Error(w, "missing or invalid token", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/v1/snapshot":
		a.snapshots.Add(1)
		uid := "app-" + a.node
		_ = json.NewEncoder(w).Encode(&model.Snapshot{Node: a.node, Entities: map[string]*model.EntityStats{
			"pod:" + uid: {ID: "pod:" + uid, Sched: &model.SchedStats{OnCPUNs: 1e9}},
		}})
	case "/v1/profile":
		_ = json.NewEncoder(w).Encode(&model.Profile{Entity: r.URL.Query().Get("entity"), Samples: 42})
	default:
		http.NotFound(w, r)
	}
}

// startAgents serves fake agents on 127.0.0.1, 127.0.0.2... sharing one port,
// like a DaemonSet with hostNetwork.
func startAgents(t *testing.T, nodes ...string) (int, []*fakeAgent) {
	t.Helper()
	l0, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l0.Addr().(*net.TCPAddr).Port
	var agents []*fakeAgent
	for i, n := range nodes {
		l := l0
		if i > 0 {
			if l, err = net.Listen("tcp", net.JoinHostPort("127.0.0."+strconv.Itoa(i+1), strconv.Itoa(port))); err != nil {
				t.Skipf("cannot bind loopback alias: %v", err)
			}
		}
		a := &fakeAgent{node: n}
		srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: a}}
		srv.Start()
		t.Cleanup(srv.Close)
		agents = append(agents, a)
	}
	return port, agents
}

func agentPod(i int, node string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "agent-" + node, Namespace: "capybara", UID: types.UID("agent-" + node),
			Labels: map[string]string{"app.kubernetes.io/name": "capybara-agent"}, ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "x"}}},
		Spec:   corev1.PodSpec{NodeName: node, HostNetwork: true},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "127.0.0." + strconv.Itoa(i+1)},
	}
}

func appPod(node, ns string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app-" + node, Namespace: ns, UID: types.UID("app-" + node)},
		Spec:       corev1.PodSpec{NodeName: node, Containers: []corev1.Container{{Name: "c"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.1.0." + node[len(node)-1:]},
	}
}

func startHub(t *testing.T) (*hub.Hub, *httptest.Server, []*fakeAgent) {
	t.Helper()
	return startHubWith(t, func(*hub.Config) {})
}

func startHubWith(t *testing.T, edit func(*hub.Config)) (*hub.Hub, *httptest.Server, []*fakeAgent) {
	t.Helper()
	port, agents := startAgents(t, "n1", "n2")
	objs := []runtime.Object{
		agentPod(0, "n1"), agentPod(1, "n2"), appPod("n1", "shop"), appPod("n2", "data"),
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n2"}},
	}
	cs := fake.NewSimpleClientset(objs...)
	cfg := hub.Config{AgentNamespace: "capybara", AgentSelector: "app.kubernetes.io/name=capybara-agent",
		AgentPort: port, Token: token, CacheTTL: time.Minute}
	edit(&cfg)
	h, err := hub.New(cfg, cs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h.Handler())
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return h, srv, agents
}

func TestHubEndToEnd(t *testing.T) {
	_, srv, agents := startHub(t)
	ctx := context.Background()
	src := &client.HubSource{URL: srv.URL, Token: token}

	to := time.Now()
	snaps, errs := src.Snapshots(ctx, to.Add(-time.Minute), to, false)
	if len(errs) > 0 || len(snaps) != 2 || snaps[0].Node != "n1" || snaps[1].Node != "n2" {
		t.Fatalf("snaps=%d errs=%v", len(snaps), errs)
	}
	meta, err := src.Meta(ctx)
	if err != nil || meta == nil || meta.Pods["app-n1"] == nil || meta.PodByIP("10.1.0.1") == nil {
		t.Fatalf("meta not delivered with the snapshots: %v %v", meta, err)
	}

	// a second client in the same refresh interval is served from the cache
	other := &client.HubSource{URL: srv.URL, Token: token}
	if s, _ := other.Snapshots(ctx, to.Add(-time.Minute), to, false); len(s) != 2 {
		t.Fatal("second client got no data")
	}
	for _, a := range agents {
		if n := a.snapshots.Load(); n != 1 {
			t.Fatalf("agent %s asked %d times, want 1 (cache)", a.node, n)
		}
	}

	// namespace scope: only the shop pod's entity, pruned metadata
	scoped := &client.HubSource{URL: srv.URL, Token: token, ScopeNamespace: "shop"}
	snaps, _ = scoped.Snapshots(ctx, to.Add(-time.Minute), to, false)
	n := 0
	for _, s := range snaps {
		n += len(s.Entities)
	}
	if n != 1 || snaps[0].Entities["pod:app-n1"] == nil {
		t.Fatalf("scoped entities: %d", n)
	}
	if m, _ := scoped.Meta(ctx); m == nil || m.Pods["app-n2"] != nil || m.Pods["app-n1"] == nil {
		t.Fatalf("scoped meta not pruned")
	}

	// forwarded profile
	p, err := src.Profile(ctx, "n2", "pod:app-n2", 1, 99)
	if err != nil || p.Samples != 42 || p.Entity != "pod:app-n2" {
		t.Fatalf("profile %+v %v", p, err)
	}
	if _, err := src.Profile(ctx, "nope", "pod:x", 1, 99); err == nil {
		t.Fatal("profile on unknown node should fail")
	}
}

// TestHubDefaultTop: the hub's --default-top applies to clients that do not
// set --top; an explicit 0 (and the controller) gets everything, and a
// client scoped by the default does not cache the pruned metadata.
func TestHubDefaultTop(t *testing.T) {
	_, srv, _ := startHubWith(t, func(c *hub.Config) { c.DefaultTop = 1 })
	ctx := context.Background()
	to := time.Now()
	count := func(src *client.HubSource) int {
		snaps, errs := src.Snapshots(ctx, to.Add(-time.Minute), to, false)
		if len(errs) > 0 {
			t.Fatal(errs)
		}
		n := 0
		for _, s := range snaps {
			n += len(s.Entities)
		}
		return n
	}
	def := &client.HubSource{URL: srv.URL, Token: token}
	if n := count(def); n != 1 {
		t.Fatalf("default top: %d entities, want 1", n)
	}
	m1, _ := def.Meta(ctx)
	count(def)
	if m2, _ := def.Meta(ctx); m1 == m2 {
		t.Fatal("pruned metadata of a hub-scoped response was cached instead of refreshed")
	}
	all := &client.HubSource{URL: srv.URL, Token: token, TopSet: true}
	if n := count(all); n != 2 {
		t.Fatalf("explicit --top 0: %d entities, want 2", n)
	}
}

func TestHubHTTP(t *testing.T) {
	_, srv, _ := startHub(t)
	get := func(path string, hdr map[string]string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultTransport.RoundTrip(req) // no transparent gzip
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	if r := get("/v1/snapshots", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r := get("/healthz", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("healthz: %d", r.StatusCode)
	}
	r := get("/v1/snapshots?top=x", map[string]string{hub.TokenHeader: token})
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad top: %d", r.StatusCode)
	}
	r = get("/v1/snapshots", map[string]string{hub.TokenHeader: token, "Accept-Encoding": "gzip"})
	if r.Header.Get("Content-Encoding") != "gzip" {
		t.Fatal("response not gzipped")
	}
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	var body hub.SnapshotsResponse
	if err := json.NewDecoder(zr).Decode(&body); err != nil || len(body.Snapshots) != 2 || body.Agents != 2 {
		t.Fatalf("decode %v agents=%d snaps=%d", err, body.Agents, len(body.Snapshots))
	}
	r = get("/v1/meta", map[string]string{hub.TokenHeader: token})
	etag := r.Header.Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	if r2 := get("/v1/meta", map[string]string{hub.TokenHeader: token, "If-None-Match": etag}); r2.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match: %d", r2.StatusCode)
	}
	if r := get("/metrics", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("metrics: %d", r.StatusCode)
	}
}

// A pod that lived for a moment, between two looks at the cluster, has a name
// afterwards.
func TestHubKnowsShortLivedPods(t *testing.T) {
	cs := fake.NewSimpleClientset()
	h, err := hub.New(hub.Config{AgentNamespace: "capybara", AgentSelector: "a=b", MetaRefresh: time.Nanosecond}, cs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	p := appPod("n1", "shop")
	p.Name, p.UID, p.Status.PodIP = "run", "run", "10.1.0.77"
	pods := cs.CoreV1().Pods("shop")
	if _, err := pods.Create(ctx, p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := pods.Delete(ctx, "run", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 100; i++ {
		if m := h.Meta(); m.Gone["run"] != nil {
			if got := m.PodsByIP("10.1.0.77", now.Add(-time.Minute), now); len(got) != 1 || got[0].Name != "run" {
				t.Errorf("pods with its address: %v", got)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the pod is not known")
}

// A node whose agent does not run is an error of its own, or its findings
// would be taken for solved.
func TestHubReportsMissingAgents(t *testing.T) {
	port, _ := startAgents(t, "n1")
	stuck := agentPod(1, "n2")
	stuck.Status = corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{{
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}}}}
	cs := fake.NewSimpleClientset(agentPod(0, "n1"), stuck)
	h, err := hub.New(hub.Config{AgentNamespace: "capybara", AgentSelector: "app.kubernetes.io/name=capybara-agent", AgentPort: port, Token: token},
		cs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h.Handler())
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := h.Start(ctx); err != nil {
		t.Fatal(err)
	}
	// nobody asked for data yet
	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "\ncapybara_hub_agents 1\n") || !strings.Contains(string(b), "\ncapybara_hub_agents_missing 1\n") {
		t.Errorf("metrics:\n%s", b)
	}
	to := time.Now()
	check := func(src client.Source) {
		t.Helper()
		snaps, errs := src.Snapshots(ctx, to.Add(-time.Minute), to, false)
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "ImagePullBackOff") {
			t.Fatalf("%d snapshots, errors %v", len(snaps), errs)
		}
		if e := (*client.NodeError)(nil); !errors.As(errs[0], &e) || e.Node != "n2" {
			t.Errorf("error of no node: %#v", errs[0])
		}
	}
	check(&client.HubSource{URL: srv.URL, Token: token})
	// without the hub; the fake clientset has no proxy for the one that runs
	only := client.NewKubeSource(fake.NewSimpleClientset(stuck), "capybara", "app.kubernetes.io/name=capybara-agent", port, "cluster.local", "")
	check(only)
	if _, err := only.Profile(ctx, "n2", "pod:x", 1, 99); err == nil || !strings.Contains(err.Error(), "ImagePullBackOff") {
		t.Errorf("profile: %v", err)
	}
}

// The API server is asked for the changes at most every 30 seconds, also when
// there are none or it does not answer.
func TestHubChangesAreCached(t *testing.T) {
	for _, fails := range []bool{false, true} {
		cs := fake.NewSimpleClientset()
		var lists atomic.Int64
		cs.PrependReactor("list", "events", func(a k8stesting.Action) (bool, runtime.Object, error) {
			if a.(k8stesting.ListAction).GetListRestrictions().Fields.String() != "" {
				return false, nil, nil // names of deleted pods
			}
			lists.Add(1)
			if fails {
				return true, nil, errors.New("overloaded")
			}
			return false, nil, nil
		})
		h, err := hub.New(hub.Config{AgentNamespace: "capybara", AgentSelector: "a=b"}, cs, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := h.Start(ctx); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			if _, err := h.Changes(ctx, time.Now().Add(-time.Hour)); (err != nil) != fails {
				t.Errorf("fails=%v: %v", fails, err)
			}
		}
		if n := lists.Load(); n != 1 {
			t.Errorf("fails=%v: %d lists", fails, n)
		}
	}
}
