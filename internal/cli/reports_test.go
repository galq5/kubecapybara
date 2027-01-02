package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/galq5/kubecapybara/internal/analysis"
	"github.com/galq5/kubecapybara/internal/client"
	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

// output runs a command and returns what it wrote to stdout.
func output(t *testing.T, cmd *cobra.Command, args ...string) (string, error) {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = old }()
	cmd.SetArgs(args)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	runErr := cmd.ExecuteContext(context.Background())
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b), runErr
}

// The help of every command lists the flags with their defaults, and people
// paste it into bug reports.
func TestHelpDoesNotShowTheToken(t *testing.T) {
	t.Setenv("CAPYBARA_AGENT_TOKEN", "s3cret")
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("HOME", t.TempDir())
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if u := NewRoot("test").UsageString(); strings.Contains(u, "s3cret") {
		t.Errorf("the token is in the help:\n%s", u)
	}
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization") + r.Header.Get("X-Capybara-Token")
		_, _ = io.WriteString(w, `{"node":"a"}`)
	}))
	defer srv.Close()
	if _, err := output(t, NewRoot("test"), "pods", "--agent", srv.URL); err != nil || !strings.Contains(got, "s3cret") {
		t.Errorf("the token is not used: %q, %v", got, err)
	}
}

// shopSource has data of two namespaces, and of a node.
type shopSource struct {
	namespaceSource
	noMeta bool
}

func (s shopSource) Meta(ctx context.Context) (*k8smeta.Meta, error) {
	if s.noMeta {
		return nil, nil
	}
	return s.namespaceSource.Meta(ctx)
}

func (shopSource) Describe() string { return "test" }

func (shopSource) Changes(context.Context, time.Time) ([]k8smeta.Change, error) {
	at := time.Now().Add(-time.Minute)
	return []k8smeta.Change{
		{Time: at, Kind: "rollout", Namespace: "shop", Name: "Deployment/a", Text: "rollout of a"},
		{Time: at, Kind: "rollout", Namespace: "other", Name: "Deployment/b", Text: "rollout of b"},
		{Time: at, Kind: "node", Name: "Node/n", Text: "node is not ready"},
	}, nil
}

func (shopSource) Snapshots(_ context.Context, from, to time.Time, _ bool) ([]*model.Snapshot, []error) {
	ents := map[string]*model.EntityStats{}
	s := &model.Snapshot{Node: "node", From: from, To: to, Entities: ents}
	for _, id := range []string{"pod:a", "pod:b"} {
		ents[id] = &model.EntityStats{Res: &model.Resources{Periods: 100}}
		if to.After(time.Now().Add(-6 * time.Minute)) { // both break at the same time
			ents[id].Res.Throttled = 90
			ents[id].HTTP = map[string]*model.HTTPEndpoint{"server GET /": {Role: "server", Method: "GET", Path: "/", Count: 500, Status: map[string]uint64{"5xx": 400, "2xx": 100}}}
		} else {
			ents[id].HTTP = map[string]*model.HTTPEndpoint{"server GET /": {Role: "server", Method: "GET", Path: "/", Count: 500, Status: map[string]uint64{"2xx": 500}}}
		}
	}
	return []*model.Snapshot{s}, nil
}

// A bundle is made to be given away: with -n it holds no data of others.
func TestSnapshotOfANamespace(t *testing.T) {
	file := filepath.Join(t.TempDir(), "b.json")
	o := &options{src: shopSource{}, namespace: "shop", window: time.Minute, baseline: time.Hour}
	if _, err := output(t, o.cmdSnapshot(), "--file", file); err != nil {
		t.Fatal(err)
	}
	fs, err := client.NewFileSource(file)
	if err != nil {
		t.Fatal(err)
	}
	b := fs.Bundle()
	if b.Meta.Pods["a"] == nil || len(b.Meta.Pods) != 1 || len(b.Baseline) != 1 {
		t.Errorf("metadata of %d pods, %d baseline snapshots", len(b.Meta.Pods), len(b.Baseline))
	}
	for _, s := range append(b.Snapshots, b.Baseline...) {
		if s.Entities["pod:a"] == nil || len(s.Entities) != 1 {
			t.Errorf("%d pods", len(s.Entities))
		}
	}

	file = filepath.Join(t.TempDir(), "none.json")
	o.src = shopSource{noMeta: true}
	if _, err := output(t, o.cmdSnapshot(), "--file", file); err == nil || !strings.Contains(err.Error(), "needs Kubernetes metadata") {
		t.Errorf("without metadata: %v", err)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("everything was written")
	}
}

func TestIncidentOfANamespace(t *testing.T) {
	run := func(ns, filter string) []analysis.TimelineItem {
		t.Helper()
		o := &options{src: shopSource{}, namespace: ns, window: time.Minute, output: "json", filter: filter}
		out, err := output(t, o.cmdIncident())
		if err != nil {
			t.Fatal(err)
		}
		var items []analysis.TimelineItem
		if err := json.Unmarshal([]byte(out), &items); err != nil {
			t.Fatal(err)
		}
		return items
	}
	count := func(items []analysis.TimelineItem, s string) (n int) {
		for _, it := range items {
			if strings.Contains(it.Subject+" "+it.Text, s) {
				n++
			}
		}
		return n
	}
	all := run("", "")
	if count(all, "other") == 0 || count(all, "shop") == 0 {
		t.Fatalf("no events to leave out: %+v", all)
	}
	shop := run("shop", "")
	if count(shop, "shop") != count(all, "shop") || count(shop, "other") != 0 || count(shop, "rollout of b") != 0 || count(shop, "not ready") != 1 {
		t.Errorf("incident of shop: %+v", shop)
	}
	if got := run("", "NOT READY"); len(got) != 1 {
		t.Errorf("filtered: %+v", got)
	}
}

// Two namespaces with a Deployment of the same name: no coin is tossed.
func TestGuessNamespace(t *testing.T) {
	m := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{
		"1": {UID: "1", Namespace: "prod", Workload: "Deployment/api"}, "2": {UID: "2", Namespace: "prod", Workload: "Deployment/api"},
		"3": {UID: "3", Namespace: "dev", Workload: "Deployment/api"}, "4": {UID: "4", Namespace: "dev", Workload: "StatefulSet/db"},
	}}
	m.Index()
	v := analysis.Build(nil, m, analysis.Options{})
	if _, err := guessNamespace(v, "Deployment/api"); err == nil || !strings.Contains(err.Error(), "dev, prod") {
		t.Errorf("ambiguous: %v", err)
	}
	for wl, want := range map[string]string{"StatefulSet/db": "dev", "Deployment/none": "default"} {
		if ns, err := guessNamespace(v, wl); ns != want || err != nil {
			t.Errorf("%s: %q, %v", wl, ns, err)
		}
	}
}

// The baseline of a bundle covers what it was saved with, not what
// --baseline says when it is opened: rates are per second of that.
func TestBaselineOfABundle(t *testing.T) {
	to := time.Now().Truncate(time.Second)
	from := to.Add(-time.Minute)
	ents := map[string]*model.EntityStats{"pod:a": {}}
	b := client.Bundle{Created: to, From: from, To: to, Snapshots: []*model.Snapshot{{Node: "n", From: from, To: to, Entities: ents}}}
	open := func() *options {
		t.Helper()
		file := filepath.Join(t.TempDir(), "b.json")
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		fs, err := client.NewFileSource(file)
		if err != nil {
			t.Fatal(err)
		}
		return &options{src: fs, window: time.Minute, baseline: time.Hour}
	}
	if r, err := open().load(context.Background(), true); err != nil || r.Base != nil {
		t.Errorf("a bundle without a baseline is compared with itself: %v", err)
	}
	b.Baseline = []*model.Snapshot{{Node: "n", From: from.Add(-4 * time.Hour), To: from, Entities: ents}}
	r, err := open().load(context.Background(), true)
	if err != nil || r.Base == nil || r.Base.Seconds() != 4*3600 {
		t.Errorf("baseline: %+v, %v", r.Base, err)
	}
}

// Without Kubernetes metadata the node is known from the agent's data.
func TestNodeOfAPodWithoutMetadata(t *testing.T) {
	v := analysis.Build([]*model.Snapshot{{Node: "n1", Entities: map[string]*model.EntityStats{"pod:a": {}}}}, nil, analysis.Options{})
	if n := nodeOf(v, "pod:a", nil); n != "n1" {
		t.Errorf("node %q", n)
	}
	if n := nodeOf(v, "pod:a", &k8smeta.Pod{Node: "n2"}); n != "n2" {
		t.Errorf("node %q", n)
	}
	if n := nodeOf(v, "pod:x", nil); n != "" {
		t.Errorf("node %q", n)
	}
}

// -o json answers in JSON, and -f applies to it, in any case of letters.
func TestJSONHonoursTheFilter(t *testing.T) {
	for name, cmd := range map[string]func(o *options) *cobra.Command{
		"doctor": (*options).cmdDoctor, "map": (*options).cmdMap, "oom": (*options).cmdOOM, "voip": (*options).cmdVoIP,
		"pools": (*options).cmdPools, "controlplane": (*options).cmdControlPlane, "cost": (*options).cmdCost, "dns": (*options).cmdDNS,
	} {
		run := func(filter string) string {
			o := &options{src: shopSource{}, window: time.Minute, output: "json", filter: filter}
			out, err := output(t, cmd(o))
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if !json.Valid([]byte(out)) {
				t.Errorf("%s -o json: %s", name, out)
			}
			return out
		}
		none := run("no-such-thing")
		if strings.Contains(none, "null") || strings.Contains(none, "pod:a") || strings.Contains(none, `"Group"`) {
			t.Errorf("%s: %s", name, none)
		}
		if name == "doctor" && !strings.Contains(run("SHOP"), "pod:a") {
			t.Error("doctor -f SHOP has no finding of shop")
		}
	}
}
