package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/analysis"
	"github.com/galq5/kubecapybara/internal/client"
	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

type viewSource struct {
	client.Source
	snap *model.Snapshot
	meta *k8smeta.Meta
}

func (s *viewSource) Snapshots(context.Context, time.Time, time.Time, bool) ([]*model.Snapshot, []error) {
	return []*model.Snapshot{s.snap}, nil
}
func (s *viewSource) Meta(context.Context) (*k8smeta.Meta, error) { return s.meta, nil }

func (c *capture) firing() (n int) {
	for _, e := range c.events() {
		if strings.HasPrefix(e, "firing:") {
			n++
		}
	}
	return
}

// Two uneven Services in different namespaces are one ongoing finding,
// whichever is worse at the moment, and it does not show one team's pods
// in the other team's namespace.
func TestAggregateFindingKeepsItsIdentity(t *testing.T) {
	c, _, cp, now := newTest(t)
	c.cfg.Window = time.Minute
	m := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{}}
	for _, ns := range []string{"shop", "web"} {
		m.Services = append(m.Services, &k8smeta.Service{Namespace: ns, Name: "api", Selector: map[string]string{"app": "api"}, Ports: []k8smeta.ServicePort{{Port: 80, TargetPort: "8080"}}})
		for i := 0; i < 3; i++ {
			uid := fmt.Sprintf("%s-%d", ns, i)
			m.Pods[uid] = &k8smeta.Pod{UID: uid, Namespace: ns, Name: uid, Node: "n", IP: fmt.Sprintf("10.0.%d.%d", len(ns), i+1),
				Labels: map[string]string{"app": "api"}, Workload: "Deployment/api", Phase: "Running",
				Conditions: map[string]time.Time{"Ready": now.Add(-time.Hour)}}
		}
	}
	m.Index()
	for run := 0; run < 24; run++ {
		snap := &model.Snapshot{Node: "n", From: now.Add(-time.Minute), To: *now, Entities: map[string]*model.EntityStats{}}
		for uid, p := range m.Pods {
			n := uint64(10)
			if strings.HasSuffix(uid, "-0") {
				n = 80
				if (p.Namespace == "shop") == (run/12 == 0) {
					n = 85
				}
			}
			snap.Entities["pod:"+uid] = &model.EntityStats{}
			snap.Pairs = append(snap.Pairs, &model.Pair{Client: "10.9.9.9", Server: p.IP, Port: 8080, Side: "server", Owner: "pod:" + uid, Connects: n})
		}
		c.src = &viewSource{snap: snap, meta: m}
		if err := c.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(time.Minute)
	}
	items := list(t, c)
	if len(items) != 1 || items[0].GetNamespace() != "capybara" || len(cp.events()) != 1 {
		t.Fatalf("one ongoing finding became %d objects (%v) and notifications %v", len(items), items[0].GetNamespace(), cp.events())
	}
}

// A node on the internet drops packets of one scanner after another.
func TestScannersAreOneFinding(t *testing.T) {
	for _, reason := range []string{"NETFILTER_DROP", "NEIGH_FAILED"} {
		c, _, cp, now := newTest(t)
		c.cfg.Window = time.Minute
		m := &k8smeta.Meta{Nodes: map[string]*k8smeta.Node{"n": {Name: "n", IPs: []string{"192.168.0.1"}}}}
		m.Index()
		for i := 0; i < 20; i++ {
			c.src = &viewSource{meta: m, snap: &model.Snapshot{Node: "n", From: now.Add(-time.Minute), To: *now,
				Drops: []*model.Drop{{Src: fmt.Sprintf("198.51.100.%d", i+1), Dst: "192.168.0.1", Port: 23, Proto: "tcp", Reason: reason, Count: 40}}}}
			if err := c.RunOnce(context.Background()); err != nil {
				t.Fatal(err)
			}
			*now = now.Add(time.Minute)
		}
		if n := cp.firing(); n != 1 || len(list(t, c)) != 1 {
			t.Errorf("%s: %d alerts, %d objects", reason, n, len(list(t, c)))
		}
	}
}

// Findings about one workload live in its namespace, and a crash keeps its
// name when the crashed pod is deleted while it is still in the window.
func TestCrashKeepsItsNameAfterThePodIsDeleted(t *testing.T) {
	c, _, cp, now := newTest(t)
	c.cfg.Window = 5 * time.Minute
	pod := &k8smeta.Pod{UID: "u1", Namespace: "shop", Name: "api-1", Node: "n", Workload: "Deployment/api", Phase: "Running"}
	with, without := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{"u1": pod}}, &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{}}
	with.Index()
	without.Index()
	snap := &model.Snapshot{Node: "n", From: now.Add(-time.Minute), To: *now, Entities: map[string]*model.EntityStats{"pod:u1": {}},
		Crashes: []model.CrashReport{{Entity: "pod:u1", Time: *now, Reason: "killed by SIGSEGV"}}}
	for _, m := range []*k8smeta.Meta{with, without, {Pods: map[string]*k8smeta.Pod{}}} {
		c.src = &viewSource{snap: snap, meta: m}
		if err := c.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	items := list(t, c)
	if len(items) != 1 || items[0].GetNamespace() != "shop" || cp.firing() != 1 {
		t.Fatalf("%d objects, notifications %v", len(items), cp.events())
	}
}

func TestIdentityPerSubject(t *testing.T) {
	c, _, _, _ := newTest(t)
	slo := analysis.SLOFindings([]analysis.SLOStatus{{SLO: analysis.SLO{Name: "a", Service: "shop/api"}, Requests: 100, AvailBurn: 20}})[0]
	for _, tc := range []struct {
		f           analysis.Finding
		ns, subject string
	}{
		{analysis.Finding{Rule: "conntrack", About: "node/n1", Subjects: []string{"node:n1"}}, "capybara", "node/n1"},
		{analysis.Finding{Rule: "http", Subjects: []string{"pod:x"}}, "capybara", "cluster"},
		{slo, "shop", "svc/shop/api"},
	} {
		if ns, _, subject := c.identity(tc.f); ns != tc.ns || subject != tc.subject {
			t.Errorf("%s: %s %s, want %s %s", tc.f.Rule, ns, subject, tc.ns, tc.subject)
		}
	}
}

type deadSource struct{ client.Source }

func (deadSource) Snapshots(context.Context, time.Time, time.Time, bool) ([]*model.Snapshot, []error) {
	return nil, []error{errors.New("401 Unauthorized: invalid token")}
}

// The error of the quiet startup phase still says what is wrong.
func TestStartupErrorNamesTheCause(t *testing.T) {
	c, _, _, _ := newTest(t)
	c.src = deadSource{}
	var log bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&log, nil))
	if err := c.runOnce(context.Background(), true); err == nil || !strings.Contains(err.Error(), "invalid token") {
		t.Fatalf("cause missing: %v", err)
	}
	if log.Len() > 0 {
		t.Fatalf("not quiet: %s", log.String())
	}
}
