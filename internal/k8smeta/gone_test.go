package k8smeta

import (
	"context"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

// An address belongs to the pod that had it at the time the data is about.
func TestPodsByIPOverTime(t *testing.T) {
	now := time.Now()
	ago := func(m int) time.Time { return now.Add(-time.Duration(m) * time.Minute) }
	m := &Meta{
		Pods: map[string]*Pod{
			"new":  {UID: "new", IP: "10.0.0.1", Phase: "Running", Created: ago(10)},
			"job":  {UID: "job", IP: "10.0.0.2", IPs: []string{"10.0.0.2", "fd00::2"}, Phase: "Succeeded", Created: ago(50)},
			"host": {UID: "host", IP: "192.168.0.1", HostNetwork: true, Phase: "Running", Created: ago(90)},
		},
		Gone: map[string]*GonePod{
			"old":    {Pod: &Pod{UID: "old", IP: "10.0.0.1", Phase: "Running", Created: ago(60)}, At: ago(20)},
			"older":  {Pod: &Pod{UID: "older", IP: "10.0.0.1", Phase: "Running", Created: ago(100)}, At: ago(61)},
			"hostds": {Pod: &Pod{UID: "hostds", IP: "192.168.0.1", HostNetwork: true, Created: ago(60)}, At: ago(20)},
		},
	}
	m.Index()
	for _, c := range []struct {
		name     string
		ip       string
		from, to int
		want     string
	}{
		{"now", "10.0.0.1", 2, 0, "new"},
		{"before the pod that has it now", "10.0.0.1", 40, 30, "old"},
		{"both in the window", "10.0.0.1", 30, 0, "new old"},
		{"between the two", "10.0.0.1", 16, 14, ""},
		{"all", "10.0.0.1", 120, 0, "new old older"},
		{"a pod that is done", "10.0.0.2", 2, 0, "job"},
		{"its other address", "fd00::2", 2, 0, "job"},
		{"before it", "10.0.0.2", 70, 60, ""},
		{"host network", "192.168.0.1", 120, 0, ""},
	} {
		got := ""
		for i, p := range m.PodsByIP(c.ip, ago(c.from), ago(c.to)) {
			if i > 0 {
				got += " "
			}
			got += p.UID
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// the node that saw the first connection has a clock that is a bit slow
	if p := m.PodsByIP("10.0.0.1", ago(12), ago(10).Add(-time.Second)); len(p) != 1 || p[0].UID != "new" {
		t.Errorf("clock difference: %v", p)
	}
	if p := m.PodByIP("10.0.0.1"); p == nil || p.UID != "new" || m.PodByIP("10.0.0.2") != nil {
		t.Errorf("the pod that has the address now: %v", p)
	}
}

func event(kind, name, uid, reason, msg string, first, last time.Time) *corev1.Event {
	return &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "shop", Name: uid + reason + msg},
		InvolvedObject: corev1.ObjectReference{Kind: kind, Namespace: "shop", Name: name, UID: types.UID(uid)},
		Reason:         reason, Message: msg, Source: corev1.EventSource{Component: "kubelet", Host: "n1"},
		FirstTimestamp: metav1.NewTime(first), LastTimestamp: metav1.NewTime(last),
	}
}

func replicaSet(name, deploy, revision, history string, created time.Time) *ReplicaSet {
	return &ReplicaSet{Namespace: "shop", Name: name, Deployment: deploy, Revision: revision, History: history, Hash: name[len(deploy)+1:], Created: created}
}

// Somebody who starts kubecapybara after a rollout still gets the names of
// the pods it replaced.
func TestLoadGone(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	cs := fake.NewClientset(
		event("Pod", "api-v1-abcde", "u1", "Created", "a", now.Add(-50*time.Minute), now.Add(-50*time.Minute)),
		event("Pod", "api-v1-abcde", "u1", "Killing", "b", now.Add(-10*time.Minute), now.Add(-10*time.Minute)),
		event("Pod", "db-0", "u2", "Killing", "a", now.Add(-5*time.Minute), now.Add(-5*time.Minute)),
		event("Pod", "tool", "u3", "Started", "a", now.Add(-5*time.Minute), now.Add(-5*time.Minute)),
		event("Pod", "db-0", "u4", "Started", "a", now.Add(-4*time.Minute), now.Add(-4*time.Minute)), // exists
		event("Pod", "ancient", "u5", "Killing", "a", now.Add(-5*time.Hour), now.Add(-5*time.Hour)),
		event("Deployment", "api", "u6", "ScalingReplicaSet", "x", now, now),
	)
	m := &Meta{
		Pods:        map[string]*Pod{"u4": {UID: "u4", Namespace: "shop", Name: "db-0", OwnerKind: "StatefulSet", OwnerName: "db", Workload: "StatefulSet/db", Labels: map[string]string{"app": "db"}}},
		ReplicaSets: map[string]*ReplicaSet{"shop/api-v1": replicaSet("api-v1", "api", "1", "", now)},
		Deployments: map[string]*Deployment{"shop/api": {Namespace: "shop", Name: "api", Selector: map[string]string{"app": "api"}}},
	}
	if err := m.LoadGone(context.Background(), cs); err != nil {
		t.Fatal(err)
	}
	if len(m.Gone) != 3 {
		t.Fatalf("deleted pods: %v", m.Gone)
	}
	api := m.Gone["u1"]
	if p := api.Pod; p.Workload != "Deployment/api" || p.TemplateHash != "v1" || p.Labels["app"] != "api" || p.Node != "n1" ||
		!p.Created.Equal(now.Add(-50*time.Minute)) || !api.At.Equal(now.Add(-10*time.Minute)) {
		t.Errorf("api: %+v, until %v", p, api.At)
	}
	if p := m.Pod("u2"); p.Workload != "StatefulSet/db" || p.Labels["app"] != "db" {
		t.Errorf("db: %+v", p)
	}
	if p := m.Pod("u3"); p.Workload != "Pod/tool" {
		t.Errorf("tool: %+v", p)
	}
}

// Going back to an earlier version makes no new ReplicaSet.
func TestRollbackIsARollout(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ago := func(m int) time.Time { return now.Add(-time.Duration(m) * time.Minute) }
	scale := func(msg string, m int) *corev1.Event {
		return event("Deployment", "api", "d", "ScalingReplicaSet", msg, ago(m), ago(m))
	}
	pod := func(rs string, created int) *Pod {
		return &Pod{UID: rs, Namespace: "shop", OwnerKind: "ReplicaSet", OwnerName: rs, Workload: "Deployment/api", Created: ago(created)}
	}
	const back = "rollback of deployment shop/api to an earlier version (revision 3, before that 1)"
	for name, c := range map[string]struct {
		events []*corev1.Event
		pods   []*Pod
		want   string
	}{
		"rollback":            {[]*corev1.Event{scale("Scaled up replica set api-v1 from 0 to 1", 10), scale("Scaled down replica set api-v2 from 3 to 2", 9)}, []*Pod{pod("api-v1", 10)}, back},
		"Kubernetes 1.27":     {[]*corev1.Event{scale("Scaled up replica set api-v1 to 1 from 0", 10), scale("Scaled down replica set api-v2 to 2 from 3", 9)}, []*Pod{pod("api-v1", 10)}, back},
		"many events":         {[]*corev1.Event{scale("(combined from similar events): Scaled up replica set api-v1 from 0 to 1", 10), scale("Scaled down replica set api-v2 from 3 to 2", 9)}, []*Pod{pod("api-v1", 10)}, back},
		"all stopped first":   {[]*corev1.Event{scale("Scaled down replica set api-v2 from 3 to 0", 11), scale("Scaled up replica set api-v1 from 0 to 3", 10)}, []*Pod{pod("api-v1", 10)}, back},
		"never gets ready":    {[]*corev1.Event{scale("Scaled up replica set api-v1 from 0 to 1", 10)}, []*Pod{pod("api-v1", 10), pod("api-v2", 60)}, back},
		"stopped and started": {[]*corev1.Event{scale("Scaled down replica set api-v1 from 3 to 0", 40), scale("Scaled up replica set api-v1 from 0 to 3", 10)}, []*Pod{pod("api-v1", 10)}, ""},
		"more replicas":       {[]*corev1.Event{scale("Scaled up replica set api-v1 from 1 to 3", 10), scale("Scaled down replica set api-v2 from 3 to 2", 9)}, []*Pod{pod("api-v1", 10)}, ""},
		"too long ago":        {[]*corev1.Event{scale("Scaled up replica set api-v1 from 0 to 1", 70), scale("Scaled down replica set api-v2 from 3 to 2", 69)}, []*Pod{pod("api-v1", 70)}, ""},
		"a new version, told once": {[]*corev1.Event{scale("Scaled up replica set api-v9 from 0 to 1", 10), scale("Scaled down replica set api-v2 from 3 to 2", 9)}, []*Pod{pod("api-v9", 10)},
			"rollout of deployment shop/api (revision 9)"},
	} {
		cs := fake.NewClientset()
		for _, e := range c.events {
			if _, err := cs.CoreV1().Events("shop").Create(context.Background(), e, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		m := &Meta{Pods: map[string]*Pod{}, ReplicaSets: map[string]*ReplicaSet{
			"shop/api-v1": replicaSet("api-v1", "api", "3", "1", ago(600)), "shop/api-v2": replicaSet("api-v2", "api", "2", "", ago(300)),
			"shop/api-v9": replicaSet("api-v9", "api", "9", "", ago(10)),
		}}
		if name != "a new version, told once" {
			delete(m.ReplicaSets, "shop/api-v9")
		}
		for _, p := range c.pods {
			m.Pods[p.UID] = p
		}
		ch, err := LoadChanges(context.Background(), cs, m, ago(60))
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, x := range ch {
			if x.Kind == "rollout" {
				got += x.Text
				if !x.Time.Equal(ago(10)) || x.Name != "Deployment/api" {
					t.Errorf("%s: %+v", name, x)
				}
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The ReplicaSet of a version that was rolled back to was created as another
// revision than the one it has now.
func TestRevisionOfAReplicaSet(t *testing.T) {
	m := FromObjects(Objects{ReplicaSets: []*appsv1.ReplicaSet{{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api-v1",
		Annotations: map[string]string{AnnRevision: "13", AnnRevisionHistory: "3,11"}}}}}, "")
	if rs := m.ReplicaSets["shop/api-v1"]; rs.firstRevision() != "3" || rs.Revision != "13" {
		t.Errorf("%+v", rs)
	}
}
