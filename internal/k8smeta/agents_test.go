package k8smeta

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func TestSplitAgents(t *testing.T) {
	now := time.Now()
	pod := func(name, node string, phase corev1.PodPhase, edit ...func(*corev1.Pod)) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, CreationTimestamp: metav1.NewTime(now.Add(-time.Hour))},
			Spec: corev1.PodSpec{NodeName: node}, Status: corev1.PodStatus{Phase: phase}}
		if phase == corev1.PodRunning {
			p.Status.PodIP = "10.0.0.1"
		}
		for _, f := range edit {
			f(p)
		}
		return p
	}
	deleting := func(p *corev1.Pod) { t := metav1.NewTime(now); p.DeletionTimestamp = &t }
	waiting := func(p *corev1.Pod) {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}}}
	}
	unscheduled := func(node string, age time.Duration) func(*corev1.Pod) {
		return func(p *corev1.Pod) {
			p.CreationTimestamp = metav1.NewTime(now.Add(-age))
			p.Spec.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
				NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchFields: []corev1.NodeSelectorRequirement{{Key: "metadata.name", Values: []string{node}}}}}}}}
		}
	}
	running, missing := SplitAgents([]*corev1.Pod{
		pod("b", "n2", corev1.PodRunning), pod("a", "n1", corev1.PodRunning),
		pod("old", "n1", corev1.PodRunning, deleting), // replaced
		pod("c", "n3", corev1.PodPending, waiting),
		pod("d", "n4", corev1.PodRunning, deleting),
		pod("e", "", corev1.PodPending, unscheduled("n5", time.Minute)),
		pod("fargate", "", corev1.PodPending, unscheduled("n6", time.Hour)),
		pod("f", "n7", corev1.PodFailed, func(p *corev1.Pod) { p.Status.Reason = "Evicted" }),
	}, now)
	if len(running) != 2 || running[0].Name != "a" || running[1].Name != "b" {
		t.Errorf("running %v", running)
	}
	want := []MissingAgent{{"n3", "c", "ImagePullBackOff"}, {"n4", "d", "being deleted"}, {"n5", "e", "Pending"}, {"n7", "f", "Evicted"}}
	if !reflect.DeepEqual(missing, want) {
		t.Errorf("missing %v", missing)
	}
}

// The node knows a static pod by another UID than the API server.
func TestStaticPod(t *testing.T) {
	const config = "0123456789abcdef0123456789abcdef"
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "etcd-cp1", Namespace: "kube-system", UID: "11111111-2222-3333-4444-555555555555",
		Annotations: map[string]string{AnnMirror: config}}}
	m := FromObjects(Objects{Pods: []*corev1.Pod{p}}, "")
	if got := m.Pod(config); got == nil || got.Name != "etcd-cp1" || got.UID != config {
		t.Errorf("static pod: %v", got)
	}
	m = FromObjects(Objects{}, "")
	m.AddGone(p, time.Now())
	m.Index()
	if got := m.Pod(config); got == nil || got.Name != "etcd-cp1" {
		t.Errorf("deleted static pod: %v", got)
	}
}

// Changed ConfigMaps are found from their metadata, page by page.
func TestChangesOfConfigMaps(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/events", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&corev1.EventList{TypeMeta: metav1.TypeMeta{Kind: "EventList", APIVersion: "v1"}})
	})
	pages := 0
	mux.HandleFunc("/api/v1/configmaps", func(w http.ResponseWriter, r *http.Request) {
		pages++
		if !strings.Contains(r.Header.Get("Accept"), "PartialObjectMetadataList") || r.URL.Query().Get("limit") == "" {
			t.Errorf("asked for %q, %s", r.Header.Get("Accept"), r.URL.RawQuery)
		}
		cont, edited := "more", now.Add(-time.Minute)
		if r.URL.Query().Get("continue") == "more" {
			cont, edited = "", now.Add(-48*time.Hour)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"kind":"PartialObjectMetadataList","metadata":{"continue":%q},"items":[{"metadata":{"name":"cm%d","namespace":"shop",
			"creationTimestamp":"2020-01-01T00:00:00Z","managedFields":[{"time":%q}]}}]}`, cont, pages, edited.UTC().Format(time.RFC3339))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := LoadChanges(context.Background(), cs, nil, now.Add(-time.Hour))
	if err != nil || pages != 2 || len(ch) != 1 || ch[0].Name != "ConfigMap/cm1" || ch[0].Kind != "config" {
		t.Errorf("%d pages, %v, %v", pages, ch, err)
	}
}
