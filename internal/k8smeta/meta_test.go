package k8smeta

import (
	"encoding/json"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestWorkloadOfJobs(t *testing.T) {
	for owner, want := range map[string]string{
		"backup-28391040": "CronJob/backup",      // <cronjob>-<scheduled time in minutes>
		"import-customer": "Job/import-customer", // 8 letters after the dash: a plain Job
		"db-migrate":      "Job/db-migrate",
		"report-2839104x": "Job/report-2839104x",
	} {
		if got := workloadOf(&Pod{OwnerKind: "Job", OwnerName: owner}); got != want {
			t.Errorf("workloadOf(Job %s) = %s, want %s", owner, got, want)
		}
	}
}

// A native sidecar (init container with restartPolicy Always) runs for the
// life of the pod: its requests are part of what the pod uses, unlike
// those of an init container that has finished.
func TestNativeSidecarsCountInRequests(t *testing.T) {
	always := corev1.ContainerRestartPolicyAlways
	res := func(cpu, mem string) corev1.ResourceRequirements {
		return corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu), corev1.ResourceMemory: resource.MustParse(mem)}}
	}
	p := convertPod(&corev1.Pod{Spec: corev1.PodSpec{
		InitContainers: []corev1.Container{
			{Name: "migrate", Resources: res("500m", "256Mi")},
			{Name: "proxy", RestartPolicy: &always, Resources: res("100m", "128Mi")},
		},
		Containers: []corev1.Container{{Name: "app", Resources: res("200m", "512Mi")}},
	}})
	if cpu, _, mem, _ := p.Requests(); cpu != 300 || mem != (512+128)<<20 {
		t.Errorf("requests %dm / %dMi, want 300m / 640Mi (app + native sidecar)", cpu, mem>>20)
	}
	if c := p.Containers; !c[0].Init || c[1].Init || !c[1].Sidecar || c[2].Init || c[2].Sidecar {
		t.Errorf("container kinds: %+v", c)
	}
}

// Named containerPorts are kept so named Service targetPorts can be resolved.
func TestConvertPodKeepsNamedPorts(t *testing.T) {
	p := convertPod(&corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app",
		Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}}}}}})
	if n, ok := p.ContainerPort("http"); !ok || n != 8080 {
		t.Fatalf("named port http = %d %v, want 8080", n, ok)
	}
	if _, ok := p.ContainerPort("missing"); ok {
		t.Fatal("unknown port name resolved")
	}
}

// An unset TargetPort means the Service port itself (normally API-server
// defaulted, but manifests and tests may leave the zero value).
func TestServiceDefaultTargetPort(t *testing.T) {
	m := FromObjects(Objects{Services: []*corev1.Service{{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 8080}}},
	}}}, "")
	if len(m.Services) != 1 || len(m.Services[0].Ports) != 1 {
		t.Fatalf("services: %+v", m.Services)
	}
	if got := m.Services[0].Ports[0].TargetPort; got != "8080" {
		t.Fatalf("default TargetPort = %q, want 8080", got)
	}
}

// A deleted pod keeps its name for a while, also in what a hub sends to its
// clients, but does not count as a pod.
func TestKeepGone(t *testing.T) {
	first := &Meta{Pods: map[string]*Pod{"a": {UID: "a", Name: "api-1"}, "b": {UID: "b", Name: "api-2"}}}
	second := &Meta{Pods: map[string]*Pod{"b": first.Pods["b"]}}
	second.KeepGone(first, time.Hour)
	raw, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	var m Meta
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m.Index()
	if len(m.Pods) != 1 || len(m.Gone) != 1 || m.Pod("a") == nil || m.Pod("a").Name != "api-1" {
		t.Fatalf("pods %v, deleted %v", m.Pods, m.Gone)
	}
	third := &Meta{Pods: map[string]*Pod{"b": first.Pods["b"]}}
	third.KeepGone(&m, time.Hour)
	if third.Pod("a") == nil || !third.Gone["a"].At.Equal(m.Gone["a"].At) {
		t.Error("the time of the deletion was not kept")
	}
	late := &Meta{Pods: map[string]*Pod{}}
	late.KeepGone(&m, 0)
	if late.Pod("a") != nil {
		t.Error("kept longer than asked")
	}
}
