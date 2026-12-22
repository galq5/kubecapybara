package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/analysis"
	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

func limitedPod() *analysis.View {
	now := time.Now()
	m := &k8smeta.Meta{Pods: map[string]*k8smeta.Pod{"p": {UID: "p", Namespace: "shop", Name: "api-0", Node: "n", Workload: "Deployment/api", Phase: "Running",
		Containers: []k8smeta.Container{{Name: "app", ID: "c1", CPURequestMilli: 4000, MemRequest: 8 << 30}}}}}
	m.Index()
	return analysis.Build([]*model.Snapshot{{Node: "n", From: now.Add(-time.Minute), To: now, Entities: map[string]*model.EntityStats{"pod:p": {
		Res: &model.Resources{SampledAt: now, MemCurrent: 600 << 20, WallUs: 60e6, CPUUsageUs: 3e6, Containers: map[string]*model.ContainerRes{
			"c1": {SampledAt: now, MemCurrent: 500 << 20, MemMax: 512 << 20, Periods: 100, Throttled: 90, CPUQuotaMilli: 100}}}}}}}, m, analysis.Options{})
}

func TestPodShowsContainerLimits(t *testing.T) {
	var pod, pods bytes.Buffer
	Pod(&pod, Style{}, limitedPod(), "pod:p")
	Pods(&pods, Style{}, limitedPod(), Filter{})
	for _, want := range []string{"container app", "memory 500.0MiB / 512.0MiB (98%)", "CPU limit 100m throttled 90% of periods"} {
		if !strings.Contains(pod.String(), want) {
			t.Errorf("pod report lacks %q:\n%s", want, pod.String())
		}
	}
	if !strings.Contains(pods.String(), "98%") || !strings.Contains(pods.String(), "90%") {
		t.Errorf("pod table:\n%s", pods.String())
	}
}

func TestCostUsesTheGivenPrices(t *testing.T) {
	out := func(p analysis.Pricing) string {
		var b bytes.Buffer
		Cost(&b, Style{}, limitedPod(), Filter{}, p)
		return b.String()
	}
	if out(analysis.Pricing{CorePerHour: 1, GiBPerHour: 1}) == out(analysis.DefaultPricing) {
		t.Fatal("custom prices ignored")
	}
}
