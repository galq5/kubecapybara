package render

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattn/go-runewidth"

	"github.com/galq5/kubecapybara/internal/analysis"
	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

// Every column of the node matrix is under its header, with more than nine
// nodes and names of any length and alphabet.
func TestHeatmapColumnsLineUp(t *testing.T) {
	for _, name := range []func(i int) string{
		func(i int) string { return fmt.Sprintf("n%d", i) },
		func(i int) string { return fmt.Sprintf("ip-10-0-%d-20.eu-central-1.compute.internal", i) },
		func(i int) string { return fmt.Sprintf("węzeł-%d", i) },
	} {
		m := &k8smeta.Meta{Nodes: map[string]*k8smeta.Node{}, Pods: map[string]*k8smeta.Pod{}}
		s := &model.Snapshot{Node: name(1), From: time.Now().Add(-time.Minute), To: time.Now(), Entities: map[string]*model.EntityStats{}}
		for i := 1; i <= 12; i++ {
			uid, ip := fmt.Sprint("p", i), fmt.Sprintf("10.0.0.%d", i)
			m.Nodes[name(i)] = &k8smeta.Node{Name: name(i)}
			m.Pods[uid] = &k8smeta.Pod{UID: uid, Name: uid, Node: name(i), IP: ip, Phase: "Running"}
			p := &model.Pair{Client: ip, Server: fmt.Sprintf("10.0.0.%d", i%12+1), Port: 80, Side: "client", Owner: "pod:" + uid}
			for range 50 {
				p.RTT.Observe(300)
			}
			s.Pairs = append(s.Pairs, p)
		}
		m.Index()
		var b bytes.Buffer
		NodeHeatmap(&b, Style{}, analysis.Build([]*model.Snapshot{s}, m, analysis.Options{}))
		lines := strings.Split(b.String(), "\n")
		if len(lines) < 13 {
			t.Fatalf("no matrix:\n%s", b.String())
		}
		for _, l := range lines[:13] {
			if runewidth.StringWidth(l) != runewidth.StringWidth(lines[0]) {
				t.Errorf("%q is not as wide as the header:\n%s", l, b.String())
				break
			}
		}
	}
}

// The filter picks from all names, not from the busiest.
func TestDNSFilterFindsRareNames(t *testing.T) {
	names := map[string]*model.DNSName{"rare.example.com": {Count: 1}}
	for i := range 200 {
		names[fmt.Sprintf("busy%d.example.org", i)] = &model.DNSName{Count: 100}
	}
	v := analysis.Build([]*model.Snapshot{{Node: "n", Entities: map[string]*model.EntityStats{"pod:a": {DNS: &model.DNSStats{Queries: 9, Names: names}}}}}, nil, analysis.Options{})
	if got := FilterDNSNames(v, Filter{Text: "RARE"}, 25); len(got) != 1 {
		t.Errorf("%+v", got)
	}
	if got := FilterDNSNames(v, Filter{}, 25); len(got) != 25 {
		t.Errorf("%d names", len(got))
	}
	var b bytes.Buffer
	if DNS(&b, Style{}, v, Filter{Text: "rare"}); !strings.Contains(b.String(), "rare.example.com") {
		t.Errorf("%s", b.String())
	}
}

// One error in millions of requests spends the budget in centuries.
func TestBudgetThatLastsForYears(t *testing.T) {
	for burn, want := range map[float64]string{2e-7: ">1y", 0.01: ">1y", 1: "720h0m0s", 30: "24h0m0s"} {
		var b bytes.Buffer
		SLOs(&b, Style{}, []analysis.SLOStatus{{SLO: analysis.SLO{Name: "x", Availability: 99}, Requests: 1000, AvailBurn: burn}})
		if !strings.Contains(b.String(), want) {
			t.Errorf("burn rate %g: no %q in\n%s", burn, want, b.String())
		}
	}
}

func TestOOMRisksAreFiltered(t *testing.T) {
	now := time.Now()
	s := &model.Snapshot{Node: "n", From: now.Add(-5 * time.Minute), To: now, Series: map[string][]model.ResourceSample{}}
	for i := range 60 {
		at := now.Add(time.Duration(i-60) * 5 * time.Second)
		for _, id := range []string{"pod:api", "pod:db"} {
			s.Series[id] = append(s.Series[id], model.ResourceSample{Time: at, MemCurrent: uint64(300+10*i) << 20, MemMax: 1 << 30})
		}
	}
	v := analysis.Build([]*model.Snapshot{s}, nil, analysis.Options{})
	var b bytes.Buffer
	OOMRisks(&b, Style{}, v, Filter{Text: "API"})
	if !strings.Contains(b.String(), "api") || strings.Contains(b.String(), "db") || len(FilterOOMRisks(v, Filter{})) != 2 {
		t.Errorf("%s", b.String())
	}
}
