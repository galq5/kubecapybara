package render

import (
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/analysis"
	"github.com/galq5/kubecapybara/internal/model"
)

func rowTestView() *analysis.View {
	now := time.Now()
	pod := func(id, name string) *analysis.EntityView {
		return &analysis.EntityView{ID: id, Endpoint: analysis.Endpoint{
			ID: id, Kind: analysis.KindPod, Namespace: "shop", Name: name, Workload: "Deployment/api",
		}, Stats: &model.EntityStats{ID: id}}
	}
	a, b := pod("pod:a", "api-1"), pod("pod:b", "api-2")
	var h model.Hist
	for i := 0; i < 10; i++ {
		h.Observe(1000)
	}
	for _, e := range []*analysis.EntityView{a, b} {
		e.Stats.HTTP = map[string]*model.HTTPEndpoint{
			"server GET /ok":  {Role: "server", Method: "GET", Path: "/ok", Count: 10, Status: map[string]uint64{"2xx": 10}, Lat: h},
			"server GET /err": {Role: "server", Method: "GET", Path: "/err", Count: 5, Status: map[string]uint64{"5xx": 5}, Lat: h},
		}
		e.Stats.DB = map[string]*model.DBQuery{
			"redis|GET": {Proto: "redis", Query: "GET", Count: 5, Errors: 1, Lat: h},
		}
		e.Stats.Files = map[string]*model.FileStats{
			"/data/x": {Path: "/data/x", FSType: "ext4", Writes: 2, Fsyncs: 1, WaitNs: 10e6, MaxNs: 5e6, Bytes: 100},
		}
	}
	return &analysis.View{From: now.Add(-time.Second), To: now, Entities: map[string]*analysis.EntityView{"pod:a": a, "pod:b": b}}
}

func TestRowsAreRowOrientedAndFiltered(t *testing.T) {
	v := rowTestView()
	rows := HTTPRows(v, Filter{}, false)
	if len(rows) != 2 {
		t.Fatalf("http rows %d", len(rows))
	}
	for _, r := range rows {
		if r.Pods != 2 || r.Role != "server" || r.Count != 20 && r.Path == "/ok" || r.Count != 10 && r.Path == "/err" {
			t.Fatalf("bad http row: %+v", r)
		}
	}
	perPod := HTTPRows(v, Filter{Text: "/err"}, true)
	if len(perPod) != 2 || perPod[0].Pods != 1 || perPod[0].ErrorRate5xx != 1 {
		t.Fatalf("http per-pod/filter rows: %+v", perPod)
	}
	db := DBRows(v, Filter{Text: "redis"}, false)
	if len(db) != 1 || db[0].Pods != 2 || db[0].Errors != 2 || db[0].Statement != "GET" {
		t.Fatalf("db rows: %+v", db)
	}
	files := FileRows(v, Filter{Text: "ext4"})
	if len(files) != 2 || files[0].Path != "/data/x" || files[0].WaitUs != 10000 || files[0].Bytes != 100 {
		t.Fatalf("file rows: %+v", files)
	}
}
