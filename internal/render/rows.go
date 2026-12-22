package render

import (
	"sort"

	"github.com/galq5/kubecapybara/internal/analysis"
	"github.com/galq5/kubecapybara/internal/model"
)

// HTTPRow is one aggregated HTTP/1.x route (per workload, or per pod with
// perPod). It is the data behind the HTTP table and its JSON output.
type HTTPRow struct {
	Workload     string
	Pods         int
	Role         string
	Method       string
	Path         string
	Count        uint64
	RPS          float64
	Errors5xx    uint64
	Errors4xx    uint64
	ErrorRate5xx float64
	ErrorRate4xx float64
	P50Us        float64
	P99Us        float64
}

// HTTPRows aggregates HTTP endpoints into the rows printed by HTTP().
func HTTPRows(v *analysis.View, f Filter, perPod bool) []HTTPRow {
	type agg struct {
		name string
		ep   *model.HTTPEndpoint
		pods map[string]bool
	}
	by := map[string]*agg{}
	for _, e := range v.Entities {
		if !f.ns(e.Endpoint) {
			continue
		}
		name := e.Endpoint.WorkloadKey()
		if perPod {
			name = e.Endpoint.Display()
		}
		for _, ep := range e.Stats.HTTP {
			if !f.match(name, e.Endpoint.Display(), ep.Path, ep.Method) {
				continue
			}
			k := name + "\x00" + ep.Role + " " + ep.Method + " " + ep.Path
			a, ok := by[k]
			if !ok {
				a = &agg{name: name, ep: &model.HTTPEndpoint{Role: ep.Role, Method: ep.Method, Path: ep.Path}, pods: map[string]bool{}}
				by[k] = a
			}
			a.ep.Merge(ep)
			a.pods[e.ID] = true
		}
	}
	rows := make([]HTTPRow, 0, len(by))
	for _, a := range by {
		ep := a.ep
		r := HTTPRow{
			Workload: a.name, Pods: len(a.pods), Role: ep.Role, Method: ep.Method, Path: ep.Path,
			Count: ep.Count, RPS: v.PerSec(ep.Count),
			Errors5xx: ep.Status["5xx"], Errors4xx: ep.Status["4xx"],
			P50Us: ep.Lat.P50(), P99Us: ep.Lat.P99(),
		}
		if ep.Count > 0 {
			r.ErrorRate5xx = float64(r.Errors5xx) / float64(ep.Count)
			r.ErrorRate4xx = float64(r.Errors4xx) / float64(ep.Count)
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		a, b := rows[i], rows[j]
		return a.Workload+a.Role+a.Method+a.Path < b.Workload+b.Role+b.Method+b.Path
	})
	return rows
}

// DBRow is one aggregated database statement. It is the data behind the DB
// table and its JSON output.
type DBRow struct {
	Client       string
	Pods         int
	DB           string
	Statement    string
	Count        uint64
	QPS          float64
	Errors       uint64
	ErrorRate    float64
	P50Us        float64
	P99Us        float64
	TimePerSecUs float64
}

// DBRows aggregates database statements into the rows printed by DB().
func DBRows(v *analysis.View, f Filter, perPod bool) []DBRow {
	type agg struct {
		name string
		q    *model.DBQuery
		pods map[string]bool
	}
	by := map[string]*agg{}
	for _, e := range v.Entities {
		if !f.ns(e.Endpoint) {
			continue
		}
		name := e.Endpoint.WorkloadKey()
		if perPod {
			name = e.Endpoint.Display()
		}
		for _, q := range e.Stats.DB {
			if !f.match(name, e.Endpoint.Display(), q.Query, q.Proto) {
				continue
			}
			k := name + "\x00" + q.Proto + "|" + q.Query
			a, ok := by[k]
			if !ok {
				a = &agg{name: name, q: &model.DBQuery{Proto: q.Proto, Query: q.Query}, pods: map[string]bool{}}
				by[k] = a
			}
			a.q.Merge(q)
			a.pods[e.ID] = true
		}
	}
	rows := make([]DBRow, 0, len(by))
	for _, a := range by {
		q := a.q
		r := DBRow{
			Client: a.name, Pods: len(a.pods), DB: q.Proto, Statement: q.Query,
			Count: q.Count, QPS: v.PerSec(q.Count), Errors: q.Errors,
			P50Us: q.Lat.P50(), P99Us: q.Lat.P99(),
			TimePerSecUs: float64(q.Lat.Sum) / v.Seconds(),
		}
		if q.Count > 0 {
			r.ErrorRate = float64(q.Errors) / float64(q.Count)
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].TimePerSecUs != rows[j].TimePerSecUs {
			return rows[i].TimePerSecUs > rows[j].TimePerSecUs
		}
		a, b := rows[i], rows[j]
		return a.Client+a.DB+a.Statement < b.Client+b.DB+b.Statement
	})
	return rows
}

// FileRow is one slow file operation aggregate. It is the data behind the
// Files table and its JSON output.
type FileRow struct {
	Pod    string
	Path   string
	FSType string
	Reads  uint64
	Writes uint64
	Fsyncs uint64
	Bytes  uint64
	WaitUs float64
	MaxUs  float64
}

// FileRows aggregates slow file operations into the rows printed by Files().
func FileRows(v *analysis.View, f Filter) []FileRow {
	rows := make([]FileRow, 0)
	for _, e := range v.Entities {
		if !f.ns(e.Endpoint) {
			continue
		}
		for _, x := range e.Stats.Files {
			if !f.match(e.Endpoint.Display(), x.Path, x.FSType) {
				continue
			}
			rows = append(rows, FileRow{
				Pod: e.Endpoint.Display(), Path: x.Path, FSType: x.FSType,
				Reads: x.Reads, Writes: x.Writes, Fsyncs: x.Fsyncs, Bytes: x.Bytes,
				WaitUs: float64(x.WaitNs) / 1e3, MaxUs: float64(x.MaxNs) / 1e3,
			})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].WaitUs != rows[j].WaitUs {
			return rows[i].WaitUs > rows[j].WaitUs
		}
		if rows[i].Pod != rows[j].Pod {
			return rows[i].Pod < rows[j].Pod
		}
		return rows[i].Path < rows[j].Path
	})
	return rows
}
