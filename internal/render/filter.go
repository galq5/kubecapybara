package render

import (
	"strings"

	"github.com/galq5/kubecapybara/internal/analysis"
)

// FilterEvents selects the events matching a filter, optional type set and
// limit, in the same order and slice as Events/EventsNewestFirst.
func FilterEvents(v *analysis.View, f Filter, types map[string]bool, limit int, newestFirst bool) []analysis.EventView {
	evs := make([]analysis.EventView, 0)
	for _, e := range v.Events {
		if len(types) > 0 && !types[e.Type] {
			continue
		}
		if !f.ns(e.Endpoint) || !f.match(e.Endpoint.Display(), e.Message, e.Type) {
			continue
		}
		evs = append(evs, e)
	}
	if limit > 0 && len(evs) > limit {
		evs = evs[len(evs)-limit:]
	}
	if newestFirst {
		for i, j := 0, len(evs)-1; i < j; i, j = i+1, j-1 {
			evs[i], evs[j] = evs[j], evs[i]
		}
	}
	return evs
}

// FilterUndeclaredPorts returns the undeclared listeners matching a filter.
func FilterUndeclaredPorts(v *analysis.View, f Filter) []analysis.ListenView {
	out := make([]analysis.ListenView, 0)
	for _, u := range analysis.UndeclaredPorts(v) {
		if !f.ns(u.Endpoint) || !f.match(u.Endpoint.Display(), u.Comm) {
			continue
		}
		out = append(out, u)
	}
	return out
}

// FilterEgress returns internet egress rows matching a filter.
func FilterEgress(v *analysis.View, f Filter) []analysis.Egress {
	out := make([]analysis.Egress, 0)
	for _, x := range analysis.ExternalEgress(v) {
		if f.Namespace != "" && !strings.HasPrefix(x.Workload, f.Namespace+"/") {
			continue
		}
		if !f.match(x.Workload) {
			continue
		}
		out = append(out, x)
	}
	return out
}

// FilterNodeReports keeps reports matching the node or one of its entities,
// mirroring the text report's node filter.
func FilterNodeReports(reports []analysis.NodeReport, f Filter) []analysis.NodeReport {
	if f.Text == "" {
		return reports
	}
	out := make([]analysis.NodeReport, 0)
	for _, r := range reports {
		if f.match(r.Node.Name, r.Node.Zone) {
			out = append(out, r)
			continue
		}
		for _, e := range r.Entities {
			if f.match(e.Endpoint.Display()) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// FilterServiceBalances keeps Service rows matching the filter text or namespace.
func FilterServiceBalances(sbs []analysis.ServiceBalance, f Filter) []analysis.ServiceBalance {
	out := make([]analysis.ServiceBalance, 0)
	for _, sb := range sbs {
		if !f.match(sb.Service) || (f.Namespace != "" && !strings.HasPrefix(sb.Service, f.Namespace+"/")) {
			continue
		}
		out = append(out, sb)
	}
	return out
}

// FilterDNSNames keeps top DNS name rows whose name or client matches a filter.
func FilterDNSNames(names []analysis.DNSNameStat, f Filter) []analysis.DNSNameStat {
	out := make([]analysis.DNSNameStat, 0)
	for _, n := range names {
		if f.match(n.Name, n.Entity) {
			out = append(out, n)
		}
	}
	return out
}

// FilterOutliers keeps outlier rows matching the workload/pod/metric filter.
func FilterOutliers(outs []analysis.Outlier, f Filter) []analysis.Outlier {
	out := make([]analysis.Outlier, 0, len(outs))
	for _, o := range outs {
		if !f.match(o.Workload, o.Pod.Display(), o.Metric) || !f.ns(o.Pod) {
			continue
		}
		out = append(out, o)
	}
	return out
}

// FilterRightsize keeps rightsizing rows matching the workload filter.
func FilterRightsize(rows []analysis.RightsizeRow, f Filter) []analysis.RightsizeRow {
	out := make([]analysis.RightsizeRow, 0, len(rows))
	for _, r := range rows {
		if !f.match(r.Workload) || (f.Namespace != "" && !strings.HasPrefix(r.Workload, f.Namespace+"/")) {
			continue
		}
		out = append(out, r)
	}
	return out
}
