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

// FilterDNSNames returns the most queried DNS names of those whose name or
// client matches a filter, at most limit.
func FilterDNSNames(v *analysis.View, f Filter, limit int) []analysis.DNSNameStat {
	out := filter(analysis.TopDNSNames(v, 0), func(n analysis.DNSNameStat) bool { return f.match(n.Name, n.Entity) })
	return out[:min(len(out), limit)]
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

// filter returns the rows to keep: never nil, which JSON shows as null.
func filter[T any](rows []T, keep func(T) bool) []T {
	out := make([]T, 0, len(rows))
	for _, r := range rows {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

// inNS reports whether a workload ("namespace/Kind/name") is in the
// namespace of the filter.
func (f Filter) inNS(workload string) bool {
	return f.Namespace == "" || strings.HasPrefix(workload, f.Namespace+"/")
}

// FilterFindings keeps the findings about what matches a filter.
func FilterFindings(fs []analysis.Finding, f Filter) []analysis.Finding {
	return filter(fs, func(fd analysis.Finding) bool { return MatchFinding(fd, f) })
}

// FilterOOMRisks returns the pods about to reach a memory limit that match a
// filter.
func FilterOOMRisks(v *analysis.View, f Filter) []analysis.OOMRisk {
	return filter(analysis.OOMRisks(v), func(r analysis.OOMRisk) bool { return f.ns(r.Endpoint) && f.match(r.Name()) })
}

// FilterVoIP returns the SIP and RTP statistics of pods matching a filter.
func FilterVoIP(v *analysis.View, f Filter) []analysis.VoIPRow {
	return filter(analysis.VoIP(v), func(r analysis.VoIPRow) bool {
		return f.ns(r.Endpoint) && f.match(r.Endpoint.Display(), r.UserAgent)
	})
}

// FilterPools keeps connection pools whose client or dependency matches.
func FilterPools(pools []analysis.Pool, f Filter) []analysis.Pool {
	return filter(pools, func(p analysis.Pool) bool { return f.match(p.Client, p.Server) && f.inNS(p.Client) })
}

// FilterControlPlane returns the control plane components matching a filter.
func FilterControlPlane(v *analysis.View, f Filter) []analysis.ControlPlaneComponent {
	return filter(analysis.ControlPlane(v), func(c analysis.ControlPlaneComponent) bool {
		return f.match(c.Role, c.Endpoint.Display(), c.Endpoint.Node)
	})
}

// FilterGroupCosts keeps the costs of matching namespaces (or teams, by).
func FilterGroupCosts(groups []analysis.GroupCost, by string, f Filter) []analysis.GroupCost {
	return filter(groups, func(g analysis.GroupCost) bool {
		return f.match(g.Group) && (f.Namespace == "" || by != "namespace" || g.Group == f.Namespace)
	})
}

// FilterCrossZone keeps cross-zone traffic from or to matching workloads.
func FilterCrossZone(costs []analysis.ZoneCost, f Filter) []analysis.ZoneCost {
	return filter(costs, func(c analysis.ZoneCost) bool {
		return f.match(c.Client, c.Server) && (f.inNS(c.Client) || f.inNS(c.Server))
	})
}

// FilterMapEdges keeps dependencies from or to matching workloads.
func FilterMapEdges(edges []analysis.MapEdge, f Filter) []analysis.MapEdge {
	return filter(edges, func(e analysis.MapEdge) bool { return f.match(e.From, e.To) })
}

// FilterTimeline keeps the items of an incident that match a filter.
func FilterTimeline(items []analysis.TimelineItem, f Filter) []analysis.TimelineItem {
	return filter(items, func(it analysis.TimelineItem) bool { return f.match(it.Subject, it.Text, it.Cause) })
}
