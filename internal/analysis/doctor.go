package analysis

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/galq5/kubecapybara/internal/model"
)

// Severity of a finding.
type Severity int

const (
	SevInfo Severity = iota
	SevWarn
	SevCrit
)

func (s Severity) String() string {
	switch s {
	case SevCrit:
		return "CRIT"
	case SevWarn:
		return "WARN"
	}
	return "INFO"
}

// Finding is one diagnosis produced by Doctor.
type Finding struct {
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	Title    string   `json:"title"`
	Detail   []string `json:"detail,omitempty"`
	Hint     string   `json:"hint,omitempty"`
	Subjects []string `json:"subjects,omitempty"` // entity IDs involved
	Score    float64  `json:"score"`
	// Rule identifies the rule that produced the finding (stable across
	// runs, e.g. "dns-ndots"); used to track findings over time and to
	// mute it.
	Rule string `json:"rule"`
	// Identity distinguishes independent findings of the same rule (for example SLOs).
	Identity string `json:"identity,omitempty"`
	// About names the one workload ("ns/Kind/name") or node ("node/<name>")
	// a finding is about, and AboutNS its namespace. Empty for findings
	// that list whatever is affected at the moment: their first subject
	// changes all the time and does not identify them.
	About   string `json:"-"`
	AboutNS string `json:"-"`

	// hint as the rule wrote it, with <pod>, <deployment> and <workload>
	// placeholders (Hint has them filled in for the first subject)
	rawHint string
}

// benign drop reasons that happen during normal operation
var benignDrops = map[string]bool{
	"QUEUE_PURGE": true, "SOCKET_CLOSE": true, "TCP_CLOSE": true, "NOT_SPECIFIED": true,
	"PKT_TOO_SMALL": false, "OTHERHOST": true, "UNHANDLED_PROTO": true, "TCP_OLD_DATA": true,
	"TCP_OFO_DROP": true, "TCP_ZEROWINDOW": false, "SOCKET_FILTER": true, "TCP_OLD_ACK": true,
	"TCP_FLAGS": true, "TCP_RESET": true, "TCP_INVALID_SEQUENCE": true, "TCP_OLD_SEQUENCE": true,
	"DUP_FRAG": true, "FRAG_REASM_TIMEOUT": false, "IP_INNOHDR": true, "SKB_CONSUMED": true,
}

// BenignDrop reports whether a drop reason is part of normal operation.
func BenignDrop(reason string) bool { return benignDrops[reason] }

var badDrops = map[string]string{
	"NETFILTER_DROP":  "dropped by netfilter (NetworkPolicy, iptables/nftables rules, a Service without ready pods or a full conntrack table)",
	"SOCKET_RCVBUFF":  "socket receive buffer full: the application is not reading fast enough",
	"PROTO_MEM":       "TCP memory pressure (net.ipv4.tcp_mem exhausted)",
	"QDISC_DROP":      "egress queue (qdisc) overflow",
	"CPU_BACKLOG":     "per-CPU input backlog full (net.core.netdev_max_backlog)",
	"FULL_RING":       "NIC ring buffer full",
	"NEIGH_FAILED":    "ARP/ND resolution failed (dead peer or bad routing)",
	"NEIGH_QUEUEFULL": "ARP/ND queue full",
	"IP_NOROUTE":      "no route to destination",
	"NO_SOCKET":       "nothing listening on the destination port",
	"TC_DROP":         "dropped by a tc program (CNI dataplane / policy)",
	"XDP_DROP":        "dropped by an XDP program",
	"OVS_DROP":        "dropped by Open vSwitch",
	"TCP_ZEROWINDOW":  "receiver advertised a zero window (slow consumer)",
}

// rule is a named doctor rule.
type rule struct {
	id   string
	desc string
	fn   func(*View) []Finding
}

var rules = []rule{
	{"crash", "containers whose main process died (flight recorder)", ruleCrashes},
	{"restarts", "containers restarting repeatedly (Kubernetes status)", ruleRestarts},
	{"memory", "pods close to their memory limit or stalled in direct reclaim", ruleOOMAndMemory},
	{"dns-ndots", "DNS lookups wasted by search-path expansion (ndots:5)", ruleNdots},
	{"dns-errors", "DNS lookups failing (SERVFAIL, REFUSED, timeouts)", ruleDNSErrors},
	{"dns-slow", "slow DNS resolution and slow DNS server replicas", ruleDNSSlow},
	{"refused", "connection attempts refused", ruleRefused},
	{"connect-timeouts", "connection attempts timing out", ruleTimeouts},
	{"retransmits", "lossy paths and nodes with elevated TCP retransmits", ruleRetrans},
	{"mtu", "signs of MTU problems", ruleMTU},
	{"drops", "packets dropped by the kernel, by reason", ruleDrops},
	{"conntrack", "conntrack table pressure and insert failures", ruleConntrack},
	{"connect-errors", "connect() failing: port exhaustion, unreachable networks", ruleConnErrors},
	{"churn", "clients opening a new TCP connection per request", ruleChurn},
	{"cross-zone", "cost of traffic between zones", ruleCrossZone},
	{"apiserver-load", "workloads hammering the Kubernetes API server", ruleAPIServer},
	{"cpu-runqueue", "pods waiting for a CPU (noisy neighbours)", ruleRunQ},
	{"cpu-throttling", "pods throttled by their CPU limit", ruleThrottle},
	{"disk-latency", "slow block I/O", ruleDisk},
	{"http", "HTTP 5xx errors and slow endpoints", ruleHTTP},
	{"exec-shell", "interactive exec sessions and shells spawned by applications", ruleSecurity},
	{"undeclared-ports", "listening ports that are not declared", ruleUndeclaredPorts},
	{"internet-egress", "workloads talking to the internet", ruleExternalEgress},
	{"collectors", "agent collectors that are not running", ruleCollectors},
	{"oom-risk", "pods whose memory grows towards the limit", ruleOOMRisk},
	{"policy-denials", "traffic blocked by NetworkPolicies or firewalls", rulePolicyDenials},
	{"service-without-pods", "connections to Services that have no ready pod", ruleUnserved},
	{"accept-queue", "servers too slow to accept or read connections", ruleAcceptQueue},
	{"zero-window", "transfers stalled by a slow receiver", ruleZeroWindow},
	{"slow-node", "nodes with high latency to the other nodes", ruleSlowNodes},
	{"service-balance", "Services that spread load unevenly", ruleServiceBalance},
	{"rightsizing", "requests far from measured usage", ruleRightsizing},
	{"db", "failing and slow database statements", ruleDB},
	{"files", "pods blocked on slow file operations", ruleFiles},
	{"outlier-replica", "replicas much worse than their siblings", ruleOutliers},
	{"control-plane", "degraded control plane components", ruleControlPlane},
	{"node-network", "node NICs and network stack losing packets", ruleNodeNetwork},
	{"voip", "SIP call failures and RTP quality (also sip-failures, sip-slow-setup, sip-retransmissions, rtp-loss, rtp-jitter, rtp-one-way)", ruleVoIP},
	{"pools", "oversized connection pools and connect storms (also pool-idle, connect-storm)", nil},
	{"regression", "metrics that got worse than in the baseline window, new dependencies", nil},
	{"slo-burn", "SLO error budgets burning too fast", nil},
}

// Doctor runs all rules. base may be nil; when present regressions are
// detected by comparing the current window with the baseline window.
func Doctor(v *View, base *View) []Finding { return DoctorWith(v, base, nil) }

// DoctorWith runs all rules plus SLO burn rate checks. Rules muted in
// v.Opts.Doctor are skipped.
func DoctorWith(v *View, base *View, slos []SLO) []Finding {
	var out []Finding
	muted := v.Opts.Doctor.muted()
	add := func(id string, fs []Finding) {
		for i := range fs {
			if fs[i].Rule == "" {
				fs[i].Rule = id
			}
			if !muted[id] && !muted[fs[i].Rule] {
				out = append(out, fs[i])
			}
		}
	}
	for _, r := range rules {
		if r.fn != nil && !muted[r.id] {
			add(r.id, r.fn(v))
		}
	}
	if !muted["pools"] {
		add("pools", rulePools(v, base))
	}
	if base != nil && !muted["regression"] {
		add("regression", Regressions(v, base))
	}
	if len(slos) > 0 && !muted["slo-burn"] {
		add("slo-burn", SLOFindings(EvaluateSLOs(v, base, slos)))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Score > out[j].Score
	})
	ix := newSubjectIndex(v)
	for i := range out {
		out[i].rawHint = out[i].Hint
		out[i].Hint = ix.fillHint(out[i].Hint, ix.findingRefs(&out[i]))
	}
	return out
}

// sortedEntities returns the entities by display name, for rules whose
// output must not depend on map order (the first subject of a finding
// names the object the controller keeps for it).
func sortedEntities(v *View) []*EntityView {
	out := make([]*EntityView, 0, len(v.Entities))
	for _, e := range v.Entities {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].Endpoint.Display(), out[j].Endpoint.Display(); a != b {
			return a < b
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func top[T any](items []T, n int) []T {
	if len(items) > n {
		return items[:n]
	}
	return items
}

// evidence collects the lines of a finding. Only the first ones are shown,
// so the worst come first.
type evidence []struct {
	line     string
	score    float64
	subjects []string
}

func (e *evidence) add(score float64, line string, subjects ...string) {
	*e = append(*e, struct {
		line     string
		score    float64
		subjects []string
	}{line, score, subjects})
}

// top returns the n worst lines and the subjects of these lines; subjects
// returns those of all of them.
func (e evidence) top(n int) (lines, subjects []string) {
	sort.SliceStable(e, func(i, j int) bool {
		if e[i].score != e[j].score {
			return e[i].score > e[j].score
		}
		return e[i].line < e[j].line
	})
	for _, it := range top(e, n) {
		lines = append(lines, it.line)
		addSubject(&subjects, it.subjects...)
	}
	return lines, subjects
}

func (e evidence) subjects() []string {
	_, all := e.top(len(e))
	return all
}

func (e evidence) lines(n int) []string {
	l, _ := e.top(n)
	return l
}

func edgeName(e *Edge) string {
	return fmt.Sprintf("%s → %s:%d", e.Client.Display(), e.Server.Display(), e.Port)
}

// ---------------------------------------------------------------- crashes

func ruleCrashes(v *View) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, c := range v.Crashes {
		if seen[c.Endpoint.ID] {
			continue
		}
		seen[c.Endpoint.ID] = true
		f := Finding{
			Severity: SevCrit, Category: "crash",
			Title:    fmt.Sprintf("%s crashed %s: %s", c.Endpoint.Display(), Ago(c.Time), c.Reason),
			Hint:     fmt.Sprintf("kubectl capybara why-crash %s", c.Endpoint.Display()),
			Subjects: []string{c.Endpoint.ID}, About: c.Endpoint.WorkloadKey(), AboutNS: c.Endpoint.Namespace,
			Score: float64(c.Time.Unix()),
		}
		for _, e := range lastN(c.Events, 4) {
			f.Detail = append(f.Detail, fmt.Sprintf("%s  %s", e.Time.Format("15:04:05.000"), e.Message))
		}
		out = append(out, f)
	}
	return out
}

func lastN(evs []model.Event, n int) []model.Event {
	if len(evs) > n {
		return evs[len(evs)-n:]
	}
	return evs
}

func ruleRestarts(v *View) []Finding {
	type item struct{ line, subject string }
	var items []item
	for _, p := range v.Meta.Pods {
		if v.Opts.Namespace != "" && p.Namespace != v.Opts.Namespace {
			continue
		}
		for _, c := range p.Containers {
			if c.StateReason == "CrashLoopBackOff" || (c.Restarts >= 3 && !c.LastFinished.IsZero() && c.LastFinished.After(v.From.Add(-30*time.Minute))) {
				items = append(items, item{fmt.Sprintf("%s/%s container %s: %d restarts, last %s (exit %d) %s",
					p.Namespace, p.Name, c.Name, c.Restarts, c.LastReason, c.LastExitCode, Ago(c.LastFinished)), "pod:" + p.UID})
			}
		}
	}
	if len(items) == 0 {
		return nil
	}
	// subjects in the order of the lines, not of the pod map: the first one
	// names the finding's CapyFinding object
	sort.Slice(items, func(i, j int) bool { return items[i].line < items[j].line })
	var lines, subjects []string
	seen := map[string]bool{}
	for _, it := range items {
		lines = append(lines, it.line)
		if !seen[it.subject] {
			seen[it.subject] = true
			subjects = append(subjects, it.subject)
		}
	}
	return []Finding{{
		Severity: SevCrit, Category: "crash",
		Title:    fmt.Sprintf("%d container(s) restarting repeatedly", len(lines)),
		Detail:   top(lines, 10),
		Hint:     "kubectl capybara why-crash <pod> shows the flight recorder from the last crash",
		Subjects: subjects, Score: float64(len(lines)),
	}}
}

func ruleOOMAndMemory(v *View) []Finding {
	var out []Finding
	var near, reclaim evidence
	for _, e := range v.PodEntities() {
		if e.Stats.Res != nil {
			if l, ctr := v.MemoryOf(e); l.Limit > 0 && l.Ratio() >= v.th("memory-near-limit-ratio") {
				near.add(l.Ratio(), fmt.Sprintf("%s%s: %s of %s (%s)", e.Endpoint.Display(), InContainer(ctr), Bytes(float64(l.Current)), Bytes(float64(l.Limit)), Pct(l.Ratio())), e.ID)
			}
		}
		if s := e.Stats.Sched; s != nil && s.ReclaimNs > 100e6 {
			reclaim.add(float64(s.ReclaimNs), fmt.Sprintf("%s: %s stalled in direct reclaim (%d stalls)", e.Endpoint.Display(), Dur(float64(s.ReclaimNs)/1e3), s.ReclaimCount), e.ID)
		}
	}
	if len(near) > 0 {
		out = append(out, Finding{Severity: SevWarn, Category: "memory", Identity: "near-limit",
			Title:  fmt.Sprintf("%d pod(s) above %s of their memory limit", len(near), Pct(v.th("memory-near-limit-ratio"))),
			Detail: near.lines(10), Subjects: near.subjects(), Hint: "raise memory limits or fix the leak before the OOM killer does", Score: float64(len(near))})
	}
	if len(reclaim) > 0 {
		out = append(out, Finding{Severity: SevWarn, Category: "memory", Identity: "reclaim",
			Title:  "pods stalled by direct memory reclaim (latency spikes)",
			Detail: reclaim.lines(10), Subjects: reclaim.subjects(), Hint: "memory pressure on the cgroup or node; check limits and page cache usage", Score: float64(len(reclaim))})
	}
	return out
}

// ---------------------------------------------------------------- dns

func ruleNdots(v *View) []Finding {
	type item struct {
		e     *EntityView
		waste uint64
		q     uint64
	}
	var items []item
	var total uint64
	for _, e := range sortedEntities(v) {
		d := e.Stats.DNS
		if d == nil || d.NdotsWaste < 3 || float64(d.NdotsWaste) < 0.1*float64(d.Queries) {
			continue
		}
		items = append(items, item{e, d.NdotsWaste, d.Queries})
		total += d.NdotsWaste
	}
	if len(items) == 0 {
		return nil
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].waste > items[j].waste })
	f := Finding{
		Severity: SevWarn, Category: "dns",
		Title: fmt.Sprintf("ndots:5 search-path expansion wastes %s DNS lookups/s across %d workload(s)", Rate(v.PerSec(total)), len(items)),
		Hint: `names with dots (e.g. api.stripe.com) are first tried with every search domain and return NXDOMAIN. ` +
			`Set spec.dnsConfig.options: [{name: ndots, value: "2"}] or use fully qualified names with a trailing dot`,
		Score: float64(total),
	}
	for _, it := range top(items, 10) {
		f.Detail = append(f.Detail, fmt.Sprintf("%s: %d of %d queries wasted (%s), e.g. %s",
			it.e.Endpoint.Display(), it.waste, it.q, Pct(ratio(float64(it.waste), float64(it.q))), exampleNX(it.e.Stats.DNS, v.Opts.ClusterDomain)))
		f.Subjects = append(f.Subjects, it.e.ID)
	}
	return []Finding{f}
}

func exampleNX(d *model.DNSStats, cd string) string {
	best, n := "", uint64(0)
	for name, s := range d.Names {
		if s.NXDomain > n && strings.HasSuffix(name, cd) {
			best, n = name, s.NXDomain
		}
	}
	return best
}

func ruleDNSErrors(v *View) []Finding {
	var lines evidence
	sev := SevWarn
	for _, e := range sortedEntities(v) {
		d := e.Stats.DNS
		if d == nil || d.Queries < 5 {
			continue
		}
		bad := d.RCodes["SERVFAIL"] + d.RCodes["REFUSED"] + d.Timeouts
		r := ratio(float64(bad), float64(d.Queries))
		if bad < 3 || r < v.th("dns-error-ratio") {
			continue
		}
		if r > 0.2 {
			sev = SevCrit
		}
		failed := map[string]uint64{}
		for name, s := range d.Names {
			if s.Errors+s.Timeouts > 0 {
				failed[name] = s.Errors + s.Timeouts
			}
		}
		var worst []string // the names failing most often
		for _, name := range top(model.SortedKeys(failed), 3) {
			worst = append(worst, fmt.Sprintf("%s(%d)", name, failed[name]))
		}
		lines.add(r, fmt.Sprintf("%s: %s of lookups failing (SERVFAIL %d, REFUSED %d, timeout %d) %s",
			e.Endpoint.Display(), Pct(r), d.RCodes["SERVFAIL"], d.RCodes["REFUSED"], d.Timeouts, strings.Join(worst, " ")), e.ID)
	}
	if len(lines) == 0 {
		return nil
	}
	return []Finding{{Severity: sev, Category: "dns", Title: fmt.Sprintf("DNS failures in %d workload(s)", len(lines)),
		Detail: lines.lines(10), Hint: "check CoreDNS health/logs, upstream resolvers and NetworkPolicies allowing UDP/TCP 53",
		Subjects: lines.subjects(), Score: float64(len(lines))}}
}

func ruleDNSSlow(v *View) []Finding {
	var out []Finding
	var slow evidence
	for _, e := range sortedEntities(v) {
		d := e.Stats.DNS
		if d == nil || d.Lat.Count < 20 {
			continue
		}
		if p99 := d.Lat.P99(); p99 > v.th("dns-slow-p99-ms")*1e3 {
			slow.add(p99, fmt.Sprintf("%s: p99 %s (p50 %s, %d lookups)", e.Endpoint.Display(), Dur(p99), Dur(d.Lat.P50()), d.Lat.Count), e.ID)
		}
	}
	if len(slow) > 0 {
		out = append(out, Finding{Severity: SevWarn, Category: "dns", Identity: "resolution", Title: "slow DNS resolution",
			Detail: slow.lines(10), Subjects: slow.subjects(), Hint: "consider NodeLocal DNSCache, more CoreDNS replicas, or fixing ndots expansion", Score: float64(len(slow))})
	}
	// server side: CoreDNS replica outliers
	type srv struct {
		id, name  string
		about, ns string
		p99       float64
		n         uint64
	}
	var servers []srv
	for _, e := range sortedEntities(v) {
		if d := e.Stats.DNSServer; d != nil && d.Lat.Count >= 20 {
			servers = append(servers, srv{e.ID, e.Endpoint.Display(), e.Endpoint.WorkloadKey(), e.Endpoint.Namespace, d.Lat.P99(), d.Lat.Count})
		}
	}
	if len(servers) >= 2 {
		sort.Slice(servers, func(i, j int) bool {
			if servers[i].p99 != servers[j].p99 {
				return servers[i].p99 < servers[j].p99
			}
			return servers[i].name < servers[j].name
		})
		median := servers[(len(servers)-1)/2].p99 // the lower one: of two servers the good one
		for _, s := range servers {
			if s.p99 > 3*median && s.p99 > 20e3 {
				out = append(out, Finding{Severity: SevWarn, Category: "dns", Identity: "replica|" + s.id,
					Title:    fmt.Sprintf("DNS server replica %s is slow: p99 %s vs median %s", s.name, Dur(s.p99), Dur(median)),
					Subjects: []string{s.id}, About: s.about, AboutNS: s.ns,
					Hint: "the replica may be CPU throttled or on a noisy node; check its CPU limits and node", Score: s.p99})
			}
		}
	}
	return out
}

// ---------------------------------------------------------------- tcp

func ruleRefused(v *View) []Finding {
	var edges []*Edge
	var total uint64
	// refused by a firewall rule: there is another finding with the reason
	filtered := v.filteredFlows()
	for _, e := range v.Edges {
		if float64(e.Stats.Refused) >= v.th("refused-min") && filtered[flowID{e.Client.ID, e.Server.ID, e.Port}]+filtered[flowID{e.Client.ID, e.Server.ID, 0}] < e.Stats.Refused {
			edges = append(edges, e)
			total += e.Stats.Refused
		}
	}
	if len(edges) == 0 {
		return nil
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Stats.Refused != edges[j].Stats.Refused {
			return edges[i].Stats.Refused > edges[j].Stats.Refused
		}
		return edgeName(edges[i]) < edgeName(edges[j])
	})
	f := Finding{Severity: SevWarn, Category: "network",
		Title: fmt.Sprintf("%d connection attempts refused (%s/s)", total, Rate(v.PerSec(total))),
		Hint:  "nothing is listening on the target port: wrong targetPort, app not started yet, or a Service without ready pods",
		Score: float64(total)}
	for _, e := range top(edges, 10) {
		f.Detail = append(f.Detail, fmt.Sprintf("%s refused %d times", edgeName(e), e.Stats.Refused))
		f.Subjects = append(f.Subjects, e.Client.ID)
	}
	return []Finding{f}
}

func ruleTimeouts(v *View) []Finding {
	var edges []*Edge
	for _, e := range v.Edges {
		if float64(e.Stats.Timeouts) >= v.th("connect-timeouts-min") {
			edges = append(edges, e)
		}
	}
	if len(edges) == 0 {
		return nil
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Stats.Timeouts != edges[j].Stats.Timeouts {
			return edges[i].Stats.Timeouts > edges[j].Stats.Timeouts
		}
		return edgeName(edges[i]) < edgeName(edges[j])
	})
	f := Finding{Severity: SevWarn, Category: "network",
		Title: fmt.Sprintf("connection attempts timing out on %d path(s)", len(edges)),
		Hint:  "SYNs are silently dropped: NetworkPolicy, security groups/firewall, a dead node or an overloaded listen backlog",
		Score: float64(len(edges))}
	for _, e := range top(edges, 10) {
		f.Detail = append(f.Detail, fmt.Sprintf("%s: %d timeouts, %d SYN retransmits", edgeName(e), e.Stats.Timeouts, e.Stats.SynRetrans))
		f.Subjects = append(f.Subjects, e.Client.ID)
	}
	return []Finding{f}
}

func ruleRetrans(v *View) []Finding {
	var out []Finding
	// per node
	nodeRetrans := map[string]uint64{}
	nodeSamples := map[string]uint64{}
	for _, e := range v.Edges {
		for _, n := range []string{e.Client.Node, e.Server.Node} {
			if n == "" {
				continue
			}
			nodeRetrans[n] += e.Stats.Retrans
			nodeSamples[n] += e.Stats.RTT.Count + e.Stats.Connects
		}
	}
	if len(nodeRetrans) >= 3 {
		var vals []float64
		for _, r := range nodeRetrans {
			vals = append(vals, float64(r))
		}
		sort.Float64s(vals)
		median := vals[(len(vals)-1)/2]
		for _, n := range model.SortedKeys(nodeRetrans) {
			r := nodeRetrans[n]
			if float64(r) > 3*median && v.PerSec(r) > 0.2 {
				out = append(out, Finding{Severity: SevWarn, Category: "network", Identity: "node|" + n,
					Subjects: []string{"node:" + n}, About: "node/" + n,
					Title: fmt.Sprintf("node %s has elevated TCP retransmits: %s/s (cluster median %s/s)", n, Rate(v.PerSec(r)), Rate(median/v.Seconds())),
					Hint:  "suspect the node's NIC, its host network, or an overloaded node; compare with `kubectl capybara nodes`",
					Score: float64(r)})
			}
		}
	}
	// per edge
	var lines evidence
	for _, e := range v.Edges {
		conns := e.Stats.Connects + e.Stats.RTT.Count
		if float64(e.Stats.Retrans) >= v.th("retransmits-min") && conns > 0 && float64(e.Stats.Retrans)/float64(conns) > 0.5 {
			lines.add(float64(e.Stats.Retrans), fmt.Sprintf("%s: %d retransmits (%s/s), RTT p99 %s", edgeName(e), e.Stats.Retrans, Rate(v.PerSec(e.Stats.Retrans)), Dur(e.Stats.RTT.P99())), e.Client.ID)
		}
	}
	if len(lines) > 0 {
		detail, subj := lines.top(10)
		out = append(out, Finding{Severity: SevWarn, Category: "network", Identity: "paths", Title: "lossy network paths (high retransmits)",
			Detail: detail, Subjects: subj, Hint: "packet loss between these endpoints: congestion, a bad link, or drops (see the drops panel)", Score: float64(len(lines))})
	}
	return out
}

func ruleMTU(v *View) []Finding {
	var lines evidence
	for _, e := range v.Edges {
		s := e.Stats
		if s.Retrans >= 10 && float64(s.RetransLarge) > 0.8*float64(s.Retrans) && (s.Timeouts > 0 || s.RTT.P99() > 200e3) {
			lines.add(float64(s.RetransLarge), fmt.Sprintf("%s: %d of %d retransmits are full-size segments", edgeName(e), s.RetransLarge, s.Retrans), e.Client.ID)
		}
		if s.MTUReduced > 0 {
			lines.add(float64(s.MTUReduced), fmt.Sprintf("%s: path MTU reduced %d time(s) (ICMP fragmentation needed)", edgeName(e), s.MTUReduced), e.Client.ID)
		}
	}
	if len(lines) == 0 {
		return nil
	}
	detail, subj := lines.top(10)
	return []Finding{{Severity: SevWarn, Category: "network", Title: "possible MTU problems (large packets lost, small ones pass)",
		Detail: detail, Subjects: subj, Hint: "check overlay/VPN MTU settings (e.g. VXLAN needs 50 bytes headroom) and that ICMP 'frag needed' is not blocked", Score: float64(len(lines))}}
}

func ruleDrops(v *View) []Finding {
	byReason := map[string]uint64{}
	examples := map[string]*model.Drop{}
	for _, d := range v.Drops {
		// drops by packet filtering have their own finding (policy-denials)
		if benignDrops[d.Reason] || isPolicyDrop(d.Reason) {
			continue
		}
		byReason[d.Reason] += d.Count
		if ex, ok := examples[d.Reason]; !ok || d.Count > ex.Count {
			examples[d.Reason] = d
		}
	}
	if len(byReason) == 0 {
		return nil
	}
	sev := SevInfo
	var lines, subj []string
	var total uint64
	for _, r := range model.SortedKeys(byReason) {
		n := byReason[r]
		total += n
		desc, bad := badDrops[r]
		if bad && r != "NO_SOCKET" {
			sev = SevWarn
		}
		ex := examples[r]
		src, dst := v.IPEndpoint(ex.Src, ""), v.IPEndpoint(ex.Dst, "")
		line := fmt.Sprintf("%s: %d (%s/s), e.g. %s → %s:%s/%s", r, n, Rate(v.PerSec(n)), src.Display(), dst.Display(), model.PortLabel(ex.Port), ex.Proto)
		if desc != "" {
			line += " - " + desc
		}
		lines = append(lines, line)
		addSubject(&subj, src.ID, dst.ID)
	}
	return []Finding{{Severity: sev, Category: "network", Title: fmt.Sprintf("kernel dropped %d packets (%s/s)", total, Rate(v.PerSec(total))),
		Detail: top(lines, 10), Subjects: top(subj, 10), Score: float64(total),
		Hint: "each reason says where in the kernel the packet died; `kubectl capybara nodes` lists them per flow, `kubectl capybara security` the ones blocked by policies"}}
}

func ruleConntrack(v *View) []Finding {
	var out []Finding
	names := make([]string, 0, len(v.Nodes))
	for name := range v.Nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		n := v.Nodes[name]
		s := n.Stats
		if s.ConntrackMax > 0 {
			r := float64(s.ConntrackCount) / float64(s.ConntrackMax)
			if r > v.th("conntrack-full-ratio") {
				sev := SevWarn
				if r > 0.95 {
					sev = SevCrit
				}
				out = append(out, Finding{Severity: sev, Category: "network",
					Title: fmt.Sprintf("node %s conntrack table %s full (%d/%d)", n.Name, Pct(r), s.ConntrackCount, s.ConntrackMax),
					Hint:  "new connections will be dropped when full; raise net.netfilter.nf_conntrack_max or reduce connection churn", Score: r, Identity: "node|" + n.Name + "|table", Subjects: []string{"node:" + n.Name}, About: "node/" + n.Name})
			}
		}
		if s.ConntrackDrop+s.ConntrackEarlyDrop > 0 {
			out = append(out, Finding{Severity: SevCrit, Category: "network",
				Title: fmt.Sprintf("node %s dropped %d packets because conntrack was full", n.Name, s.ConntrackDrop+s.ConntrackEarlyDrop), Score: 1,
				Hint: "raise net.netfilter.nf_conntrack_max on the node and look for clients opening a connection per request (connection churn)", Identity: "node|" + n.Name + "|drops", Subjects: []string{"node:" + n.Name}, About: "node/" + n.Name})
		}
		if s.ConntrackInsertFailed > 0 {
			out = append(out, Finding{Severity: SevWarn, Category: "network",
				Title: fmt.Sprintf("node %s: %d conntrack insert failures (SNAT source port races)", n.Name, s.ConntrackInsertFailed),
				Hint:  "typically causes random 1s/5s connect delays to Services; consider --random-fully masquerading or NodeLocal DNSCache for DNS", Score: float64(s.ConntrackInsertFailed), Identity: "node|" + n.Name + "|insert", Subjects: []string{"node:" + n.Name}, About: "node/" + n.Name})
		}
	}
	return out
}

func ruleConnErrors(v *View) []Finding {
	var out []Finding
	var exhausted, unreach []string
	var exhaustedSubj, unreachSubj []string
	for _, e := range sortedEntities(v) {
		for _, errno := range model.SortedKeys(e.Stats.ConnErrors) {
			n := e.Stats.ConnErrors[errno]
			switch errno {
			case "EADDRNOTAVAIL":
				exhausted = append(exhausted, fmt.Sprintf("%s: %d connect() calls failed with EADDRNOTAVAIL", e.Endpoint.Display(), n))
				exhaustedSubj = append(exhaustedSubj, e.ID)
			case "ENETUNREACH", "EHOSTUNREACH":
				unreach = append(unreach, fmt.Sprintf("%s: %d × %s", e.Endpoint.Display(), n, errno))
				unreachSubj = append(unreachSubj, e.ID)
			}
		}
	}
	if len(exhausted) > 0 {
		out = append(out, Finding{Severity: SevCrit, Category: "network", Identity: "port-exhaustion", Title: "ephemeral port exhaustion",
			Detail: top(exhausted, 10), Subjects: exhaustedSubj, Hint: "too many short-lived outbound connections: enable keep-alive/pooling or widen net.ipv4.ip_local_port_range", Score: float64(len(exhausted))})
	}
	if len(unreach) > 0 {
		out = append(out, Finding{Severity: SevWarn, Category: "network", Identity: "unreachable", Title: "connect() failing with unreachable network/host",
			Detail: top(unreach, 10), Subjects: unreachSubj, Score: float64(len(unreach)),
			Hint: "the pod has no route to the destination: check the CNI on its node, the pod's routes and whether the target network exists"})
	}
	return out
}

func ruleChurn(v *View) []Finding {
	var lines []string
	subjByLine := map[string][]string{}
	var score float64
	for _, e := range v.Edges {
		s := e.Stats
		if e.Side == "server" || s.Closes == 0 {
			continue
		}
		rate := v.PerSec(s.Connects)
		avgLife := float64(s.LifetimeUs) / float64(s.Closes)
		if rate >= 5 && avgLife < 1e6 {
			line := fmt.Sprintf("%s: %s new connections/s, average lifetime %s", edgeName(e), Rate(rate), Dur(avgLife))
			lines = append(lines, line)
			subjByLine[line] = append(subjByLine[line], e.Client.ID)
			score += rate
		}
	}
	if len(lines) == 0 {
		return nil
	}
	sort.Strings(lines)
	var subj []string
	for _, line := range top(lines, 10) {
		for _, id := range subjByLine[line] {
			addSubject(&subj, id)
		}
	}
	return []Finding{{Severity: SevWarn, Category: "network", Title: "connection churn: clients open a new TCP connection per request",
		Detail: top(lines, 10), Subjects: subj, Hint: "enable HTTP keep-alive / connection pooling; churn costs a handshake RTT per request, conntrack entries and ephemeral ports", Score: score}}
}

func ruleCrossZone(v *View) []Finding {
	costs := CrossZoneCosts(v)
	if len(costs) == 0 {
		return nil
	}
	var total float64
	for _, c := range costs {
		total += c.MonthlyUSD
	}
	if total < v.th("cross-zone-usd") {
		return nil
	}
	f := Finding{Severity: SevInfo, Category: "cost",
		Title: fmt.Sprintf("cross-zone traffic ≈ %s/month at the current rate", Money(total)),
		Hint:  "use topology aware routing (service.kubernetes.io/topology-mode: Auto) or co-locate chatty workloads",
		Score: total}
	if total > 100 {
		f.Severity = SevWarn
	}
	for _, c := range top(costs, 8) {
		f.Detail = append(f.Detail, fmt.Sprintf("%s → %s (%s → %s): %s/s ≈ %s/month", c.Client, c.Server, c.ClientZone, c.ServerZone, Bytes(c.BytesPerSec), Money(c.MonthlyUSD)))
		addSubject(&f.Subjects, c.subjects...)
	}
	return []Finding{f}
}

func ruleAPIServer(v *View) []Finding {
	// A connection to the Service is seen by its client and, when the API
	// server's node has an agent, by the server as well: the same traffic.
	// The client's view is complete; the server's stands in without it.
	type traffic struct{ conns, bytes uint64 }
	type agg struct {
		client, server traffic
		subjects       []string
	}
	by := map[string]*agg{}
	for _, e := range v.Edges {
		isAPI := v.Meta.IsAPIServer(e.Server.IP) || (e.Server.Kind == KindService && e.Server.Namespace == "default" && e.Server.Name == "kubernetes")
		if !isAPI || e.Client.Kind != KindPod {
			continue
		}
		k := e.Client.WorkloadKey()
		a, ok := by[k]
		if !ok {
			a = &agg{}
			by[k] = a
		}
		t := &a.client
		if e.Side == "server" {
			t = &a.server
		}
		t.conns += e.Stats.Connects
		t.bytes += e.Stats.BytesRx + e.Stats.BytesTx
		addSubject(&a.subjects, e.Client.ID)
	}
	var lines []string
	subjByLine := map[string][]string{}
	var score float64
	for k, a := range by {
		t := a.client
		if t == (traffic{}) {
			t = a.server
		}
		cr, br := v.PerSec(t.conns), v.PerSec(t.bytes)
		if cr > 1 || br > 1<<20 {
			line := fmt.Sprintf("%s: %s connections/s, %s/s", k, Rate(cr), Bytes(br))
			lines = append(lines, line)
			subjByLine[line] = a.subjects
			score += br
		}
	}
	if len(lines) == 0 {
		return nil
	}
	sort.Strings(lines)
	var subj []string
	for _, line := range top(lines, 10) {
		addSubject(&subj, subjByLine[line]...)
	}
	return []Finding{{Severity: SevWarn, Category: "network", Title: "workloads hammering the Kubernetes API server",
		Detail: top(lines, 10), Subjects: subj, Hint: "use shared informers/watches instead of polling LIST calls, and reuse client connections", Score: score}}
}

// ---------------------------------------------------------------- compute

func ruleRunQ(v *View) []Finding {
	var lines evidence
	var score float64
	for _, e := range v.PodEntities() {
		s := e.Stats.Sched
		if s == nil || s.RunQ.Count < 50 {
			continue
		}
		p99 := s.RunQ.P99()
		share := ratio(float64(s.OffNs[model.StateRunQ]), float64(s.OnCPUNs))
		if p99 < v.th("cpu-runqueue-p99-ms")*1e3 || share < 0.05 {
			continue
		}
		line := fmt.Sprintf("%s: run queue p99 %s, waited %s for CPU per 1s on CPU", e.Endpoint.Display(), Dur(p99), Dur(share*1e6))
		if c := topCulprits(v, s, e.Endpoint.Node, 2); c != "" {
			line += "; CPU taken by " + c
		}
		lines.add(p99, line, e.ID)
		score += p99
	}
	if len(lines) == 0 {
		return nil
	}
	return []Finding{{Severity: SevWarn, Category: "cpu", Title: "pods waiting for CPU (noisy neighbours / CPU saturation)",
		Detail: lines.lines(10), Hint: "set CPU requests that reflect real usage, spread hot pods across nodes, or move the culprits", Subjects: lines.subjects(), Score: score}}
}

func topCulprits(v *View, s *model.SchedStats, node string, n int) string {
	var parts []string
	for _, k := range top(model.SortedKeys(s.Culprits), n) {
		parts = append(parts, fmt.Sprintf("%s (%s)", v.EntityEndpoint(k, node).Display(), Dur(float64(s.Culprits[k])/1e3)))
	}
	return strings.Join(parts, ", ")
}

func ruleThrottle(v *View) []Finding {
	var lines evidence
	var score float64
	for _, e := range v.PodEntities() {
		r := e.Stats.Res
		if r == nil {
			continue
		}
		t, ctr := v.ThrottlingOf(e)
		pct := t.Ratio()
		if t.Periods < 10 || pct < v.th("cpu-throttled-ratio") {
			continue
		}
		lines.add(pct, fmt.Sprintf("%s%s: throttled in %s of CFS periods (%s throttled, limit %dm)", e.Endpoint.Display(), InContainer(ctr), Pct(pct), Dur(float64(t.ThrottledUs)), t.QuotaMilli), e.ID)
		score += pct
	}
	if len(lines) == 0 {
		return nil
	}
	return []Finding{{Severity: SevWarn, Category: "cpu", Title: "CPU throttling (limits too low for bursts)",
		Detail: lines.lines(10), Subjects: lines.subjects(), Hint: "throttling adds latency even at low average CPU; raise or remove CPU limits for latency-sensitive services", Score: score}}
}

func ruleDisk(v *View) []Finding {
	var lines evidence
	for _, e := range sortedEntities(v) {
		io := e.Stats.IO
		if io == nil || io.Lat.Count < 20 {
			continue
		}
		if p99 := io.Lat.P99(); p99 > v.th("disk-slow-p99-ms")*1e3 {
			lines.add(p99, fmt.Sprintf("%s: block I/O p99 %s (%s read, %s written)", e.Endpoint.Display(), Dur(p99), Bytes(float64(io.ReadBytes)), Bytes(float64(io.WriteBytes))), e.ID)
		}
	}
	if len(lines) == 0 {
		return nil
	}
	return []Finding{{Severity: SevWarn, Category: "disk", Title: "slow disk I/O", Detail: lines.lines(10), Subjects: lines.subjects(),
		Hint: "check volume IOPS/throughput limits and noisy neighbours on the same disk (`kubectl capybara nodes`)", Score: float64(len(lines))}}
}

// workloadLinks returns which workload (first) was seen connecting to which
// (second), directly or through a Service.
func workloadLinks(v *View) map[[2]string]bool {
	links := map[[2]string]bool{}
	backends := map[string][]string{} // Service -> workloads behind it
	for _, e := range v.Edges {
		c := e.Client.WorkloadKey()
		if e.Server.Kind != KindService {
			links[[2]string{c, e.Server.WorkloadKey()}] = true
			continue
		}
		wls, ok := backends[e.Server.ID]
		if !ok {
			if s := v.Meta.Service(e.Server.Namespace, e.Server.Name); s != nil {
				for _, p := range v.Meta.PodsOfService(s) {
					addSubject(&wls, v.podEndpoint(p).WorkloadKey())
				}
			}
			backends[e.Server.ID] = wls
		}
		for _, wl := range wls {
			links[[2]string{c, wl}] = true
		}
	}
	return links
}

// ruleHTTP reports failing and slow routes per workload. A call observed on
// both ends is reported once, on the server (with the callers it fails
// for); the client side is only reported for servers that are not observed
// (external APIs, TLS). Sharing a route is not enough to be the same call,
// everybody serves "POST /": the client must be connected to that server.
func ruleHTTP(v *View) []Finding {
	type agg struct {
		workload, role, method, path string
		ep                           model.HTTPEndpoint
		pods                         int
		worst                        *EntityView // replica with the highest error ratio
		worstRatio                   float64
		subj                         string // first pod, for the finding's subject
	}
	by := map[string]*agg{}
	servers := map[string][]string{} // method+path -> observed workloads serving it with errors
	for _, e := range sortedEntities(v) {
		for _, ep := range e.Stats.HTTP {
			k := e.Endpoint.WorkloadKey() + "\x00" + ep.Role + " " + ep.Method + " " + ep.Path
			a, ok := by[k]
			if !ok {
				a = &agg{workload: e.Endpoint.WorkloadKey(), role: ep.Role, method: ep.Method, path: ep.Path, subj: e.ID}
				by[k] = a
			}
			a.ep.Merge(ep)
			a.pods++
			if r := ratio(float64(ep.Errors()), float64(ep.Count)); ep.Count >= 10 && r > a.worstRatio {
				a.worst, a.worstRatio = e, r
			}
		}
	}
	threshold := v.th("http-5xx-ratio")
	failing := func(a *agg) bool {
		return a.ep.Count >= 10 && ratio(float64(a.ep.Errors()), float64(a.ep.Count)) > threshold
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if a := by[k]; a.role == "server" && failing(a) {
			servers[a.method+" "+a.path] = append(servers[a.method+" "+a.path], a.workload)
		}
	}
	callers := map[string][]string{} // key of the server's route -> client workloads seeing the errors
	covered := map[*agg]bool{}       // client side of a call reported on the server
	if len(servers) > 0 {
		links := workloadLinks(v)
		for _, k := range keys {
			a := by[k]
			if a.role != "client" || !failing(a) {
				continue
			}
			for _, srv := range servers[a.method+" "+a.path] {
				if links[[2]string{a.workload, srv}] {
					covered[a] = true
					sk := srv + "\x00server " + a.method + " " + a.path
					callers[sk] = append(callers[sk], a.workload)
				}
			}
		}
	}
	var out []Finding
	var errLines, slowLines evidence
	sev := SevWarn
	for _, k := range keys {
		a := by[k]
		if a.ep.Count < 10 {
			continue
		}
		route := a.method + " " + a.path
		if failing(a) && !covered[a] {
			r := ratio(float64(a.ep.Errors()), float64(a.ep.Count))
			if r > 0.1 {
				sev = SevCrit
			}
			line := fmt.Sprintf("%s %s %s: %s 5xx (%d/%d)", a.workload, a.role, route, Pct(r), a.ep.Errors(), a.ep.Count)
			if a.role == "client" {
				line = fmt.Sprintf("%s calls to %s fail: %s 5xx (%d/%d)", a.workload, route, Pct(r), a.ep.Errors(), a.ep.Count)
			}
			if a.pods > 1 && a.worst != nil && a.worstRatio >= 1.5*r {
				line += fmt.Sprintf("; worst replica %s %s", a.worst.Endpoint.Display(), Pct(a.worstRatio))
			}
			if c := callers[k]; len(c) > 0 {
				line += "; callers affected: " + strings.Join(top(c, 3), ", ")
			}
			errLines.add(r, line, a.subj)
		}
		if a.role == "server" && a.ep.Lat.P99() > v.th("http-slow-p99-ms")*1e3 {
			slowLines.add(a.ep.Lat.P99(), fmt.Sprintf("%s %s: p99 %s (p50 %s)", a.workload, route, Dur(a.ep.Lat.P99()), Dur(a.ep.Lat.P50())), a.subj)
		}
	}
	if len(errLines) > 0 {
		out = append(out, Finding{Severity: sev, Category: "http", Identity: "5xx", Title: "HTTP 5xx errors", Detail: errLines.lines(10), Subjects: errLines.subjects(), Score: float64(len(errLines)),
			Hint: "`kubectl capybara pod <pod>` shows what the failing server waits on (CPU, database, downstream calls); compare replicas with `kubectl capybara outliers` and a recent deploy with `kubectl capybara rollout <deployment>`"})
	}
	if len(slowLines) > 0 {
		out = append(out, Finding{Severity: SevInfo, Category: "http", Identity: "slow", Title: fmt.Sprintf("slow HTTP endpoints (p99 > %s)", Dur(v.th("http-slow-p99-ms")*1e3)), Detail: slowLines.lines(10), Subjects: slowLines.subjects(), Score: float64(len(slowLines)),
			Hint: "see where the time goes with `kubectl capybara pod <pod>` (waiting for CPU, database statements, dependencies) or `kubectl capybara profile <pod>`"})
	}
	return out
}

// ---------------------------------------------------------------- security

func ruleSecurity(v *View) []Finding {
	var sessions, shells []string
	var sessSubj, shellSubj []string
	for _, e := range v.Events {
		switch e.Type {
		case model.EvExecSession:
			sessions = append(sessions, fmt.Sprintf("%s %s: %s", e.Time.Format("15:04:05"), e.Endpoint.Display(), e.Message))
			sessSubj = append(sessSubj, e.Endpoint.ID)
		case model.EvShell:
			shells = append(shells, fmt.Sprintf("%s %s: %s", e.Time.Format("15:04:05"), e.Endpoint.Display(), e.Message))
			shellSubj = append(shellSubj, e.Endpoint.ID)
		}
	}
	var out []Finding
	if len(sessions) > 0 {
		out = append(out, Finding{Severity: SevWarn, Category: "security", Identity: "exec-session", Title: fmt.Sprintf("%d interactive exec session(s) into containers", len(sessions)),
			Detail: top(sessions, 10), Subjects: sessSubj, Hint: "kubectl exec -it into production pods; verify these were expected", Score: float64(len(sessions))})
	}
	if len(shells) > 0 {
		out = append(out, Finding{Severity: SevWarn, Category: "security", Identity: "shell", Title: fmt.Sprintf("%d shell(s) spawned by application processes", len(shells)),
			Detail: top(shells, 10), Subjects: shellSubj, Hint: "applications rarely need to spawn shells; this can indicate command injection", Score: float64(len(shells))})
	}
	return out
}

func ruleUndeclaredPorts(v *View) []Finding {
	und := UndeclaredPorts(v)
	if len(und) == 0 {
		return nil
	}
	var lines []string
	subjByLine := map[string][]string{}
	for _, u := range und {
		line := fmt.Sprintf("%s listens on %s:%d (%s) - not in containerPorts or any Service", u.Endpoint.Display(), u.Addr, u.Port, u.Comm)
		lines = append(lines, line)
		if u.Endpoint.ID != "" {
			subjByLine[line] = append(subjByLine[line], u.Endpoint.ID)
		} else if u.Entity != "" {
			subjByLine[line] = append(subjByLine[line], u.Entity)
		}
	}
	sort.Strings(lines)
	var subj []string
	for _, line := range top(lines, 10) {
		addSubject(&subj, subjByLine[line]...)
	}
	return []Finding{{Severity: SevInfo, Category: "security", Title: fmt.Sprintf("%d undeclared listening port(s)", len(lines)),
		Detail: top(lines, 10), Subjects: subj, Hint: "debug endpoints or unexpected services; declare them or turn them off", Score: float64(len(lines))}}
}

func ruleExternalEgress(v *View) []Finding {
	ext := ExternalEgress(v)
	if len(ext) == 0 {
		return nil
	}
	idsByWorkload := map[string][]string{}
	for _, e := range v.PodEntities() {
		k := e.Endpoint.WorkloadKey()
		idsByWorkload[k] = append(idsByWorkload[k], e.ID)
	}
	var lines []string
	subjByLine := map[string][]string{}
	for _, x := range ext {
		line := fmt.Sprintf("%s → %s (%s)", x.Workload, strings.Join(top(x.Destinations, 5), ", "), Bytes(float64(x.Bytes)))
		lines = append(lines, line)
		subjByLine[line] = idsByWorkload[x.Workload]
	}
	sort.Strings(lines)
	var subj []string
	for _, line := range top(lines, 10) {
		addSubject(&subj, subjByLine[line]...)
	}
	return []Finding{{Severity: SevInfo, Category: "security", Title: fmt.Sprintf("%d workload(s) talk to the internet", len(ext)),
		Detail: top(lines, 10), Subjects: subj, Hint: "`kubectl capybara netpol <workload>` generates an egress NetworkPolicy from observed traffic", Score: float64(len(ext))}}
}

func ruleCollectors(v *View) []Finding {
	var lines []string
	subjByLine := map[string][]string{}
	for _, n := range v.Nodes {
		for c, st := range n.Collectors {
			if st != "ok" && !strings.HasPrefix(st, "disabled") {
				line := fmt.Sprintf("%s/%s: %s", n.Name, c, firstLine(st))
				lines = append(lines, line)
				subjByLine[line] = append(subjByLine[line], "node:"+n.Name)
			}
		}
	}
	if len(lines) == 0 {
		return nil
	}
	sort.Strings(lines)
	var subj []string
	for _, line := range top(lines, 10) {
		addSubject(&subj, subjByLine[line]...)
	}
	return []Finding{{Severity: SevInfo, Category: "agent", Title: "some collectors are not running", Detail: top(lines, 10), Subjects: subj,
		Hint: "older kernels lack some hooks; data from these collectors is missing", Score: 0}}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}

// ---------------------------------------------------------------- insights

func ruleOOMRisk(v *View) []Finding {
	var out []Finding
	for _, r := range OOMRisks(v) {
		if r.ETA > time.Duration(v.th("oom-risk-minutes")*float64(time.Minute)) {
			continue
		}
		sev := SevWarn
		if r.ETA < 15*time.Minute {
			sev = SevCrit
		}
		out = append(out, Finding{Severity: sev, Category: "memory",
			Title: fmt.Sprintf("%s will hit its memory limit in ~%s", r.Name(), r.ETA.Round(time.Minute)),
			Detail: []string{fmt.Sprintf("%s of %s, growing %s/min (linear fit R²=%.2f)",
				Bytes(float64(r.Current)), Bytes(float64(r.Limit)), Bytes(r.BytesPerSec*60), r.R2)},
			Hint:     "a steady climb towards the limit usually means a leak or an unbounded cache; the OOM killer will restart the container",
			Subjects: []string{r.Endpoint.ID}, About: r.Endpoint.WorkloadKey(), AboutNS: r.Endpoint.Namespace, Score: -r.ETA.Seconds()})
	}
	return out
}

func rulePolicyDenials(v *View) []Finding {
	ds := PolicyDenials(v)
	if len(ds) == 0 {
		return nil
	}
	var total uint64
	f := Finding{Severity: SevWarn, Category: "network",
		Hint: "packets dropped by a NetworkPolicy / firewall rule: allow the flow if it is expected, otherwise find out why the client tries it"}
	for _, d := range ds {
		total += d.Count
	}
	for _, d := range top(ds, 10) {
		f.Detail = append(f.Detail, fmt.Sprintf("%s → %s:%s/%s blocked %d times (%s)", d.Src.Display(), d.Dst.Display(), model.PortLabel(d.Port), d.Proto, d.Count, d.Reason))
		f.Subjects = append(f.Subjects, d.Src.ID)
	}
	f.Title = fmt.Sprintf("%d packets blocked by packet filtering on %d path(s)", total, len(ds))
	f.Score = float64(total)
	return []Finding{f}
}

func ruleUnserved(v *View) []Finding {
	type target struct {
		svc     Endpoint
		total   uint64
		clients []string
		subj    []string
	}
	by := map[string]*target{}
	for _, d := range Unserved(v) {
		t := by[d.Dst.ID]
		if t == nil {
			t = &target{svc: d.Dst}
			by[d.Dst.ID] = t
		}
		t.total += d.Count
		t.clients = append(t.clients, fmt.Sprintf("%s → %s:%s/%s rejected %d times", d.Src.Display(), d.Dst.Display(), model.PortLabel(d.Port), d.Proto, d.Count))
		addSubject(&t.subj, d.Src.ID)
	}
	var out []Finding
	for _, id := range slices.Sorted(maps.Keys(by)) {
		t := by[id]
		f := Finding{Severity: SevWarn, Category: "network", Score: float64(t.total), Subjects: t.subj, Identity: t.svc.Display(),
			Title:  t.svc.Display() + " has no ready pod: its clients are refused",
			Detail: top(t.clients, 10)}
		s := v.Meta.Service(t.svc.Namespace, t.svc.Name)
		pods, ready := 0, 0
		for _, p := range v.Meta.PodsOfService(s) {
			if p.Finished() || p.Deleting {
				continue
			}
			pods++
			if _, ok := p.Conditions["Ready"]; ok {
				ready++
			}
		}
		switch {
		case ready > 0:
			f.Title = t.svc.Display() + " had no ready pod for a while: its clients were refused"
			f.Hint = "a rollout or restart left no pod ready: run more replicas, and set maxUnavailable: 0 and a PodDisruptionBudget"
		case pods > 0:
			f.Hint = fmt.Sprintf("none of its %d pod(s) is ready: see why their readiness probe or start fails (`kubectl get pods -n %s`)", pods, s.Namespace)
		default:
			f.Hint = "no pod matches its selector (" + selectorText(s.Selector) + "): the workload is scaled to 0 or missing, or its labels are different"
		}
		out = append(out, f)
	}
	return out
}

func selectorText(sel map[string]string) string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(sel)) {
		out = append(out, k+"="+sel[k])
	}
	return strings.Join(out, ",")
}

func ruleAcceptQueue(v *View) []Finding {
	var over, slow []string
	var overSubj, slowSubj []string
	for _, e := range v.PodEntities() {
		n := e.Stats.Net
		if n == nil {
			continue
		}
		if n.ListenOverflows+n.ListenDrops > 0 {
			over = append(over, fmt.Sprintf("%s: %d accept queue overflows, %d SYNs dropped", e.Endpoint.Display(), n.ListenOverflows, n.ListenDrops))
			overSubj = append(overSubj, e.ID)
		}
		if n.ZeroWindowDrops+n.RcvQueueDrops > 0 || n.ToZeroWindowAdv > 10 {
			slow = append(slow, fmt.Sprintf("%s: closed its receive window %d times, %d packets dropped (zero window %d, receive queue %d)",
				e.Endpoint.Display(), n.ToZeroWindowAdv, n.ZeroWindowDrops+n.RcvQueueDrops, n.ZeroWindowDrops, n.RcvQueueDrops))
			slowSubj = append(slowSubj, e.ID)
		}
	}
	var out []Finding
	if len(over) > 0 {
		sort.Strings(over)
		out = append(out, Finding{Severity: SevWarn, Category: "network", Identity: "accept-queue", Title: "servers too slow to accept new connections (accept queue overflow)",
			Detail: top(over, 10), Subjects: overSubj, Hint: "clients see connect timeouts/retries; add replicas, accept faster (more acceptor threads) or raise the listen backlog and net.core.somaxconn",
			Score: float64(len(over))})
	}
	if len(slow) > 0 {
		sort.Strings(slow)
		out = append(out, Finding{Severity: SevWarn, Category: "network", Identity: "zero-window", Title: "pods not reading their sockets fast enough (zero window)",
			Detail: top(slow, 10), Subjects: slowSubj, Hint: "the application is CPU starved, blocked, or receives faster than it processes; senders stall waiting for it",
			Score: float64(len(slow))})
	}
	return out
}

func ruleZeroWindow(v *View) []Finding {
	var lines []string
	subjByLine := map[string][]string{}
	for _, e := range v.Edges {
		if e.Stats.ZeroWindow >= 10 { // >= ~1s of stall (100ms samples)
			line := fmt.Sprintf("%s: peer window closed for ~%s", edgeName(e), (time.Duration(e.Stats.ZeroWindow) * 100 * time.Millisecond).Round(100*time.Millisecond))
			lines = append(lines, line)
			subjByLine[line] = append(subjByLine[line], e.Client.ID)
		}
	}
	if len(lines) == 0 {
		return nil
	}
	sort.Strings(lines)
	var subj []string
	for _, line := range top(lines, 10) {
		for _, id := range subjByLine[line] {
			addSubject(&subj, id)
		}
	}
	return []Finding{{Severity: SevWarn, Category: "network", Title: "transfers stalled by a slow receiver (zero window)", Detail: top(lines, 10), Subjects: subj,
		Hint: "the side being written to is not consuming data; check its CPU, GC pauses or downstream backpressure", Score: float64(len(lines))}}
}

func ruleSlowNodes(v *View) []Finding {
	m := BuildNodeMatrix(v)
	slow := m.SlowNodes()
	names := make([]string, 0, len(slow))
	for n := range slow {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Finding
	for _, n := range names {
		p50 := slow[n]
		out = append(out, Finding{Severity: SevWarn, Category: "network", Identity: "node|" + n,
			Title:    fmt.Sprintf("node %s: network latency to other nodes is high (median RTT p50 %s)", n, Dur(p50)),
			Subjects: []string{"node:" + n}, About: "node/" + n,
			Hint:  "compare with `kubectl capybara nodes` (latency matrix): a single slow row/column points at that node's NIC, host network or overload",
			Score: p50})
	}
	return out
}

func ruleServiceBalance(v *View) []Finding {
	var lines []string
	var subj []string
	var score float64
	for _, sb := range ServiceBalances(v) {
		if sb.Imbalance < 2 || (!sb.ByBytes && sb.Total < 20) {
			continue
		}
		busiest := sb.Backends[0]
		unit := "connections"
		if sb.ByBytes {
			unit = "bytes"
		}
		lines = append(lines, fmt.Sprintf("svc/%s: %s gets %s of %s across %d backends (fair share %s)",
			sb.Service, busiest.Pod.Display(), Pct(busiest.Share), unit, sb.Ready, Pct(1/float64(sb.Ready))))
		addSubject(&subj, busiest.Pod.ID)
		for _, b := range sb.Backends[1:sb.Ready] {
			addSubject(&subj, b.Pod.ID)
		}
		score += sb.Imbalance
	}
	if len(lines) == 0 {
		return nil
	}
	return []Finding{{Severity: SevWarn, Category: "network", Title: "uneven load balancing across Service backends", Detail: top(lines, 10), Subjects: subj,
		Hint:  "long-lived connections (HTTP/2, gRPC, pooled clients) stick to one backend; use client-side balancing, a mesh, or cap connection age (e.g. gRPC MaxConnectionAge)",
		Score: score}}
}

func ruleRightsizing(v *View) []Finding {
	rows := Rightsize(v, DefaultPricing)
	idsByWorkload := map[string][]string{}
	for _, e := range v.PodEntities() {
		if e.Pod == nil {
			continue
		}
		k := e.Pod.Namespace + "/" + e.Pod.Workload
		idsByWorkload[k] = append(idsByWorkload[k], e.ID)
	}
	var over, under, overSubj, underSubj []string
	var savings float64
	for _, r := range rows {
		switch r.Verdict {
		case "over":
			if r.MonthlyUSD >= 1 {
				over = append(over, fmt.Sprintf("%s (%d pods): request %dm / %s, uses peak %.0fm / %s → %dm / %s, saves ≈ %s/month",
					r.Workload, r.Pods, r.CPUReq, Bytes(float64(r.MemReq)), r.CPUPeak, Bytes(r.MemPeak), r.CPURec, Bytes(float64(r.MemRec)), Money(r.MonthlyUSD)))
				addSubject(&overSubj, idsByWorkload[r.Workload]...)
				savings += r.MonthlyUSD
			}
		case "under":
			line := fmt.Sprintf("%s: peak %.0fm CPU vs request %dm, memory peak %s vs limit %s",
				r.Workload, r.CPUPeak, r.CPUReq, Bytes(r.MemPeak), Bytes(float64(r.MemLim)))
			if r.OOMKills > 0 {
				line += fmt.Sprintf(", OOM-killed %d time(s)", r.OOMKills)
			}
			under = append(under, line)
			addSubject(&underSubj, idsByWorkload[r.Workload]...)
		}
	}
	var out []Finding
	note := ""
	if v.Seconds() < 3600 {
		note = fmt.Sprintf(" (based on %s of data: use -w 1h or longer before changing requests)", time.Duration(v.Seconds()*float64(time.Second)).Round(time.Second))
	}
	if len(over) > 0 {
		out = append(out, Finding{Severity: SevInfo, Category: "cost", Identity: "over", Title: fmt.Sprintf("over-provisioned workloads: ≈ %s/month in unused requests%s", Money(savings), note),
			Detail: top(over, 10), Subjects: overSubj, Hint: "`kubectl capybara rightsize` lists recommendations for every workload", Score: savings})
	}
	if len(under) > 0 {
		out = append(out, Finding{Severity: SevWarn, Category: "cpu", Identity: "under", Title: "workloads using more than they request (risk of throttling, eviction or OOM)",
			Detail: top(under, 10), Subjects: underSubj, Hint: "raise requests to the observed peak so the scheduler places them correctly", Score: float64(len(under))})
	}
	return out
}

// waits reports requests whose answer comes when something happens: a long
// latency is how they work, not a slow database.
func waits(q *model.DBQuery) bool {
	switch q.Proto {
	case "kafka": // consumers poll, and wait for the others when a group forms
		return strings.Contains(q.Query, "(long poll)") || strings.HasPrefix(q.Query, "JoinGroup") || strings.HasPrefix(q.Query, "SyncGroup")
	case "redis":
		switch cmd, _, _ := strings.Cut(q.Query, " "); cmd {
		case "BLPOP", "BRPOP", "BLMOVE", "BRPOPLPUSH", "BZPOPMIN", "BZPOPMAX", "XREAD", "XREADGROUP", "WAIT", "SUBSCRIBE", "PSUBSCRIBE", "MONITOR":
			return true
		}
	case "mongodb": // drivers monitor the server with a hello that waits for a change
		return strings.HasPrefix(q.Query, "hello") || strings.HasPrefix(strings.ToLower(q.Query), "ismaster")
	}
	return false
}

// probes reports requests Redis clients send on connect to find out what the
// server supports: an error is an answer they expect from older servers.
func probes(q *model.DBQuery) bool {
	return q.Proto == "redis" && (strings.HasPrefix(q.Query, "CLIENT ") || q.Query == "HELLO")
}

func ruleDB(v *View) []Finding {
	var errLines, slowLines evidence
	var score float64
	for _, e := range sortedEntities(v) {
		for _, q := range e.Stats.DB {
			if q.Count < 10 {
				continue
			}
			if r := ratio(float64(q.Errors), float64(q.Count)); r > v.th("db-error-ratio") && !probes(q) {
				kinds := ""
				if len(q.ErrorKinds) > 0 {
					var ks []string
					for _, k := range model.SortedKeys(q.ErrorKinds) {
						ks = append(ks, fmt.Sprintf("%s %d", k, q.ErrorKinds[k]))
					}
					kinds = " [" + strings.Join(top(ks, 3), ", ") + "]"
				}
				errLines.add(r, fmt.Sprintf("%s %s: %s errors (%d/%d)%s %s", e.Endpoint.Display(), q.Proto, Pct(r), q.Errors, q.Count, kinds, q.Query), e.ID)
				score += r * 10
			}
			if p99 := q.Lat.P99(); p99 > v.th("db-slow-p99-ms")*1e3 && !waits(q) {
				slowLines.add(p99, fmt.Sprintf("%s %s: p99 %s, %s/s: %s", e.Endpoint.Display(), q.Proto, Dur(p99), Rate(v.PerSec(q.Count)), q.Query), e.ID)
				score += p99 / 1e6
			}
		}
	}
	var out []Finding
	if len(errLines) > 0 {
		out = append(out, Finding{Severity: SevWarn, Category: "db", Identity: "errors", Title: "database requests failing", Detail: errLines.lines(10), Subjects: errLines.subjects(),
			Hint: "check the database logs for these statements (constraint violations, timeouts, permission errors)", Score: score})
	}
	if len(slowLines) > 0 {
		out = append(out, Finding{Severity: SevWarn, Category: "db", Identity: "slow", Title: fmt.Sprintf("slow database statements (p99 > %s)", Dur(v.th("db-slow-p99-ms")*1e3)), Detail: slowLines.lines(10), Subjects: slowLines.subjects(),
			Hint: "`kubectl capybara db` ranks statements by total time; look for missing indexes, lock waits or N+1 patterns", Score: score})
	}
	return out
}

func ruleFiles(v *View) []Finding {
	var lines evidence
	var score float64
	for _, e := range sortedEntities(v) {
		for _, f := range e.Stats.Files {
			if f.WaitNs < 1e9 && f.MaxNs < 500e6 {
				continue
			}
			lines.add(float64(f.WaitNs), fmt.Sprintf("%s waited %s on %s (%s, %d slow ops, max %s)",
				e.Endpoint.Display(), Dur(float64(f.WaitNs)/1e3), f.Path, f.FSType, f.Ops(), Dur(float64(f.MaxNs)/1e3)), e.ID)
			score += float64(f.WaitNs) / 1e9
		}
	}
	if len(lines) == 0 {
		return nil
	}
	return []Finding{{Severity: SevWarn, Category: "disk", Title: "pods blocked on slow file operations", Detail: lines.lines(10), Subjects: lines.subjects(),
		Hint: "network filesystems (nfs, cifs) and throttled cloud volumes are the usual cause; fsync-heavy apps suffer most", Score: score}}
}
