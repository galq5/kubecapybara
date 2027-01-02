package analysis

import (
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

// RolloutGroup is one ReplicaSet (revision) of a Deployment.
type RolloutGroup struct {
	Name     string
	Revision string
	Hash     string
	New      bool
	Gone     bool // replaced within the window: its pods are deleted
	Pods     []*k8smeta.Pod
	M        RolloutMetrics
}

// RolloutMetrics aggregates the health of a set of pods.
type RolloutMetrics struct {
	Pods       int
	PodSeconds float64 // how long the pods were there within the window
	Ready      int
	Restarts   int32
	Crashes    int
	HTTPReq    uint64
	HTTP5xx    uint64
	HTTPLat    model.Hist // server side
	OutRTT     model.Hist // RTT of outgoing connections
	OutConnect model.Hist
	Refused    uint64
	Timeouts   uint64
	Retrans    uint64
	Resets     uint64
	DNSQueries uint64
	DNSErrors  uint64
	DNSLat     model.Hist
	CPUSeconds float64
	MemBytes   uint64
	RunQ       model.Hist
	Throttled  uint64
	Periods    uint64
	InConnects uint64
	InRefused  uint64
}

// RolloutReport compares the newest revision with the previous ones.
type RolloutReport struct {
	Namespace, Deployment string
	Groups                []*RolloutGroup
	Rows                  []CompareRow
	Verdict               string
	Healthy               bool
}

// CompareRow is one metric of the comparison table.
type CompareRow struct {
	Metric   string
	Old, New string
	Bad      bool
	Note     string
}

// Rollout builds a comparison between ReplicaSets of a Deployment.
func Rollout(v *View, ns, deploy string) (*RolloutReport, error) {
	rep := &RolloutReport{Namespace: ns, Deployment: deploy}
	groups := map[string]*RolloutGroup{}
	for _, rs := range v.Meta.ReplicaSets {
		if rs.Namespace == ns && rs.Deployment == deploy {
			groups[rs.Hash] = &RolloutGroup{Name: rs.Name, Revision: rs.Revision, Hash: rs.Hash}
		}
	}
	for _, p := range v.Meta.Pods {
		if p.Namespace != ns || p.Workload != "Deployment/"+deploy {
			continue
		}
		if p.Finished() && !p.Deleting {
			continue // evicted: it is replaced, and its object stays for long
		}
		g, ok := groups[p.TemplateHash]
		if !ok {
			g = &RolloutGroup{Name: p.OwnerName, Hash: p.TemplateHash}
			groups[p.TemplateHash] = g
		}
		g.Pods = append(g.Pods, p)
	}
	var list []*RolloutGroup
	for _, g := range groups {
		if len(g.Pods) > 0 {
			list = append(list, g)
		}
	}
	if len(list) == 1 {
		if g := v.replaced(ns, deploy, list[0].Hash, groups); g != nil {
			list = append(list, g)
		}
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("no running pods found for deployment %s/%s", ns, deploy)
	}
	sort.Slice(list, func(i, j int) bool {
		ri, _ := strconv.Atoi(list[i].Revision)
		rj, _ := strconv.Atoi(list[j].Revision)
		if ri != rj {
			return ri > rj
		}
		return newestPod(list[i].Pods) > newestPod(list[j].Pods)
	})
	list[0].New = true
	for _, g := range list {
		g.M = v.groupMetrics(g.Pods)
	}
	rep.Groups = list
	if len(list) == 1 {
		rep.Verdict = "only one revision is running: nothing to compare (showing its health)"
		rep.Rows = compare(RolloutMetrics{}, list[0].M)
		rep.Healthy = true
		for _, r := range rep.Rows {
			if r.Bad {
				rep.Healthy = false
			}
		}
		return rep, nil
	}
	var old RolloutMetrics
	for _, g := range list[1:] {
		old = mergeMetrics(old, g.M)
	}
	rep.Rows = compare(old, list[0].M)
	if list[1].Gone {
		rep.Rows[0].Old = "deleted" // rather than how ready they were while stopping
	}
	bad := 0
	for _, r := range rep.Rows {
		if r.Bad {
			bad++
		}
	}
	rep.Healthy = bad == 0
	if rep.Healthy {
		rep.Verdict = fmt.Sprintf("revision %s looks healthy compared to the previous revision(s)", list[0].Revision)
	} else {
		rep.Verdict = fmt.Sprintf("revision %s is worse than the previous revision(s) on %d metric(s)", list[0].Revision, bad)
	}
	return rep, nil
}

// replaced returns the revision whose pods the running one (hash) replaced,
// when they were still active in the window.
func (v *View) replaced(ns, deploy, hash string, groups map[string]*RolloutGroup) *RolloutGroup {
	gone := map[string][]*k8smeta.Pod{}
	for _, g := range v.Meta.Gone {
		p := g.Pod
		if p.Namespace == ns && p.Workload == "Deployment/"+deploy && p.TemplateHash != hash && v.Entities["pod:"+p.UID] != nil {
			gone[p.TemplateHash] = append(gone[p.TemplateHash], p)
		}
	}
	var out *RolloutGroup
	for h, pods := range gone {
		if out != nil && newestPod(pods) <= newestPod(out.Pods) {
			continue
		}
		out = &RolloutGroup{Name: pods[0].OwnerName, Hash: h, Gone: true}
		if g := groups[h]; g != nil { // its ReplicaSet is kept for a rollback
			out.Name, out.Revision = g.Name, g.Revision
		}
		out.Pods = pods
	}
	return out
}

func newestPod(pods []*k8smeta.Pod) int64 {
	var t int64
	for _, p := range pods {
		if p.Created.Unix() > t {
			t = p.Created.Unix()
		}
	}
	return t
}

func (v *View) groupMetrics(pods []*k8smeta.Pod) RolloutMetrics {
	var m RolloutMetrics
	ids := map[string]bool{}
	// A pod that is being stopped is not meant to be ready. What it did
	// counts, for as long as it was there. With a revision that is replaced
	// that can be all of them.
	stopping := !slices.ContainsFunc(pods, func(p *k8smeta.Pod) bool { return !p.Deleting })
	for _, p := range pods {
		ids["pod:"+p.UID] = true
		stays := stopping || !p.Deleting
		if stays {
			m.Pods++
			ready := true
			for _, c := range p.Containers {
				if !c.Init {
					m.Restarts += c.Restarts
					ready = ready && c.Ready
				}
			}
			if ready {
				m.Ready++
			}
		}
		e := v.Entities["pod:"+p.UID]
		if e == nil {
			continue
		}
		s := e.Stats
		m.PodSeconds += v.observed(p, s)
		for _, ep := range s.HTTP {
			if ep.Role == "server" {
				m.HTTPReq += ep.Count
				m.HTTP5xx += ep.Errors()
				m.HTTPLat.Add(ep.Lat)
			}
		}
		if d := s.DNS; d != nil {
			m.DNSQueries += d.Queries
			m.DNSErrors += d.RCodes["SERVFAIL"] + d.RCodes["REFUSED"] + d.Timeouts
			m.DNSLat.Add(d.Lat)
		}
		if sc := s.Sched; sc != nil {
			m.CPUSeconds += float64(sc.OnCPUNs) / 1e9
			m.RunQ.Add(sc.RunQ)
		}
		if r := s.Res; r != nil {
			if stays {
				m.MemBytes += r.MemCurrent
			}
			t := r.WorstThrottling()
			m.Throttled += t.Throttled
			m.Periods += t.Periods
		}
	}
	for _, c := range v.Crashes {
		if ids[c.Endpoint.ID] {
			m.Crashes++
		}
	}
	for _, e := range v.Edges {
		if ids[e.Client.ID] {
			m.OutRTT.Add(e.Stats.RTT)
			m.OutConnect.Add(e.Stats.Connect)
			m.Refused += e.Stats.Refused
			m.Timeouts += e.Stats.Timeouts
			m.Retrans += e.Stats.Retrans
			m.Resets += e.Stats.RstRcvd
		}
		if ids[e.Server.ID] {
			m.InConnects += e.Stats.Connects
		}
	}
	return m
}

// observed returns how many seconds of the window a pod was there: one that
// was replaced early on has had less time to do something than the new one.
func (v *View) observed(p *k8smeta.Pod, s *model.EntityStats) float64 {
	if r := s.Res; r != nil && r.WallUs > 0 {
		return min(float64(r.WallUs)/1e6, v.Seconds())
	}
	from, to := v.From, v.To
	if p.Created.After(from) {
		from = p.Created
	}
	if g := v.Meta.Gone[p.UID]; g != nil && g.At.Before(to) {
		to = g.At
	}
	return max(to.Sub(from).Seconds(), 1)
}

func mergeMetrics(a, b RolloutMetrics) RolloutMetrics {
	a.Pods += b.Pods
	a.PodSeconds += b.PodSeconds
	a.Ready += b.Ready
	a.Restarts += b.Restarts
	a.Crashes += b.Crashes
	a.HTTPReq += b.HTTPReq
	a.HTTP5xx += b.HTTP5xx
	a.HTTPLat.Add(b.HTTPLat)
	a.OutRTT.Add(b.OutRTT)
	a.OutConnect.Add(b.OutConnect)
	a.Refused += b.Refused
	a.Timeouts += b.Timeouts
	a.Retrans += b.Retrans
	a.Resets += b.Resets
	a.DNSQueries += b.DNSQueries
	a.DNSErrors += b.DNSErrors
	a.DNSLat.Add(b.DNSLat)
	a.CPUSeconds += b.CPUSeconds
	a.MemBytes += b.MemBytes
	a.RunQ.Add(b.RunQ)
	a.Throttled += b.Throttled
	a.Periods += b.Periods
	a.InConnects += b.InConnects
	a.InRefused += b.InRefused
	return a
}

func perPod(v float64, pods int) float64 {
	if pods == 0 {
		return 0
	}
	return v / float64(pods)
}

// rate returns what one pod did in a second.
func (m RolloutMetrics) rate(v float64) float64 {
	if m.PodSeconds == 0 {
		return 0
	}
	return v / m.PodSeconds
}

// perPodCount formats a per-pod count compactly (2, 2.5, 0.33).
func perPodCount(v float64) string {
	s := strconv.FormatFloat(math.Round(v*100)/100, 'f', 2, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	if s == "" || s == "-0" {
		return "0"
	}
	return s
}

func compare(o, n RolloutMetrics) []CompareRow {
	var rows []CompareRow
	add := func(metric, old, nw string, bad bool, note string) {
		rows = append(rows, CompareRow{metric, old, nw, bad, note})
	}
	hasOld := o.Pods > 0
	oldS := func(s string) string {
		if !hasOld {
			return "-"
		}
		return s
	}
	add("pods ready", oldS(fmt.Sprintf("%d/%d", o.Ready, o.Pods)), fmt.Sprintf("%d/%d", n.Ready, n.Pods), n.Ready < n.Pods, "")
	oRestarts, nRestarts := perPod(float64(o.Restarts), o.Pods), perPod(float64(n.Restarts), n.Pods)
	add("restarts", oldS(perPodCount(oRestarts)), perPodCount(nRestarts), nRestarts > oRestarts && nRestarts > 0, "per pod")
	add("crashes (flight recorder)", oldS(fmt.Sprint(o.Crashes)), fmt.Sprint(n.Crashes), n.Crashes > 0, "")

	oe, ne := ratio(float64(o.HTTP5xx), float64(o.HTTPReq)), ratio(float64(n.HTTP5xx), float64(n.HTTPReq))
	if o.HTTPReq+n.HTTPReq > 0 {
		add("HTTP requests/s per pod", oldS(Rate(o.rate(float64(o.HTTPReq)))), Rate(n.rate(float64(n.HTTPReq))), false, "")
		add("HTTP 5xx rate", oldS(Pct(oe)), Pct(ne), n.HTTPReq >= 10 && ne > 0.01 && ne > 2*oe, "")
		add("HTTP p99 latency", oldS(Dur(o.HTTPLat.P99())), Dur(n.HTTPLat.P99()), worse(o.HTTPLat, n.HTTPLat, 1.5, 10e3), "")
	}
	add("outgoing RTT p99", oldS(Dur(o.OutRTT.P99())), Dur(n.OutRTT.P99()), worse(o.OutRTT, n.OutRTT, 3, 1e3), "network to dependencies")
	add("outgoing connect p99", oldS(Dur(o.OutConnect.P99())), Dur(n.OutConnect.P99()), worse(o.OutConnect, n.OutConnect, 3, 1e3), "")
	oRefused, nRefused := 60*o.rate(float64(o.Refused)), 60*n.rate(float64(n.Refused))
	add("refused connections", oldS(perPodCount(oRefused)), perPodCount(nRefused), n.Refused > 2 && nRefused > 2*oRefused, "per pod and minute")
	oTimeouts, nTimeouts := 60*o.rate(float64(o.Timeouts)), 60*n.rate(float64(n.Timeouts))
	add("connect timeouts", oldS(perPodCount(oTimeouts)), perPodCount(nTimeouts), n.Timeouts > 1 && nTimeouts > 2*oTimeouts, "per pod and minute")
	oRetrans, nRetrans := o.rate(float64(o.Retrans)), n.rate(float64(n.Retrans))
	// some are normal: without an old revision only many are bad
	add("retransmits/s", oldS(Rate(oRetrans)), Rate(nRetrans),
		n.Retrans > 20 && nRetrans > 3*oRetrans && (hasOld || nRetrans > 1), "per pod")
	if o.DNSQueries+n.DNSQueries > 0 {
		add("DNS failure rate", oldS(Pct(ratio(float64(o.DNSErrors), float64(o.DNSQueries)))), Pct(ratio(float64(n.DNSErrors), float64(n.DNSQueries))),
			n.DNSErrors > 2 && ratio(float64(n.DNSErrors), float64(n.DNSQueries)) > 2*ratio(float64(o.DNSErrors), float64(o.DNSQueries))+0.01, "")
		add("DNS p99", oldS(Dur(o.DNSLat.P99())), Dur(n.DNSLat.P99()), worse(o.DNSLat, n.DNSLat, 3, 10e3), "")
	}
	oCPU, nCPU := o.rate(o.CPUSeconds), n.rate(n.CPUSeconds)
	add("CPU cores per pod", oldS(fmt.Sprintf("%.3f", oCPU)), fmt.Sprintf("%.3f", nCPU), hasOld && nCPU > 1.5*oCPU && nCPU > 0.05, "")
	add("memory per pod", oldS(Bytes(perPod(float64(o.MemBytes), o.Pods))), Bytes(perPod(float64(n.MemBytes), n.Pods)),
		hasOld && perPod(float64(n.MemBytes), n.Pods) > 1.5*perPod(float64(o.MemBytes), o.Pods) && n.MemBytes > 64<<20, "")
	add("CPU run queue p99", oldS(Dur(o.RunQ.P99())), Dur(n.RunQ.P99()), worse(o.RunQ, n.RunQ, 3, 10e3), "")
	add("CPU throttled periods", oldS(Pct(ratio(float64(o.Throttled), float64(o.Periods)))), Pct(ratio(float64(n.Throttled), float64(n.Periods))),
		ratio(float64(n.Throttled), float64(n.Periods)) > 0.25, "")
	return rows
}

func worse(o, n model.Hist, factor, floorUs float64) bool {
	if o.Count < 10 || n.Count < 10 {
		return false
	}
	return n.P99() > factor*o.P99() && n.P99() > floorUs
}
