package k8smeta

import (
	"context"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// GonePod is a pod that no longer exists, as it was last seen.
type GonePod struct {
	Pod *Pod      `json:"pod"`
	At  time.Time `json:"at"`
}

// GoneFor is how long deleted pods are remembered: the default baseline of an
// hour and the window after it.
const GoneFor = 2 * time.Hour

// KeepGone remembers the pods of an earlier Meta that no longer exist for
// keep: agent data of the last minutes still refers to them, and a crash
// must not change its name when the crashed pod is deleted. A rollout is
// compared with the pods it replaced.
func (m *Meta) KeepGone(prev *Meta, keep time.Duration) {
	if prev == m {
		return
	}
	if prev != nil {
		now := time.Now()
		for uid, g := range prev.Gone {
			if now.Sub(g.At) < keep {
				m.addGone(uid, g)
			}
		}
		for uid, p := range prev.Pods {
			m.addGone(uid, &GonePod{p, now})
		}
	}
	m.Index()
}

// AddGone remembers a pod that was deleted. KeepGone or Index must be called
// after it.
func (m *Meta) AddGone(p *corev1.Pod, at time.Time) {
	m.addGone(uidOf(p), &GonePod{convertPod(p), at})
}

func (m *Meta) addGone(uid string, g *GonePod) {
	if m.Pods[uid] != nil || m.Gone[uid] != nil { // a hub knows them already
		return
	}
	if m.Gone == nil {
		m.Gone = map[string]*GonePod{}
	}
	m.Gone[uid] = g
}

// LoadGone adds the pods deleted before m was loaded for the first time, as
// far as their events tell: names, node and owner, but no address. The API
// server keeps events for an hour by default.
func (m *Meta) LoadGone(ctx context.Context, cs kubernetes.Interface) error {
	list, err := cs.CoreV1().Events("").List(ctx, metav1.ListOptions{FieldSelector: "involvedObject.kind=Pod"})
	if err != nil {
		return err
	}
	siblings := map[string]*Pod{} // ns/owner -> one of its pods
	for _, p := range m.Pods {
		siblings[p.Namespace+"/"+p.OwnerName] = p
	}
	now := time.Now()
	gone := map[string]*GonePod{}
	for i := range list.Items {
		e := &list.Items[i]
		o, uid := e.InvolvedObject, string(e.InvolvedObject.UID)
		if o.Kind != "Pod" || uid == "" || m.Pods[uid] != nil {
			continue
		}
		first, last := eventTimes(e)
		if now.Sub(last) >= GoneFor {
			continue
		}
		g := gone[uid]
		if g == nil {
			g = &GonePod{&Pod{UID: uid, Namespace: o.Namespace, Name: o.Name, Created: first}, last}
			m.guessOwner(g.Pod, siblings)
			gone[uid] = g
		}
		if first.Before(g.Pod.Created) {
			g.Pod.Created = first
		}
		if last.After(g.At) {
			g.At = last
		}
		if e.Source.Component == "kubelet" {
			g.Pod.Node = e.Source.Host
		}
	}
	for uid, g := range gone {
		m.addGone(uid, g)
	}
	m.Index()
	return nil
}

// guessOwner tells from its name whose pod it was: controllers name their
// pods <owner>-<suffix>.
func (m *Meta) guessOwner(p *Pod, siblings map[string]*Pod) {
	if i := strings.LastIndexByte(p.Name, '-'); i > 0 {
		owner := p.Name[:i]
		if rs := m.ReplicaSets[p.Namespace+"/"+owner]; rs != nil {
			p.OwnerKind, p.OwnerName, p.TemplateHash = "ReplicaSet", owner, rs.Hash
			if d := m.Deployments[p.Namespace+"/"+rs.Deployment]; d != nil {
				p.Labels = d.Selector
			}
		} else if s := siblings[p.Namespace+"/"+owner]; s != nil {
			p.OwnerKind, p.OwnerName, p.TemplateHash = s.OwnerKind, s.OwnerName, s.TemplateHash
			p.Labels, p.HostNetwork = s.Labels, s.HostNetwork
		}
	}
	p.Workload = workloadOf(p)
}

// eventTimes returns when something happened for the first and the last time.
func eventTimes(e *corev1.Event) (first, last time.Time) {
	first, last = e.FirstTimestamp.Time, e.LastTimestamp.Time
	if first.IsZero() {
		first = e.EventTime.Time
	}
	if first.IsZero() {
		first = e.CreationTimestamp.Time
	}
	if last.IsZero() {
		last = first
	}
	return first, last
}

// Pod returns a pod by UID, also one that was deleted recently when that
// is known (see KeepGone).
func (m *Meta) Pod(uid string) *Pod {
	if p := m.Pods[uid]; p != nil {
		return p
	}
	if g := m.Gone[uid]; g != nil {
		return g.Pod
	}
	return nil
}

// ipUse is a pod that has an address, or had it until it was deleted.
type ipUse struct {
	pod   *Pod
	until time.Time // zero: it still exists
}

func (u ipUse) within(from, to time.Time, slack time.Duration) bool {
	return (to.IsZero() || !u.pod.Created.After(to.Add(slack))) && (u.until.IsZero() || !u.until.Add(slack).Before(from))
}

func (m *Meta) indexIPs() {
	m.podsByIP = map[string][]ipUse{}
	add := func(p *Pod, until time.Time) {
		if p.HostNetwork {
			return
		}
		for i, ip := range append([]string{p.IP}, p.IPs...) {
			if ip != "" && (i == 0 || ip != p.IP) {
				m.podsByIP[ip] = append(m.podsByIP[ip], ipUse{p, until})
			}
		}
	}
	for _, p := range m.Pods {
		add(p, time.Time{})
	}
	for _, g := range m.Gone {
		add(g.Pod, g.At)
	}
	// An address is given to another pod once its pod has stopped: one that
	// runs has it now, and of the others the newest had it last.
	rank := func(u ipUse) int {
		switch {
		case !u.until.IsZero() || u.pod.Finished():
			return 2
		case u.pod.Deleting:
			return 1
		}
		return 0
	}
	for _, uses := range m.podsByIP {
		sort.Slice(uses, func(i, j int) bool {
			if a, b := rank(uses[i]), rank(uses[j]); a != b {
				return a < b
			}
			return uses[i].pod.Created.After(uses[j].pod.Created)
		})
	}
}

// PodsByIP returns the (non hostNetwork) pods that had an address within a
// time window, the most likely one first. Addresses are used again: the pod
// that has one now is not the one that had it an hour ago.
func (m *Meta) PodsByIP(ip string, from, to time.Time) []*Pod {
	// the clocks of the nodes and of the API server differ a little
	for _, slack := range []time.Duration{0, time.Minute} {
		var out []*Pod
		for _, u := range m.podsByIP[ip] {
			if u.within(from, to, slack) {
				out = append(out, u.pod)
			}
		}
		if out != nil {
			return out
		}
	}
	return nil
}

// PodByIP returns the pod that has an address now.
func (m *Meta) PodByIP(ip string) *Pod {
	for _, u := range m.podsByIP[ip] {
		if u.until.IsZero() && !u.pod.Finished() {
			return u.pod
		}
	}
	return nil
}
