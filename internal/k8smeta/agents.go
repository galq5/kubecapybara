package k8smeta

import (
	"cmp"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// MissingAgent is a node that should have an agent, but its pod cannot be
// asked.
type MissingAgent struct {
	Node   string
	Pod    string
	Reason string
}

// unscheduledFor is how long an agent pod may wait for its node. On nodes
// that take no such pods (Fargate, virtual kubelets) it waits for ever.
const unscheduledFor = 10 * time.Minute

// SplitAgents returns the agent pods that can be asked, by node, and the
// nodes that only have others.
func SplitAgents(pods []*corev1.Pod, now time.Time) (running []*corev1.Pod, missing []MissingAgent) {
	has := map[string]bool{}
	byNode := func(a, b *corev1.Pod) int {
		return cmp.Or(cmp.Compare(agentNode(a), agentNode(b)), b.CreationTimestamp.Compare(a.CreationTimestamp.Time))
	}
	for _, p := range pods {
		if p.Status.Phase == corev1.PodRunning && p.Status.PodIP != "" && p.DeletionTimestamp == nil {
			running = append(running, p)
			has[p.Spec.NodeName] = true
		}
	}
	slices.SortFunc(running, byNode)
	rest := slices.Clone(pods)
	slices.SortFunc(rest, byNode)
	for _, p := range rest {
		node := agentNode(p)
		if node == "" || has[node] || (p.Spec.NodeName == "" && now.Sub(p.CreationTimestamp.Time) > unscheduledFor) {
			continue
		}
		has[node] = true
		missing = append(missing, MissingAgent{Node: node, Pod: p.Name, Reason: notRunning(p)})
	}
	return running, missing
}

// agentNode is the node of a pod of a DaemonSet, also before it is scheduled.
func agentNode(p *corev1.Pod) string {
	if p.Spec.NodeName != "" {
		return p.Spec.NodeName
	}
	a := p.Spec.Affinity
	if a == nil || a.NodeAffinity == nil || a.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution == nil {
		return ""
	}
	for _, t := range a.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms {
		for _, f := range t.MatchFields {
			if f.Key == "metadata.name" && len(f.Values) == 1 {
				return f.Values[0]
			}
		}
	}
	return ""
}

func notRunning(p *corev1.Pod) string {
	if p.DeletionTimestamp != nil {
		return "being deleted"
	}
	for _, c := range append(slices.Clone(p.Status.InitContainerStatuses), p.Status.ContainerStatuses...) {
		if w := c.State.Waiting; w != nil && w.Reason != "" {
			return w.Reason
		}
	}
	if p.Status.Reason != "" {
		return p.Status.Reason // Evicted
	}
	if p.Status.Phase == corev1.PodRunning {
		return "no address yet"
	}
	if p.Status.Phase == "" {
		return string(corev1.PodPending)
	}
	return string(p.Status.Phase)
}
