package analysis

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/yaml"

	"github.com/galq5/kubecapybara/internal/k8smeta"
)

var volatileLabels = map[string]bool{
	"pod-template-hash": true, "controller-revision-hash": true, "statefulset.kubernetes.io/pod-name": true,
	"pod-template-generation": true, "batch.kubernetes.io/controller-uid": true, "controller-uid": true,
	"batch.kubernetes.io/job-name": true, "job-name": true,
}

// stableLabels picks labels that identify a workload's pods.
func stableLabels(m *k8smeta.Meta, p *k8smeta.Pod) map[string]string {
	if p.OwnerKind == "ReplicaSet" {
		if rs := m.ReplicaSets[p.Namespace+"/"+p.OwnerName]; rs != nil && rs.Deployment != "" {
			if d := m.Deployments[p.Namespace+"/"+rs.Deployment]; d != nil && len(d.Selector) > 0 {
				return d.Selector
			}
		}
	}
	for _, k := range []string{"app.kubernetes.io/name", "app", "k8s-app", "name"} {
		if v, ok := p.Labels[k]; ok {
			out := map[string]string{k: v}
			if inst, ok := p.Labels["app.kubernetes.io/instance"]; ok && k == "app.kubernetes.io/name" {
				out["app.kubernetes.io/instance"] = inst
			}
			return out
		}
	}
	out := map[string]string{}
	for k, v := range p.Labels {
		if !volatileLabels[k] {
			out[k] = v
		}
	}
	return out
}

type peerKey struct {
	peer string
	port intstr.IntOrString
	prot string
}

type allowedPeer struct {
	peer networkingv1.NetworkPolicyPeer
	port intstr.IntOrString
}

// SuggestNetworkPolicy generates a NetworkPolicy allowing exactly the
// traffic observed for a workload (e.g. "Deployment/payments") in ns. It
// fails when it knows of traffic the policy would block.
func SuggestNetworkPolicy(v *View, ns, workload string) (string, error) {
	return suggestNetworkPolicy(v, ns, workload, false)
}

// SuggestPartialNetworkPolicy is SuggestNetworkPolicy, but lists the
// traffic it knows the policy would block in its header instead of failing.
func SuggestPartialNetworkPolicy(v *View, ns, workload string) (string, error) {
	return suggestNetworkPolicy(v, ns, workload, true)
}

func suggestNetworkPolicy(v *View, ns, workload string, partial bool) (string, error) {
	var pods []*k8smeta.Pod
	ids := map[string]bool{}
	for _, p := range v.Meta.Pods {
		_, wname, _ := strings.Cut(p.Workload, "/")
		if p.Namespace == ns && (p.Workload == workload || strings.EqualFold(wname, workload)) {
			pods = append(pods, p)
			ids["pod:"+p.UID] = true
		}
	}
	for uid, g := range v.Meta.Gone { // replaced by a rollout: the same traffic
		if g.Pod.Namespace == ns && len(pods) > 0 && g.Pod.Workload == pods[0].Workload {
			ids["pod:"+uid] = true
		}
	}
	if len(pods) == 0 {
		return "", fmt.Errorf("no pods found for workload %q in namespace %s", workload, ns)
	}
	sel := stableLabels(v.Meta, pods[0])
	if len(sel) == 0 {
		return "", fmt.Errorf("no labels identify workload %q in namespace %s", workload, ns)
	}
	for _, p := range v.Meta.Pods {
		if p.Namespace == ns && k8smeta.Matches(sel, p.Labels) != ids["pod:"+p.UID] {
			return "", fmt.Errorf("selector does not uniquely identify workload %q in namespace %s", workload, ns)
		}
	}
	name := strings.ToLower(strings.ReplaceAll(pods[0].Workload, "/", "-")) + "-observed"

	ingress := map[peerKey]networkingv1.NetworkPolicyPeer{}
	egress := map[peerKey]networkingv1.NetworkPolicyPeer{}
	var notes, uncovered []string
	var unsafePeer string
	dns := false

	// ipPeer allows one address (a /32 or /128 block).
	ipPeer := func(ip string) (networkingv1.NetworkPolicyPeer, bool) {
		a, err := netip.ParseAddr(ip)
		if err != nil || a.IsLoopback() {
			return networkingv1.NetworkPolicyPeer{}, false
		}
		bits := 32
		if a.Is6() {
			bits = 128
		}
		return networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: fmt.Sprintf("%s/%d", a.WithZone(""), bits)}}, true
	}
	ipPeers := func(ips ...string) []networkingv1.NetworkPolicyPeer {
		var peers []networkingv1.NetworkPolicyPeer
		seen := map[string]bool{}
		for _, ip := range ips {
			if ip == "" || seen[ip] {
				continue
			}
			seen[ip] = true
			if p, ok := ipPeer(ip); ok {
				peers = append(peers, p)
			}
		}
		return peers
	}
	// hostPeers returns the IPBlock peers that match a hostNetwork pod:
	// CNIs see its traffic as coming from (or going to) the node's IP, not
	// the pod labels. extra is the observed endpoint address, if any.
	hostPeers := func(p *k8smeta.Pod, extra string) ([]networkingv1.NetworkPolicyPeer, []string) {
		ips := append([]string{extra, p.IP}, p.IPs...)
		if n := v.Meta.Nodes[p.Node]; n != nil {
			ips = append(ips, n.IPs...)
		}
		peers := ipPeers(ips...)
		var allowed []string
		for _, peer := range peers {
			allowed = append(allowed, peer.IPBlock.CIDR)
		}
		return peers, allowed
	}
	on := func(port intstr.IntOrString, peers ...networkingv1.NetworkPolicyPeer) []allowedPeer {
		out := make([]allowedPeer, len(peers))
		for i, p := range peers {
			out[i] = allowedPeer{p, port}
		}
		return out
	}
	// peersFor returns what allows traffic with ep on port (for a Service:
	// its backends on the target port, as policies see the connection after
	// the Service address is translated).
	peersFor := func(ep Endpoint, port uint16) []allowedPeer {
		number := intstr.FromInt32(int32(port))
		switch ep.Kind {
		case KindPod:
			// one that was deleted may come back: the next run of a CronJob
			uid := strings.TrimPrefix(ep.ID, "pod:")
			p := v.Meta.Pod(uid)
			if p == nil || (v.Meta.Pods[uid] == nil && !p.HostNetwork && len(stableLabels(v.Meta, p)) == 0) {
				uncovered = append(uncovered, fmt.Sprintf("%s:%d (a deleted pod whose labels are not known)", ep.Display(), port))
				return nil
			}
			if p.HostNetwork {
				peers, allowed := hostPeers(p, ep.IP)
				if len(peers) == 0 {
					uncovered = append(uncovered, fmt.Sprintf("pod/%s/%s (hostNetwork, no node address)", p.Namespace, p.Name))
					return nil
				}
				notes = append(notes, fmt.Sprintf("pod/%s/%s is hostNetwork: traffic uses %s, not a podSelector",
					p.Namespace, p.Name, strings.Join(allowed, ", ")))
				return on(number, peers...)
			}
			selector := stableLabels(v.Meta, p)
			if len(selector) == 0 {
				unsafePeer = p.Namespace + "/" + p.Name
				return nil
			}
			for _, other := range v.Meta.Pods {
				if other.Namespace == p.Namespace && other.Workload != p.Workload && k8smeta.Matches(selector, other.Labels) {
					unsafePeer = p.Namespace + "/" + p.Name
					return nil
				}
			}
			return on(number, networkingv1.NetworkPolicyPeer{
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": p.Namespace}},
				PodSelector:       &metav1.LabelSelector{MatchLabels: selector},
			})
		case KindService:
			s := v.Meta.Service(ep.Namespace, ep.Name)
			if s == nil {
				return nil
			}
			target := number
			for _, sp := range s.Ports {
				if sp.Port == int32(port) {
					if n, err := strconv.Atoi(sp.TargetPort); err == nil {
						target = intstr.FromInt32(int32(n))
					} else if sp.TargetPort != "" {
						target = intstr.FromString(sp.TargetPort)
					}
				}
			}
			if len(s.Selector) == 0 {
				// no pods to select: the endpoints of default/kubernetes are
				// the API servers; others are maintained by hand
				var peers []networkingv1.NetworkPolicyPeer
				if s.Namespace == "default" && s.Name == "kubernetes" && target.Type == intstr.Int {
					peers = ipPeers(v.Meta.APIServerIPs...)
				}
				if len(peers) == 0 {
					uncovered = append(uncovered, fmt.Sprintf("svc/%s/%s:%d (a Service without a selector: allow its endpoint addresses)", s.Namespace, s.Name, port))
					return nil
				}
				notes = append(notes, fmt.Sprintf("svc/%s/%s = the API server endpoints %s", s.Namespace, s.Name, strings.Join(v.Meta.APIServerIPs, ", ")))
				return on(target, peers...)
			}
			var out []allowedPeer
			var problems []string
			normal, host := false, false
			for _, p := range v.Meta.PodsOfService(s) {
				if !p.HostNetwork {
					normal = true
					continue
				}
				if p.Phase == "Pending" || p.Deleting || p.Finished() {
					continue // serves nothing (yet)
				}
				host = true
				hp, allowed := hostPeers(p, "")
				if len(hp) == 0 {
					problems = append(problems, fmt.Sprintf("svc/%s/%s: hostNetwork backend pod/%s has no node address", s.Namespace, s.Name, p.Name))
					continue
				}
				// a port name is looked up in the pods a rule selects: an
				// address block selects none
				pt := target
				if pt.Type == intstr.String {
					n, ok := p.TargetPort(pt.StrVal)
					if !ok {
						problems = append(problems, fmt.Sprintf("svc/%s/%s: port %q of hostNetwork backend pod/%s is unknown", s.Namespace, s.Name, pt.StrVal, p.Name))
						continue
					}
					pt = intstr.FromInt32(int32(n))
				}
				out = append(out, on(pt, hp...)...)
				notes = append(notes, fmt.Sprintf("svc/%s/%s selects hostNetwork pod/%s: traffic uses %s",
					s.Namespace, s.Name, p.Name, strings.Join(allowed, ", ")))
			}
			uncovered = append(uncovered, problems...)
			if normal || !host {
				out = append(out, on(target, networkingv1.NetworkPolicyPeer{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": s.Namespace}},
					PodSelector:       &metav1.LabelSelector{MatchLabels: s.Selector},
				})...)
			}
			return out
		case KindExternal, KindNode, KindUnknown, KindHost:
			p, ok := ipPeer(ep.IP)
			if !ok {
				if ep.Kind == KindHost {
					uncovered = append(uncovered, fmt.Sprintf("%s:%d (a host process at an unknown address)", ep.Display(), port))
				}
				return nil
			}
			if ep.DNSName != "" {
				notes = append(notes, fmt.Sprintf("%s = %s (IPs behind DNS names change; consider an egress gateway or FQDN policies)", ep.IP, ep.DNSName))
			}
			return on(number, p)
		}
		return nil
	}
	keyOf := func(p networkingv1.NetworkPolicyPeer, port intstr.IntOrString) peerKey {
		b, _ := yaml.Marshal(p)
		return peerKey{string(b), port, "TCP"}
	}

	for _, e := range v.Edges {
		if e.Client.ID == e.Server.ID {
			continue // a pod talking to itself over loopback: never subject to policy
		}
		if ids[e.Server.ID] {
			if e.Client.Kind == KindLocal {
				continue // loopback never leaves the network namespace
			}
			serverNode := e.Server.Node
			if serverNode == "" {
				if uid, ok := strings.CutPrefix(e.Server.ID, "pod:"); ok {
					if p := v.Meta.Pods[uid]; p != nil {
						serverNode = p.Node
					}
				}
			}
			if e.Client.Kind == KindHost && e.Client.Node != "" && e.Client.Node == serverNode {
				continue // the node's own kubelet probes / host traffic is always allowed
			}
			for _, x := range peersFor(e.Client, e.Port) {
				ingress[keyOf(x.peer, x.port)] = x.peer
			}
		}
		if ids[e.Client.ID] {
			if e.Server.Kind == KindLocal || isLoopback(e.Server.IP) {
				continue // loopback never leaves the network namespace
			}
			for _, x := range peersFor(e.Server, e.Port) {
				egress[keyOf(x.peer, x.port)] = x.peer
			}
		}
	}
	if unsafePeer != "" {
		return "", fmt.Errorf("no unique workload selector for observed peer %s", unsafePeer)
	}
	// every connection of a pod is seen on its own node: without that
	// node's agent all of them are missing
	for _, p := range pods {
		if p.Node != "" && len(v.Nodes) > 0 && v.Nodes[p.Node] == nil && !p.Finished() {
			uncovered = append(uncovered, fmt.Sprintf("everything of pod/%s (no data from the agent on node %s)", p.Name, p.Node))
		}
		if e := v.Entities["pod:"+p.UID]; e != nil {
			sip := e.Stats.SIP != nil && len(e.Stats.SIP.Methods) > 0
			if rtp := e.Stats.RTP; sip || (rtp != nil && rtp.PacketsIn+rtp.PacketsOut > 0) {
				uncovered = append(uncovered, fmt.Sprintf("the SIP/RTP traffic of pod/%s (allow its UDP ports by hand)", p.Name))
			}
		}
	}
	sort.Strings(uncovered)
	uncovered = uniq(uncovered)
	if len(uncovered) > 0 && !partial {
		return "", fmt.Errorf("a NetworkPolicy generated from the observed traffic would block: %s", strings.Join(uncovered, "; "))
	}
	for id := range ids {
		if e := v.Entities[id]; e != nil && e.Stats.DNS != nil && e.Stats.DNS.Queries > 0 {
			dns = true
		}
	}

	np := networkingv1.NetworkPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{"generated-by": "kubecapybara"}},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: sel},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
	}
	np.Spec.Ingress = rulesIngress(ingress)
	np.Spec.Egress = rulesEgress(egress)
	if dns {
		udp, tcp := corev1.ProtocolUDP, corev1.ProtocolTCP
		p53 := intstr.FromInt32(53)
		np.Spec.Egress = append(np.Spec.Egress, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{{
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}},
				PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"k8s-app": "kube-dns"}},
			}},
			Ports: []networkingv1.NetworkPolicyPort{{Protocol: &udp, Port: &p53}, {Protocol: &tcp, Port: &p53}},
		})
	}
	out, err := yaml.Marshal(np)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# NetworkPolicy generated by kubecapybara from traffic observed between %s and %s.\n",
		v.From.Format("2006-01-02 15:04"), v.To.Format("15:04 MST"))
	b.WriteString("# Review before applying: traffic that did not happen in this window will be denied.\n")
	b.WriteString("# Only TCP and cluster DNS are observed: add rules for any other UDP traffic (QUIC, syslog, statsd...).\n")
	for _, u := range uncovered {
		b.WriteString("# WOULD BE BLOCKED: " + u + "\n")
	}
	sort.Strings(notes)
	for _, n := range uniq(notes) {
		b.WriteString("#   " + n + "\n")
	}
	b.Write(out)
	return b.String(), nil
}

func uniq(s []string) []string {
	var out []string
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

func sortedKeys(m map[peerKey]networkingv1.NetworkPolicyPeer) []peerKey {
	keys := make([]peerKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].peer != keys[j].peer {
			return keys[i].peer < keys[j].peer
		}
		return keys[i].port.String() < keys[j].port.String()
	})
	return keys
}

func rulesIngress(m map[peerKey]networkingv1.NetworkPolicyPeer) []networkingv1.NetworkPolicyIngressRule {
	byPeer := map[string]*networkingv1.NetworkPolicyIngressRule{}
	var order []string
	for _, k := range sortedKeys(m) {
		r, ok := byPeer[k.peer]
		if !ok {
			r = &networkingv1.NetworkPolicyIngressRule{From: []networkingv1.NetworkPolicyPeer{m[k]}}
			byPeer[k.peer] = r
			order = append(order, k.peer)
		}
		tcp := corev1.ProtocolTCP
		port := k.port
		r.Ports = append(r.Ports, networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: &port})
	}
	var out []networkingv1.NetworkPolicyIngressRule
	for _, p := range order {
		out = append(out, *byPeer[p])
	}
	return out
}

func rulesEgress(m map[peerKey]networkingv1.NetworkPolicyPeer) []networkingv1.NetworkPolicyEgressRule {
	byPeer := map[string]*networkingv1.NetworkPolicyEgressRule{}
	var order []string
	for _, k := range sortedKeys(m) {
		r, ok := byPeer[k.peer]
		if !ok {
			r = &networkingv1.NetworkPolicyEgressRule{To: []networkingv1.NetworkPolicyPeer{m[k]}}
			byPeer[k.peer] = r
			order = append(order, k.peer)
		}
		tcp := corev1.ProtocolTCP
		port := k.port
		r.Ports = append(r.Ports, networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: &port})
	}
	var out []networkingv1.NetworkPolicyEgressRule
	for _, p := range order {
		out = append(out, *byPeer[p])
	}
	return out
}
