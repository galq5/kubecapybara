// Package k8smeta loads the Kubernetes metadata needed to turn raw IPs and
// pod UIDs reported by agents into names, workloads, nodes and zones.
package k8smeta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/galq5/kubecapybara/internal/model"
)

// Meta is a point-in-time view of cluster metadata. It is serialisable so
// it can be embedded in snapshot bundles.
type Meta struct {
	Loaded        time.Time              `json:"loaded"`
	ClusterDomain string                 `json:"clusterDomain"`
	Pods          map[string]*Pod        `json:"pods"` // by UID
	Services      []*Service             `json:"services"`
	Nodes         map[string]*Node       `json:"nodes"`       // by name
	ReplicaSets   map[string]*ReplicaSet `json:"replicaSets"` // ns/name
	Deployments   map[string]*Deployment `json:"deployments"` // ns/name
	APIServerIPs  []string               `json:"apiServerIPs,omitempty"`
	// Gone are the pods deleted a short while ago, by UID: see KeepGone.
	Gone map[string]*GonePod `json:"gone,omitempty"`

	podsByIP     map[string][]ipUse
	svcByIP      map[string]*Service
	svcByKey     map[string]*Service
	nodesByIP    map[string]*Node
	apiServerIPs map[string]bool
}

// Pod is the subset of a pod we need.
type Pod struct {
	UID          string               `json:"uid"`
	Namespace    string               `json:"namespace"`
	Name         string               `json:"name"`
	Node         string               `json:"node"`
	IP           string               `json:"ip"`
	IPs          []string             `json:"ips,omitempty"`
	HostNetwork  bool                 `json:"hostNetwork,omitempty"`
	Labels       map[string]string    `json:"labels,omitempty"`
	OwnerKind    string               `json:"ownerKind,omitempty"`
	OwnerName    string               `json:"ownerName,omitempty"`
	Workload     string               `json:"workload"` // e.g. Deployment/payments
	TemplateHash string               `json:"templateHash,omitempty"`
	Phase        string               `json:"phase"`
	Created      time.Time            `json:"created"`
	Started      time.Time            `json:"started,omitempty"`
	Deleting     bool                 `json:"deleting,omitempty"`
	Conditions   map[string]time.Time `json:"conditions,omitempty"` // type -> lastTransition (only True)
	Containers   []Container          `json:"containers"`
	DNSPolicy    string               `json:"dnsPolicy,omitempty"`
	Ndots        string               `json:"ndots,omitempty"`
}

// Container is the subset of a container (spec + status) we need.
type Container struct {
	Name            string           `json:"name"`
	ID              string           `json:"id,omitempty"`
	Image           string           `json:"image,omitempty"`
	Ports           []int32          `json:"ports,omitempty"`
	PortNames       map[string]int32 `json:"portNames,omitempty"` // containerPort name -> number
	Ready           bool             `json:"ready"`
	Restarts        int32            `json:"restarts"`
	State           string           `json:"state,omitempty"`
	StateReason     string           `json:"stateReason,omitempty"`
	StartedAt       time.Time        `json:"startedAt,omitempty"`
	LastReason      string           `json:"lastReason,omitempty"`
	LastExitCode    int32            `json:"lastExitCode,omitempty"`
	LastFinished    time.Time        `json:"lastFinished,omitempty"`
	MemLimit        int64            `json:"memLimit,omitempty"`
	CPULimitMilli   int64            `json:"cpuLimitMilli,omitempty"`
	MemRequest      int64            `json:"memRequest,omitempty"`
	CPURequestMilli int64            `json:"cpuRequestMilli,omitempty"`
	// Init is an init container that runs to completion before the
	// others start. A native sidecar (an init container with restartPolicy
	// Always) runs alongside them for the life of the pod: Sidecar, not Init.
	Init    bool    `json:"init,omitempty"`
	Sidecar bool    `json:"sidecar,omitempty"`
	Probes  []Probe `json:"probes,omitempty"`
}

// Probe describes a liveness/readiness/startup probe.
type Probe struct {
	Kind   string `json:"kind"` // liveness readiness startup
	Type   string `json:"type"` // http tcp exec grpc
	Port   int32  `json:"port,omitempty"`
	Path   string `json:"path,omitempty"`
	Period int32  `json:"period,omitempty"`
	Delay  int32  `json:"delay,omitempty"`
}

// Service is the subset of a service we need.
type Service struct {
	Namespace  string            `json:"namespace"`
	Name       string            `json:"name"`
	ClusterIPs []string          `json:"clusterIPs,omitempty"`
	Type       string            `json:"type"`
	Selector   map[string]string `json:"selector,omitempty"`
	Ports      []ServicePort     `json:"ports,omitempty"`
}

// ServicePort maps a service port to a target port.
type ServicePort struct {
	Name       string `json:"name,omitempty"`
	Port       int32  `json:"port"`
	TargetPort string `json:"targetPort,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

// Node is the subset of a node we need.
type Node struct {
	Name    string    `json:"name"`
	IPs     []string  `json:"ips"`
	Zone    string    `json:"zone,omitempty"`
	Region  string    `json:"region,omitempty"`
	Created time.Time `json:"created,omitempty"`
}

// ReplicaSet links pods to deployments.
type ReplicaSet struct {
	Namespace  string    `json:"namespace"`
	Name       string    `json:"name"`
	Deployment string    `json:"deployment,omitempty"`
	Revision   string    `json:"revision,omitempty"`
	History    string    `json:"history,omitempty"` // earlier revisions, when it was rolled back to: "3,5"
	Hash       string    `json:"hash,omitempty"`
	Created    time.Time `json:"created"`
}

// Deployment is the subset of a deployment we need.
type Deployment struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Revision  string            `json:"revision,omitempty"`
	Selector  map[string]string `json:"selector,omitempty"`
}

// Objects are the API objects metadata is built from (from LIST calls or
// informer caches).
type Objects struct {
	Nodes       []*corev1.Node
	Pods        []*corev1.Pod
	Services    []*corev1.Service
	ReplicaSets []*appsv1.ReplicaSet
	Deployments []*appsv1.Deployment
	// APIServer holds the EndpointSlices of the default/kubernetes Service.
	APIServer []*discoveryv1.EndpointSlice
}

// Load reads the metadata from the API server.
func Load(ctx context.Context, cs kubernetes.Interface, clusterDomain string) (*Meta, error) {
	var o Objects
	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	for i := range nodes.Items {
		o.Nodes = append(o.Nodes, &nodes.Items[i])
	}
	pods, err := cs.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	for i := range pods.Items {
		o.Pods = append(o.Pods, &pods.Items[i])
	}
	svcs, err := cs.CoreV1().Services("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	for i := range svcs.Items {
		o.Services = append(o.Services, &svcs.Items[i])
	}
	// optional: workload ownership (RBAC may forbid; degrade gracefully)
	if rss, err := cs.AppsV1().ReplicaSets("").List(ctx, metav1.ListOptions{}); err == nil {
		for i := range rss.Items {
			o.ReplicaSets = append(o.ReplicaSets, &rss.Items[i])
		}
	}
	if deps, err := cs.AppsV1().Deployments("").List(ctx, metav1.ListOptions{}); err == nil {
		for i := range deps.Items {
			o.Deployments = append(o.Deployments, &deps.Items[i])
		}
	}
	if slices, err := cs.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{LabelSelector: "kubernetes.io/service-name=kubernetes"}); err == nil {
		for i := range slices.Items {
			o.APIServer = append(o.APIServer, &slices.Items[i])
		}
	}
	return FromObjects(o, clusterDomain), nil
}

// FromObjects builds and indexes metadata from API objects.
func FromObjects(o Objects, clusterDomain string) *Meta {
	m := &Meta{
		Loaded:        time.Now(),
		ClusterDomain: clusterDomain,
		Pods:          map[string]*Pod{},
		Nodes:         map[string]*Node{},
		ReplicaSets:   map[string]*ReplicaSet{},
		Deployments:   map[string]*Deployment{},
	}
	for _, n := range o.Nodes {
		node := &Node{
			Name:    n.Name,
			Zone:    firstLabel(n.Labels, "topology.kubernetes.io/zone", "failure-domain.beta.kubernetes.io/zone"),
			Region:  firstLabel(n.Labels, "topology.kubernetes.io/region", "failure-domain.beta.kubernetes.io/region"),
			Created: n.CreationTimestamp.Time,
		}
		for _, a := range n.Status.Addresses {
			if a.Type == corev1.NodeInternalIP || a.Type == corev1.NodeExternalIP {
				node.IPs = append(node.IPs, a.Address)
			}
		}
		m.Nodes[n.Name] = node
	}
	for _, p := range o.Pods {
		pod := convertPod(p)
		m.Pods[pod.UID] = pod
	}
	for _, s := range o.Services {
		svc := &Service{Namespace: s.Namespace, Name: s.Name, Type: string(s.Spec.Type), Selector: s.Spec.Selector}
		for _, ip := range s.Spec.ClusterIPs {
			if ip != "" && ip != corev1.ClusterIPNone {
				svc.ClusterIPs = append(svc.ClusterIPs, ip)
			}
		}
		for _, p := range s.Spec.Ports {
			target := p.TargetPort.String()
			if p.TargetPort.Type == intstr.Int && p.TargetPort.IntVal == 0 && p.TargetPort.StrVal == "" {
				target = fmt.Sprint(p.Port)
			}
			svc.Ports = append(svc.Ports, ServicePort{Name: p.Name, Port: p.Port, TargetPort: target, Protocol: string(p.Protocol)})
		}
		m.Services = append(m.Services, svc)
	}
	sort.Slice(m.Services, func(i, j int) bool {
		a, b := m.Services[i], m.Services[j]
		return a.Namespace+"/"+a.Name < b.Namespace+"/"+b.Name
	})
	for _, rs := range o.ReplicaSets {
		m.addRS(rs)
	}
	for _, d := range o.Deployments {
		dep := &Deployment{Namespace: d.Namespace, Name: d.Name, Revision: d.Annotations[AnnRevision]}
		if d.Spec.Selector != nil {
			dep.Selector = d.Spec.Selector.MatchLabels
		}
		m.Deployments[d.Namespace+"/"+d.Name] = dep
	}
	seen := map[string]bool{}
	for _, sl := range o.APIServer {
		for _, ep := range sl.Endpoints {
			for _, a := range ep.Addresses {
				if !seen[a] {
					seen[a] = true
					m.APIServerIPs = append(m.APIServerIPs, a)
				}
			}
		}
	}
	sort.Strings(m.APIServerIPs)
	m.Index()
	return m
}

// Annotations of the Deployment controller that Meta is made from.
const (
	AnnRevision        = "deployment.kubernetes.io/revision"
	AnnRevisionHistory = "deployment.kubernetes.io/revision-history"
)

func (m *Meta) addRS(rs *appsv1.ReplicaSet) {
	r := &ReplicaSet{
		Namespace: rs.Namespace,
		Name:      rs.Name,
		Revision:  rs.Annotations[AnnRevision],
		History:   rs.Annotations[AnnRevisionHistory],
		Hash:      rs.Labels["pod-template-hash"],
		Created:   rs.CreationTimestamp.Time,
	}
	for _, o := range rs.OwnerReferences {
		if o.Kind == "Deployment" {
			r.Deployment = o.Name
		}
	}
	m.ReplicaSets[rs.Namespace+"/"+rs.Name] = r
}

func firstLabel(l map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := l[k]; v != "" {
			return v
		}
	}
	return ""
}

// AnnMirror marks the API object of a static pod (the control plane of
// kubeadm) and holds the UID the kubelet runs the pod with.
const AnnMirror = corev1.MirrorPodAnnotationKey

// uidOf returns the UID the node knows a pod by: that of its cgroup and its
// events. The object the kubelet makes for a static pod has another one.
func uidOf(p *corev1.Pod) string {
	if uid := p.Annotations[AnnMirror]; uid != "" {
		return uid
	}
	return string(p.UID)
}

func convertPod(p *corev1.Pod) *Pod {
	pod := &Pod{
		UID:          uidOf(p),
		Namespace:    p.Namespace,
		Name:         p.Name,
		Node:         p.Spec.NodeName,
		IP:           p.Status.PodIP,
		HostNetwork:  p.Spec.HostNetwork,
		Labels:       p.Labels,
		TemplateHash: p.Labels["pod-template-hash"],
		Phase:        string(p.Status.Phase),
		Created:      p.CreationTimestamp.Time,
		Deleting:     p.DeletionTimestamp != nil,
		Conditions:   map[string]time.Time{},
		DNSPolicy:    string(p.Spec.DNSPolicy),
	}
	for _, ip := range p.Status.PodIPs {
		pod.IPs = append(pod.IPs, ip.IP)
	}
	if p.Status.StartTime != nil {
		pod.Started = p.Status.StartTime.Time
	}
	if p.Spec.DNSConfig != nil {
		for _, o := range p.Spec.DNSConfig.Options {
			if o.Name == "ndots" && o.Value != nil {
				pod.Ndots = *o.Value
			}
		}
	}
	for _, c := range p.Status.Conditions {
		if c.Status == corev1.ConditionTrue {
			pod.Conditions[string(c.Type)] = c.LastTransitionTime.Time
		}
	}
	for _, o := range p.OwnerReferences {
		if o.Controller != nil && *o.Controller {
			pod.OwnerKind, pod.OwnerName = o.Kind, o.Name
		}
	}
	pod.Workload = workloadOf(pod)

	status := map[string]corev1.ContainerStatus{}
	for _, cs := range append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...) {
		status[cs.Name] = cs
	}
	add := func(c corev1.Container, init bool) {
		sidecar := init && c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways
		ct := Container{Name: c.Name, Image: c.Image, Init: init && !sidecar, Sidecar: sidecar}
		for _, port := range c.Ports {
			ct.Ports = append(ct.Ports, port.ContainerPort)
			if port.Name != "" {
				if ct.PortNames == nil {
					ct.PortNames = map[string]int32{}
				}
				ct.PortNames[port.Name] = port.ContainerPort
			}
		}
		if q, ok := c.Resources.Limits[corev1.ResourceMemory]; ok {
			ct.MemLimit = q.Value()
		}
		if q, ok := c.Resources.Limits[corev1.ResourceCPU]; ok {
			ct.CPULimitMilli = q.MilliValue()
		}
		if q, ok := c.Resources.Requests[corev1.ResourceMemory]; ok {
			ct.MemRequest = q.Value()
		}
		if q, ok := c.Resources.Requests[corev1.ResourceCPU]; ok {
			ct.CPURequestMilli = q.MilliValue()
		}
		for kind, pr := range map[string]*corev1.Probe{"liveness": c.LivenessProbe, "readiness": c.ReadinessProbe, "startup": c.StartupProbe} {
			if pr == nil {
				continue
			}
			probe := Probe{Kind: kind, Period: pr.PeriodSeconds, Delay: pr.InitialDelaySeconds}
			switch {
			case pr.HTTPGet != nil:
				probe.Type, probe.Path = "http", pr.HTTPGet.Path
				probe.Port = resolvePort(c, pr.HTTPGet.Port.String())
			case pr.TCPSocket != nil:
				probe.Type = "tcp"
				probe.Port = resolvePort(c, pr.TCPSocket.Port.String())
			case pr.GRPC != nil:
				probe.Type, probe.Port = "grpc", pr.GRPC.Port
			case pr.Exec != nil:
				probe.Type = "exec"
			}
			ct.Probes = append(ct.Probes, probe)
		}
		sort.Slice(ct.Probes, func(i, j int) bool { return ct.Probes[i].Kind < ct.Probes[j].Kind })
		if st, ok := status[c.Name]; ok {
			ct.ID = trimRuntime(st.ContainerID)
			ct.Ready = st.Ready
			ct.Restarts = st.RestartCount
			switch {
			case st.State.Running != nil:
				ct.State = "running"
				ct.StartedAt = st.State.Running.StartedAt.Time
			case st.State.Waiting != nil:
				ct.State = "waiting"
				ct.StateReason = st.State.Waiting.Reason
			case st.State.Terminated != nil:
				ct.State = "terminated"
				ct.StateReason = st.State.Terminated.Reason
			}
			if t := st.LastTerminationState.Terminated; t != nil {
				ct.LastReason = t.Reason
				ct.LastExitCode = t.ExitCode
				ct.LastFinished = t.FinishedAt.Time
			}
		}
		pod.Containers = append(pod.Containers, ct)
	}
	for _, c := range p.Spec.InitContainers {
		add(c, true)
	}
	for _, c := range p.Spec.Containers {
		add(c, false)
	}
	return pod
}

func resolvePort(c corev1.Container, port string) int32 {
	for _, p := range c.Ports {
		if p.Name == port {
			return p.ContainerPort
		}
	}
	var n int32
	fmt.Sscanf(port, "%d", &n)
	return n
}

func trimRuntime(id string) string {
	if i := strings.Index(id, "://"); i >= 0 {
		return id[i+3:]
	}
	return id
}

func workloadOf(p *Pod) string {
	switch p.OwnerKind {
	case "":
		return "Pod/" + p.Name
	case "ReplicaSet":
		if p.TemplateHash != "" && strings.HasSuffix(p.OwnerName, "-"+p.TemplateHash) {
			return "Deployment/" + strings.TrimSuffix(p.OwnerName, "-"+p.TemplateHash)
		}
		return "ReplicaSet/" + p.OwnerName
	case "Job":
		// CronJob jobs are named <cronjob>-<timestamp>
		if i := strings.LastIndexByte(p.OwnerName, '-'); i > 0 && len(p.OwnerName)-i == 9 && allDigits(p.OwnerName[i+1:]) {
			return "CronJob/" + p.OwnerName[:i]
		}
	}
	return p.OwnerKind + "/" + p.OwnerName
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// PodEvent is a Kubernetes Event about a pod (Scheduled, Pulling, Pulled...).
type PodEvent struct {
	Reason  string    `json:"reason"`
	Message string    `json:"message"`
	Type    string    `json:"type"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Count   int32     `json:"count"`
}

// LoadPodEvents lists the events of a pod, oldest first.
func LoadPodEvents(ctx context.Context, cs kubernetes.Interface, ns, uid string) ([]PodEvent, error) {
	list, err := cs.CoreV1().Events(ns).List(ctx, metav1.ListOptions{FieldSelector: "involvedObject.uid=" + uid})
	if err != nil {
		return nil, err
	}
	var out []PodEvent
	for _, e := range list.Items {
		first, last := eventTimes(&e)
		out = append(out, PodEvent{Reason: model.CleanText(e.Reason), Message: model.CleanText(e.Message), Type: e.Type, First: first, Last: last, Count: e.Count})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].First.Before(out[j].First) })
	return out, nil
}

// ContainerPort resolves a named containerPort of the pod.
func (p *Pod) ContainerPort(name string) (uint16, bool) {
	for _, c := range p.Containers {
		if n, ok := c.PortNames[name]; ok && n > 0 && n <= 65535 {
			return uint16(n), true
		}
	}
	return 0, false
}

// TargetPort resolves a named Service target port on the pod. Metadata
// saved by older versions has no port names: a single declared port is
// unambiguous.
func (p *Pod) TargetPort(name string) (uint16, bool) {
	if n, ok := p.ContainerPort(name); ok {
		return n, true
	}
	var only int32
	for _, c := range p.Containers {
		if len(c.PortNames) > 0 {
			return 0, false
		}
		for _, n := range c.Ports {
			if only != 0 {
				return 0, false
			}
			only = n
		}
	}
	return uint16(only), only > 0 && only <= 65535
}

// Finished reports whether the pod ran to completion (a Job's pod, an
// evicted one): it stays listed but holds no resources.
func (p *Pod) Finished() bool { return p.Phase == "Succeeded" || p.Phase == "Failed" }

// Requests sums the CPU (millicores) and memory requests and limits of
// the containers that run for the life of the pod (regular containers and
// native sidecars).
func (p *Pod) Requests() (cpuReq, cpuLim, memReq, memLim int64) {
	for _, c := range p.Containers {
		if c.Init {
			continue
		}
		cpuReq += c.CPURequestMilli
		cpuLim += c.CPULimitMilli
		memReq += c.MemRequest
		memLim += c.MemLimit
	}
	return
}

// Index builds the lookup tables. It must be called after deserialising.
func (m *Meta) Index() {
	m.indexIPs()
	m.svcByIP = map[string]*Service{}
	m.svcByKey = map[string]*Service{}
	m.nodesByIP = map[string]*Node{}
	m.apiServerIPs = map[string]bool{}
	for _, ip := range m.APIServerIPs {
		m.apiServerIPs[ip] = true
	}
	for _, s := range m.Services {
		m.svcByKey[s.Namespace+"/"+s.Name] = s
		for _, ip := range s.ClusterIPs {
			m.svcByIP[ip] = s
		}
		if s.Namespace == "default" && s.Name == "kubernetes" {
			for _, ip := range s.ClusterIPs {
				m.apiServerIPs[ip] = true
			}
		}
	}
	for _, n := range m.Nodes {
		for _, ip := range n.IPs {
			m.nodesByIP[ip] = n
		}
	}
}

// ServiceByIP returns the service with a cluster IP.
func (m *Meta) ServiceByIP(ip string) *Service { return m.svcByIP[ip] }

// Service returns a service by namespace/name.
func (m *Meta) Service(ns, name string) *Service { return m.svcByKey[ns+"/"+name] }

// NodeByIP returns the node with an address.
func (m *Meta) NodeByIP(ip string) *Node { return m.nodesByIP[ip] }

// IsAPIServer reports whether ip belongs to the Kubernetes API server.
func (m *Meta) IsAPIServer(ip string) bool { return m.apiServerIPs[ip] }

// ZoneOf returns the zone of a node.
func (m *Meta) ZoneOf(node string) string {
	if n, ok := m.Nodes[node]; ok {
		return n.Zone
	}
	return ""
}

// FindPods returns pods matching "name", "ns/name" or a name prefix.
func (m *Meta) FindPods(ns, query string) []*Pod {
	if i := strings.IndexByte(query, '/'); i > 0 && !strings.Contains(query[:i], "=") {
		ns, query = query[:i], query[i+1:]
	}
	var exact, prefix []*Pod
	for _, p := range m.Pods {
		if ns != "" && p.Namespace != ns {
			continue
		}
		switch {
		case p.Name == query || p.UID == query:
			exact = append(exact, p)
		case strings.HasPrefix(p.Name, query):
			prefix = append(prefix, p)
		}
	}
	out := exact
	if len(out) == 0 {
		out = prefix
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// PodsOfService returns the pods selected by a service.
func (m *Meta) PodsOfService(s *Service) []*Pod {
	if len(s.Selector) == 0 {
		return nil
	}
	var out []*Pod
	for _, p := range m.Pods {
		if p.Namespace == s.Namespace && matches(s.Selector, p.Labels) {
			out = append(out, p)
		}
	}
	return out
}

// Selects reports whether the service selects a pod.
func (s *Service) Selects(p *Pod) bool {
	return len(s.Selector) > 0 && p.Namespace == s.Namespace && matches(s.Selector, p.Labels)
}

// ServicesOfPod returns the services selecting a pod.
func (m *Meta) ServicesOfPod(p *Pod) []*Service {
	var out []*Service
	for _, s := range m.Services {
		if s.Namespace == p.Namespace && len(s.Selector) > 0 && matches(s.Selector, p.Labels) {
			out = append(out, s)
		}
	}
	return out
}

func matches(sel, labels map[string]string) bool {
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// Matches reports whether labels satisfy a selector.
func Matches(sel, labels map[string]string) bool { return matches(sel, labels) }

// Change is something that changed in the cluster (for incident timelines).
type Change struct {
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"` // rollout, scale, config, node, eviction, restart, scheduling, probe...
	Namespace string    `json:"namespace,omitempty"`
	Name      string    `json:"name"`
	Text      string    `json:"text"`
	Warning   bool      `json:"warning,omitempty"`
}

var changeReasons = map[string]string{
	"ScalingReplicaSet": "scale", "SuccessfulRescale": "autoscale", "Killing": "kill", "Evicted": "eviction",
	"BackOff": "restart", "Unhealthy": "probe", "FailedScheduling": "scheduling", "NodeNotReady": "node",
	"NodeReady": "node", "RegisteredNode": "node", "RemovingNode": "node", "Preempting": "eviction",
	"OOMKilling": "oom", "FailedCreatePodSandBox": "sandbox", "FailedMount": "volume", "Rebooted": "node",
	"NodeHasDiskPressure": "node", "NodeHasMemoryPressure": "node", "EvictionThresholdMet": "node",
}

// configMaps lists the metadata of all ConfigMaps: their contents can be
// hundreds of megabytes.
func configMaps(ctx context.Context, cs kubernetes.Interface) ([]metav1.PartialObjectMetadata, error) {
	rc, _ := cs.CoreV1().RESTClient().(*rest.RESTClient)
	if rc == nil { // a fake clientset
		return nil, errors.New("no REST client")
	}
	var out []metav1.PartialObjectMetadata
	for next := ""; ; {
		req := rc.Get().Resource("configmaps").Param("limit", "500").
			SetHeader("Accept", "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json")
		if next != "" {
			req.Param("continue", next)
		}
		b, err := req.DoRaw(ctx)
		if err != nil {
			return out, err
		}
		var page metav1.PartialObjectMetadataList
		if err := json.Unmarshal(b, &page); err != nil {
			return out, err
		}
		out = append(out, page.Items...)
		if next = page.Continue; next == "" {
			return out, nil
		}
	}
}

// LoadChanges returns cluster changes since a time: interesting events,
// ConfigMap updates, rollouts and rollbacks, and new nodes. Older
// changes than the API server's event retention (1h by default) are lost.
func LoadChanges(ctx context.Context, cs kubernetes.Interface, m *Meta, since time.Time) ([]Change, error) {
	var out []Change
	evs, err := cs.CoreV1().Events("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list events: %w", err)
	}
	for _, e := range evs.Items {
		kind, ok := changeReasons[e.Reason]
		if !ok {
			continue
		}
		_, t := eventTimes(&e)
		if t.Before(since) {
			continue
		}
		text := e.Reason + ": " + model.CleanText(e.Message)
		if e.Count > 1 {
			text += fmt.Sprintf(" (×%d)", e.Count)
		}
		out = append(out, Change{Time: t, Kind: kind, Namespace: e.InvolvedObject.Namespace, Name: e.InvolvedObject.Kind + "/" + e.InvolvedObject.Name,
			Text: text, Warning: e.Type == "Warning"})
	}
	if cms, err := configMaps(ctx, cs); err == nil {
		for _, c := range cms {
			var last time.Time
			for _, mf := range c.ManagedFields {
				if mf.Time != nil && mf.Time.After(last) {
					last = mf.Time.Time
				}
			}
			if !last.Before(since) && last.After(c.CreationTimestamp.Time) {
				out = append(out, Change{Time: last, Kind: "config", Namespace: c.Namespace, Name: "ConfigMap/" + c.Name, Text: "ConfigMap " + c.Namespace + "/" + c.Name + " updated"})
			}
		}
	}
	if m != nil {
		out = append(out, reusedRollouts(evs.Items, m, since)...)
		for _, rs := range m.ReplicaSets {
			if !rs.Created.Before(since) && rs.Deployment != "" {
				out = append(out, Change{Time: rs.Created, Kind: "rollout", Namespace: rs.Namespace, Name: "Deployment/" + rs.Deployment,
					Text: fmt.Sprintf("rollout of deployment %s/%s (revision %s)", rs.Namespace, rs.Deployment, rs.firstRevision())})
			}
		}
		for _, n := range m.Nodes {
			if !n.Created.IsZero() && !n.Created.Before(since) {
				out = append(out, Change{Time: n.Created, Kind: "node", Name: "Node/" + n.Name, Text: "node " + n.Name + " joined the cluster"})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}
