// Package client fetches data from kubecapybara agents, either through the
// Kubernetes API server pod proxy (no port-forward needed), from explicit
// agent URLs, or from a saved snapshot bundle.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilnet "k8s.io/apimachinery/pkg/util/net"
	"k8s.io/client-go/kubernetes"

	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
)

// Source provides snapshots, profiles and metadata.
type Source interface {
	// Snapshots returns one snapshot per agent for [from, to]. Lite
	// snapshots omit events, the DNS name cache, listeners, crash reports
	// and startup traces (enough for baselines).
	Snapshots(ctx context.Context, from, to time.Time, lite bool) ([]*model.Snapshot, []error)
	// Profile runs a CPU profile of an entity on a node.
	Profile(ctx context.Context, node, entity string, seconds, hz int) (*model.Profile, error)
	// Counters measures hardware performance counters of an entity.
	Counters(ctx context.Context, node, entity string, seconds int) (*model.Counters, error)
	// Meta returns cluster metadata (nil when unavailable).
	Meta(ctx context.Context) (*k8smeta.Meta, error)
	// PodEvents returns Kubernetes events of a pod (nil when unavailable).
	PodEvents(ctx context.Context, ns, uid string) ([]k8smeta.PodEvent, error)
	// Changes returns cluster changes since a time (nil when unavailable).
	Changes(ctx context.Context, since time.Time) ([]k8smeta.Change, error)
	// Describe returns a short description for status lines.
	Describe() string
}

// Bundle is a portable snapshot export (kubectl capybara snapshot).
type Bundle struct {
	Created   time.Time         `json:"created"`
	From      time.Time         `json:"from"`
	To        time.Time         `json:"to"`
	Snapshots []*model.Snapshot `json:"snapshots"`
	Baseline  []*model.Snapshot `json:"baseline,omitempty"`
	Meta      *k8smeta.Meta     `json:"meta,omitempty"`
}

// ---------------------------------------------------------------- kube

// KubeSource discovers agent pods and talks to them via the API server proxy.
type KubeSource struct {
	CS            kubernetes.Interface
	Namespace     string // agent namespace
	Selector      string // agent pod label selector
	Port          int
	ClusterDomain string
	// TokenSecret is the Secret (in Namespace, key "token") holding the
	// agent API token. Reading it requires RBAC get on that Secret.
	TokenSecret string

	metaMu  sync.Mutex
	meta    *k8smeta.Meta
	metaTTL time.Duration

	tokenCache secretToken
}

// NewKubeSource creates a source for agents deployed in namespace ns.
func NewKubeSource(cs kubernetes.Interface, ns, selector string, port int, clusterDomain, tokenSecret string) *KubeSource {
	return &KubeSource{CS: cs, Namespace: ns, Selector: selector, Port: port, ClusterDomain: clusterDomain, TokenSecret: tokenSecret, metaTTL: 30 * time.Second}
}

func (k *KubeSource) Describe() string { return "cluster agents in namespace " + k.Namespace }

// NodeError is the error of one node: the data of the others is complete.
type NodeError struct {
	Node string
	Err  error
}

func (e *NodeError) Error() string { return e.Err.Error() }
func (e *NodeError) Unwrap() error { return e.Err }

func missingAgent(m k8smeta.MissingAgent) error {
	return &NodeError{m.Node, fmt.Errorf("agent %s (node %s) is not running: %s", m.Pod, m.Node, m.Reason)}
}

// agents returns the agents that run, and an error for each node whose agent
// does not.
func (k *KubeSource) agents(ctx context.Context) ([]*corev1.Pod, []error) {
	pods, err := k.CS.CoreV1().Pods(k.Namespace).List(ctx, metav1.ListOptions{LabelSelector: k.Selector})
	if err != nil {
		return nil, []error{fmt.Errorf("listing agent pods in %s: %w", k.Namespace, err)}
	}
	all := make([]*corev1.Pod, 0, len(pods.Items))
	for i := range pods.Items {
		all = append(all, &pods.Items[i])
	}
	out, missing := k8smeta.SplitAgents(all, time.Now())
	var errs []error
	for _, m := range missing {
		errs = append(errs, missingAgent(m))
	}
	if len(out) == 0 && len(missing) == 0 {
		return nil, []error{fmt.Errorf("no running agents found in namespace %q (selector %q) - is the chart installed in this cluster? If it is in another namespace, pass --agent-namespace", k.Namespace, k.Selector)}
	}
	return out, errs
}

// agentOn returns the agent of a node.
func (k *KubeSource) agentOn(ctx context.Context, node string) (*corev1.Pod, error) {
	agents, errs := k.agents(ctx)
	for _, p := range agents {
		if p.Spec.NodeName == node {
			return p, nil
		}
	}
	for _, err := range errs {
		if e := (*NodeError)(nil); !errors.As(err, &e) || e.Node == node {
			return nil, err
		}
	}
	return nil, fmt.Errorf("no agent running on node %s", node)
}

func (k *KubeSource) get(ctx context.Context, pod, path string, params map[string]string) ([]byte, error) {
	req := k.CS.CoreV1().RESTClient().Get().
		Namespace(k.Namespace).Resource("pods").SubResource("proxy").
		Name(utilnet.JoinSchemeNamePort("http", pod, strconv.Itoa(k.Port))).
		Suffix(path)
	for key, v := range params {
		req = req.Param(key, v)
	}
	t := k.tokenCache.get(ctx, k.CS, k.Namespace, k.TokenSecret)
	if t != "" {
		req = req.SetHeader(TokenHeader, t)
	}
	b, err := req.DoRaw(ctx)
	if apierrors.IsUnauthorized(err) || (err != nil && strings.Contains(string(b), "invalid "+TokenHeader)) {
		k.tokenCache.invalidate(t)
		return nil, fmt.Errorf("agent rejected the request: need read access to secret %s/%s holding the agent token: %w", k.Namespace, k.TokenSecret, err)
	}
	if err != nil {
		return nil, withBody(err, b)
	}
	return b, nil
}

// TokenHeader carries the agent API token (see agent.requireToken).
const TokenHeader = "X-Capybara-Token"

func rangeParams(from, to time.Time, lite bool) map[string]string {
	p := map[string]string{
		"from": strconv.FormatInt(from.Unix(), 10),
		"to":   strconv.FormatInt(to.Unix(), 10),
	}
	if lite {
		p["lite"] = "1"
	}
	return p
}

func (k *KubeSource) Snapshots(ctx context.Context, from, to time.Time, lite bool) ([]*model.Snapshot, []error) {
	agents, errs := k.agents(ctx)
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []*model.Snapshot
	)
	sem := make(chan struct{}, 16)
	for _, p := range agents {
		wg.Add(1)
		go func(p *corev1.Pod) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			raw, err := k.get(ctx, p.Name, "/v1/snapshot", rangeParams(from, to, lite))
			var snap model.Snapshot
			if err == nil {
				err = json.Unmarshal(raw, &snap)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, &NodeError{p.Spec.NodeName, fmt.Errorf("agent %s (node %s): %w", p.Name, p.Spec.NodeName, err)})
				return
			}
			if snap.Node == "" {
				snap.Node = p.Spec.NodeName
			}
			snap.Clean()
			out = append(out, &snap)
		}(p)
	}
	wg.Wait()
	sortSnaps(out)
	return out, errs
}

func (k *KubeSource) Profile(ctx context.Context, node, entity string, seconds, hz int) (*model.Profile, error) {
	p, err := k.agentOn(ctx, node)
	if err != nil {
		return nil, err
	}
	// ProxyGet only issues GETs; the profile endpoint accepts GET too.
	raw, err := k.get(ctx, p.Name, "/v1/profile", map[string]string{
		"entity": entity, "seconds": strconv.Itoa(seconds), "hz": strconv.Itoa(hz),
	})
	if err != nil {
		return nil, err
	}
	var prof model.Profile
	if err := json.Unmarshal(raw, &prof); err != nil {
		return nil, err
	}
	prof.Clean()
	return &prof, nil
}

func (k *KubeSource) Changes(ctx context.Context, since time.Time) ([]k8smeta.Change, error) {
	m, _ := k.Meta(ctx)
	return k8smeta.LoadChanges(ctx, k.CS, m, since)
}

func (k *KubeSource) PodEvents(ctx context.Context, ns, uid string) ([]k8smeta.PodEvent, error) {
	return k8smeta.LoadPodEvents(ctx, k.CS, ns, uid)
}

func (k *KubeSource) Counters(ctx context.Context, node, entity string, seconds int) (*model.Counters, error) {
	p, err := k.agentOn(ctx, node)
	if err != nil {
		return nil, err
	}
	raw, err := k.get(ctx, p.Name, "/v1/counters", map[string]string{"entity": entity, "seconds": strconv.Itoa(seconds)})
	if err != nil {
		return nil, err
	}
	return decode[model.Counters](raw)
}

func (k *KubeSource) Meta(ctx context.Context) (*k8smeta.Meta, error) {
	k.metaMu.Lock()
	defer k.metaMu.Unlock()
	if k.meta != nil && time.Since(k.meta.Loaded) < k.metaTTL {
		return k.meta, nil
	}
	m, err := k8smeta.Load(ctx, k.CS, k.ClusterDomain)
	if err != nil {
		if k.meta != nil {
			return k.meta, nil
		}
		return nil, err
	}
	if k.meta != nil {
		m.KeepGone(k.meta, k8smeta.GoneFor)
	} else {
		// without them deleted pods have no names: nothing else is missing
		gctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = m.LoadGone(gctx, k.CS)
		cancel()
	}
	k.meta = m
	return m, nil
}

// ---------------------------------------------------------------- direct

// DirectSource talks to agents at explicit URLs (e.g. http://node:9876).
type DirectSource struct {
	// EventsFn optionally lists pod events (e.g. with a kube client).
	EventsFn func(ctx context.Context, ns, uid string) ([]k8smeta.PodEvent, error)
	// ChangesFn optionally lists cluster changes.
	ChangesFn func(ctx context.Context, since time.Time) ([]k8smeta.Change, error)
	URLs      []string
	Token     string // agent API token, if the agents require one
	Client    *http.Client
	// MetaSource optionally provides metadata (e.g. a kube client).
	MetaFn func(ctx context.Context) (*k8smeta.Meta, error)
}

func (d *DirectSource) Describe() string { return fmt.Sprintf("%d agent URL(s)", len(d.URLs)) }

func (d *DirectSource) httpc() *http.Client {
	if d.Client != nil {
		return d.Client
	}
	return &http.Client{Timeout: 3 * time.Minute}
}

func (d *DirectSource) fetch(ctx context.Context, base, path string, q url.Values) ([]byte, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	u.Path = path
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if d.Token != "" {
		req.Header.Set(TokenHeader, d.Token)
	}
	resp, err := d.httpc().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s: %s", u.Host, resp.Status, string(b))
	}
	return b, nil
}

func (d *DirectSource) Snapshots(ctx context.Context, from, to time.Time, lite bool) ([]*model.Snapshot, []error) {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		out  []*model.Snapshot
		errs []error
	)
	q := url.Values{}
	for k, v := range rangeParams(from, to, lite) {
		q.Set(k, v)
	}
	for _, base := range d.URLs {
		wg.Add(1)
		go func(base string) {
			defer wg.Done()
			raw, err := d.fetch(ctx, base, "/v1/snapshot", q)
			var snap model.Snapshot
			if err == nil {
				err = json.Unmarshal(raw, &snap)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("agent %s: %w", base, err))
				return
			}
			snap.Clean()
			out = append(out, &snap)
		}(base)
	}
	wg.Wait()
	sortSnaps(out)
	return out, errs
}

func (d *DirectSource) Profile(ctx context.Context, node, entity string, seconds, hz int) (*model.Profile, error) {
	q := url.Values{"entity": {entity}, "seconds": {strconv.Itoa(seconds)}, "hz": {strconv.Itoa(hz)}}
	var lastErr error
	for _, base := range d.URLs {
		// find the agent for the node
		raw, err := d.fetch(ctx, base, "/v1/status", nil)
		if err != nil {
			lastErr = err
			continue
		}
		var st struct {
			Node string `json:"node"`
		}
		_ = json.Unmarshal(raw, &st)
		if node != "" && st.Node != node && len(d.URLs) > 1 {
			continue
		}
		raw, err = d.fetch(ctx, base, "/v1/profile", q)
		if err != nil {
			return nil, err
		}
		var prof model.Profile
		err = json.Unmarshal(raw, &prof)
		prof.Clean()
		return &prof, err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no agent for node %s", node)
	}
	return nil, lastErr
}

func (d *DirectSource) Changes(ctx context.Context, since time.Time) ([]k8smeta.Change, error) {
	if d.ChangesFn != nil {
		return d.ChangesFn(ctx, since)
	}
	return nil, nil
}

func (d *DirectSource) PodEvents(ctx context.Context, ns, uid string) ([]k8smeta.PodEvent, error) {
	if d.EventsFn != nil {
		return d.EventsFn(ctx, ns, uid)
	}
	return nil, nil
}

func (d *DirectSource) Counters(ctx context.Context, node, entity string, seconds int) (*model.Counters, error) {
	q := url.Values{"entity": {entity}, "seconds": {strconv.Itoa(seconds)}}
	var lastErr error
	for _, base := range d.URLs {
		raw, err := d.fetch(ctx, base, "/v1/status", nil)
		if err != nil {
			lastErr = err
			continue
		}
		var st struct {
			Node string `json:"node"`
		}
		_ = json.Unmarshal(raw, &st)
		if node != "" && st.Node != node && len(d.URLs) > 1 {
			continue
		}
		raw, err = d.fetch(ctx, base, "/v1/counters", q)
		if err != nil {
			return nil, err
		}
		return decode[model.Counters](raw)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no agent for node %s", node)
	}
	return nil, lastErr
}

func (d *DirectSource) Meta(ctx context.Context) (*k8smeta.Meta, error) {
	if d.MetaFn != nil {
		return d.MetaFn(ctx)
	}
	return nil, nil
}

// ---------------------------------------------------------------- file

// FileSource replays a saved bundle.
type FileSource struct {
	Path   string
	bundle *Bundle
}

// NewFileSource loads a bundle from disk.
func NewFileSource(path string) (*FileSource, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bundle Bundle
	if err := json.Unmarshal(b, &bundle); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if bundle.Meta != nil {
		bundle.Meta.Index()
	}
	for _, s := range append(append([]*model.Snapshot{}, bundle.Snapshots...), bundle.Baseline...) {
		if s != nil {
			s.Clean()
		}
	}
	return &FileSource{Path: path, bundle: &bundle}, nil
}

func (f *FileSource) Describe() string {
	return fmt.Sprintf("snapshot %s (%s)", f.Path, f.bundle.Created.Format(time.RFC3339))
}

// Bundle returns the loaded bundle.
func (f *FileSource) Bundle() *Bundle { return f.bundle }

// Snapshots returns what the bundle holds, whatever the range: the window,
// or the baseline (maybe none) for lite, which is what that is asked with.
func (f *FileSource) Snapshots(ctx context.Context, from, to time.Time, lite bool) ([]*model.Snapshot, []error) {
	if lite {
		return f.bundle.Baseline, nil
	}
	return f.bundle.Snapshots, nil
}

func (f *FileSource) Profile(context.Context, string, string, int, int) (*model.Profile, error) {
	return nil, errors.New("profiling is not available when reading from a snapshot file")
}

func (f *FileSource) Meta(context.Context) (*k8smeta.Meta, error) { return f.bundle.Meta, nil }

func (f *FileSource) Counters(context.Context, string, string, int) (*model.Counters, error) {
	return nil, errors.New("hardware counters are not available when reading from a snapshot file")
}

func (f *FileSource) Changes(context.Context, time.Time) ([]k8smeta.Change, error) { return nil, nil }

func (f *FileSource) PodEvents(context.Context, string, string) ([]k8smeta.PodEvent, error) {
	return nil, nil
}

// decode returns what an API answered.
func decode[T any](b []byte) (*T, error) {
	v := new(T)
	if err := json.Unmarshal(b, v); err != nil {
		return nil, err
	}
	return v, nil
}

func sortSnaps(s []*model.Snapshot) {
	sort.Slice(s, func(i, j int) bool { return s[i].Node < s[j].Node })
}
