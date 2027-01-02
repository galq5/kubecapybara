// Package controller keeps CapyFinding custom resources in sync with the
// doctor's findings (kubectl get capyfindings -A) and sends notifications
// when findings fire or resolve.
package controller

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/galq5/kubecapybara/internal/analysis"
	"github.com/galq5/kubecapybara/internal/client"
	"github.com/galq5/kubecapybara/internal/k8smeta"
)

// GVR of the CapyFinding resource.
var GVR = schema.GroupVersionResource{Group: "capybara.dev", Version: "v1alpha1", Resource: "capyfindings"}

const (
	labelInstance = "capybara.dev/instance"
	labelManaged  = "capybara.dev/managed"
	labelRule     = "capybara.dev/rule"
	labelSeverity = "capybara.dev/severity"

	// annNotify lists who was not told yet that a finding is in its state.
	annNotify = "capybara.dev/notify"

	stateActive   = "Active"
	stateResolved = "Resolved"
)

// Config configures the controller.
type Config struct {
	Namespace    string // namespace for findings not tied to a pod
	Instance     string // stable controller installation identity
	Cluster      string // name used in notifications
	Interval     time.Duration
	Window       time.Duration
	Baseline     time.Duration
	ResolveAfter time.Duration // a finding not seen for this long is resolved
	KeepResolved time.Duration // resolved findings are deleted after this
	MinSeverity  analysis.Severity
	SLOs         []analysis.SLO
	Options      analysis.Options
}

// Controller reconciles findings.
type Controller struct {
	cfg       Config
	src       client.Source
	dyn       dynamic.Interface
	notifiers map[string]Notifier // by the name annNotify has for them
	log       *slog.Logger
	now       func() time.Time
	instance  string
	lastMeta  *k8smeta.Meta
}

// New creates a controller.
func New(cfg Config, src client.Source, dyn dynamic.Interface, n Notifier, log *slog.Logger) *Controller {
	if cfg.ResolveAfter == 0 {
		cfg.ResolveAfter = 10 * time.Minute
	}
	if cfg.KeepResolved == 0 {
		cfg.KeepResolved = time.Hour
	}
	if cfg.Instance == "" {
		cfg.Instance = cfg.Namespace
	}
	id := sha256.Sum256([]byte(cfg.Instance))
	c := &Controller{instance: fmt.Sprintf("%x", id[:16]), cfg: cfg, src: src, dyn: dyn, notifiers: map[string]Notifier{}, log: log, now: time.Now}
	all, ok := n.(Multi)
	if !ok && n != nil {
		all = Multi{n}
	}
	for _, x := range all {
		base := "notifier"
		if w, ok := x.(*Webhook); ok {
			base = w.name()
		}
		name := base
		for i := 2; c.notifiers[name] != nil; i++ {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		c.notifiers[name] = x
	}
	return c
}

// Run reconciles every Interval until ctx is cancelled.
func (c *Controller) Run(ctx context.Context) error {
	// During a Helm upgrade the controller, hub and agents roll at the same
	// time. Do not log warnings immediately when the hub/agents are still
	// starting: retry quietly for a short grace period until the first
	// complete reconciliation, then run on the regular interval.
	backoff := time.Second
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := c.runOnce(ctx, true)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil
		}
		if time.Now().After(deadline) {
			c.log.Warn("reconcile failed", "err", err)
			break
		}
		c.log.Debug("controller waiting for agents and hub", "err", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < 5*time.Second {
			backoff *= 2
			if backoff > 5*time.Second {
				backoff = 5 * time.Second
			}
		}
	}
	interval := c.cfg.Interval
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if err := c.runOnce(ctx, false); err != nil {
			c.log.Warn("reconcile failed", "err", err)
		}
	}
}

// RunOnce evaluates the doctor and reconciles once.
func (c *Controller) RunOnce(ctx context.Context) error {
	return c.runOnce(ctx, false)
}

func (c *Controller) runOnce(ctx context.Context, quiet bool) error {
	to := c.now()
	from := to.Add(-c.cfg.Window)
	snaps, errs := c.src.Snapshots(ctx, from, to, false)
	for _, e := range errs {
		if !quiet {
			c.log.Warn("agent", "err", e)
		}
	}
	if len(snaps) == 0 {
		if len(errs) > 0 {
			return fmt.Errorf("no data from agents: %w", errors.Join(errs...))
		}
		return errors.New("no data from agents")
	}
	meta, err := c.src.Meta(ctx)
	if err != nil {
		return err
	}
	if meta != nil {
		meta.KeepGone(c.lastMeta, k8smeta.GoneFor)
		c.lastMeta = meta
	}
	v := analysis.Build(snaps, meta, c.cfg.Options)
	var base *analysis.View
	if c.cfg.Baseline > 0 {
		if bs, _ := c.src.Snapshots(ctx, from.Add(-c.cfg.Baseline), from, true); len(bs) > 0 {
			base = analysis.Build(bs, meta, c.cfg.Options)
			if base.From.Before(from.Add(-c.cfg.Baseline)) {
				base.From = from.Add(-c.cfg.Baseline)
			}
			if base.To.After(from) {
				base.To = from
			}
		}
	}
	return c.reconcile(ctx, analysis.DoctorWith(v, base, c.cfg.SLOs), gapOf(errs))
}

// gap is what the agents sent no data about.
type gap struct {
	all   bool            // not known which nodes are missing
	nodes map[string]bool // missing nodes
}

func gapOf(errs []error) gap {
	g := gap{nodes: map[string]bool{}}
	for _, err := range errs {
		if e := (*client.NodeError)(nil); errors.As(err, &e) && e.Node != "" {
			g.nodes[e.Node] = true
		} else {
			g.all = true
		}
	}
	return g
}

// hides reports whether the gap can be why a finding is not seen any more:
// something it is about, or another pod of the same workload, is there.
func (g gap) hides(obj *unstructured.Unstructured, meta *k8smeta.Meta) bool {
	if g.all || len(g.nodes) == 0 {
		return g.all
	}
	subjects, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "subjects")
	known := false
	for _, id := range subjects {
		if n, ok := strings.CutPrefix(id, "node:"); ok {
			known = true
			if g.nodes[n] {
				return true
			}
		}
		uid, ok := strings.CutPrefix(id, "pod:")
		if !ok || meta == nil {
			continue
		}
		p := meta.Pod(uid)
		if p == nil {
			continue
		}
		known = true
		for _, q := range meta.Pods {
			if q.Namespace == p.Namespace && q.Workload == p.Workload && g.nodes[q.Node] {
				return true
			}
		}
		if g.nodes[p.Node] {
			return true
		}
	}
	return !known
}

var nonName = regexp.MustCompile(`[^a-z0-9-]+`)

// identity returns where a finding lives and its stable name. A finding
// about one workload or node has an object of its own, in the workload's
// namespace. One that lists everything affected at the moment is a single
// object in the controller's namespace: its evidence spans namespaces, and
// naming it after whichever workload comes first would make a new object,
// and a new alert, each time the order changes.
func (c *Controller) identity(f analysis.Finding) (ns, name, subject string) {
	ns, subject = c.cfg.Namespace, "cluster"
	if f.About != "" {
		subject = f.About
		if f.AboutNS != "" {
			ns = f.AboutNS
		}
	}
	h := fnv.New32a()
	h.Write([]byte(c.instance + "|" + f.Rule + "|" + subject))
	if f.Identity != "" {
		h.Write([]byte("|" + f.Identity))
	}
	rule := strings.Trim(nonName.ReplaceAllString(strings.ToLower(f.Rule), "-"), "-")
	if len(rule) > 40 {
		rule = strings.TrimRight(rule[:40], "-")
	}
	if rule == "" {
		rule = "finding"
	}
	return ns, fmt.Sprintf("%s-%08x", rule, h.Sum32()), subject
}

func strs(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func (c *Controller) spec(f analysis.Finding, subject string) map[string]any {
	return map[string]any{
		"rule": f.Rule, "severity": f.Severity.String(), "category": f.Category, "title": f.Title,
		"details": strs(f.Detail), "hint": f.Hint, "subject": subject, "subjects": strs(f.Subjects),
	}
}

// Reconcile creates/updates objects for current findings and resolves or
// deletes the ones that went away.
func (c *Controller) Reconcile(ctx context.Context, findings []analysis.Finding) error {
	return c.reconcile(ctx, findings, gap{})
}

// Incomplete telemetry may create findings, but cannot establish recovery.
// Who is to be told is stored with the change of state, and only then told:
// what fails is repeated at the next round, also after a restart.
func (c *Controller) reconcile(ctx context.Context, findings []analysis.Finding, missing gap) error {
	now := c.now().UTC()
	ts := now.Format(time.RFC3339)
	seen := map[string]bool{}
	for _, f := range findings {
		if f.Severity < c.cfg.MinSeverity || f.Rule == "" {
			continue
		}
		ns, name, subject := c.identity(f)
		if seen[ns+"/"+name] {
			continue // several findings of one rule for the same subject: keep the first (highest ranked)
		}
		seen[ns+"/"+name] = true
		res := c.dyn.Resource(GVR).Namespace(ns)
		cur, err := res.Get(ctx, name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "capybara.dev/v1alpha1", "kind": "CapyFinding",
				"metadata": map[string]any{"name": name, "namespace": ns, "labels": map[string]any{
					labelManaged: "true", labelInstance: c.instance, labelRule: name[:strings.LastIndexByte(name, '-')], labelSeverity: strings.ToLower(f.Severity.String())}},
				"spec":   c.spec(f, subject),
				"status": map[string]any{"state": stateActive, "firstSeen": ts, "lastSeen": ts, "occurrences": int64(1)},
			}}
			c.owe(obj)
			if _, err := res.Create(ctx, obj, metav1.CreateOptions{}); err != nil {
				c.log.Warn("create finding", "name", name, "err", err)
			}
		case err != nil:
			c.log.Warn("get finding", "name", name, "err", err)
		default:
			if cur.GetLabels()[labelInstance] != c.instance {
				c.log.Warn("finding name is already in use", "namespace", ns, "name", name)
				continue
			}
			reopened, _, _ := unstructured.NestedString(cur.Object, "status", "state")
			occ, _, _ := unstructured.NestedInt64(cur.Object, "status", "occurrences")
			_ = unstructured.SetNestedField(cur.Object, c.spec(f, subject), "spec")
			_ = unstructured.SetNestedField(cur.Object, stateActive, "status", "state")
			_ = unstructured.SetNestedField(cur.Object, ts, "status", "lastSeen")
			_ = unstructured.SetNestedField(cur.Object, occ+1, "status", "occurrences")
			unstructured.RemoveNestedField(cur.Object, "status", "resolvedAt")
			labels := cur.GetLabels()
			if labels == nil {
				labels = map[string]string{}
			}
			labels[labelManaged] = "true"
			labels[labelSeverity] = strings.ToLower(f.Severity.String())
			cur.SetLabels(labels)
			if reopened == stateResolved {
				c.owe(cur)
			}
			if _, err := res.Update(ctx, cur, metav1.UpdateOptions{}); err != nil {
				c.log.Warn("update finding", "name", name, "err", err)
			}
		}
	}

	list, err := c.dyn.Resource(GVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{LabelSelector: labelManaged + "=true," + labelInstance + "=" + c.instance})
	if err != nil {
		return err
	}
	held := 0
	var untold []*unstructured.Unstructured
	for i := range list.Items {
		obj := &list.Items[i]
		if obj.GetLabels()[labelInstance] != c.instance {
			continue
		}
		key := obj.GetNamespace() + "/" + obj.GetName()
		if obj.GetAnnotations()[annNotify] != "" {
			untold = append(untold, obj)
		}
		if seen[key] {
			continue
		}
		state, _, _ := unstructured.NestedString(obj.Object, "status", "state")
		res := c.dyn.Resource(GVR).Namespace(obj.GetNamespace())
		switch state {
		case stateActive:
			last, _, _ := unstructured.NestedString(obj.Object, "status", "lastSeen")
			lt, err := time.Parse(time.RFC3339, last)
			if err != nil || now.Sub(lt) < c.cfg.ResolveAfter {
				continue
			}
			if missing.hides(obj, c.lastMeta) {
				held++
				continue
			}
			told := obj.GetAnnotations()[annNotify] == ""
			_ = unstructured.SetNestedField(obj.Object, stateResolved, "status", "state")
			_ = unstructured.SetNestedField(obj.Object, ts, "status", "resolvedAt")
			c.owe(obj)
			stored, err := res.Update(ctx, obj, metav1.UpdateOptions{})
			if err != nil {
				c.log.Warn("resolve finding", "name", key, "err", err)
				continue
			}
			*obj = *stored
			if told && obj.GetAnnotations()[annNotify] != "" {
				untold = append(untold, obj)
			}
		case stateResolved:
			at, _, _ := unstructured.NestedString(obj.Object, "status", "resolvedAt")
			rt, err := time.Parse(time.RFC3339, at)
			if err == nil && now.Sub(rt) >= c.cfg.KeepResolved {
				if err := res.Delete(ctx, obj.GetName(), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
					c.log.Warn("delete finding", "name", key, "err", err)
				}
			}
		}
	}
	if held > 0 {
		c.log.Warn("not resolving findings: some agents returned no data", "findings", held)
	}
	c.tell(ctx, untold)
	return nil
}

// owe notes that everybody is to be told about the new state of a finding.
func (c *Controller) owe(obj *unstructured.Unstructured) {
	setNotify(obj, slices.Sorted(maps.Keys(c.notifiers)))
}

func setNotify(obj *unstructured.Unstructured, names []string) {
	ann := obj.GetAnnotations()
	delete(ann, annNotify)
	if len(names) > 0 {
		if ann == nil {
			ann = map[string]string{}
		}
		ann[annNotify] = strings.Join(names, ",")
	}
	obj.SetAnnotations(ann)
}

// giveUpAfter is how many deliveries may fail in a round before the rest
// waits for the next one: each can take seconds.
const giveUpAfter = 3

// tell sends the notifications that are due, the most severe first, and
// stores who got them.
func (c *Controller) tell(ctx context.Context, objs []*unstructured.Unstructured) {
	slices.SortStableFunc(objs, func(a, b *unstructured.Unstructured) int {
		return cmp.Compare(findingOf(b).Severity, findingOf(a).Severity)
	})
	failed, lastErr := map[string]int{}, map[string]error{}
	for _, obj := range objs {
		event := "firing"
		if state, _, _ := unstructured.NestedString(obj.Object, "status", "state"); state == stateResolved {
			event = "resolved"
		}
		due := strings.Split(obj.GetAnnotations()[annNotify], ",")
		var left []string
		for _, name := range due {
			n := c.notifiers[name]
			if n == nil {
				continue // not configured any more
			}
			if failed[name] >= giveUpAfter {
				left = append(left, name)
				continue
			}
			if err := c.notify(ctx, n, event, obj.GetNamespace(), obj.GetName(), findingOf(obj)); err != nil {
				left, lastErr[name] = append(left, name), err
				failed[name]++
			}
		}
		if len(left) == len(due) {
			continue
		}
		setNotify(obj, left)
		if _, err := c.dyn.Resource(GVR).Namespace(obj.GetNamespace()).Update(ctx, obj, metav1.UpdateOptions{}); err != nil && !apierrors.IsNotFound(err) {
			c.log.Warn("update finding", "name", obj.GetName(), "err", err)
		}
	}
	for name, err := range lastErr {
		c.log.Warn("notification failed, will be repeated", "notifier", name, "err", err)
	}
}

// findingOf rebuilds a Finding from a stored object (for notifications).
func findingOf(obj *unstructured.Unstructured) analysis.Finding {
	get := func(k string) string { s, _, _ := unstructured.NestedString(obj.Object, "spec", k); return s }
	details, _, _ := unstructured.NestedStringSlice(obj.Object, "spec", "details")
	f := analysis.Finding{Rule: get("rule"), Category: get("category"), Title: get("title"), Hint: get("hint"), Detail: details}
	switch get("severity") {
	case "CRIT":
		f.Severity = analysis.SevCrit
	case "WARN":
		f.Severity = analysis.SevWarn
	}
	return f
}

func (c *Controller) notify(ctx context.Context, to Notifier, event, ns, name string, f analysis.Finding) error {
	return to.Notify(ctx, Notification{Event: event, Cluster: c.cfg.Cluster, Namespace: ns, Name: name, Rule: f.Rule,
		Severity: f.Severity.String(), Category: f.Category, Title: f.Title, Details: f.Detail, Hint: f.Hint, Time: c.now().UTC()})
}
