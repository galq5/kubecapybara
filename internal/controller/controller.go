// Package controller keeps CapyFinding custom resources in sync with the
// doctor's findings (kubectl get capyfindings -A) and sends notifications
// when findings fire or resolve.
package controller

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"regexp"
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
	cfg      Config
	src      client.Source
	dyn      dynamic.Interface
	notifier Notifier
	log      *slog.Logger
	now      func() time.Time
	instance string
	lastMeta *k8smeta.Meta
}

// keepGone is how long deleted pods keep their name: agents report on them
// until the end of the window.
const keepGone = time.Hour

// New creates a controller.
func New(cfg Config, src client.Source, dyn dynamic.Interface, n Notifier, log *slog.Logger) *Controller {
	if cfg.ResolveAfter == 0 {
		cfg.ResolveAfter = 10 * time.Minute
	}
	if cfg.KeepResolved == 0 {
		cfg.KeepResolved = time.Hour
	}
	if n == nil {
		n = Multi{}
	}
	if cfg.Instance == "" {
		cfg.Instance = cfg.Namespace
	}
	id := sha256.Sum256([]byte(cfg.Instance))
	return &Controller{instance: fmt.Sprintf("%x", id[:16]), cfg: cfg, src: src, dyn: dyn, notifier: n, log: log, now: time.Now}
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
		meta.KeepGone(c.lastMeta, keepGone)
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
	return c.reconcile(ctx, analysis.DoctorWith(v, base, c.cfg.SLOs), len(errs) == 0)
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
	return c.reconcile(ctx, findings, true)
}

// Incomplete telemetry may create findings, but cannot establish recovery.
func (c *Controller) reconcile(ctx context.Context, findings []analysis.Finding, complete bool) error {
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
			if _, err := res.Create(ctx, obj, metav1.CreateOptions{}); err != nil {
				c.log.Warn("create finding", "name", name, "err", err)
				continue
			}
			c.notify(ctx, "firing", ns, name, f)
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
			if _, err := res.Update(ctx, cur, metav1.UpdateOptions{}); err != nil {
				c.log.Warn("update finding", "name", name, "err", err)
				continue
			}
			if reopened == stateResolved {
				c.notify(ctx, "firing", ns, name, f)
			}
		}
	}

	list, err := c.dyn.Resource(GVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{LabelSelector: labelManaged + "=true," + labelInstance + "=" + c.instance})
	if err != nil {
		return err
	}
	held := 0
	for i := range list.Items {
		obj := &list.Items[i]
		if obj.GetLabels()[labelInstance] != c.instance {
			continue
		}
		key := obj.GetNamespace() + "/" + obj.GetName()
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
			if !complete {
				held++
				continue
			}
			_ = unstructured.SetNestedField(obj.Object, stateResolved, "status", "state")
			_ = unstructured.SetNestedField(obj.Object, ts, "status", "resolvedAt")
			if _, err := res.Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
				c.log.Warn("resolve finding", "name", key, "err", err)
				continue
			}
			c.notify(ctx, "resolved", obj.GetNamespace(), obj.GetName(), findingOf(obj))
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
	return nil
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

func (c *Controller) notify(ctx context.Context, event, ns, name string, f analysis.Finding) {
	n := Notification{Event: event, Cluster: c.cfg.Cluster, Namespace: ns, Name: name, Rule: f.Rule,
		Severity: f.Severity.String(), Category: f.Category, Title: f.Title, Details: f.Detail, Hint: f.Hint, Time: c.now().UTC()}
	if err := c.notifier.Notify(ctx, n); err != nil {
		c.log.Warn("notification failed", "finding", ns+"/"+name, "err", err)
	}
}
