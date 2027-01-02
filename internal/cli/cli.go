// Package cli implements the kubectl-capybara command line.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/galq5/kubecapybara/internal/analysis"
	"github.com/galq5/kubecapybara/internal/client"
	"github.com/galq5/kubecapybara/internal/hub"
	"github.com/galq5/kubecapybara/internal/k8smeta"
	"github.com/galq5/kubecapybara/internal/model"
	"github.com/galq5/kubecapybara/internal/render"
	"github.com/galq5/kubecapybara/internal/tui"
)

type options struct {
	hub           string
	top           int
	topSet        bool // --top given explicitly (0 then overrides the hub's default)
	refresh       time.Duration
	kubeconfig    string
	kubeContext   string
	namespace     string
	agentNS       string
	agentSelector string
	agentPort     int
	agents        []string
	fromFile      string
	window        time.Duration
	baseline      time.Duration
	clusterDomain string
	costPerGB     float64
	output        string
	noColor       bool
	ascii         bool
	asciiSet      bool // --ascii given explicitly
	noK8s         bool
	filter        string

	agentToken       string
	agentTokenSecret string
	sloFile          string
	slos             []analysis.SLO
	flat             bool
	doctorFile       string
	mute             []string
	doctor           analysis.DoctorConfig

	src client.Source
	cs  kubernetes.Interface

	baseCache    *analysis.View
	baseFindings []analysis.Finding
	baseAt       time.Time
}

// NewRoot builds the root command.
func NewRoot(version string) *cobra.Command {
	o := &options{}
	root := &cobra.Command{
		Use:   "kubectl-capybara",
		Short: "eBPF observability for Kubernetes: pod-to-pod latency, DNS, CPU time, crashes, rollouts",
		Long: `kubecapybara answers the questions you ask every day:

  why is my pod slow?          kubectl capybara pod <pod>
  what is broken right now?    kubectl capybara doctor
  did my deploy break things?  kubectl capybara rollout <deployment>
  why did it crash?            kubectl capybara why-crash <pod>
  why does it start slowly?    kubectl capybara startup <pod>
  what does it talk to?        kubectl capybara edges -f <name>

Run without arguments for the interactive dashboard.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return o.runTop(cmd.Context())
		},
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if offline(cmd) {
				return nil
			}
			// the root's flag: profile commands shadow --top with their own
			if f := cmd.Root().PersistentFlags().Lookup("top"); f != nil {
				o.topSet = f.Changed
			}
			o.asciiSet = cmd.Root().PersistentFlags().Changed("ascii")
			if f := cmd.Flags().Lookup("list-rules"); f != nil && f.Changed {
				return nil // describes the doctor: needs no agents
			}
			return o.init()
		},
	}
	pf := root.PersistentFlags()
	pf.StringVar(&o.kubeconfig, "kubeconfig", "", "path to the kubeconfig file")
	pf.StringVar(&o.kubeContext, "context", "", "kubeconfig context to use")
	pf.StringVarP(&o.namespace, "namespace", "n", "", "only show workloads in this namespace")
	pf.StringVar(&o.agentNS, "agent-namespace", "capybara", "namespace where the agent DaemonSet runs")
	pf.StringVar(&o.agentSelector, "agent-selector", "app.kubernetes.io/name=capybara-agent", "label selector of agent pods")
	pf.IntVar(&o.agentPort, "agent-port", 9876, "agent API port")
	pf.StringSliceVar(&o.agents, "agent", nil, "talk to agents directly (http://host:9876), repeatable; bypasses the API server proxy")
	pf.StringVar(&o.agentToken, "agent-token", "", "agent API token for --agent (default $CAPYBARA_AGENT_TOKEN)")
	pf.StringVar(&o.agentTokenSecret, "agent-token-secret", "capybara-agent-token", "Secret in the agent namespace holding the agent API token (key \"token\")")
	pf.StringVar(&o.fromFile, "from-file", "", "read data from a snapshot bundle instead of live agents")
	pf.DurationVarP(&o.window, "window", "w", time.Minute, "time window to analyse")
	pf.DurationVar(&o.baseline, "baseline", time.Hour, "baseline window before --window used to detect regressions (0 disables)")
	pf.StringVar(&o.clusterDomain, "cluster-domain", "cluster.local", "cluster DNS domain")
	pf.Float64Var(&o.costPerGB, "cost-per-gb", 0.01, "inter-zone transfer price in USD per GB per direction")
	pf.StringVarP(&o.output, "output", "o", "text", "output format: text or json")
	pf.BoolVar(&o.noColor, "no-color", false, "disable colors")
	pf.BoolVar(&o.ascii, "ascii", render.NeedsASCII(os.Getenv), "draw with ASCII characters only; the default depends on $TERM and the locale")
	pf.BoolVar(&o.noK8s, "no-k8s", false, "do not query the Kubernetes API for names (with --agent)")
	pf.StringVarP(&o.filter, "filter", "f", "", "only show rows containing this text")
	pf.StringVar(&o.hub, "hub", "auto", "capybara-hub: auto (use it when deployed in the agent namespace), off (query every agent), or a URL")
	pf.IntVar(&o.top, "top", 0, "with capybara-hub: only fetch the N busiest connections/pods plus the N with the most errors (0: all; unset: the hub's --default-top)")
	pf.DurationVar(&o.refresh, "refresh", 5*time.Second, "dashboard refresh interval")
	pf.StringVar(&o.sloFile, "slo-file", os.Getenv("CAPYBARA_SLO_FILE"), "YAML file with SLO definitions (default $CAPYBARA_SLO_FILE)")
	pf.StringVar(&o.doctorFile, "doctor-config", os.Getenv("CAPYBARA_DOCTOR_CONFIG"), "YAML file muting doctor rules and overriding their thresholds (default $CAPYBARA_DOCTOR_CONFIG; see doctor --list-rules)")
	pf.StringSliceVar(&o.mute, "mute", nil, "doctor rules to leave out, comma separated (see doctor --list-rules)")

	root.AddCommand(
		o.cmdTop(), o.cmdDoctor(), o.cmdEdges(), o.cmdPods(), o.cmdPod(), o.cmdDNS(), o.cmdHTTP(), o.cmdNodes(),
		o.cmdEvents(), o.cmdRollout(), o.cmdStartup(), o.cmdWhyCrash(), o.cmdSecurity(), o.cmdCost(),
		o.cmdNetpol(), o.cmdProfile(), o.cmdSnapshot(), o.cmdVersion(version),
		o.cmdRightsize(), o.cmdServices(), o.cmdOOM(), o.cmdDB(), o.cmdFiles(),
		o.cmdOutliers(), o.cmdSLO(), o.cmdPools(), o.cmdIncident(), o.cmdProfileDiff(),
		o.cmdControlPlane(), o.cmdCounters(), o.cmdMap(), o.cmdVoIP(),
	)
	return root
}

// offline reports whether a command needs no agents or cluster: version,
// help and shell completion must work without a kubeconfig.
func offline(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		switch c.Name() {
		case "version", "help", "completion", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
			return true
		}
	}
	return false
}

// Execute runs the CLI.
func Execute(version string) {
	rest.SetDefaultWarningHandler(rest.NoWarnings{})
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	root := NewRoot(version)
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func (o *options) style() render.Style {
	color := !o.noColor && os.Getenv("NO_COLOR") == "" && isatty.IsTerminal(os.Stdout.Fd())
	return render.Style{Color: color}
}

// stdout is where text reports go. Files and pipes always get UTF-8, unless
// --ascii is given.
func (o *options) stdout() io.Writer {
	if o.ascii && (o.asciiSet || isatty.IsTerminal(os.Stdout.Fd())) {
		return render.ASCIIWriter{W: os.Stdout}
	}
	return os.Stdout
}

func (o *options) kubeClient() (kubernetes.Interface, error) {
	if o.cs != nil {
		return o.cs, nil
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if o.kubeconfig != "" {
		rules.ExplicitPath = o.kubeconfig
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: o.kubeContext}).ClientConfig()
	if err != nil {
		return nil, err
	}
	cfg.QPS, cfg.Burst = 50, 100
	cfg.Timeout = 3 * time.Minute
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	o.cs = cs
	return cs, nil
}

func (o *options) init() error {
	if o.output != "text" && o.output != "json" {
		return fmt.Errorf("unsupported output %q (text or json)", o.output)
	}
	if o.agentToken == "" { // not as the default of the flag: --help prints those
		o.agentToken = os.Getenv("CAPYBARA_AGENT_TOKEN")
	}
	if o.sloFile != "" {
		slos, err := analysis.LoadSLOs(o.sloFile)
		if err != nil {
			return err
		}
		o.slos = slos
	}
	if o.doctorFile != "" {
		c, err := analysis.LoadDoctorConfig(o.doctorFile)
		if err != nil {
			return err
		}
		o.doctor = c
	}
	o.doctor.Mute = append(o.doctor.Mute, o.mute...)
	if err := o.doctor.Validate(); err != nil {
		return err
	}
	switch {
	case o.fromFile != "":
		fs, err := client.NewFileSource(o.fromFile)
		if err != nil {
			return err
		}
		o.src = fs
	case len(o.agents) > 0:
		ds := &client.DirectSource{URLs: o.agents, Token: o.agentToken}
		if !o.noK8s {
			if cs, err := o.kubeClient(); err == nil {
				km := &kubeMeta{load: func(ctx context.Context) (*k8smeta.Meta, error) {
					c, cancel := context.WithTimeout(ctx, 5*time.Second)
					defer cancel()
					return k8smeta.Load(c, cs, o.clusterDomain)
				}}
				ds.ChangesFn = func(ctx context.Context, since time.Time) ([]k8smeta.Change, error) {
					m := km.get(ctx)
					if m == nil {
						return nil, nil
					}
					return k8smeta.LoadChanges(ctx, cs, m, since)
				}
				ds.EventsFn = func(ctx context.Context, ns, uid string) ([]k8smeta.PodEvent, error) {
					if km.unavailable() {
						return nil, nil
					}
					c, cancel := context.WithTimeout(ctx, 5*time.Second)
					defer cancel()
					return k8smeta.LoadPodEvents(c, cs, ns, uid)
				}
				ds.MetaFn = func(ctx context.Context) (*k8smeta.Meta, error) { return km.get(ctx), nil }
			}
		}
		o.src = ds
	case strings.HasPrefix(o.hub, "http://") || strings.HasPrefix(o.hub, "https://"):
		hs := &client.HubSource{URL: o.hub, Token: o.agentToken, Namespace: o.agentNS, TokenSecret: o.agentTokenSecret,
			ScopeNamespace: o.namespace, Top: o.top, TopSet: o.topSet}
		if cs, err := o.kubeClient(); err == nil && !o.noK8s {
			hs.CS = cs // reads the token Secret when --agent-token is not set
		}
		o.src = hs
	default:
		cs, err := o.kubeClient()
		if err != nil {
			return fmt.Errorf("loading kubeconfig: %w (use --agent URL or --from-file to run without a cluster)", err)
		}
		if o.hub != "off" {
			if o.hub != "auto" {
				return fmt.Errorf("--hub must be auto, off or a URL, not %q", o.hub)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			svc, port, err := client.DiscoverHub(ctx, cs, o.agentNS)
			cancel()
			if err == nil && svc != "" {
				o.src = &client.HubSource{CS: cs, Namespace: o.agentNS, Service: svc, Port: port,
					Token: o.agentToken, TokenSecret: o.agentTokenSecret, ScopeNamespace: o.namespace, Top: o.top, TopSet: o.topSet}
				return nil
			}
		}
		o.src = client.NewKubeSource(cs, o.agentNS, o.agentSelector, o.agentPort, o.clusterDomain, o.agentTokenSecret)
	}
	return nil
}

// kubeMeta caches cluster metadata for --agent, where the Kubernetes API is
// optional. If the first load fails there is no usable cluster and it is
// not tried again (each attempt would stall a dashboard refresh); a later
// failure keeps the last good copy and is retried after metaTTL.
type kubeMeta struct {
	load func(ctx context.Context) (*k8smeta.Meta, error)

	mu       sync.Mutex
	cached   *k8smeta.Meta
	loadedAt time.Time
	failed   bool
}

const metaTTL = 30 * time.Second

func (k *kubeMeta) get(ctx context.Context) *k8smeta.Meta {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.failed || (k.cached != nil && time.Since(k.loadedAt) < metaTTL) {
		return k.cached
	}
	m, err := k.load(ctx)
	k.loadedAt = time.Now()
	switch {
	case err == nil:
		k.cached = m
	case k.cached == nil:
		k.failed = true
	}
	return k.cached
}

func (k *kubeMeta) unavailable() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.failed
}

func (o *options) aopts() analysis.Options {
	return analysis.Options{Namespace: o.namespace, ClusterDomain: o.clusterDomain, CostPerGB: o.costPerGB, Doctor: o.doctor}
}

func (o *options) timeRange() (time.Time, time.Time) {
	if fs, ok := o.src.(*client.FileSource); ok {
		b := fs.Bundle()
		return b.From, b.To
	}
	to := time.Now()
	return to.Add(-o.window), to
}

// load fetches the current view and, when withBase, the baseline view.
func (o *options) load(ctx context.Context, withBase bool) (*tui.Result, error) {
	from, to := o.timeRange()
	snaps, errs := o.src.Snapshots(ctx, from, to, false)
	res := &tui.Result{}
	for _, e := range errs {
		res.Warnings = append(res.Warnings, e.Error())
	}
	if len(snaps) == 0 {
		if len(errs) > 0 {
			return nil, errors.Join(errs...)
		}
		return nil, errors.New("no data received from agents")
	}
	meta, err := o.src.Meta(ctx)
	if err != nil {
		res.Warnings = append(res.Warnings, "kubernetes metadata unavailable: "+err.Error())
	}
	if err := o.needMeta(meta, err); err != nil {
		return nil, err
	}
	snaps = hub.Apply(snaps, meta, hub.Scope{Namespace: o.namespace})
	res.View = analysis.Build(snaps, meta, o.aopts())
	if withBase && o.baseline > 0 {
		res.Base = o.baselineView(ctx, from, meta)
	}
	res.Findings = analysis.DoctorWith(res.View, res.Base, o.slos)
	var baseFindings []analysis.Finding
	if res.Base != nil {
		baseFindings = o.baseFindings
	}
	res.Problems = analysis.Triage(res.View, res.Findings, res.Base, baseFindings)
	if len(o.slos) > 0 {
		res.SLOs = analysis.EvaluateSLOs(res.View, res.Base, o.slos)
	}
	return res, nil
}

// needMeta reports why data cannot be limited to the namespace of -n: meta
// was not loaded, because of err if that is known.
func (o *options) needMeta(meta *k8smeta.Meta, err error) error {
	if o.namespace == "" || meta != nil {
		return nil
	}
	if err == nil {
		err = errors.New("no usable kubeconfig, --no-k8s, or a bundle saved without it")
	}
	return fmt.Errorf("-n %s needs Kubernetes metadata to tell which pods are in the namespace: %w", o.namespace, err)
}

// baselineCacheTTL bounds how often the (large, slowly changing) baseline is
// re-fetched by the dashboard.
const baselineCacheTTL = time.Minute

// baselineView returns the view of the baseline window ending at from. It
// uses lite snapshots, is cached for a minute and its time range is the
// range actually covered by agent data (clamped to the requested one), so
// rates are not diluted when agents have less history than requested.
func (o *options) baselineView(ctx context.Context, from time.Time, meta *k8smeta.Meta) *analysis.View {
	if o.baseCache != nil && time.Since(o.baseAt) < baselineCacheTTL {
		return o.baseCache
	}
	bf := from.Add(-o.baseline)
	if _, ok := o.src.(*client.FileSource); ok {
		bf = time.Time{} // whatever it was saved with
	}
	bs, _ := o.src.Snapshots(ctx, bf, from, true)
	if len(bs) == 0 || !hasData(bs) {
		return nil
	}
	bs = hub.Apply(bs, meta, hub.Scope{Namespace: o.namespace})
	b := analysis.Build(bs, meta, o.aopts())
	if b.From.Before(bf) {
		b.From = bf
	}
	if b.To.IsZero() || b.To.After(from) {
		b.To = from
	}
	// what the doctor would have said then: tells new problems from ongoing ones
	o.baseCache, o.baseFindings, o.baseAt = b, analysis.Doctor(b, nil), time.Now()
	return b
}

func hasData(snaps []*model.Snapshot) bool {
	for _, s := range snaps {
		if len(s.Pairs) > 0 || len(s.Entities) > 0 {
			return true
		}
	}
	return false
}

func (o *options) warn(res *tui.Result) {
	for _, w := range res.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
}

func (o *options) jsonOut(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (o *options) filt() render.Filter {
	return render.Filter{Text: o.filter, Namespace: o.namespace}
}

// resolvePod finds a pod by name, ns/name, UID prefix or entity ID.
func (o *options) resolvePod(v *analysis.View, query string) (string, *k8smeta.Pod, error) {
	if strings.HasPrefix(query, "pod:") {
		uid := strings.TrimPrefix(query, "pod:")
		return query, v.Meta.Pods[uid], nil
	}
	if pods := v.Meta.FindPods(o.namespace, query); len(pods) > 0 {
		if len(pods) > 1 && pods[0].Name != query && !strings.HasSuffix(query, "/"+pods[0].Name) {
			fmt.Fprintf(os.Stderr, "note: %d pods match %q, using the newest: %s/%s\n", len(pods), query, pods[0].Namespace, pods[0].Name)
		}
		return "pod:" + pods[0].UID, pods[0], nil
	}
	// no metadata: match entity IDs / short names
	for id, e := range v.Entities {
		if strings.HasPrefix(strings.TrimPrefix(id, "pod:"), query) || e.Endpoint.Display() == query || e.Endpoint.Name == query {
			return id, e.Pod, nil
		}
	}
	return "", nil, fmt.Errorf("pod %q not found", query)
}

func (o *options) runTop(ctx context.Context) error {
	if o.output == "json" || !isatty.IsTerminal(os.Stdout.Fd()) {
		return o.runDoctorText(ctx)
	}
	interval := o.refresh
	if interval < time.Second {
		interval = time.Second
	}
	if _, ok := o.src.(*client.FileSource); ok {
		interval = time.Hour
	}
	return tui.Run(func(ctx context.Context) (*tui.Result, error) { return o.load(ctx, true) },
		tui.Options{Source: o.src.Describe(), Namespace: o.namespace, Interval: interval, Window: o.window, ASCII: o.ascii})
}

func (o *options) runDoctorText(ctx context.Context) error {
	res, err := o.load(ctx, true)
	if err != nil {
		return err
	}
	o.warn(res)
	if o.output == "json" {
		return o.jsonOut(os.Stdout, render.FilterFindings(res.Findings, o.filt()))
	}
	st := o.style()
	render.Header(o.stdout(), st, res.View, o.src.Describe())
	fmt.Println()
	if o.flat {
		render.Doctor(o.stdout(), st, res.Findings, o.filt())
	} else {
		render.Problems(o.stdout(), st, res.Problems, o.filt())
	}
	return nil
}

// listRules prints the doctor rules and their tunable thresholds.
func listRules(w io.Writer) {
	fmt.Fprintln(w, "Rules (mute with --mute a,b or `mute:` in --doctor-config):")
	for _, r := range analysis.Rules() {
		fmt.Fprintf(w, "  %-18s %s\n", r.ID, r.Description)
	}
	fmt.Fprintln(w, "\nThresholds (override under `thresholds:` in --doctor-config):")
	for _, t := range analysis.Thresholds {
		fmt.Fprintf(w, "  %-26s %-8g %s (rule %s)\n", t.Name, t.Default, t.Help, t.Rule)
	}
	fmt.Fprintln(w, "\nExample --doctor-config file:\n  mute: [internet-egress, undeclared-ports]\n  thresholds:\n    http-5xx-ratio: 0.05\n    cpu-throttled-ratio: 0.5")
}
