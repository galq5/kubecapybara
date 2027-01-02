// Command capybara-agent is the per-node kubecapybara eBPF agent. It runs as
// a privileged DaemonSet and serves aggregated observability data over HTTP.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/galq5/kubecapybara/internal/agent"
)

var version = "dev"

func main() {
	var (
		cfg     agent.Config
		disable string
		verbose bool
		showVer bool
	)
	hostname, _ := os.Hostname()
	flag.StringVar(&cfg.Node, "node", envOr("NODE_NAME", hostname), "node name reported to clients")
	flag.StringVar(&cfg.Listen, "listen", ":9876", "HTTP API listen address")
	flag.DurationVar(&cfg.Interval, "interval", 5*time.Second, "collection interval")
	flag.DurationVar(&cfg.FineRetention, "fine-retention", 15*time.Minute, "how long to keep full resolution windows")
	flag.DurationVar(&cfg.Retention, "retention", 6*time.Hour, "how long to keep 1-minute rollups")
	flag.StringVar(&cfg.CgroupRoot, "cgroup-root", "", "cgroup v2 mount point (autodetected)")
	flag.StringVar(&cfg.HostPrefix, "host-prefix", "", "prefix where the host filesystem is mounted, used for cgroup autodetection (e.g. /host)")
	flag.StringVar(&cfg.ProcRoot, "proc", "/proc", "host procfs (run with hostPID)")
	flag.BoolVar(&cfg.EnableL7, "l7", false, "enable HTTP/1.x and plaintext Postgres/MySQL/Redis request tracing (hooks read/write syscalls)")
	flag.BoolVar(&cfg.EnableFiles, "files", false, "report slow file operations (read/write/fsync on regular files; hooks read/write syscalls)")
	flag.DurationVar(&cfg.FileThreshold, "file-threshold", 10*time.Millisecond, "minimum duration of a file operation to report")
	var sipPorts, rtpPorts string
	flag.BoolVar(&cfg.EnableVoIP, "voip", false, "monitor SIP signalling and RTP media quality (FreeSWITCH, Asterisk, Kamailio...)")
	flag.StringVar(&sipPorts, "sip-ports", "5060,5080", "SIP ports (UDP/TCP, up to 4)")
	flag.StringVar(&rtpPorts, "rtp-ports", "16384-32768", "local RTP port range")
	flag.StringVar(&disable, "disable", "", "comma separated collectors to disable (net,drops,dns,sched,io,proc,cgroupfs,node,profile)")
	flag.StringVar(&cfg.ClusterDomain, "cluster-domain", "cluster.local", "Kubernetes cluster DNS domain")
	flag.StringVar(&cfg.StateDir, "state-dir", "", "directory to persist history and crash reports across restarts (e.g. /var/lib/capybara)")
	var tokenFile string
	flag.StringVar(&tokenFile, "token-file", "", "file with the API token (default: $CAPYBARA_TOKEN); empty disables API authentication")
	flag.BoolVar(&verbose, "debug", false, "debug logging")
	flag.BoolVar(&showVer, "version", false, "print version and exit")
	flag.Parse()

	if showVer {
		fmt.Println(version)
		return
	}
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	cfg.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	cfg.Version = version
	if n := heapLimit(os.Getenv("GOMEMLIMIT"), os.Getenv("CAPYBARA_MEMORY_LIMIT")); n > 0 {
		debug.SetMemoryLimit(n)
	}
	// Most of the heap is history that stays. By default Go lets as much
	// garbage pile up as there is of it; half of that costs little CPU.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	cfg.Token = strings.TrimSpace(os.Getenv("CAPYBARA_TOKEN"))
	if tokenFile != "" {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			cfg.Log.Error("reading token file", "err", err)
			os.Exit(1)
		}
		cfg.Token = strings.TrimSpace(string(b))
	}
	// the chart sets this: an empty Secret must not open the API to everybody
	if cfg.Token == "" && os.Getenv("CAPYBARA_REQUIRE_TOKEN") == "true" {
		cfg.Log.Error("the API token is empty: put one into the Secret, or turn authentication off (auth.enabled=false)")
		os.Exit(1)
	}
	if err := parseVoIPPorts(&cfg, sipPorts, rtpPorts); err != nil {
		cfg.Log.Error("voip ports", "err", err)
		os.Exit(1)
	}
	cfg.Disable = map[string]bool{}
	for _, d := range strings.Split(disable, ",") {
		if d = strings.TrimSpace(d); d != "" {
			cfg.Disable[d] = true
		}
	}

	a, err := agent.New(cfg)
	if err != nil {
		cfg.Log.Error("init", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := a.Run(ctx); err != nil {
		cfg.Log.Error("agent stopped", "err", err)
		os.Exit(1)
	}
}

// heapLimit is the size at which the garbage collector starts to work harder,
// so that garbage alone does not reach the memory limit of the container. The
// rest of the limit is for the BPF maps, which count towards it as well: about
// 100 MiB with all features, however small the limit is. Go reads its own
// GOMEMLIMIT: 0 leaves that alone.
func heapLimit(goMemLimit, containerLimit string) int64 {
	n, err := strconv.ParseInt(containerLimit, 10, 64)
	if goMemLimit != "" || err != nil || n <= 0 {
		return 0
	}
	const maps = 128 << 20
	return max(n-max(n/10*3, maps), n/4)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func parseVoIPPorts(cfg *agent.Config, sip, rtp string) error {
	for _, p := range strings.Split(sip, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("invalid SIP port %q", p)
		}
		cfg.SIPPorts = append(cfg.SIPPorts, uint16(n))
	}
	if len(cfg.SIPPorts) > 4 {
		return fmt.Errorf("at most 4 SIP ports, got %d", len(cfg.SIPPorts))
	}
	lo, hi, ok := strings.Cut(rtp, "-")
	l, err1 := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
	h, err2 := strconv.ParseUint(strings.TrimSpace(hi), 10, 16)
	if !ok || err1 != nil || err2 != nil || l == 0 || l > h {
		return fmt.Errorf("invalid RTP port range %q (want low-high)", rtp)
	}
	cfg.RTPPortLow, cfg.RTPPortHigh = uint16(l), uint16(h)
	return nil
}
