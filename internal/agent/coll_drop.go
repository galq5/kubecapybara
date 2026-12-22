package agent

import (
	"fmt"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/galq5/kubecapybara/internal/bpf"
	"github.com/galq5/kubecapybara/internal/model"
)

// dropCollector: packet drops with kernel drop reasons.
type dropCollector struct {
	a       *Agent
	objs    bpf.DropObjects
	l       linker
	reasons map[uint32]string
}

func (c *dropCollector) Name() string { return "drops" }

func (c *dropCollector) Start(a *Agent) error {
	c.a = a
	reasons, hasEnum, known := dropReasons()
	c.reasons = reasons
	if known && !hasEnum {
		return fmt.Errorf("%w: needs Linux 5.17+ drop reasons", errCollectorUnavailable)
	}
	if err := bpf.LoadDropObjects(&c.objs, nil); err != nil {
		if dropUnsupported(err) {
			return fmt.Errorf("%w: needs Linux 5.17+ drop reasons: %v", errCollectorUnavailable, err)
		}
		return fmt.Errorf("load: %w", err)
	}
	return c.l.tracing(c.objs.OnKfreeSkb, "tp_btf/kfree_skb")
}

// dropUnsupported recognizes a kernel whose kfree_skb tracepoint has no drop
// reason argument (pre-5.17), in case BTF was unavailable to detect it.
func dropUnsupported(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "kfree_skb") &&
		(strings.Contains(msg, "argument") || strings.Contains(msg, "invalid bpf_context"))
}

// dropReasons reads enum skb_drop_reason from kernel BTF. known is false when
// the kernel BTF could not be inspected; hasEnum reports whether the enum is
// present.
func dropReasons() (out map[uint32]string, hasEnum, known bool) {
	out = map[uint32]string{}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return out, false, false
	}
	var e *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &e); err != nil {
		return out, false, true
	}
	for _, v := range e.Values {
		name := strings.TrimPrefix(v.Name, "SKB_DROP_REASON_")
		out[uint32(v.Value)] = name
	}
	return out, true, true
}

func protoName(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	}
	return fmt.Sprintf("proto-%d", p)
}

func (c *dropCollector) Collect(w *Window) {
	drainMap(c.objs.Drops, func(k bpf.DropDropKey, v *uint64) {
		reason, ok := c.reasons[k.Reason]
		if !ok {
			reason = fmt.Sprintf("reason-%d", k.Reason)
		}
		w.AddDrop(&model.Drop{
			Src: ip16(k.Saddr), Dst: ip16(k.Daddr), Port: k.Dport,
			Proto: protoName(k.Proto), Reason: reason, Count: *v,
		})
	})
}

func (c *dropCollector) Close() error {
	c.l.close()
	return c.objs.Close()
}
