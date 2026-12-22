package agent

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/galq5/kubecapybara/internal/bpf"
	"github.com/galq5/kubecapybara/internal/model"
)

// ioCollector: block I/O latency and throughput per entity.
type ioCollector struct {
	a    *Agent
	objs *ioObjects
	l    linker
}

// ioObjects hides the two compiled variants of the collector: the
// block_bio_queue tracepoint signature changed in Linux 5.11.
type ioObjects struct {
	onBioQueue   *ebpf.Program
	onRqComplete *ebpf.Program
	drain        func(func(uint64, *model.IOStats))
	close        func() error
}

func (c *ioCollector) Name() string { return "io" }

// blockBioQueueHasOldSignature reads the tracepoint's BTF prototype:
// before Linux 5.11 it took (request_queue, bio), after it takes (bio),
// in addition to the hidden tracepoint data pointer.
func blockBioQueueHasOldSignature(spec *btf.Spec) (old, ok bool) {
	var td *btf.Typedef
	if err := spec.TypeByName("btf_trace_block_bio_queue", &td); err != nil {
		return false, false
	}
	var t btf.Type = td.Type
	for {
		switch x := t.(type) {
		case *btf.Typedef:
			t = x.Type
		case *btf.Pointer:
			t = x.Target
		case *btf.FuncProto:
			return len(x.Params) > 2, true
		default:
			return false, false
		}
	}
}

func detectOldBlockBioQueue() bool {
	if spec, err := btf.LoadKernelSpec(); err == nil {
		if old, ok := blockBioQueueHasOldSignature(spec); ok {
			return old
		}
	}
	// Some BTF readers reject newer kernels' extended BTF headers (and a
	// stripped kernel may lack the tracepoint typedef): fall back to the
	// release the signature changed in (Linux 5.11).
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return false
	}
	parts := strings.SplitN(strings.TrimSpace(string(b)), ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(strings.SplitN(parts[1], "-", 2)[0])
	if err1 != nil || err2 != nil || major == 0 {
		return false
	}
	return major < 5 || (major == 5 && minor < 11)
}

func newIOObjects(oldQueue bool) (*ioObjects, error) {
	if oldQueue {
		var o bpf.IoLegacyObjects
		if err := bpf.LoadIoLegacyObjects(&o, nil); err != nil {
			return nil, fmt.Errorf("load (pre-5.11 block_bio_queue): %w", err)
		}
		return &ioObjects{
			onBioQueue:   o.OnBioQueue,
			onRqComplete: o.OnRqComplete,
			drain: func(fn func(uint64, *model.IOStats)) {
				drainMap(o.IoStats, func(cg uint64, v *bpf.IoLegacyCgIo) {
					fn(cg, &model.IOStats{
						ReadBytes: v.RdBytes, WriteBytes: v.WrBytes, ReadOps: v.RdOps, WriteOps: v.WrOps,
						Lat: model.HistFromSlots(v.Lat.Slots[:], v.Lat.Count, v.Lat.Sum),
					})
				})
			},
			close: o.Close,
		}, nil
	}
	var o bpf.IoObjects
	if err := bpf.LoadIoObjects(&o, nil); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	return &ioObjects{
		onBioQueue:   o.OnBioQueue,
		onRqComplete: o.OnRqComplete,
		drain: func(fn func(uint64, *model.IOStats)) {
			drainMap(o.IoStats, func(cg uint64, v *bpf.IoCgIo) {
				fn(cg, &model.IOStats{
					ReadBytes: v.RdBytes, WriteBytes: v.WrBytes, ReadOps: v.RdOps, WriteOps: v.WrOps,
					Lat: model.HistFromSlots(v.Lat.Slots[:], v.Lat.Count, v.Lat.Sum),
				})
			})
		},
		close: o.Close,
	}, nil
}

func (c *ioCollector) Start(a *Agent) error {
	c.a = a
	objs, err := newIOObjects(detectOldBlockBioQueue())
	if err != nil {
		return err
	}
	c.objs = objs
	return errors.Join(
		c.l.tracing(c.objs.onBioQueue, "tp_btf/block_bio_queue"),
		c.l.tracing(c.objs.onRqComplete, "tp_btf/block_rq_complete"),
	)
}

func (c *ioCollector) Collect(w *Window) {
	if c.objs == nil {
		return
	}
	c.objs.drain(func(cg uint64, s *model.IOStats) {
		e := w.Entity(c.a.resolver.Entity(cg))
		if e.IO == nil {
			e.IO = &model.IOStats{}
		}
		e.IO.Merge(s)
	})
}

func (c *ioCollector) Close() error {
	c.l.close()
	if c.objs == nil {
		return nil
	}
	return c.objs.close()
}
