// Package bpf contains the compiled eBPF objects and their generated Go
// bindings. Regenerate with `make generate` (requires clang).
package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type pair_key -type pair_val -type conn_err_key -type net_event Net ../../bpf/net.bpf.c -- -I../../bpf/headers -I../../bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type drop_key Drop ../../bpf/drop.bpf.c -- -I../../bpf/headers -I../../bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type dns_event Dns ../../bpf/dns.bpf.c -- -I../../bpf/headers -I../../bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type cg_sched -type culprit_key Sched ../../bpf/sched.bpf.c -- -I../../bpf/headers -I../../bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type cg_io Io ../../bpf/io.bpf.c -- -I../../bpf/headers -I../../bpf
// Linux < 5.11 passed the request_queue to block_bio_queue as well.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -DBIO_QUEUE_OLD" -target amd64 -type cg_io IoLegacy ../../bpf/io.bpf.c -- -I../../bpf/headers -I../../bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type capy_proc_event Proc ../../bpf/proc.bpf.c -- -I../../bpf/headers -I../../bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type http_event Http ../../bpf/http.bpf.c -- -I../../bpf/headers -I../../bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type sample_key Profile ../../bpf/profile.bpf.c -- -I../../bpf/headers -I../../bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type file_event Files ../../bpf/files.bpf.c -- -I../../bpf/headers -I../../bpf
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target amd64 -type sip_event -type rtp_key -type rtp_val Voip ../../bpf/voip.bpf.c -- -I../../bpf/headers -I../../bpf
