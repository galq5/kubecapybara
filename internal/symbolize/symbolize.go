// Package symbolize resolves kernel and user space instruction addresses to
// function names using /proc/kallsyms, /proc/<pid>/maps and ELF symbol
// tables (with a Go pclntab fallback for stripped Go binaries).
package symbolize

import (
	"bufio"
	"debug/elf"
	"debug/gosym"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Symbolizer caches symbol tables. Safe for concurrent use.
type Symbolizer struct {
	procRoot string

	kOnce sync.Once
	ksyms []sym

	mu       sync.Mutex
	elfs     map[fileID]*elfInfo
	nsyms    int // in elfs
	maps     map[uint32][]mapping
	perfMaps map[uint32][]sym // JIT symbols (JVM perf maps, node --perf-basic-prof)
}

type sym struct {
	addr uint64
	name string
}

type mapping struct {
	start, end, offset uint64
	path               string
}

// fileID tells files apart: processes of a container share their binaries.
type fileID struct {
	dev, ino uint64
	size     int64
	mtime    int64
}

type elfInfo struct {
	err   error
	typ   elf.Type
	loads []elf.ProgHeader
	syms  []fn
	gotab *gosym.Table
}

// fn is a function of an ELF file.
type fn struct {
	addr, end uint64
	name      string
}

// What a container has in its files is not to be trusted: these limits keep
// a made-up one from taking all the memory of the agent.
const (
	maxPerfMap = 64 << 20
	maxSymtab  = 48 << 20 // 2 million symbols
	maxStrtab  = 256 << 20
	maxSyms    = 4_000_000 // in the cache
)

// New creates a symbolizer reading from procRoot (usually /proc).
func New(procRoot string) *Symbolizer {
	return &Symbolizer{procRoot: procRoot, elfs: map[fileID]*elfInfo{}, maps: map[uint32][]mapping{}, perfMaps: map[uint32][]sym{}}
}

// Kernel resolves a kernel address.
func (s *Symbolizer) Kernel(addr uint64) string {
	s.kOnce.Do(s.loadKallsyms)
	i := sort.Search(len(s.ksyms), func(i int) bool { return s.ksyms[i].addr > addr }) - 1
	if i < 0 {
		return fmt.Sprintf("[kernel] %#x", addr)
	}
	return s.ksyms[i].name
}

func (s *Symbolizer) loadKallsyms() {
	f, err := os.Open(filepath.Join(s.procRoot, "kallsyms"))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		switch fields[1] {
		case "t", "T", "w", "W":
		default:
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			continue
		}
		s.ksyms = append(s.ksyms, sym{addr, fields[2]})
	}
	sort.Slice(s.ksyms, func(i, j int) bool { return s.ksyms[i].addr < s.ksyms[j].addr })
}

// Forget drops what was read for a profile: tables of large binaries take
// hundreds of megabytes, and the next profile may be one of other pods.
func (s *Symbolizer) Forget() {
	s.mu.Lock()
	s.maps = map[uint32][]mapping{}
	s.perfMaps = map[uint32][]sym{}
	s.elfs, s.nsyms = map[fileID]*elfInfo{}, 0
	s.mu.Unlock()
}

// open opens a regular file as a process sees it. Links are followed within
// its root, and a pipe in the place of a file does not block the profiler.
func (s *Symbolizer) open(pid uint32, path string) (*os.File, error) {
	root := filepath.Join(s.procRoot, strconv.Itoa(int(pid)), "root")
	dir, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: root, Err: err}
	}
	defer unix.Close(dir)
	const flags = unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
	fd, err := unix.Openat2(dir, strings.TrimPrefix(path, "/"), &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_IN_ROOT})
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) { // Linux < 5.6, or a seccomp profile without it
		fd, err = unix.Openat(dir, strings.TrimPrefix(path, "/"), flags|unix.O_NOFOLLOW, 0)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.Join(err, fmt.Errorf("%s is not a regular file", path))
	}
	return f, nil
}

// nsPid returns the pid of a process inside its own pid namespace.
func (s *Symbolizer) nsPid(pid uint32) string {
	b, err := os.ReadFile(filepath.Join(s.procRoot, strconv.Itoa(int(pid)), "status"))
	if err != nil {
		return strconv.Itoa(int(pid))
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "NSpid:"); ok {
			if f := strings.Fields(v); len(f) > 0 {
				return f[len(f)-1]
			}
		}
	}
	return strconv.Itoa(int(pid))
}

// perfMap loads /tmp/perf-<pid>.map as seen inside the process' mount
// namespace: "START SIZE name" lines written by JIT runtimes (JVM with
// -XX:+UnlockDiagnosticVMOptions -XX:+DumpPerfMapAtExit or perf-map-agent,
// node --perf-basic-prof, .NET DOTNET_PerfMapEnabled=1).
func (s *Symbolizer) perfMap(pid uint32) []sym {
	s.mu.Lock()
	m, ok := s.perfMaps[pid]
	s.mu.Unlock()
	if ok {
		return m
	}
	if f, err := s.open(pid, "/tmp/perf-"+s.nsPid(pid)+".map"); err == nil {
		sc := bufio.NewScanner(io.LimitReader(f, maxPerfMap))
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			parts := strings.SplitN(sc.Text(), " ", 3)
			if len(parts) != 3 {
				continue
			}
			start, err1 := strconv.ParseUint(parts[0], 16, 64)
			size, err2 := strconv.ParseUint(parts[1], 16, 64)
			if err1 != nil || err2 != nil {
				continue
			}
			m = append(m, sym{start, parts[2]}, sym{start + size, ""})
		}
		f.Close()
		// by address; at equal addresses end markers sort first so that they
		// never hide a symbol starting where another one ends, and symbols
		// keep file order (a later entry for recompiled code wins)
		sort.SliceStable(m, func(i, j int) bool {
			if m[i].addr != m[j].addr {
				return m[i].addr < m[j].addr
			}
			return m[i].name == "" && m[j].name != ""
		})
	}
	s.mu.Lock()
	s.perfMaps[pid] = m
	s.mu.Unlock()
	return m
}

// jit resolves an address in JIT compiled code ("" if unknown).
func (s *Symbolizer) jit(pid uint32, addr uint64) string {
	m := s.perfMap(pid)
	i := sort.Search(len(m), func(i int) bool { return m[i].addr > addr }) - 1
	if i >= 0 && m[i].name != "" {
		return m[i].name
	}
	return ""
}

func (s *Symbolizer) procMaps(pid uint32) []mapping {
	s.mu.Lock()
	m, ok := s.maps[pid]
	s.mu.Unlock()
	if ok {
		return m
	}
	f, err := os.Open(filepath.Join(s.procRoot, strconv.Itoa(int(pid)), "maps"))
	if err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 6 || !strings.Contains(fields[1], "x") {
				continue
			}
			r := strings.SplitN(fields[0], "-", 2)
			start, _ := strconv.ParseUint(r[0], 16, 64)
			end, _ := strconv.ParseUint(r[1], 16, 64)
			off, _ := strconv.ParseUint(fields[2], 16, 64)
			m = append(m, mapping{start, end, off, fields[5]})
		}
		f.Close()
	}
	s.mu.Lock()
	s.maps[pid] = m
	s.mu.Unlock()
	return m
}

// User resolves a user space address of pid.
func (s *Symbolizer) User(pid uint32, addr uint64) string {
	for _, m := range s.procMaps(pid) {
		if addr < m.start || addr >= m.end {
			continue
		}
		base := filepath.Base(m.path)
		if strings.HasPrefix(m.path, "[") {
			if name := s.jit(pid, addr); name != "" {
				return name
			}
			return m.path
		}
		ei := s.elf(pid, m.path)
		if ei.err != nil {
			return fmt.Sprintf("%s+%#x", base, addr-m.start+m.offset)
		}
		fileOff := addr - m.start + m.offset
		vaddr := fileOff
		if ei.typ == elf.ET_EXEC {
			vaddr = addr
		} else {
			for _, p := range ei.loads {
				if fileOff >= p.Off && fileOff < p.Off+p.Filesz {
					vaddr = fileOff - p.Off + p.Vaddr
					break
				}
			}
		}
		if name := ei.lookup(vaddr); name != "" {
			return name
		}
		return fmt.Sprintf("%s+%#x", base, fileOff)
	}
	// anonymous executable memory: JIT compiled code
	if name := s.jit(pid, addr); name != "" {
		return name
	}
	return fmt.Sprintf("[unknown] %#x", addr)
}

// elf returns the symbols of a file that a process has mapped.
func (s *Symbolizer) elf(pid uint32, path string) *elfInfo {
	f, err := s.open(pid, path)
	if err != nil {
		return &elfInfo{err: err}
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return &elfInfo{err: err}
	}
	key := fileID{uint64(st.Dev), st.Ino, st.Size, st.Mtim.Nano()}
	s.mu.Lock()
	ei, ok := s.elfs[key]
	s.mu.Unlock()
	if ok {
		return ei
	}
	ei = loadELF(f)
	s.mu.Lock()
	if len(s.elfs) >= 512 || s.nsyms+len(ei.syms) > maxSyms {
		s.elfs, s.nsyms = map[fileID]*elfInfo{}, 0
	}
	s.elfs[key] = ei
	s.nsyms += len(ei.syms)
	s.mu.Unlock()
	return ei
}

func loadELF(r io.ReaderAt) *elfInfo {
	f, err := elf.NewFile(r)
	if err != nil {
		return &elfInfo{err: err}
	}
	defer f.Close()
	ei := &elfInfo{typ: f.Type}
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD {
			ei.loads = append(ei.loads, p.ProgHeader)
		}
	}
	sane := func(typ elf.SectionType) bool {
		for _, s := range f.Sections {
			if s.Type == typ && s.Size > maxSymtab || s.Type == elf.SHT_STRTAB && s.Size > maxStrtab {
				return false
			}
		}
		return true
	}
	add := func(ss []elf.Symbol) {
		for _, s := range ss {
			if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Value == 0 {
				continue
			}
			end := s.Value + s.Size
			if i := int(s.Section); s.Size == 0 && i < len(f.Sections) { // written in assembly
				end = f.Sections[i].Addr + f.Sections[i].Size
			}
			ei.syms = append(ei.syms, fn{s.Value, end, s.Name})
		}
	}
	if sane(elf.SHT_SYMTAB) {
		if ss, err := f.Symbols(); err == nil {
			add(ss)
		}
	}
	stripped := len(ei.syms) == 0
	if sane(elf.SHT_DYNSYM) {
		if ss, err := f.DynamicSymbols(); err == nil {
			add(ss)
		}
	}
	sort.SliceStable(ei.syms, func(i, j int) bool { return ei.syms[i].addr < ei.syms[j].addr })

	if stripped { // a Go binary still has its pclntab
		pcln, text := f.Section(".gopclntab"), f.Section(".text")
		if pcln == nil {
			pcln = f.Section(".data.rel.ro.gopclntab")
		}
		if pcln != nil && text != nil && pcln.Size <= maxStrtab {
			if data, err := pcln.Data(); err == nil {
				if tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr)); err == nil {
					ei.gotab = tab
				}
			}
		}
	}
	return ei
}

// lookup returns the function at an address, or "". A stripped binary only has
// the names of what it exports: the code in between belongs to none of them.
func (ei *elfInfo) lookup(vaddr uint64) string {
	i := sort.Search(len(ei.syms), func(i int) bool { return ei.syms[i].addr > vaddr }) - 1
	// the nearest symbol can be a part of the function, or another name of it
	// without a size
	for n := 0; i >= 0 && n < 8; i, n = i-1, n+1 {
		if vaddr < ei.syms[i].end {
			return ei.syms[i].name
		}
	}
	if ei.gotab != nil {
		if fn := ei.gotab.PCToFunc(vaddr); fn != nil {
			return fn.Name
		}
	}
	return ""
}
