package agent

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/galq5/kubecapybara/internal/model"
)

// TestHelperFault is the process TestLiveFaults runs in a pod's cgroup.
func TestHelperFault(t *testing.T) {
	mode := os.Getenv("CAPYBARA_TEST_FAULT")
	if mode == "" {
		t.Skip("only for TestLiveFaults")
	}
	if mode == "wait" {
		time.Sleep(time.Minute)
	}
	if mode == "timer" {
		signal.Notify(make(chan os.Signal, 1), unix.SIGUSR1)
		ev := struct {
			value         uint64
			signo, notify int32
			_             [48]byte
		}{signo: int32(unix.SIGUSR1)}
		var id int32
		if _, _, e := syscall.RawSyscall(unix.SYS_TIMER_CREATE, unix.CLOCK_MONOTONIC, uintptr(unsafe.Pointer(&ev)), uintptr(unsafe.Pointer(&id))); e != 0 {
			t.Fatal(e)
		}
		every := [2]unix.Timespec{{Nsec: 5e6}, {Nsec: 5e6}}
		if _, _, e := syscall.RawSyscall6(unix.SYS_TIMER_SETTIME, uintptr(id), 0, uintptr(unsafe.Pointer(&every)), 0, 0, 0); e != 0 {
			t.Fatal(e)
		}
		time.Sleep(300 * time.Millisecond)
		os.Exit(3) // a clean exit is no event
	}
	if mode == "default" { // as a program without a handler
		var dfl [64]byte
		_, _, _ = syscall.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(unix.SIGSEGV), uintptr(unsafe.Pointer(&dfl)), 0, 8, 0, 0)
	}
	defer func() { _ = recover() }()
	var p *int
	*p = 1
}

// TestLiveFaults: the JVM and Go handle the SIGSEGV of a null pointer and go
// on. Only the one without a handler is the end of the process.
func TestLiveFaults(t *testing.T) {
	a := liveAgent(t)
	cg := podCgroup(t, a)
	c := &procCollector{}
	if err := c.Start(a); err != nil {
		t.Skipf("cannot trace processes on this kernel: %v", err)
	}
	defer c.Close()

	for mode, want := range map[string]string{"handled": model.SevInfo, "default": model.SevWarn} {
		since := time.Now()
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperFault$")
		cmd.Env = append(os.Environ(), "CAPYBARA_TEST_FAULT="+mode)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		out, err := cmd.CombinedOutput()
		if died := err != nil; died != (mode == "default") {
			t.Errorf("%s: %v %s", mode, err, out)
		}
		var got []model.Event
		for i := 0; i < 100 && len(got) == 0; i++ {
			time.Sleep(20 * time.Millisecond)
			for _, ev := range a.rec.Events(since.Add(-time.Second), time.Now().Add(time.Second), "pod:"+testPodUID, 0) {
				if strings.Contains(ev.Message, "SIGSEGV") && ev.Type == "signal" {
					got = append(got, ev)
				}
			}
		}
		if len(got) != 1 || got[0].Severity != want || strings.Contains(got[0].Message, "has a handler") != (mode == "handled") {
			t.Errorf("%s: %+v, want one %s", mode, got, want)
		}
		a.rec = NewRecorder()
	}
}

// podCgroup creates the cgroup of a pod.
func podCgroup(t *testing.T, a *Agent) *os.File {
	t.Helper()
	dir := filepath.Join(a.resolver.Root(), "kubepods-pod"+strings.ReplaceAll(testPodUID, "-", "_")+".slice")
	if err := os.Mkdir(dir, 0o755); err != nil && !os.IsExist(err) {
		t.Skipf("cannot create a cgroup: %v", err)
	}
	cg, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cg.Close()
		_ = unix.Rmdir(dir)
	})
	a.resolver.Scan()
	return cg
}

// TestLiveStopSignal: an image can ask to be stopped with another signal than
// SIGTERM. Being stopped with it by the container runtime is no crash.
func TestLiveStopSignal(t *testing.T) {
	a := liveAgent(t)
	cg := podCgroup(t, a)
	c := &procCollector{}
	if err := c.Start(a); err != nil {
		t.Skipf("cannot trace processes on this kernel: %v", err)
	}
	defer c.Close()
	// the name of the thread is what the events have
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	self, _ := os.ReadFile("/proc/thread-self/comm")
	name := func(s string) {
		if err := os.WriteFile("/proc/thread-self/comm", []byte(s), 0); err != nil {
			t.Fatal(err)
		}
	}
	defer name(strings.TrimSpace(string(self)))

	for _, by := range []string{"somebody", "runc"} {
		since := time.Now()
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperFault$")
		cmd.Env = append(os.Environ(), "CAPYBARA_TEST_FAULT=wait")
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Cloneflags: syscall.CLONE_NEWPID}
		if err := cmd.Start(); err != nil {
			t.Skipf("no PID namespace: %v", err)
		}
		time.Sleep(300 * time.Millisecond) // until it handles signals
		name(by)
		if err := unix.Kill(cmd.Process.Pid, unix.SIGINT); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		var exit *model.Event
		for i := 0; i < 100 && exit == nil; i++ {
			time.Sleep(20 * time.Millisecond)
			for _, ev := range a.rec.Events(since.Add(-time.Second), time.Now().Add(time.Second), "pod:"+testPodUID, 0) {
				if ev.Type == model.EvExit && ev.Fields["nsPid"] == "1" {
					exit = &ev
				}
			}
		}
		if exit == nil {
			t.Fatalf("%s: no exit event", by)
		}
		crashed := len(a.rec.Crashes(since.Add(-time.Second), time.Now().Add(time.Second))) > 0
		if want := by != "runc"; crashed != want || strings.Contains(exit.Message, "requested") == want {
			t.Errorf("stopped by %s: crash %v, %s", by, crashed, exit.Message)
			for _, ev := range a.rec.Events(since.Add(-time.Second), time.Now().Add(time.Second), "", 0) {
				t.Logf("%s %s: %s %v", ev.Entity, ev.Type, ev.Message, ev.Fields)
			}
		}
		a.rec = NewRecorder()
	}
}

// A timer of PID 1 of a container fires while anything runs on that CPU: it
// did not send the signal.
func TestLiveTimerSignal(t *testing.T) {
	a := liveAgent(t)
	cg := podCgroup(t, a)
	c := &procCollector{}
	if err := c.Start(a); err != nil {
		t.Skipf("cannot trace processes on this kernel: %v", err)
	}
	defer c.Close()
	since := time.Now()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperFault$")
	cmd.Env = append(os.Environ(), "CAPYBARA_TEST_FAULT=timer")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Cloneflags: syscall.CLONE_NEWPID}
	if out, _ := cmd.CombinedOutput(); cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 3 {
		t.Skipf("no PID namespace or timer: %s", out)
	}
	exited := false
	for i := 0; i < 100 && !exited; i++ {
		time.Sleep(20 * time.Millisecond)
		for _, ev := range a.rec.Events(since.Add(-time.Second), time.Now().Add(time.Second), "pod:"+testPodUID, 0) {
			switch ev.Type {
			case model.EvExit:
				exited = true
			case model.EvSignal:
				t.Fatalf("%s", ev.Message)
			}
		}
	}
	if !exited {
		t.Error("no exit event")
	}
}
