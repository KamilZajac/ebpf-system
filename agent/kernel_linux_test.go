package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestMain pozwala programowi testowemu uruchomić samego siebie jako obserwowany proces.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "helper" {
		helper(os.Args[2], os.Args[3:])
		return
	}
	os.Exit(m.Run())
}

func helper(action string, args []string) {
	switch action {
	case "open":
		openFile(args[0])
	case "connect":
		connectTo(unix.SOCK_STREAM, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
	case "syscalls":
		file, missing := args[0], args[0]+"-missing"
		// Dwa wątki otwierają pliki jednocześnie, więc sensor musi rozdzielić ich wyniki.
		var wg sync.WaitGroup
		for _, path := range []string{file, missing} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 100 {
					openFile(path)
				}
			}()
		}
		wg.Wait()
		connectTo(unix.SOCK_STREAM, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
		connectTo(unix.SOCK_STREAM|unix.SOCK_NONBLOCK, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
		connectTo(unix.SOCK_STREAM, &unix.SockaddrInet6{Port: 9, Addr: [16]byte{15: 1}})
		connectTo(unix.SOCK_DGRAM, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
	case "thread-exec":
		execFromThread()
	}
}

// Błędy są tu zamierzone, bo sensor ma zapisać także nieudane operacje.
func openFile(path string) {
	if fd, err := unix.Openat(unix.AT_FDCWD, path, unix.O_RDONLY, 0); err == nil {
		unix.Close(fd)
	}
	if fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{}); err == nil {
		unix.Close(fd)
	}
}

func connectTo(kind int, address unix.Sockaddr) {
	family := unix.AF_INET
	if _, ok := address.(*unix.SockaddrInet6); ok {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, kind, 0)
	if err != nil {
		panic(err)
	}
	defer unix.Close(fd)
	unix.Connect(fd, address)
}

// execFromThread wykonuje exec z wątku innego niż główny.
func execFromThread() {
	runtime.LockOSThread()
	if unix.Gettid() == os.Getpid() {
		go execFromThread() // główny wątek jest zajęty, więc dostanie inny
		select {}
	}
	panic(unix.Exec("/bin/true", []string{"true"}, nil))
}

func TestKernel(t *testing.T) {
	if os.Getenv("OBSERVER_KERNEL_TEST") != "1" {
		t.Skip("set OBSERVER_KERNEL_TEST=1 and run as root")
	}
	s, err := loadSensor("../build/sensor.o")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if err := s.setTargets(nil, map[uint64]*Context{ownCgroup(t): {}}); err != nil {
		t.Fatal(err)
	}
	if err := s.attach(); err != nil {
		t.Fatal(err)
	}
	if len(s.probes) != probeCount {
		t.Fatalf("attached probes: %v", s.probes)
	}
	file := filepath.Join(t.TempDir(), "known")
	if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("syscalls", func(t *testing.T) { testSyscalls(t, s, file) })
	t.Run("sequence", func(t *testing.T) { testSequence(t, s, file) })
	t.Run("thread-exec", func(t *testing.T) { testThreadExec(t, s) })
}

func testSyscalls(t *testing.T, s *sensor, file string) {
	pid, records := observeCommand(t, s, os.Args[0], "helper", "syscalls", file)
	seen := map[string]int{}
	for _, w := range records {
		if w.PID != pid {
			continue
		}
		switch w.Type {
		case fork, exec, exit:
			if w.TID == w.PID {
				seen[fmt.Sprint("process ", w.Type)]++
			}
		case open:
			switch cstring(w.Path[:]) {
			case file:
				if w.Result < 0 || w.Object.Inode == 0 || w.Quality != 0 {
					t.Fatalf("successful open without file identity: %+v", w)
				}
				seen[fmt.Sprint("open ", w.Syscall)]++
			case file + "-missing":
				if w.Result != -int64(unix.ENOENT) {
					t.Fatalf("missing file: result %d", w.Result)
				}
				seen[fmt.Sprint("missing ", w.Syscall)]++
			}
		case connect:
			if w.Quality&noSocket != 0 || w.Port != 9 || !ip(w).IsLoopback() {
				t.Fatalf("incomplete connect: %+v", w)
			}
			seen[fmt.Sprintf("connect %d/%d", w.Family, w.Protocol)]++
		}
	}
	for name, want := range map[string]int{
		"process 1": 1, "process 2": 1, "process 3": 1,
		"open 257": 100, "open 437": 100, "missing 257": 100, "missing 437": 100,
		"connect 2/6": 2, "connect 10/6": 1, "connect 2/17": 1,
	} {
		if seen[name] != want {
			t.Errorf("%s: got %d, want %d", name, seen[name], want)
		}
	}
}

// testSequence sprawdza R4 na prawdziwej powłoce i jej dwóch procesach potomnych.
func testSequence(t *testing.T, s *sensor, file string) {
	p, c := fixture(t)
	var err error
	if c.Shells["sh"], err = objectAt(os.Getpid(), "/bin/sh"); err != nil {
		t.Fatal(err)
	}
	if c.Credential, err = objectAt(os.Getpid(), file); err != nil {
		t.Fatal(err)
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/mnt", &ns); err != nil {
		t.Fatal(err)
	}
	c.Mntns = ns.Ino

	_, records := observeCommand(t, s, "/bin/sh", "-c", `"$0" helper open "$1"; "$0" helper connect`, os.Args[0], file)
	var events []Event
	for i, w := range records {
		events = append(events, Event{Wire: w, Context: c, ID: fmt.Sprint(i), Epoch: "kernel", PathText: cstring(w.Path[:])})
	}
	if got := countRules(newEngine(p, "V4"), events...); got["R4"] != 1 {
		t.Fatalf("shell, file and connection did not produce one R4: %v", got)
	}
}

func testThreadExec(t *testing.T, s *sensor) {
	pid, records := observeCommand(t, s, os.Args[0], "helper", "thread-exec")
	var execs []Wire
	for _, w := range records {
		if w.PID == pid && w.Type == exec {
			execs = append(execs, w)
		}
	}
	if len(execs) != 2 || execs[0].Start != execs[1].Start || execs[1].OldTID == pid {
		t.Fatalf("exec from a thread changed the process instance: %+v", execs)
	}
}

// observeCommand uruchamia program i zwraca zapisane w tym czasie rekordy w kolejności czasu.
func observeCommand(t *testing.T, s *sensor, name string, args ...string) (uint32, []Wire) {
	t.Helper()
	command := osexec.Command(name, args...)
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	var records []Wire
	s.reader.SetDeadline(time.Now().Add(time.Second))
	for {
		record, err := s.reader.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		w, err := decode(record.RawSample)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, w)
	}
	slices.SortStableFunc(records, func(a, b Wire) int { return cmp.Compare(a.Time, b.Time) })
	return uint32(command.ProcessState.Pid()), records
}

func ownCgroup(t *testing.T) uint64 {
	t.Helper()
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	_, path, found := strings.Cut("\n"+string(b), "\n0::")
	if !found {
		t.Fatal("cgroup v2 required")
	}
	path, _, _ = strings.Cut(path, "\n")
	var stat unix.Stat_t
	if err := unix.Stat(filepath.Join("/sys/fs/cgroup", path), &stat); err != nil {
		t.Fatal(err)
	}
	return stat.Ino
}
