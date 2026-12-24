package main

import (
	"fmt"
	"testing"
)

func fixture(t *testing.T) (Policy, *Context) {
	t.Helper()
	p, err := loadPolicy("../policies/lab.json")
	if err != nil {
		t.Fatal(err)
	}
	return p, &Context{
		Container:  "container@start",
		Role:       "report",
		Mntns:      4,
		Shells:     map[string]Object{"sh": {Inode: 10}},
		Credential: Object{Inode: 20},
		Reader:     Object{Inode: 30},
	}
}

// ev tworzy zdarzenie, które w roli report narusza regułę właściwą dla swojego typu.
func ev(c *Context, typ uint32, sec uint64, pid uint32) Event {
	e := Event{
		Wire: Wire{
			Version: 1, Size: 504, Type: typ, Time: sec * 1e9, Entered: sec * 1e9,
			PID: pid, TID: pid, Start: uint64(pid) * 100, Mntns: c.Mntns,
		},
		Context: c, ID: fmt.Sprintf("%d/%d/%d", typ, sec, pid), Epoch: "run", Policy: "policy", Source: "ebpf-thesis",
	}
	switch typ {
	case exec:
		e.Executable = c.Shells["sh"]
	case open:
		e.Object = c.Credential
		e.Result = 3
	case connect:
		e.Protocol = protocolTCP
		e.SocketType = socketStream
		e.Family = familyIPv4
		e.Address = [16]byte{172, 30, 80, 30}
		e.Port = 8080
	}
	return e
}

func countRules(r *Engine, events ...Event) map[string]int {
	out := map[string]int{}
	for _, e := range events {
		for _, a := range r.observe(&e) {
			out[a.Rule]++
		}
	}
	return out
}

func TestRules(t *testing.T) {
	p, report := fixture(t)
	diagnostic := *report
	diagnostic.Role = "diagnostic"
	for _, tc := range []struct {
		name    string
		context *Context
		typ     uint32
		edit    func(*Event)
		want    string
	}{
		{"shell", report, exec, func(e *Event) {}, "R1"},
		{"shell-allowed-in-role", &diagnostic, exec, func(e *Event) {}, ""},
		{"shell-by-name-only", report, exec, func(e *Event) { e.Executable = Object{Inode: 999}; e.CommText = "sh" }, ""},
		{"file-object", report, open, func(e *Event) { e.PathText = "/data/alias" }, "R2"},
		{"file-path", report, open, func(e *Event) { e.Object = Object{}; e.Quality = noObject; e.PathText = p.Credential }, "R2"},
		{"file-path-truncated", report, open, func(e *Event) { e.Object = Object{}; e.Quality = noObject | truncated; e.PathText = p.Credential }, ""},
		{"reader-allowed-in-role", &diagnostic, open, func(e *Event) { e.Executable = diagnostic.Reader }, ""},
		{"reader-by-name-only", &diagnostic, open, func(e *Event) { e.Executable = Object{Inode: 999}; e.CommText = "python3" }, "R2"},
		{"connect", report, connect, func(e *Event) {}, "R3"},
		{"connect-ipv6", report, connect, func(e *Event) { e.Family = familyIPv6; e.Address = [16]byte{0: 0xfd, 15: 1} }, "R3"},
		{"connect-allowed", report, connect, func(e *Event) { e.Address[3] = 20 }, ""},
		{"connect-other-port", report, connect, func(e *Event) { e.Address[3] = 20; e.Port = 22 }, "R3"},
		{"connect-udp", report, connect, func(e *Event) { e.Protocol = 17; e.SocketType = 2 }, ""},
		{"missing-context", nil, open, func(e *Event) {}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := ev(report, tc.typ, 1, 100)
			e.Context = tc.context
			tc.edit(&e)
			got := ""
			for _, a := range newEngine(p, "V2").observe(&e) {
				got += a.Rule
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDuplicateAndCollectionOnly(t *testing.T) {
	p, c := fixture(t)
	file := ev(c, open, 1, 100)
	if got := countRules(newEngine(p, "V2"), file, file); got["R2"] != 1 {
		t.Fatal(got)
	}
	if got := countRules(newEngine(p, "V1"), file); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestThreadExec(t *testing.T) {
	p, c := fixture(t)
	r := newEngine(p, "V2")
	start := ev(c, exec, 1, 100)
	thread := ev(c, fork, 2, 100)
	thread.TID = 101
	end := ev(c, exit, 3, 100)
	countRules(r, start, thread, end)

	key := processKey{100, 10000}
	if r.processes[key].ended != 0 {
		t.Fatal("process ended while a thread was still running")
	}
	// Drugi wątek wykonuje exec i przejmuje TID wątku głównego.
	change := ev(c, exec, 4, 100)
	change.OldTID = 101
	countRules(r, change)
	if got := r.processes[key]; got.generation != 2 || len(got.threads) != 1 {
		t.Fatalf("lost exec continuity: %+v", got)
	}
}

func TestLateEvent(t *testing.T) {
	p, c := fixture(t)
	r := newEngine(p, "V2")
	countRules(r, ev(c, exec, 1, 100))
	r.advance(4e9) // agent przesuwa granicę także bez nowych zdarzeń
	e := ev(c, open, 2, 200)
	alerts := r.observe(&e)
	if e.Quality&late == 0 || len(r.processes) != 1 {
		t.Fatal("late event changed the process history")
	}
	if len(alerts) != 1 || alerts[0].Quality != "incomplete_observation" {
		t.Fatalf("%+v", alerts)
	}
}

func TestStateBound(t *testing.T) {
	p, c := fixture(t)
	p.Limit = 32
	r := newEngine(p, "V2")
	for i := 1; i < 100; i++ {
		e := ev(c, exec, uint64(i), uint32(i))
		r.observe(&e)
	}
	if len(r.processes) > 32 || r.overflows == 0 {
		t.Fatal("unbounded state")
	}
}
