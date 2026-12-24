package main

import (
	"slices"
	"testing"
)

func TestSequence(t *testing.T) {
	p, c := fixture(t)
	shell, file, conn := ev(c, exec, 1, 100), ev(c, open, 2, 100), ev(c, connect, 3, 100)
	lastMoment := ev(c, connect, 31, 100)
	for _, tc := range []struct {
		name    string
		variant string
		events  []Event
		want    int
	}{
		{"sequence", "V4", []Event{shell, file, conn}, 1},
		{"window-boundary", "V4", []Event{shell, file, lastMoment}, 1},
		{"no-shell", "V4", []Event{file, conn}, 0},
		{"wrong-order", "V4", []Event{shell, conn, file}, 0},
		{"one-alert-per-episode", "V4", []Event{shell, file, conn, lastMoment}, 1},
		{"single-rules-only", "V2", []Event{shell, file, conn}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := countRules(newEngine(p, tc.variant), tc.events...); got["R4"] != tc.want {
				t.Fatal(got)
			}
		})
	}
}

func TestSequenceEvidence(t *testing.T) {
	p, c := fixture(t)
	r := newEngine(p, "V4")
	shell, file, again, conn := ev(c, exec, 1, 100), ev(c, open, 2, 100), ev(c, open, 3, 100), ev(c, connect, 4, 100)
	countRules(r, shell, file, again)
	alerts := r.observe(&conn)
	if len(alerts) != 2 {
		t.Fatalf("%+v", alerts)
	}
	got := alerts[1]
	if got.Rule != "R4" || got.Episode != shell.ID || !slices.Equal(got.Evidence, []string{shell.ID, file.ID, conn.ID}) {
		t.Fatalf("%+v", got)
	}
}

// Brak dowolnego warunku ma przerwać sekwencję.
func TestRequiredEvidence(t *testing.T) {
	p, c := fixture(t)
	for _, tc := range []struct {
		name string
		edit func(shell, file, conn *Event)
	}{
		{"failed-open", func(_, f, _ *Event) { f.Result = -13 }},
		{"path-only", func(_, f, _ *Event) { f.Object = Object{}; f.Quality = noObject; f.PathText = p.Credential }},
		{"udp", func(_, _, n *Event) { n.Protocol = 17; n.SocketType = 2 }},
		{"unknown-socket", func(_, _, n *Event) { n.Quality = noSocket }},
		{"allowed-destination", func(_, _, n *Event) { n.Address[3] = 20 }},
		{"missing-fork", func(_, f, n *Event) { f.PID, f.Start = 101, 10100; n.PID, n.Start = 101, 10100 }},
		{"pid-reuse", func(_, f, n *Event) { f.Start++; n.Start++ }},
		{"collector-restart", func(_, _, n *Event) { n.Epoch = "other" }},
		{"lost-records", func(_, _, n *Event) { n.Loss = 1 }},
		{"same-timestamp", func(_, f, n *Event) { n.Time = f.Time }},
		{"connect-started-before-open", func(_, f, n *Event) { n.Entered = f.Time - 1 }},
		{"window-expired", func(s, _, n *Event) { n.Time = s.Time + 30e9 + 1 }},
		{"missing-context", func(_, f, _ *Event) { f.Context = nil }},
		{"other-mount-namespace", func(_, f, _ *Event) { f.Mntns++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f, n := ev(c, exec, 1, 100), ev(c, open, 2, 100), ev(c, connect, 3, 100)
			tc.edit(&s, &f, &n)
			if got := countRules(newEngine(p, "V4"), s, f, n); got["R4"] != 0 {
				t.Fatalf("false sequence: %v", got)
			}
		})
	}
}

func TestLineage(t *testing.T) {
	p, c := fixture(t)
	shell := ev(c, exec, 1, 100)
	child := ev(c, fork, 2, 101)
	child.ParentPID, child.ParentStart = shell.PID, shell.Start
	file := ev(c, open, 3, 101)
	parentExit := ev(c, exit, 4, 100)
	conn := ev(c, connect, 5, 101)

	if got := countRules(newEngine(p, "V4"), shell, child, file, parentExit, conn); got["R4"] != 1 {
		t.Fatal("child lost the episode of its parent:", got)
	}
	// Bez rekordu fork V4 nie zna pokrewieństwa, a V3 i tak łączy zdarzenia kontenera.
	if got := countRules(newEngine(p, "V4"), shell, file, conn); got["R4"] != 0 {
		t.Fatal("V4 joined unrelated processes:", got)
	}
	if got := countRules(newEngine(p, "V3"), shell, file, conn); got["R4"] != 1 {
		t.Fatal("V3 ignored the container episode:", got)
	}

	// Powłoka uruchomiona w potomku zaczyna własny epizod i nie zmienia epizodu rodzica.
	nested := ev(c, exec, 3, 101)
	file = ev(c, open, 4, 101)
	conn = ev(c, connect, 5, 100)
	if got := countRules(newEngine(p, "V4"), shell, child, nested, file, conn); got["R4"] != 0 {
		t.Fatal("nested shell shared the parent episode:", got)
	}
}

func TestSequenceAfterThreadExec(t *testing.T) {
	p, c := fixture(t)
	shell := ev(c, exec, 1, 100)
	thread := ev(c, fork, 2, 100)
	thread.TID, thread.ParentPID, thread.ParentStart = 101, 100, 10000
	end := ev(c, exit, 3, 100)
	change := ev(c, exec, 4, 100)
	change.OldTID = 101
	change.Executable = c.Reader
	file, conn := ev(c, open, 5, 100), ev(c, connect, 6, 100)
	if got := countRules(newEngine(p, "V4"), shell, thread, end, change, file, conn); got["R4"] != 1 {
		t.Fatal(got)
	}
}
