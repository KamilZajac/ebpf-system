package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExport(t *testing.T) {
	dir := t.TempDir()
	w, err := newWriter(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	w.send(eventLog, map[string]int{"a": 1})
	if err := w.close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil || string(b) != "{\"a\":1}\n" {
		t.Fatalf("%s %v", b, err)
	}
	if _, err := newWriter(dir, 4); err == nil {
		t.Fatal("overwrote earlier results")
	}
}

func TestExportOverflow(t *testing.T) {
	w := &writer{queue: make(chan record, 1)}
	w.send(eventLog, 1)
	w.send(eventLog, 2)
	if w.dropped.Load() != 1 {
		t.Fatal("unreported export loss")
	}
}

func TestExportError(t *testing.T) {
	w, err := newWriter(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	w.send(eventLog, make(chan int)) // kanału nie da się zapisać jako JSON
	if err := <-w.failed; err == nil {
		t.Fatal("missing encoding failure")
	}
	if err := w.close(); err == nil {
		t.Fatal("error disappeared on shutdown")
	}
}
