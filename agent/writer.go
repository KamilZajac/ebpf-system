package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
)

const (
	eventLog = iota
	alertLog
	healthLog
)

var logNames = [...]string{eventLog: "events.jsonl", alertLog: "alerts.jsonl", healthLog: "health.jsonl"}

type record struct {
	log   int
	value any
}

// writer zapisuje wyniki w osobnej goroutine, żeby wolny dysk nie zatrzymywał analizy.
type writer struct {
	queue   chan record
	failed  chan error // pierwszy błąd zapisu
	done    chan error // wynik całego zapisu po zamknięciu plików
	dropped atomic.Uint64
}

func newWriter(dir string, capacity int) (*writer, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	var files []*os.File
	for _, name := range logNames {
		// O_EXCL chroni wyniki wcześniejszej próby przed nadpisaniem.
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, errors.Join(err, closeFiles(files))
		}
		files = append(files, f)
	}
	w := &writer{
		queue:  make(chan record, capacity),
		failed: make(chan error, 1),
		done:   make(chan error, 1),
	}
	go w.run(files)
	return w, nil
}

func (w *writer) run(files []*os.File) {
	var failure error
	for r := range w.queue {
		if failure != nil {
			continue // po błędzie tylko opróżniamy kolejkę
		}
		if failure = json.NewEncoder(files[r.log]).Encode(r.value); failure != nil {
			w.failed <- failure
			continue
		}
		if a, ok := r.value.(Alert); ok {
			fmt.Printf("%-2s %-10s %s (%s)\n", a.Rule, a.Role, a.Basis, a.Quality)
		}
	}
	w.done <- errors.Join(failure, closeFiles(files))
}

// send nie czeka na miejsce w kolejce. Pominięty rekord zwiększa licznik strat.
func (w *writer) send(log int, value any) {
	select {
	case w.queue <- record{log, value}:
	default:
		w.dropped.Add(1)
	}
}

// close czeka, aż wszystkie przyjęte rekordy trafią na dysk.
func (w *writer) close() error {
	close(w.queue)
	return <-w.done
}

func closeFiles(files []*os.File) error {
	var errs []error
	for _, f := range files {
		errs = append(errs, f.Sync(), f.Close())
	}
	return errors.Join(errs...)
}
