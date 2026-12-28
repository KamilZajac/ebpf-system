package main

import (
	"container/heap"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

// collector łączy sensor, reguły i zapis. Poza licznikami atomowymi jego stan
// zmienia tylko pętla w run.
type collector struct {
	policy Policy
	boot   string
	epoch  string
	sensor *sensor
	writer *writer
	engine *Engine

	contexts     map[uint64]*Context
	contextError string
	pending      eventHeap
	kernel       [counterCount]uint64

	sequenceGaps atomic.Uint64
	decodeErrors atomic.Uint64
	ingressLost  atomic.Uint64
}

func collect(p Policy, variant, object, dir string) (err error) {
	contexts, err := discover(p)
	if err != nil {
		return err
	}
	if len(contexts) == 0 {
		return fmt.Errorf("start the lab containers first")
	}
	s, err := loadSensor(object)
	if err != nil {
		return err
	}
	defer s.close()
	// Kontenery wskazujemy dopiero po podłączeniu sond. Inaczej sonda wyjścia mogłaby zobaczyć
	// wywołanie, którego wejścia nikt jeszcze nie obserwował, i zgłosić fałszywą stratę.
	if err := s.attach(); err != nil {
		return err
	}
	if err := s.setTargets(nil, contexts); err != nil {
		return err
	}

	w, err := newWriter(dir, p.Queue)
	if err != nil {
		return err
	}
	defer func() {
		if e := w.close(); err == nil {
			err = e
		}
	}()
	boot, err := readLine("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return err
	}
	c := &collector{
		policy: p, boot: boot, epoch: rand.Text(),
		sensor: s, writer: w, engine: newEngine(p, variant), contexts: contexts,
	}
	if err := c.writeManifest(dir, variant, object); err != nil {
		return err
	}
	log.Printf("%d/%d sond; kontenery: %d; %s; wynik: %s", len(s.probes), probeCount, len(contexts), variant, dir)
	return c.run()
}

func (c *collector) run() error {
	input := make(chan Event, c.policy.Queue)
	var readErr error // ustawiany przed zamknięciem input
	go func() {
		defer close(input)
		readErr = c.read(input)
	}()

	stop := make(chan struct{})
	defer close(stop)
	updates := watchContainers(c.policy, stop)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	var lastHealth uint64

	for {
		select {
		case e, ok := <-input:
			if !ok {
				c.pending.drain(^uint64(0), c.emit)
				return errors.Join(readErr, c.health(mono()))
			}
			if len(c.pending) >= c.policy.Limit {
				c.ingressLost.Add(1)
				continue
			}
			heap.Push(&c.pending, e)

		case <-ticker.C:
			now := mono()
			if now-lastHealth >= 1e9 {
				if err := c.health(now); err != nil {
					return err
				}
				lastHealth = now
			}
			// Zdarzenia czekają reorder_ms, bo rekord z innego procesora może przyjść później.
			until := now - uint64(c.policy.Reorder)*1e6
			c.pending.drain(until, c.emit)
			c.engine.advance(until)

		case update := <-updates:
			if err := c.updateContexts(update); err != nil {
				return err
			}

		case err := <-c.writer.failed:
			return fmt.Errorf("export stopped: %w", err)

		case <-signals:
			// Po odłączeniu sond read opróżnia bufor i zamyka input.
			signals = nil
			c.sensor.detach()
			if err := c.sensor.reader.Flush(); err != nil {
				return err
			}
		}
	}
}

// read odbiera rekordy z bufora. Nie czeka na analizę, żeby bufor w jądrze się nie zapełnił.
func (c *collector) read(input chan<- Event) error {
	lastSequence := map[uint32]uint64{}
	for {
		record, err := c.sensor.reader.Read()
		if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, ringbuf.ErrFlushed) {
			return nil
		}
		if err != nil {
			return err
		}
		w, err := decode(record.RawSample)
		if err != nil {
			c.decodeErrors.Add(1)
			continue
		}
		if expected := lastSequence[w.CPU] + 1; w.Sequence > expected {
			c.sequenceGaps.Add(w.Sequence - expected)
		}
		lastSequence[w.CPU] = w.Sequence

		select {
		case input <- c.newEvent(w):
		default:
			c.ingressLost.Add(1)
		}
	}
}

func (c *collector) newEvent(w Wire) Event {
	return Event{
		Wire:     w,
		Source:   "ebpf-thesis",
		Kind:     "event",
		ID:       fmt.Sprintf("%s/%d/%d", c.epoch, w.CPU, w.Sequence),
		Boot:     c.boot,
		Epoch:    c.epoch,
		Policy:   c.policy.ID,
		Received: mono(),
		Observed: time.Now().UTC().Format(time.RFC3339Nano),
		PathText: cstring(w.Path[:]),
		CommText: cstring(w.Comm[:]),
		IP:       ip(w).String(),
	}
}

// emit dołącza kontekst kontenera, stosuje reguły i przekazuje wynik do zapisu.
func (c *collector) emit(e Event) {
	e.Loss = c.loss()
	context := c.contexts[e.Cgroup]
	if context != nil && e.Entered >= context.Since && c.contextError == "" {
		e.Context = context
	} else {
		e.Quality |= noContext
	}
	alerts := c.engine.observe(&e)
	c.writer.send(eventLog, e)
	for _, a := range alerts {
		a.Detected = mono()
		c.writer.send(alertLog, a)
	}
}

// loss zlicza wszystkie znane straty. Rekord utracony w buforze widać i w liczniku
// sensora, i jako lukę w numeracji, dlatego z tych dwóch wartości bierzemy większą.
func (c *collector) loss() uint64 {
	return max(c.kernel[ringLost], c.sequenceGaps.Load()) +
		c.kernel[pendingFull] +
		c.kernel[unmatchedExit] +
		c.decodeErrors.Load() +
		c.ingressLost.Load() +
		c.writer.dropped.Load() +
		c.engine.overflows
}

func (c *collector) health(now uint64) error {
	var err error
	if c.kernel, err = c.sensor.counters(); err != nil {
		return err
	}
	c.writer.send(healthLog, map[string]any{
		"source":               "ebpf-thesis",
		"kind":                 "health",
		"event_id":             fmt.Sprintf("%s/health/%d", c.epoch, now),
		"collector_epoch":      c.epoch,
		"observed_at":          time.Now().UTC(),
		"mono_ns":              now,
		"probes":               c.sensor.probes,
		"kernel":               c.kernel,
		"kernel_counter_names": counterNames,
		"ingress_lost":         c.ingressLost.Load(),
		"decode_errors":        c.decodeErrors.Load(),
		"export_lost":          c.writer.dropped.Load(),
		"state_overflows":      c.engine.overflows,
		"loss_epoch":           c.loss(),
		"contexts":             c.contexts,
		"context_error":        c.contextError,
		"pending_events":       len(c.pending),
		"export_queue":         len(c.writer.queue),
	})
	return nil
}

type containerUpdate struct {
	contexts map[uint64]*Context
	err      error
}

// watchContainers co sekundę pyta Dockera, poza główną pętlą, bo odpowiedź może potrwać.
func watchContainers(p Policy, stop <-chan struct{}) <-chan containerUpdate {
	updates := make(chan containerUpdate)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			contexts, err := discover(p)
			select {
			case <-stop:
				return
			case updates <- containerUpdate{contexts, err}:
			}
		}
	}()
	return updates
}

func (c *collector) updateContexts(update containerUpdate) error {
	if update.err != nil {
		c.contextError = update.err.Error()
		return nil
	}
	c.contextError = ""
	for id, current := range update.contexts {
		// Ta sama instancja zachowuje czas, od którego jest obserwowana.
		if old := c.contexts[id]; old != nil && old.Container == current.Container {
			current.Since = old.Since
		}
	}
	if err := c.sensor.setTargets(c.contexts, update.contexts); err != nil {
		return err
	}
	c.contexts = update.contexts
	return nil
}
