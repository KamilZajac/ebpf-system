package main

import (
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const probeCount = 11

// Liczniki z mapy stats, w kolejności z bpf/sensor.c.
const (
	filtered = iota
	produced
	ringLost
	pendingFull
	unmatchedExit
	readFailed
	counterCount
)

var counterNames = [counterCount]string{"filtered", "produced", "ring_lost", "pending_full", "unmatched_exit", "read_failed"}

// sensor to programy eBPF załadowane do jądra razem z ich mapami.
type sensor struct {
	spec       *ebpf.CollectionSpec
	collection *ebpf.Collection
	reader     *ringbuf.Reader
	links      []link.Link
	probes     map[string]string
}

func loadSensor(path string) (*sensor, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil, err
	}
	if len(spec.Programs) != probeCount {
		return nil, fmt.Errorf("expected %d programs, got %d", probeCount, len(spec.Programs))
	}
	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load/verify BPF: %+v", err) // %+v pokazuje cały dziennik weryfikatora
	}
	reader, err := ringbuf.NewReader(collection.Maps["events"])
	if err != nil {
		collection.Close()
		return nil, err
	}
	return &sensor{spec: spec, collection: collection, reader: reader, probes: map[string]string{}}, nil
}

// attach podłącza wszystkie sondy. Po błędzie jednej z nich close odłącza pozostałe.
func (s *sensor) attach() error {
	for name, program := range s.collection.Programs {
		section := s.spec.Programs[name].SectionName
		var l link.Link
		var err error
		if tracepoint, ok := strings.CutPrefix(section, "tracepoint/"); ok {
			group, event, _ := strings.Cut(tracepoint, "/")
			l, err = link.Tracepoint(group, event, program, nil)
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: program})
		}
		if err != nil {
			return fmt.Errorf("attach %s: %w", section, err)
		}
		s.links = append(s.links, l)
		s.probes[section] = "attached"
	}
	return nil
}

func (s *sensor) detach() {
	for _, l := range s.links {
		l.Close()
	}
	s.links = nil
}

func (s *sensor) close() {
	s.detach()
	s.reader.Close()
	s.collection.Close()
}

// setTargets wskazuje sensorowi, które cgroup ma obserwować.
func (s *sensor) setTargets(previous, current map[uint64]*Context) error {
	targets := s.collection.Maps["targets"]
	for id := range current {
		if err := targets.Put(id, uint32(1)); err != nil {
			return err
		}
	}
	for id := range previous {
		if current[id] == nil {
			if err := targets.Delete(id); err != nil {
				return err
			}
		}
	}
	return nil
}

// counters sumuje liczniki, które każdy procesor prowadzi osobno.
func (s *sensor) counters() (total [counterCount]uint64, err error) {
	for i := range total {
		var perCPU []uint64
		if err := s.collection.Maps["stats"].Lookup(uint32(i), &perCPU); err != nil {
			return total, fmt.Errorf("sensor counters: %w", err)
		}
		for _, n := range perCPU {
			total[i] += n
		}
	}
	return total, nil
}
