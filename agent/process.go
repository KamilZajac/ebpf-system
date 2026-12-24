package main

// PID może zostać użyty ponownie, dlatego proces rozpoznajemy razem z czasem jego startu.
type processKey struct {
	pid   uint32
	start uint64
}

type process struct {
	container  string
	episode    string // epizod R4, do którego należy proces
	generation uint64 // liczba wykonanych exec
	threads    map[uint32]bool
	ended      uint64
}

// trackProcess aktualizuje historię procesu, którego dotyczy zdarzenie.
func (r *Engine) trackProcess(e *Event) *process {
	key := processKey{e.PID, e.Start}
	p := r.processes[key]
	if p != nil {
		r.threadCount -= len(p.threads)
	}
	if p == nil || p.container != e.Context.Container {
		p = &process{container: e.Context.Container, threads: map[uint32]bool{}}
		r.processes[key] = p
	}

	// Nowy proces dziedziczy epizod rodzica, nowy wątek należy już do tego samego procesu.
	if e.Type == fork && e.PID == e.TID {
		parent := r.processes[processKey{e.ParentPID, e.ParentStart}]
		if parent != nil && parent.container == p.container {
			p.episode = parent.episode
		}
	}

	switch e.Type {
	case exit:
		// Proces kończy się dopiero z ostatnim wątkiem.
		delete(p.threads, e.TID)
		if len(p.threads) == 0 {
			p.ended = e.Time
		}
	case exec:
		// Po exec zostaje tylko wątek, który je wykonał.
		p.generation++
		p.threads = map[uint32]bool{e.TID: true}
		p.ended = 0
	default:
		p.threads[e.TID] = true
		p.ended = 0
	}
	r.threadCount += len(p.threads)
	e.Generation = p.generation
	return p
}
