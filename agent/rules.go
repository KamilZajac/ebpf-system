package main

import "net/netip"

const (
	socketStream = 1
	protocolTCP  = 6
)

type Alert struct {
	Source    string   `json:"source"`
	Kind      string   `json:"kind"`
	ID        string   `json:"event_id"`
	Rule      string   `json:"rule_id"`
	Policy    string   `json:"policy_id"`
	Epoch     string   `json:"collector_epoch"`
	Container string   `json:"container_instance"`
	Role      string   `json:"role"`
	Episode   string   `json:"episode_id"`
	Evidence  []string `json:"evidence_ids"`
	Quality   string   `json:"quality"`
	Basis     string   `json:"match_basis"`
	Time      uint64   `json:"event_mono_ns"`
	Detected  uint64   `json:"detected_mono_ns"` // uzupełnia agent, silnik nie odczytuje zegara
	Result    int64    `json:"syscall_result"`
	Transfer  bool     `json:"data_transfer_confirmed"` // zawsze false, sensor nie widzi przesłanych danych
}

// Engine ocenia zdarzenia wyłącznie na podstawie polityki i wcześniejszych zdarzeń.
// Dzięki temu zapisany przebieg można przeanalizować ponownie z tym samym wynikiem.
type Engine struct {
	policy      Policy
	variant     string // V1 tylko śledzi procesy, V2 stosuje R1-R3, V3 i V4 dodają R4
	epoch       string
	loss        uint64
	watermark   uint64 // czas, do którego zdarzenia uznajemy za przetworzone
	processes   map[processKey]*process
	threadCount int
	episodes    map[string]*episode
	seen        map[string]uint64
	overflows   uint64
}

func newEngine(p Policy, variant string) *Engine {
	return &Engine{
		policy:    p,
		variant:   variant,
		processes: map[processKey]*process{},
		episodes:  map[string]*episode{},
		seen:      map[string]uint64{},
	}
}

func (r *Engine) reset() {
	clear(r.processes)
	clear(r.episodes)
	clear(r.seen)
	r.threadCount = 0
}

func (r *Engine) full() bool {
	limit := r.policy.Limit
	return len(r.seen) >= limit || len(r.processes) >= limit || len(r.episodes) >= limit || r.threadCount >= limit
}

// advance przesuwa granicę czasu i usuwa wpisy starsze niż okno korelacji.
func (r *Engine) advance(now uint64) {
	r.watermark = max(r.watermark, now)
	window := uint64(r.policy.Window) * 1e9
	if r.watermark <= window {
		return
	}
	cutoff := r.watermark - window
	for key, p := range r.processes {
		if p.ended > 0 && p.ended < cutoff {
			delete(r.processes, key)
		}
	}
	for id, ep := range r.episodes {
		if ep.start < cutoff {
			delete(r.episodes, id)
		}
	}
	for id, time := range r.seen {
		if time < cutoff {
			delete(r.seen, id)
		}
	}
}

func (r *Engine) observe(e *Event) []Alert {
	if e.Epoch != r.epoch {
		r.reset()
		r.epoch = e.Epoch
		r.loss = e.Loss
		r.watermark = 0
	}
	// Po utracie rekordów nie wiadomo, czego brakuje, więc rozpoczęte epizody przepadają.
	if e.Loss != r.loss {
		clear(r.episodes)
		r.loss = e.Loss
	}
	if _, duplicate := r.seen[e.ID]; duplicate {
		return nil
	}
	if e.Time < r.watermark {
		e.Quality |= late
	}
	r.advance(e.Time)
	if r.full() {
		r.reset()
		r.overflows++
		e.Quality |= noContext
	}
	r.seen[e.ID] = e.Time

	c := e.Context
	if c == nil || c.Container == "" || c.Mntns != e.Mntns {
		e.Quality |= noContext
		return nil
	}
	role, known := r.policy.Roles[c.Role]
	if !known {
		e.Quality |= noContext
		return nil
	}
	// Spóźnione zdarzenie nie może już zmienić historii procesu.
	var p *process
	if e.Quality&late == 0 {
		p = r.trackProcess(e)
	}
	if r.variant == "V1" {
		return nil
	}

	rule, basis := r.match(e, role)
	if rule == "" {
		return nil
	}
	alerts := []Alert{newAlert(e, rule, basis)}
	if r.variant == "V2" || e.Quality&(late|noContext) != 0 {
		return alerts
	}
	return append(alerts, r.correlate(e, p, rule, basis)...)
}

// match sprawdza reguły R1-R3. Każdy rodzaj zdarzenia podlega najwyżej jednej z nich.
func (r *Engine) match(e *Event, role Role) (rule, basis string) {
	c := e.Context
	switch e.Type {
	case exec:
		if role.AllowShell || e.Executable.Inode == 0 {
			return "", ""
		}
		for _, shell := range c.Shells {
			if e.Executable == shell {
				return "R1", "executable_object"
			}
		}

	case open:
		if c.Role == "diagnostic" && c.Reader.Inode != 0 && e.Executable == c.Reader {
			return "", ""
		}
		if c.Credential.Inode != 0 && e.Object == c.Credential && e.Quality&noObject == 0 {
			return "R2", "file_object"
		}
		// Nieudane otwarcie nie daje obiektu, zostaje wtedy ścieżka podana przez program.
		if e.PathText == r.policy.Credential && e.Quality&(truncated|readError) == 0 {
			return "R2", "requested_path"
		}

	case connect:
		if e.SocketType != socketStream || e.Protocol != protocolTCP || e.Quality&noSocket != 0 {
			return "", ""
		}
		address := ip(e.Wire)
		if address.IsValid() && !role.allows(address, e.Port) {
			return "R3", "tcp_destination"
		}
	}
	return "", ""
}

func (role Role) allows(address netip.Addr, port uint32) bool {
	for _, dest := range role.Destinations {
		prefix, _ := netip.ParsePrefix(dest.CIDR) // poprawność sprawdził validate
		if prefix.Contains(address) && uint32(dest.Port) == port {
			return true
		}
	}
	return false
}

func newAlert(e *Event, rule, basis string) Alert {
	quality := "required_context_present"
	if e.Quality != 0 || e.Loss != 0 {
		quality = "incomplete_observation"
	}
	return Alert{
		Source:    "ebpf-thesis",
		Kind:      "alert",
		ID:        e.ID + "/" + rule,
		Rule:      rule,
		Policy:    e.Policy,
		Epoch:     e.Epoch,
		Container: e.Context.Container,
		Role:      e.Context.Role,
		Evidence:  []string{e.ID},
		Quality:   quality,
		Basis:     basis,
		Time:      e.Time,
		Result:    e.Result,
	}
}
