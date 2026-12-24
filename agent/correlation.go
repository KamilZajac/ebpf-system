package main

// episode opisuje postęp sekwencji R4: powłoka, otwarcie pliku, połączenie.
type episode struct {
	id        string // identyfikator zdarzenia, które uruchomiło powłokę
	container string
	start     uint64
	openID    string
	openTime  uint64
	done      bool
}

// correlate dopisuje naruszenie do epizodu i zwraca alert R4, gdy domyka ono sekwencję.
func (r *Engine) correlate(e *Event, p *process, rule, basis string) []Alert {
	if rule == "R1" {
		p.episode = e.ID
		r.episodes[e.ID] = &episode{id: e.ID, container: p.container, start: e.Time}
		return nil
	}

	ep := r.episodes[p.episode]
	if r.variant == "V3" {
		ep = r.newestEpisode(p.container)
	}
	if ep == nil || ep.done || e.Time <= ep.start {
		return nil
	}

	switch rule {
	case "R2":
		// Liczy się pierwsze udane otwarcie pliku rozpoznanego po tożsamości.
		if basis == "file_object" && e.Result >= 0 && ep.openID == "" {
			ep.openID = e.ID
			ep.openTime = e.Time
		}
	case "R3":
		// Połączenie musi się zacząć po otwarciu, sam późniejszy powrót z connect nie wystarcza.
		if ep.openID != "" && e.Time > ep.openTime && e.Entered > ep.openTime {
			ep.done = true
			alert := newAlert(e, "R4", "shell_open_connect")
			alert.Episode = ep.id
			alert.Evidence = []string{ep.id, ep.openID, e.ID}
			return []Alert{alert}
		}
	}
	return nil
}

// newestEpisode wybiera epizod w wariancie V3, który nie bierze pod uwagę pokrewieństwa procesów.
func (r *Engine) newestEpisode(container string) *episode {
	var newest *episode
	for _, ep := range r.episodes {
		if ep.container != container {
			continue
		}
		if newest == nil || ep.start > newest.start || ep.start == newest.start && ep.id > newest.id {
			newest = ep
		}
	}
	return newest
}
