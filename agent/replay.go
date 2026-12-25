package main

import (
	"encoding/json"
	"fmt"
	"io"
)

// replay ponownie ocenia zapisane zdarzenia. Zakłada, że są już uporządkowane,
// i nie ustala czasu wykrycia, bo odtwarza decyzje, a nie opóźnienie.
func replay(in io.Reader, out io.Writer, p Policy, variant string) error {
	engine := newEngine(p, variant)
	decoder := json.NewDecoder(in)
	encoder := json.NewEncoder(out)
	for {
		var e Event
		if err := decoder.Decode(&e); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("replay: %w", err)
		}
		if e.Source != "ebpf-thesis" || e.Version != 1 {
			return fmt.Errorf("replay: unsupported record %q", e.ID)
		}
		e.Policy = p.ID
		for _, a := range engine.observe(&e) {
			if err := encoder.Encode(a); err != nil {
				return err
			}
		}
	}
}
