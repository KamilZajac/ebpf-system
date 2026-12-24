package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
)

type Destination struct {
	CIDR string `json:"cidr"`
	Port uint16 `json:"port"`
}

type Role struct {
	AllowShell   bool          `json:"allow_shell"`
	Destinations []Destination `json:"allowed_destinations"`
}

// ID jest skrótem pozostałych pól, dlatego zmiana ich kolejności zmienia identyfikator polityki.
type Policy struct {
	Version    int             `json:"schema_version"`
	Window     int             `json:"window_seconds"`
	Reorder    int             `json:"reorder_ms"`
	Limit      int             `json:"state_limit"`
	Queue      int             `json:"queue_size"`
	Credential string          `json:"credential_path"`
	Reader     string          `json:"diagnostic_reader"`
	Shells     []string        `json:"shell_paths"`
	Roles      map[string]Role `json:"roles"`
	ID         string          `json:"-"`
}

func loadPolicy(path string) (Policy, error) {
	var p Policy
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()

	d := json.NewDecoder(f)
	d.DisallowUnknownFields() // literówka w nazwie pola ma być błędem, a nie cichym zerem
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return p, fmt.Errorf("policy: trailing data")
	}
	if err := p.validate(); err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}

	b, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	sum := sha256.Sum256(b)
	p.ID = hex.EncodeToString(sum[:])
	return p, nil
}

func (p Policy) validate() error {
	if p.Version != 1 {
		return fmt.Errorf("unsupported schema_version %d", p.Version)
	}
	for _, field := range []struct {
		name            string
		value, min, max int
	}{
		{"window_seconds", p.Window, 1, 300},
		{"reorder_ms", p.Reorder, 1, 5000},
		{"state_limit", p.Limit, 32, 100000},
		{"queue_size", p.Queue, 1, 100000},
	} {
		if field.value < field.min || field.value > field.max {
			return fmt.Errorf("%s must be between %d and %d", field.name, field.min, field.max)
		}
	}

	if len(p.Shells) == 0 {
		return fmt.Errorf("shell_paths is empty")
	}
	for _, path := range append([]string{p.Credential, p.Reader}, p.Shells...) {
		// Sensor zapisuje najwyżej 255 znaków ścieżki, dłuższa nigdy by nie pasowała.
		if len(path) < 2 || path[0] != '/' || len(path) > 255 {
			return fmt.Errorf("absolute path required: %q", path)
		}
	}

	if len(p.Roles) != 2 {
		return fmt.Errorf("roles report and diagnostic are required")
	}
	for name, role := range p.Roles {
		if name != "report" && name != "diagnostic" {
			return fmt.Errorf("unknown role %q", name)
		}
		for _, dest := range role.Destinations {
			if _, err := netip.ParsePrefix(dest.CIDR); err != nil || dest.Port == 0 {
				return fmt.Errorf("invalid destination %+v", dest)
			}
		}
	}
	return nil
}
