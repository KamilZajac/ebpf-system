package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestReplay(t *testing.T) {
	p, c := fixture(t)
	var recording bytes.Buffer
	encoder := json.NewEncoder(&recording)
	for _, e := range []Event{ev(c, exec, 1, 100), ev(c, open, 2, 100), ev(c, connect, 3, 100)} {
		if err := encoder.Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := replay(&recording, &out, p, "V4"); err != nil {
		t.Fatal(err)
	}
	var rules string
	for d := json.NewDecoder(&out); d.More(); {
		var a Alert
		if err := d.Decode(&a); err != nil {
			t.Fatal(err)
		}
		if a.Policy != p.ID {
			t.Fatal("alert does not name the policy used for replay")
		}
		rules += a.Rule
	}
	if rules != "R1R2R3R4" {
		t.Fatal(rules)
	}
}

func TestReplayRejectsOtherData(t *testing.T) {
	p, _ := fixture(t)
	for _, data := range []string{`{"source":"other","Version":1}`, `{"source":"ebpf-thesis"`} {
		if err := replay(strings.NewReader(data), &bytes.Buffer{}, p, "V4"); err == nil {
			t.Fatalf("accepted %s", data)
		}
	}
}
