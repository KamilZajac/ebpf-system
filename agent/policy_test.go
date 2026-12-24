package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyValidation(t *testing.T) {
	b, err := os.ReadFile("../policies/lab.json")
	if err != nil {
		t.Fatal(err)
	}
	valid := string(b)
	for _, tc := range []struct{ name, old, new string }{
		{"unknown-field", `"schema_version"`, `"typo"`},
		{"negative-window", `"window_seconds": 30`, `"window_seconds": -1`},
		{"relative-path", `"/data/credential"`, `"data/credential"`},
		{"unknown-role", `"diagnostic":`, `"admin":`},
		{"invalid-cidr", `172.30.80.20/32`, `172.30.80.20`},
		{"trailing-data", valid, valid + "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.Replace(valid, tc.old, tc.new, 1)
			if data == valid {
				t.Fatal("test case did not change the policy")
			}
			path := filepath.Join(t.TempDir(), "policy.json")
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadPolicy(path); err == nil {
				t.Fatal("accepted invalid policy")
			}
		})
	}
	if _, err := loadPolicy("../policies/lab.json"); err != nil {
		t.Fatal(err)
	}
}
