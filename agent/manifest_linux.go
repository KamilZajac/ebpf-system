package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// writeManifest zapisuje warunki próby. Powstaje po podłączeniu sond, więc jego
// obecność oznacza też, że kolektor jest gotowy.
func (c *collector) writeManifest(dir, variant, object string) error {
	kernel, err := readLine("/proc/sys/kernel/osrelease")
	if err != nil {
		return err
	}
	objectHash, err := fileHash(object)
	if err != nil {
		return err
	}
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	agentHash, err := fileHash(binary)
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(dir, "policy.json"), c.policy); err != nil {
		return err
	}
	return writeJSON(filepath.Join(dir, "manifest.json"), map[string]any{
		"schema_version":  1,
		"started_at":      time.Now().UTC(),
		"collector_epoch": c.epoch,
		"variant":         variant,
		"policy":          c.policy,
		"policy_id":       c.policy.ID,
		"contexts":        c.contexts,
		"probes":          c.sensor.probes,
		"boot_id":         c.boot,
		"kernel":          kernel,
		"architecture":    runtime.GOARCH,
		"go_version":      runtime.Version(),
		"object_sha256":   objectHash,
		"agent_sha256":    agentHash,
	})
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0600)
}

func readLine(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func fileHash(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
