//go:build linux

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"slices"
	"time"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	policyFile := flag.String("policy", "policies/lab.json", "policy JSON")
	object := flag.String("object", "build/sensor.o", "BPF ELF")
	dir := flag.String("out", "runs/"+time.Now().UTC().Format("20060102T150405"), "new output directory")
	variant := flag.String("variant", "V4", "V1 collection, V2 individual rules, V3 container, V4 lineage")
	recording := flag.String("replay", "", "replay ordered events.jsonl without eBPF")
	flag.Parse()

	if !slices.Contains([]string{"V1", "V2", "V3", "V4"}, *variant) {
		return fmt.Errorf("invalid variant %q", *variant)
	}
	p, err := loadPolicy(*policyFile)
	if err != nil {
		return err
	}
	if *recording == "" {
		return collect(p, *variant, *object, *dir)
	}
	f, err := os.Open(*recording)
	if err != nil {
		return err
	}
	defer f.Close()
	return replay(f, os.Stdout, p, *variant)
}
