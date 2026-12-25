package main

import "golang.org/x/sys/unix"

// mono odczytuje ten sam zegar, którym sensor oznacza zdarzenia (bpf_ktime_get_ns).
func mono() uint64 {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &t); err != nil {
		panic(err)
	}
	return uint64(t.Nano())
}
