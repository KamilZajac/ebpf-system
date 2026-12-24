package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Rodzaje zdarzeń, takie same jak w bpf/sensor.c.
const (
	fork    = 1
	exec    = 2
	exit    = 3
	open    = 4
	connect = 5
)

// Flagi pola Quality. Pierwsze cztery ustawia sensor, a dwie ostatnie agent.
const (
	readError = 1
	truncated = 2
	noObject  = 4
	noSocket  = 8
	late      = 16
	noContext = 32
)

const (
	familyIPv4 = 2
	familyIPv6 = 10
)

// Object to tożsamość pliku. Nie zależy od nazwy, pod którą go otwarto.
type Object struct {
	Inode uint64 `json:"inode"`
	Dev   uint64 `json:"dev"`
	Mount uint32 `json:"mount_id"`
	Pad   uint32 `json:"-"`
}

// Wire odpowiada polu po polu strukturze event z bpf/sensor.c.
type Wire struct {
	Time, Start, ThreadStart       uint64
	Cgroup, ParentStart, Entered   uint64
	Flags, Sequence, Mntns         uint64
	Result                         int64
	Object, Executable             Object
	Version, Size, Type, Quality   uint32
	PID, TID, ParentPID, UID       uint32
	CPU, OldTID, Family, Port      uint32
	SocketType, Protocol           uint32
	Dirfd                          int32
	Syscall                        uint32
	Address, RequestedAddress      [16]byte
	RequestedFamily, RequestedPort uint32
	Path                           [256]byte `json:"-"`
	Comm                           [16]byte  `json:"-"`
}

// Context opisuje instancję kontenera i pliki, które polityka każe w niej rozpoznawać.
type Context struct {
	Container  string            `json:"container_instance"`
	Role       string            `json:"role"`
	Cgroup     uint64            `json:"cgroup_id"`
	Since      uint64            `json:"valid_from_ns"`
	Mntns      uint64            `json:"mount_namespace"`
	Shells     map[string]Object `json:"shell_objects"`
	Credential Object            `json:"credential_object"`
	Reader     Object            `json:"reader_object"`
}

// Event to rekord sensora uzupełniony przez agenta. W tej postaci trafia do events.jsonl.
type Event struct {
	Wire
	Source     string   `json:"source"`
	Kind       string   `json:"kind"`
	ID         string   `json:"event_id"`
	Boot       string   `json:"host_boot_id"`
	Epoch      string   `json:"collector_epoch"`
	Policy     string   `json:"policy_id"`
	Context    *Context `json:"context,omitempty"`
	Received   uint64   `json:"received_mono_ns"`
	Observed   string   `json:"observed_at"`
	Loss       uint64   `json:"loss_epoch"`
	Generation uint64   `json:"exec_generation"`
	PathText   string   `json:"requested_path"`
	CommText   string   `json:"comm"`
	IP         string   `json:"address"`
}

func decode(b []byte) (Wire, error) {
	var w Wire
	if len(b) != binary.Size(w) {
		return w, fmt.Errorf("ABI: got %d bytes, want %d", len(b), binary.Size(w))
	}
	if err := binary.Read(bytes.NewReader(b), binary.LittleEndian, &w); err != nil {
		return w, err
	}
	if w.Version != 1 || int(w.Size) != len(b) || w.Type < fork || w.Type > connect {
		return w, fmt.Errorf("ABI: invalid version %d, size %d or type %d", w.Version, w.Size, w.Type)
	}
	return w, nil
}

func cstring(b []byte) string {
	text, _, _ := bytes.Cut(b, []byte{0})
	return string(text)
}

// ip zwraca pusty adres dla rodzin innych niż IPv4 i IPv6.
func ip(w Wire) netip.Addr {
	switch w.Family {
	case familyIPv4:
		return netip.AddrFrom4([4]byte(w.Address[:4]))
	case familyIPv6:
		return netip.AddrFrom16(w.Address).Unmap()
	}
	return netip.Addr{}
}
