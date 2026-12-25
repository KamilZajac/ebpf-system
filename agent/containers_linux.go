package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const maxContainers = 64 // tyle wpisów mieści mapa targets w sensorze

var docker = &http.Client{
	Timeout: 3 * time.Second,
	Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
	}},
}

func dockerGet(path string, out any) error {
	r, err := docker.Get("http://docker" + path)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("docker %s: %s", path, r.Status)
	}
	return json.NewDecoder(r.Body).Decode(out)
}

// discover opisuje działające kontenery z etykietą ebpf.thesis=true.
// Kluczem wyniku jest identyfikator cgroup, który sensor zapisuje w każdym rekordzie.
func discover(p Policy) (map[uint64]*Context, error) {
	var list []struct {
		ID     string
		Labels map[string]string
	}
	filter := url.QueryEscape(`{"label":["ebpf.thesis=true"]}`)
	if err := dockerGet("/containers/json?filters="+filter, &list); err != nil {
		return nil, err
	}
	if len(list) > maxContainers {
		return nil, fmt.Errorf("%d monitored containers, at most %d supported", len(list), maxContainers)
	}

	contexts := map[uint64]*Context{}
	for _, item := range list {
		c, err := describe(item.ID, item.Labels["ebpf.role"], p)
		if err != nil {
			return nil, fmt.Errorf("container %.12s: %w", item.ID, err)
		}
		contexts[c.Cgroup] = c
	}
	return contexts, nil
}

func describe(id, role string, p Policy) (*Context, error) {
	if _, known := p.Roles[role]; !known {
		return nil, fmt.Errorf("unknown role %q", role)
	}
	var info struct {
		State struct {
			Pid       int
			StartedAt string
		}
	}
	if err := dockerGet("/containers/"+id+"/json", &info); err != nil {
		return nil, err
	}
	pid := info.State.Pid

	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return nil, err
	}
	path, err := cgroupPath(string(b))
	if err != nil {
		return nil, err
	}
	var cgroup, mntns unix.Stat_t
	if err := unix.Stat(filepath.Join("/sys/fs/cgroup", path), &cgroup); err != nil {
		return nil, fmt.Errorf("cgroup %s: %w", path, err)
	}
	if err := unix.Stat(fmt.Sprintf("/proc/%d/ns/mnt", pid), &mntns); err != nil {
		return nil, fmt.Errorf("mount namespace: %w", err)
	}

	c := &Context{
		Container: id + "@" + info.State.StartedAt, // restart daje nową instancję o tym samym ID
		Role:      role,
		Cgroup:    cgroup.Ino,
		Since:     mono(),
		Mntns:     mntns.Ino,
		Shells:    map[string]Object{},
	}
	for _, shell := range p.Shells {
		if c.Shells[shell], err = objectAt(pid, shell); err != nil {
			return nil, err
		}
	}
	if c.Credential, err = objectAt(pid, p.Credential); err != nil {
		return nil, err
	}
	if c.Reader, err = objectAt(pid, p.Reader); err != nil {
		return nil, err
	}
	return c, nil
}

// cgroupPath wybiera ścieżkę cgroup v2 z treści /proc/PID/cgroup.
func cgroupPath(text string) (string, error) {
	for _, line := range strings.Split(text, "\n") {
		path, found := strings.CutPrefix(line, "0::")
		if !found {
			continue
		}
		// Ścieżka "/" lub z ".." oznacza, że agent działa w innej przestrzeni nazw niż host.
		if path == "/" || strings.Contains(path, "..") {
			return "", fmt.Errorf("agent needs host PID and cgroup namespaces, got %q", path)
		}
		return path, nil
	}
	return "", fmt.Errorf("cgroup v2 entry not found")
}

// objectAt ustala tożsamość pliku widzianego przez proces pid pod podaną ścieżką.
func objectAt(pid int, path string) (Object, error) {
	fail := func(err error) (Object, error) {
		return Object{}, fmt.Errorf("%s: %w", path, err)
	}
	root, err := unix.Open(fmt.Sprintf("/proc/%d/root", pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	defer unix.Close(root)
	// RESOLVE_IN_ROOT nie pozwala dowiązaniom z kontenera wskazać pliku hosta.
	fd, err := unix.Openat2(root, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return fail(err)
	}
	defer unix.Close(fd)

	var s unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_MNT_ID, &s); err != nil {
		return fail(err)
	}
	if s.Mask&unix.STATX_MNT_ID == 0 {
		return fail(fmt.Errorf("kernel does not report mount ID"))
	}
	return Object{
		Inode: s.Ino,
		Dev:   uint64(s.Dev_major)<<20 | uint64(s.Dev_minor), // zapis s_dev używany w jądrze
		Mount: uint32(s.Mnt_id),
	}, nil
}
