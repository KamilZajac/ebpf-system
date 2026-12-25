package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCgroupPath(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"v2", "0::/system.slice/docker-abc.scope\n", "/system.slice/docker-abc.scope"},
		{"v1-and-v2", "4:memory:/other\n0::/docker/abc\n", "/docker/abc"},
		{"v1-only", "4:memory:/docker/abc\n", ""},
		{"container-namespace", "0::/\n", ""},
		{"outside-namespace", "0::/../docker-abc.scope\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cgroupPath(tc.text)
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Fatalf("%q %v", got, err)
			}
		})
	}
}

func TestObjectIdentity(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	for _, name := range []string{"credential", "copy"} {
		if err := os.WriteFile(path(name), []byte("secret"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(path("credential"), path("hardlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("credential", path("symlink")); err != nil {
		t.Fatal(err)
	}

	object := func(name string) Object {
		o, err := objectAt(os.Getpid(), path(name))
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	credential := object("credential")
	if object("hardlink") != credential || object("symlink") != credential {
		t.Fatal("another name changed the file identity")
	}
	if object("copy") == credential {
		t.Fatal("a copy has the identity of the original")
	}
	if _, err := objectAt(os.Getpid(), path("missing")); err == nil {
		t.Fatal("accepted a missing file")
	}
}
