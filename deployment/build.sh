#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test "$(uname -m)" = x86_64
test -r /sys/kernel/btf/vmlinux
docker build -f deployment/Dockerfile -t ebpf-thesis-tools .
docker run --rm -v "$PWD:/src" -v /sys/kernel/btf:/sys/kernel/btf:ro ebpf-thesis-tools make check
