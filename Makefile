.PHONY: all check clean
all: build/observer

bpf/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp
	mv $@.tmp $@

build/sensor.o: bpf/sensor.c bpf/vmlinux.h
	mkdir -p build
	clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I bpf -c $< -o $@

build/observer: build/sensor.o $(wildcard agent/*.go) go.mod go.sum
	go build -o $@ ./agent

check: all
	go test ./agent
	go vet ./agent
	python3 -m unittest discover -s tests -v

clean:
	rm -f build/sensor.o build/observer bpf/vmlinux.h
