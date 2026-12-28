FROM golang:1.25-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev bpftool python3 make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
# Repozytorium należy do użytkownika hosta, więc git odmawia dostępu rootowi z kontenera.
ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false
CMD ["make", "check"]
