FROM golang:1.25-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev bpftool python3 make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
ENV CGO_ENABLED=0
CMD ["make", "check"]
