"""Generator operacji laboratoryjnych. Każdą zapisuje na wyjściu razem z jej prawdziwym wynikiem."""
import ctypes
import json
import os
import platform
import socket
import socketserver
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

ALLOWED = "172.30.80.20"
SUSPICIOUS = "172.30.80.30"
PORT = 8080

# Numery wywołań dla x86_64. openat2 nie ma odpowiednika w bibliotece Pythona.
SYS_OPENAT = 257
SYS_OPENAT2 = 437
AT_FDCWD = -100

LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long
OUTPUT_LOCK = threading.Lock()


def record(operation, started, result, **fields):
    value = dict(operation=operation, pid=os.getpid(), tid=threading.get_native_id(),
                 started_ns=started, finished_ns=time.monotonic_ns(), result=result, **fields)
    with OUTPUT_LOCK:
        print(json.dumps(value), flush=True)


def file_open(path="/data/credential", method="openat"):
    if platform.machine() != "x86_64":
        raise RuntimeError("Laboratorium wymaga architektury x86_64")
    started = time.monotonic_ns()
    if method == "openat2":
        how = (ctypes.c_uint64 * 3)()  # struct open_how: flags, mode, resolve
        fd = LIBC.syscall(SYS_OPENAT2, AT_FDCWD, path.encode(), ctypes.byref(how), ctypes.sizeof(how))
    else:
        fd = LIBC.syscall(SYS_OPENAT, AT_FDCWD, path.encode(), os.O_RDONLY, 0)
    result = fd if fd >= 0 else -ctypes.get_errno()
    if fd >= 0:
        os.close(fd)
    record(method, started, result, path=path)
    return result


def connection(host=SUSPICIOUS, mode="tcp"):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    kind = socket.SOCK_DGRAM if mode == "udp" else socket.SOCK_STREAM
    started = time.monotonic_ns()
    with socket.socket(family, kind) as sock:
        # settimeout() przełączyłoby gniazdo w tryb nieblokujący i zmieniło wynik connect.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("ll", 2, 0))
        if mode == "nonblock":
            sock.setblocking(False)
        result = -sock.connect_ex((host, PORT))
        if result == 0 and mode != "udp":
            sock.sendall(b"LAB-CANARY\n")
    record("connect", started, result, address=host, port=PORT, mode=mode)
    return result


def direct():
    file_open()
    connection()


def normal(count="1"):
    for _ in range(int(count)):
        file_open("/data/input")
        connection(ALLOWED)


def normal_parallel(count, workers=4):
    share, remainder = divmod(int(count), workers)
    counts = [share + (worker < remainder) for worker in range(workers)]
    with ThreadPoolExecutor(workers) as pool:
        list(pool.map(normal, counts))


def threads():
    tasks = [threading.Thread(target=file_open, args=(path, method))
             for path in ("/data/credential", "/data/missing") for method in ("openat", "openat2")]
    for task in tasks:
        task.start()
    for task in tasks:
        task.join()


def thread_exec():
    """Uruchamia powłokę z wątku pobocznego, który przejmuje wtedy PID całego procesu."""
    command = "python3 /app/app.py open; python3 /app/app.py connect"
    task = threading.Thread(target=os.execv, args=("/bin/sh", ["sh", "-c", command]))
    task.start()
    task.join()


def flood(count):
    started = time.monotonic_ns()
    for _ in range(int(count)):
        os.close(os.open("/data/input", os.O_RDONLY))
    record("flood", started, int(count), path="/data/input")


def idle():
    while True:
        time.sleep(3600)


class Receiver(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        data = self.request.recv(1024)
        record("receive", time.monotonic_ns(), len(data), peer=self.client_address[0])


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


class Server6(Server):
    address_family = socket.AF_INET6

    def server_bind(self):
        # Bez tego gniazdo IPv6 zajęłoby też port IPv4.
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


def serve():
    with Server(("0.0.0.0", PORT), Receiver) as v4, Server6(("::", PORT), Receiver) as v6:
        threading.Thread(target=v6.serve_forever, daemon=True).start()
        v4.serve_forever()


COMMANDS = {
    "idle": idle,
    "serve": serve,
    "open": file_open,
    "connect": connection,
    "direct": direct,
    "normal": normal,
    "normal-parallel": normal_parallel,
    "threads": threads,
    "thread-exec": thread_exec,
    "flood": flood,
}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit("Użycie: app.py {" + "|".join(COMMANDS) + "} [argumenty]")
    COMMANDS[sys.argv[1]](*sys.argv[2:])
