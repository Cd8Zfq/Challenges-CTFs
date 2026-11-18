#!/usr/bin/env python3
"""A tiny TCP imitation of build/ret2kart, used to test the exploit logic.

This is *not* the challenge binary: it only reproduces the observable
protocol (menu, format-string leak, seven turns, shortcut, raw read) and
checks that the payload uses the right canary, alignment gadget and win
address.  It lets the exploit be tested on Windows, where the ELF binary
cannot run.

Run it standalone for a manual test:

    python3 tests/mock_target.py --port 31337
    python3 exploit/exploit.py --remote 127.0.0.1:31337 \
        --win 0x401234 --ret 0x4011f0
"""
from __future__ import annotations

import argparse
import re
import socketserver
import struct
import sys

CANARY = 0xDEADBEEFCAFEAB00
WIN = 0x401234
RET = 0x4011F0
CANARY_SLOT = 13
FLAG = b"GCDxGLORY{m0ck_t4rg3t_r3t2w1n}"

PAD = 0x20
TURNS = ("LEFT", "RIGHT", "LEFT", "RIGHT", "RIGHT", "LEFT", "RIGHT")


def p64(value: int) -> bytes:
    return struct.pack("<Q", value)


def u64(data: bytes) -> int:
    return struct.unpack("<Q", data)[0]


class KartHandler(socketserver.BaseRequestHandler):
    def send(self, data: bytes) -> None:
        self.request.sendall(data)

    def readline(self) -> bytes:
        buf = bytearray()
        while True:
            char = self.request.recv(1)
            if not char:
                raise EOFError
            if char == b"\n":
                return bytes(buf)
            buf.extend(char)

    def read_exact(self, size: int) -> bytes:
        buf = bytearray()
        while len(buf) < size:
            chunk = self.request.recv(size - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    def handle(self) -> None:
        try:
            self.game()
        except (BrokenPipeError, ConnectionResetError, EOFError,
                TimeoutError, OSError):
            pass

    def game(self) -> None:
        self.send(b"\x1b[1;34m" + b"=" * 50 + b"\n"
                  b"        S U P E R   J U M P I O   K A R T\n"
                  b"              mock target\n" + b"=" * 50
                  + b"\x1b[0m\n\n")
        self.send(b"\x1b[1;33m[!] Choose power up:\x1b[0m\n\n"
                  b"1. Banana peel\n2. Rocket\n3. Mushroom\n4. Other\n\n> ")

        if self.readline().strip() != b"4":
            self.send(b"[-] invalid power-up\n")
            return

        self.send(b"\n\x1b[1;33m[!] Enter name for your Power-Up: \x1b[0m")
        name = self.readline().strip()

        match = re.fullmatch(rb"%(\d+)\$p", name)
        if match:
            slot = int(match.group(1))
            if slot == CANARY_SLOT:
                value = CANARY
            else:
                # Canonical user-space pointer: the exploit's heuristic must
                # reject it.
                value = 0x00007F0000000000 + slot
        else:
            value = 0x4141414141414141

        self.send(b"\n\x1b[1;33m[!] You start the race with: \x1b[0m"
                  + f"0x{value:016x}".encode())

        self.send(b"\n\x1b[1;34m[*] There are 7 turns ahead. "
                  b"Follow the arrows!\x1b[0m\n")
        for turn in TURNS:
            self.send(f"\n[!] Warning! {turn} turn ahead: ".encode())
            answer = self.readline().strip()[:1]
            # Mirror the real binary: the expected answer is the OPPOSITE of
            # the printed word (src/main.c turns[left] vs expected letter).
            expected = b"R" if turn == "LEFT" else b"L"
            if answer != expected:
                self.send(b"\n\x1b[1;31m[-] WE CRASHED AND LOST THE "
                          b"RACE!\x1b[0m\n")
                return
            self.send(b"\n\x1b[1;32m[+] Nice!\x1b[0m\n")

        self.send(b"\n\x1b[1;35m[!] You are second! Take the shortcut? "
                  b"(y/n) \x1b[0m")
        self.readline()
        self.send(b"\n\x1b[1;35m[*] You take the shortcut...\x1b[0m\n")
        self.send(b"\n\x1b[1;32m[+] BOOM! You finished 1st!\x1b[0m\n"
                  b"[*] Please tell us a few things about your race: ")

        payload = self.read_exact(64)
        canary = u64(payload[PAD:PAD + 8])
        saved_rbp = u64(payload[PAD + 8:PAD + 16])  # noqa: F841
        gadget = u64(payload[PAD + 16:PAD + 24])
        target = u64(payload[PAD + 24:PAD + 32])

        if canary == CANARY and gadget == RET and target == WIN:
            self.send(FLAG + b"\n")
        else:
            self.send(b"\n*** stack smashing detected ***\n")


class MockKartServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(host: str = "127.0.0.1", port: int = 0) -> tuple[MockKartServer, int]:
    server = MockKartServer((host, port), KartHandler)
    return server, server.server_address[1]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="ret2kart mock target")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1337)
    args = parser.parse_args(argv)

    server, port = serve(args.host, args.port)
    print(f"[*] mock ret2kart listening on {args.host}:{port}")
    print(f"[*] canary slot %{CANARY_SLOT}$p = 0x{CANARY:016x}")
    print(f"[*] win = 0x{WIN:x}, kart_ret = 0x{RET:x}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
