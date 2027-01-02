#!/usr/bin/env python3
"""Checks protocol/examples/control-v1.txt with an encoder written from protocol/protocol-v0.2.md alone.

Purpose: a second, independent implementation of the control messages (HELLO, CHALLENGE, REGISTER, REGISTER_ACK, the
resource policy, the checkpoint) and of the stage protocol's TokenEvent body, so the C++ code and the protocol text
cannot drift apart unnoticed. The C++ side is `test_runtime` (test_control_vector), which writes and signs the same
values. Run by ctest as `control_vectors_python`; exit code 0 when every line matches.
Inputs / trust boundary: the committed example file only; no network, no secrets (the key is public test data).
Security: the Ed25519 signature inside REGISTER is checked for length only (the standard library has no Ed25519);
`test_runtime` verifies it and every single-bit change of it (CWE-345).
Usage: python3 control_vectors.py [file]
Dependencies: Python standard library.
"""
import hashlib
import struct
import sys
from pathlib import Path

GIB = 1 << 30


def text(s):
    """`str` of the protocol: u32 length, then the bytes."""
    raw = s.encode("ascii")
    return struct.pack(">I", len(raw)) + raw


def expected(public_key, signature):
    """Every message of the file, in order, built from the protocol text and the fixed example values."""
    hello_nonce, server_nonce = b"\x11" * 32, b"\x22" * 32
    # max_vram | max_ram | max_context | max_sessions | max_kbps | cpu % | gpu % | allowed compression | allow_files
    policy = struct.pack(">QQIIIBBBB", 8 * GIB, 16 * GIB, 4096, 2, 100000, 50, 80, 1 | 2 | 4, 0)
    checkpoint = b"P2KP" + struct.pack(">QIIQQQ", 0x1122334455667788, 8, 16, 5, 5, 4)
    return {
        "public_key": public_key,
        "hello": struct.pack(">HH", 1, 1) + text("node-a") + public_key + struct.pack(">BBQI", 7, 2, 8 * GIB, 8)
        + hello_nonce,
        "challenge": struct.pack(">HB", 1, 2) + server_nonce,
        "policy": policy,
        "register_transcript": b"p2pgpu/register/v1" + hello_nonce + server_nonce + struct.pack(">HB", 1, 2)
        + text("node-a") + public_key + policy,
        "register": policy + signature,
        "register_ack": struct.pack(">BIQ", 1, 5000, 42),
        "checkpoint": checkpoint + hashlib.sha256(checkpoint).digest(),
        "stage_token_event": struct.pack(">Ii", 129, 9707),
    }


def main(path):
    lines = [x for x in path.read_text("ascii").splitlines() if x and not x.startswith("#")]
    got = {name: bytes.fromhex(value) for name, value in (x.split("=", 1) for x in lines)}
    want = expected(got["public_key"], got["register"][-64:])
    bad = [n for n in want if got.get(n) != want[n]] + sorted(set(got) - set(want))
    if len(got["public_key"]) != 32 or len(lines) != len(want) or bad:
        print(f"control vectors differ from the protocol text: {', '.join(bad) or 'line count or key length'}")
        return 1
    print(f"control vectors OK ({len(want)} messages)")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1
                  else Path(__file__).resolve().parent.parent / "protocol" / "examples" / "control-v1.txt"))
