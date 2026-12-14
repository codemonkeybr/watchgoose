#!/usr/bin/env python3
"""Copy files from the PC to the Wio's SD card over USB, without removing the card.

    python3 tools/sdpush.py sdcard/cves/bundle.jsonl:/cves/bundle.jsonl ...  (needs pyserial)

Each file is written as <dest>.part, checked against a CRC32 the device computes,
then renamed over <dest>. Uses the "!" commands of boards/wio/main/main.ino. The honeypot keeps
running; new traps load on the next boot. Commands: boards/wio/main/main.ino.
"""
import pathlib
import sys
import time
import zlib

import serial

PORT = "/dev/ttyACM0"
CHUNK = 512  # bytes per !data line


def reply(s, want, timeout=10):
    """Next line starting with one of the prefixes in want; radio rows are skipped."""
    end = time.time() + timeout
    buf = b""
    while time.time() < end:
        buf += s.read(256)
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            line = line.decode("latin1").strip()
            if line.startswith(want) or line.startswith("#ERR"):
                return line
    raise TimeoutError(f"no {want} from the device")


def command(s, text, want="#OK"):
    s.write((text + "\n").encode())
    line = reply(s, want)
    if line.startswith("#ERR"):
        raise RuntimeError(f"{text.split()[0]}: {line}")
    return line


def push(s, src, dest):
    data = pathlib.Path(src).read_bytes()
    folder = dest.rsplit("/", 1)[0]
    if folder:
        command(s, f"!mkdir {folder}")
    command(s, f"!put {dest}")
    t0 = time.time()
    for at in range(0, len(data), CHUNK):
        command(s, "!data " + data[at:at + CHUNK].hex().upper())
        if at // CHUNK % 40 == 0:
            print(f"  {dest}: {at * 100 // max(len(data), 1)}%", flush=True)
    done = command(s, "!end", "#DONE")
    _, size, crc = done.split()[:3]
    ok = int(size) == len(data) and int(crc, 16) == zlib.crc32(data)
    if not ok or "rename failed" in done:
        raise RuntimeError(f"{dest}: device says {done}, expected {len(data)} {zlib.crc32(data):08x}")
    print(f"ok {dest}: {len(data)} bytes, crc {crc}, {time.time() - t0:.0f} s")


def main():
    pairs = [a.split(":", 1) for a in sys.argv[1:]]
    if not pairs or any(len(p) != 2 for p in pairs):
        print(__doc__)
        return 2
    s = serial.Serial(PORT, 115200, timeout=0.2)
    s.dtr = True
    time.sleep(0.5)
    s.read(65536)
    for src, dest in pairs:
        push(s, src, dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
