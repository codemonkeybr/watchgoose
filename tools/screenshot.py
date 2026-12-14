#!/usr/bin/env python3
"""Screenshot of a watchgoose board's screen over USB (the !shot command).

    python3 tools/screenshot.py out.png [--port /dev/ttyACM0] [--scale 2]

Needs pyserial and Pillow. Rows lost on the way are asked for again (up to 4 passes).
"""
import argparse
import time

import serial
from PIL import Image


def grab(port, passes=4):
    rows = [None] * 240
    s = serial.Serial(port, 115200, timeout=2)
    s.dtr = True
    time.sleep(0.3)
    for _ in range(passes):
        s.read(1 << 20)
        s.write(b"!shot\n")
        end = time.time() + 30
        while time.time() < end:
            line = s.readline().decode("latin1").strip()
            if line.startswith("#SHOT end"):
                break
            if len(line) == 1283 and line[:3].isdigit() and int(line[:3]) < 240:
                rows[int(line[:3])] = line[3:]
        if all(rows):
            break
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out")
    ap.add_argument("--port", default="/dev/ttyACM0")
    ap.add_argument("--scale", type=int, default=2)
    args = ap.parse_args()
    rows = grab(args.port)
    img = Image.new("RGB", (320, 240))
    for y, row in enumerate(rows):
        for x in range(320):
            v = int(row[x * 4:x * 4 + 4], 16) if row else 0
            v = ((v & 0xFF) << 8) | (v >> 8)  # the panel returns RGB565 bytes swapped
            img.putpixel((x, y), (((v >> 11) & 31) << 3, ((v >> 5) & 63) << 2, (v & 31) << 3))
    img.resize((320 * args.scale, 240 * args.scale), Image.NEAREST).save(args.out)
    print(f"{args.out}: {sum(1 for r in rows if r)}/240 rows")


if __name__ == "__main__":
    main()
