# watchgoose: design

A small device on the local network that pretends to be vulnerable servers,
recognises known attacks, and records each one on its SD card, on screen and with
its buzzer. Traps (one per CVE or attack family) are data files on the SD card,
generated from CISA KEV and nuclei-templates (`tools/gen_traps.py`) plus hand-written
ones.

Boards: Seeed Wio Terminal (working). Cheap Yellow Display (ESP32-2432S028R):
planned, sharing `core/`, `sdcard/`, `tools/` and `tests/`.

## Layout

```
core/          board-independent logic (Arduino library, added with --library):
               traps.* (loading, matching), text.* (rows, hex, logs, HTTP replies)
boards/wio/    Wio Terminal: main/ (SAMD51), radio/ (RTL8720DN), flash.sh
sdcard/        what goes on the SD card
tools/         gen_traps.py (trap generator), sdpush.py (upload over USB)
tests/         run.sh: the trap matcher built for the PC against sdcard/cves;
               fuzz/: fuzzing of everything that reads outside data
docs/          this file, traps-report.md (last generator run)
```

## Wio Terminal

- `boards/wio/radio/` (RTL8720DN): Wi-Fi with automatic rejoin, NTP, 4 listening
  ports, up to 3 clients at once, login dialogs for Telnet/FTP/SMTP, banners for
  SSH/VNC/MySQL.
- `boards/wio/main/` (SAMD51): loads every trap from the SD card, matches each
  request, answers HTTP, logs to `/logs/YYYY-MM-DD.jsonl`, screen, buzzer.
- Ports: 80, 23, 22 fixed; one more rotates every 10 min (held while it gets traffic,
  until 10 min of quiet: `rotate_minutes`, `hold_minutes`) through 8080, 7547, 21,
  37215, 25, 52869, 3306, 445, 3389, 5900, 443 (`/config/honeypot.json` overrides;
  `!rotate [port]` over USB switches at once).
- Personas: the `Server` header depends on the port. 80/8080: Apache 2.4.49.
  7547 (TR-069): RomPager 4.07. 37215 and 52869 (UPnP): Portable SDK for UPnP.
  The IoT ports are where Mirai-family botnets send their router exploits.
- `boards/wio/flash.sh` (both chips) or `boards/wio/flash.sh main` (SAMD51 only).

USB commands for the SAMD51 start with `!` (`!ls`, `!cat`, `!put`/`!data`/`!end`,
`!mkdir`, `!rm`, `!rotate`; see `usbCommand` in `boards/wio/main/main.ino`): they
read the logs and write the card without removing it. With USB open, main also
prints every logged event as `#EV {json}`: the live feed for testing.

The radio-main protocol is documented at the top of `boards/wio/radio/radio.ino`.

### Roles

| | RTL8720 (own firmware) | SAMD51 (Arduino sketch) |
|---|---|---|
| Network | joins Wi-Fi, NTP, listens on decoy ports | - |
| Per connection | sends the request over serial, serves the reply it gets back | matches it against the traps, picks the reply |
| Storage | - | SD card: traps, logs, config |
| Output | - | screen, buzzer, buttons |

The RTL8720 stays simple so it is rarely reflashed (that needs the erase/flash
procedure). Logic lives on the SAMD51, which is a normal upload.

### Device findings

- The radio is built with Realtek's own AmebaD core 3.1.9 (board "Ai-Thinker BW16",
  the same RTL8720DN), not the 3.0.5 in Seeed's index: newer Wi-Fi driver, lwIP and
  TLS. With it the Wio no longer gets dropped by the router after joining, and
  latency fell from up to 250 ms to about 6 ms. 3.1.x fixes the serial buffer at 128
  bytes; `boards/wio/patch-realtek-core.sh` makes it overridable again.
- Reopening a port that just had connections fails on 3.1.9 (TIME_WAIT). Rotation
  therefore closes only the port that leaves, listeners set `SO_REUSEADDR`, and a
  port that fails to open is retried every 5 s.
- Both serial ring buffers are 2 KB (128 and 256 bytes by default: a full HTTP
  request overflowed them). arduino-cli reuses a cached core built without the flag,
  so `flash.sh` builds with `--clean` and checks the linked buffer sizes.
- Seeed's `File::seek()` returns FatFs's result code: 0 (false) on success. Check
  `position()` instead. The PC stub in `tests/stubs` behaves the same way.
- Copying to the card by hand once left 0-byte files (card removed before the copy
  finished); prefer `tools/sdpush.py`.
- With the 3.0.5 core, some mesh routers dropped the Wio about 20 s after the first
  join ("no beacon for a long time"). The radio rejoins on its own either way, and
  power save is off.

### Network stack limits (RTL8720)

- The Arduino `WiFiServer::available()` blocks in `accept()` until a client comes, so
  it can serve only one port. `radio/net.c` uses lwIP sockets with `select()` instead.
- Measured: **5 listening ports at most** (13 requested, the first five opened).
  lwIP allows 8 sockets in total, listeners and connections together, so 4 listeners
  leave 3 client slots and one for NTP.
- Clients are served concurrently with short timeouts; when all slots are busy a new
  connection is closed at once and logged as `dropped`. Six simultaneous clients on
  one port: 3 served, 1 dropped (logged), 2 refused by the stack itself (never
  reach the firmware, so not logged).

## SD card

```
/config/wifi.json      {"ssid": "...", "password": "..."} (see wifi.example.json)
/config/honeypot.json  optional: fixed/rotate ports, rotate_minutes, hold_minutes,
                       timezone (POSIX TZ, e.g. "CST6") or utc_offset_minutes
/cves/bundle.jsonl     every trap, one per line: what the device loads (seconds, not
                       the ~1 minute that opening every file takes on FAT)
/cves/inbox/*.json     extra traps dropped on the card by hand; loaded on boot
/cves/manifest.json    version, source versions, sha256 of the bundle and every file
/logs/YYYY-MM-DD.jsonl one event per line (UTC); /logs/undated.jsonl before NTP
```

`sdcard/` mirrors the card. The per-trap files `sdcard/cves/CVE-*.json` and
`FAM-*.json` are the source in git; the device only needs the bundle.

## Trap format (format 1)

One JSON object per file, on one line.

| Field | Meaning |
|---|---|
| `id` | file name without `.json`: `CVE-...` or `FAM-...` |
| `source` | `nuclei` (generated, overwritten) or `manual` (never touched by the generator; also overrides a generated trap with the same id) |
| `title`, `severity` | for the screen and the log |
| `confidence` | `high` / `low`: low means short match text |
| `family` | true for `FAM-*`: a technique, not one CVE |
| `kev.added`, `kev.ransomware` | when CISA listed it; used by ransomware campaigns |
| `epss` | exploitation probability 0-1, may be null |
| `persona` | product it belongs to (vendor-product slug), or `iot` |
| `ports` | optional, manual traps: where the attack usually arrives (informative) |
| `service` | `http` (only one so far) |
| `match` | list of alternatives; **any** alternative matching fires the trap |
| `match[].method` | optional; request method must equal it |
| `match[].all` | conditions; **all** must hold |
| condition `in` | `path` (request target, still URL-encoded), `headers`, `body`, `any` |
| condition `contains` | substring to find |
| condition `nocase` | optional, compare ignoring ASCII case |
| `response` | optional `{status, body}` that makes the attacker think it worked |

A request can fire several traps; all are logged. Specific (`CVE-*`) before families.

## Memory

All match strings take about 44 KB of the SAMD51's 192 KB, so every trap is loaded:
detection is always complete. Titles and replies stay on the SD card and are read by
offset into the bundle when a trap fires. Rotation changes which ports are open and
the persona they show, not what is detected.

## Updating traps

1. `python3 -I tools/gen_traps.py --fetch`, review `docs/traps-report.md`, add or fix
   manual traps, run `tests/run.sh`, commit.
2. Put `sdcard/cves/bundle.jsonl` and `manifest.json` on the card: `tools/sdpush.py`
   over USB (CRC-checked; loads on next boot) or by hand. Planned: the device fetches
   `cves/manifest.json` from the repository and downloads a changed bundle.

Only the maintainer commits traps: whoever controls the repository controls what the
device answers on the network.

## Roadmap

Compared with [OpenCanary](https://github.com/thinkst/opencanary), the mature
software canary for Linux and Raspberry Pi:

- **Remote alerts** (the biggest gap): a webhook configured on the SD card
  (`/config/alerts.json`: URL, format for Discord / Telegram / ntfy / plain JSON,
  minimum severity, rate limit), sent by the radio over HTTPS with certificate
  validation, queued so a slow server never delays the decoys.
- **OpenCanary-compatible event log**: also write events in OpenCanary's JSON format,
  so its existing tools (correlator, log parsers) work with watchgoose.
- **More protocols** where the port budget allows (Redis, SMB negotiation, SNMP),
  and the CYD, with more sockets, can listen on more ports at once.

## Security of the device itself

A firmware-only device has a far smaller attack surface than a Linux box running a
honeypot (no shell, no OS services, no interpreter, nothing to pivot with), but not
none:

- **Our own C++ parsing hostile input.** No memory protection on either chip: a buffer
  overflow would be easier to exploit than on Linux. Every parser is bounded and
  fuzzed on the PC: `tests/fuzz/run.sh [seconds]` builds `core/` with clang's
  libFuzzer, AddressSanitizer and UndefinedBehaviorSanitizer and feeds it mutated
  input through three doors: `request` (an attacker's bytes), `row` (radio serial
  rows, also with valid checksums), `bundle` (a damaged or hostile trap bundle).
  Code that reads outside data belongs in `core/` so it can be fuzzed; the radio's
  socket code is small and reviewed by hand (every copy bounded by its buffer).
- **The vendor's closed Wi-Fi stack.** The RTL8720's driver, lwIP and TLS come as
  binary libraries in the AmebaD core: 3.1.9 from Realtek's own index (Seeed's stops
  at 3.0.5). Fixes never arrive automatically: rebuild and reflash.
- **Trap updates.** Whoever controls the trap files controls what the device answers.
  Online updates must use HTTPS with certificate validation and a signed bundle.
- **Physical access.** The Wi-Fi password is plain text on the SD card, and the USB
  `!` commands can write any file on it.
