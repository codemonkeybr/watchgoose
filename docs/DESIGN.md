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
ui/            the screens, for any 320x240 TFT_eSPI board (Arduino library); input
               arrives as abstract actions (Wio buttons, CYD touch)
core/          board-independent logic (Arduino library, added with --library):
               traps.* (loading, matching), text.* (rows, hex, logs, HTTP replies)
boards/wio/    Wio Terminal: main/ (SAMD51), radio/ (RTL8720DN), build.sh (into dist/),
               flash.sh (build + flash), patch-realtek-core.sh
sdcard/        what goes on the SD card
tools/         gen_traps.py (trap generator), sign_traps.py, make-sdcard.sh (the card template), sdpush.py (upload over
               USB), screenshot.py, make_ca_roots.sh, setup-toolchain.sh (pinned
               toolchain, also used by CI), build-site.sh (setup page + firmware)
web/           setup page: SD card instructions, Web Serial flashers (samba.js: Wio, esp.js: CYD)
.github/       CI: tests, fuzzing and firmware build on every push; a v* tag
               publishes a release with the firmware and the SD card files, and
               the setup page on GitHub Pages
tests/         run.sh: the trap matcher built for the PC against sdcard/cves, the
               update and alert parsers, web_test.mjs (flasher vs a simulated
               bootloader);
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

- Realtek's `WiFiSSLClient` does not reset between connections and its constructor
  leaves fields uninitialised; a reused or `new`ed client fails or corrupts the heap.
  The radio builds a fresh one per transfer in zeroed (calloc'd) memory. The free heap
  is reported with every `$IP` heartbeat (stable at ~141 KB across many TLS attempts).
- Realtek's 3.1.9 core has two TLS bugs that hang the whole radio:
  `SSLDrv::setSockRecvTimeout` calls itself, and the TLS connect sets no socket
  timeouts, so a silent server stalls the handshake forever. Its `WiFiClient` also
  misreports a connection as closed. `patch-realtek-core.sh` fixes the first two; plain
  HTTP downloads use our own lwIP socket (`radio/net.c`). Response headers are parsed
  line by line (GitHub's exceed 768 bytes).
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
- Measured on the Wio: **5 listening ports at most** (13 requested, the first five opened).
  lwIP allows 8 sockets in total, listeners and connections together, so 4 listeners
  leave 3 client slots and one for NTP.
- Clients are served concurrently with short timeouts; when all slots are busy a new
  connection is closed at once and logged as `dropped`. Six simultaneous clients on
  one port: 3 served, 1 dropped (logged), 2 refused by the stack itself (never
  reach the firmware, so not logged).
- The CYD's ESP32 has 16 sockets: it keeps the 3 fixed ports and **two** rotating ones
  open and serves 6 clients (`AppBoard.rotating`, `DecoyBoard.clients`). Measured with
  900-byte requests, six at once, during HTTPS checks: 60 of 60 logged. Its limit is
  RAM: 8 KB more of link buffers was enough to make TLS connections fail.

## Screens (ui/)

- **Boot**: the goose and a checklist (SD card, config, traps with a progress bar,
  Wi-Fi, clock, decoys); leaves for the breakers once the decoys are open.
- **Breakers**: each listening port is a circuit breaker. Green = armed, amber = a
  connection in the last minute, and a trap hit trips it: the lever drops, the tile
  turns the severity's colour and shows when. The rotating port shows its countdown,
  HELD while under attack, and the next port. Below: the last capture and counters.
- **History** (up/down, press for the detail of an event: trap, request, user agent,
  captured login), **Stats** (by port, top sources, last 24 hours, top traps),
  **System** (address, Wi-Fi signal, uptime, traps version, last update, alerts,
  radio memory).
- **Alarm**: a trap hit takes over the screen (INTRUSION, the goose honking, what,
  from where, when) until acknowledged or for a minute; the breaker stays tripped
  until reset.
- Wio keys: joystick left/right = screen, up/down/press = history; top keys
  C = back to the breakers (held 2 s: screen off), B = mute, A = acknowledge / reset
  breakers. The screen stays on unless `screen_sleep_minutes` is set in
  `/config/honeypot.json`; any key or alarm turns it back on.

`tools/screenshot.py` saves the screen over USB (`!shot`), and `!key <name>` presses a
key: together they let a test drive the screens without touching the board.

## SD card

```
/config/wifi.json      {"ssid": "...", "password": "..."} (see wifi.example.json)
/config/alerts.json    optional, secret: remote alert targets (see Remote alerts;
                       example in sdcard/config/alerts.example.json)
/config/honeypot.json  optional: name, fixed/rotate ports, rotate_minutes, hold_minutes,
                       screen_sleep_minutes (0 = never, the default),
                       timezone (POSIX TZ, e.g. "CST6") or utc_offset_minutes
/cves/bundle.jsonl     every trap, one per line: what the device loads (seconds, not
                       the ~1 minute that opening every file takes on FAT)
/cves/inbox/*.json     extra traps dropped on the card by hand; loaded on boot
/cves/manifest.json    version, source versions, sha256 of the bundle and every file
/cves/update.json      what is installed, as published and signed (see Updating traps)
/cves/update.sig       its Ed25519 signature
/cves/bundle.jsonl.prev the bundle before the last online update
/logs/YYYY-MM-DD.jsonl one event per line (UTC); /logs/undated.jsonl before NTP
/state.json            which rotating port was open; after a restart the next one opens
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

About 500 traps take some 53 KB of the SAMD51's 192 KB, so every trap is loaded:
detection is always complete. The CYD has less to spare (TLS needs it), so there the match
strings and trap ids are moved to a flash partition after loading. **The bundle's size is
a limit on the CYD**: when it grows, check that alerts still go out ("0 failed" on the
system screen). Titles and replies stay on the SD card and are read by
offset into the bundle when a trap fires. Rotation changes which ports are open and
the persona they show, not what is detected.

## What becomes a trap

Every KEV entry with a Nuclei HTTP template that has something fixed to match. From a
multi-step template only the last request is used (the earlier ones check what the
target is, often with `GET /`), and it never takes a pattern away from a single-step
template. `docs/traps-report.md` lists what was added to KEV in the last 30 days and has
no trap, with the reason; `.github/workflows/watch-cves.yml` puts that list in an issue
every day.

## Updating traps

Publishing is a push to `main`:

1. `python3 -I tools/gen_traps.py --fetch`, review `docs/traps-report.md`, add or fix
   manual traps, run `tests/run.sh`. When the bundle changed, the generator writes a
   new `sdcard/cves/update.json` (version `YYYYMMDDNN`, always growing; bundle size and
   SHA-512) and removes the old `update.sig`.
2. `python3 tools/sign_traps.py`: signs `update.json` with the maintainer's Ed25519
   key (`~/.config/watchgoose/signing.key`, passphrase-protected, never in git) and
   checks the signature against the public key in `core/src/update_key.h`.
3. Commit and push. A push that does not change `update.json` and `update.sig`
   publishes nothing.

Every device checks once a day (`update_hours` in `/config/honeypot.json`; the first
check a minute after joining Wi-Fi; `!update` over USB at once). It downloads
`update.json` and `update.sig` from `update_url` (default: this repository's
`sdcard/cves/` on raw.githubusercontent.com) and installs only if:

- the signature is valid for `UPDATE_KEY`, compiled into the firmware;
- the version is above the installed one (no rollback to an older signed bundle);
- the bundle, streamed to `bundle.jsonl.part`, has exactly the signed size and SHA-512.

Then the old bundle becomes `bundle.jsonl.prev`, the new one `bundle.jsonl`, the signed
`update.json` and `update.sig` are kept as the record of what is installed, and the
traps reload without a reboot. Any failure deletes the `.part` and changes nothing.
Every check is logged (`"event":"update"`) and shown on screen.

The signature is what makes an update trustworthy, not HTTPS: the radio does not pin
GitHub's certificate (a CA change would silently stop every update, and the traps are
public anyway). Someone who controls the repository, the network or the DNS still
cannot make a device install anything without the private key. A fork points
`update_url` at its own repository and compiles in its own public key.

Without a key in the firmware (`update_key.h` all zeros), online updates are off; the
card can still be updated over USB with `tools/sdpush.py`.

## Remote alerts

`/config/alerts.json` lists up to four targets (`core/src/alerts.h` has the format):

- `ntfy`: a phone notification through ntfy.sh or a self-hosted ntfy; title, priority
  by severity (critical 5, high 4, else 3), a short text.
- `telegram`: a message from your bot (`bot_token`, `chat_id`); plain text, so
  attacker data cannot format it.
- `opencanary`: the event exactly as OpenCanary logs it (`dst_host`, `dst_port`,
  `src_host`, `logtype`, `logdata`, `node_id`, times), so tools built for OpenCanary
  read it. HTTP is logtype 3000 (`REQUEST_TYPE`, `PATH`, `HOSTNAME`, `USERAGENT`),
  Telnet 6001 and FTP 2000 (`USERNAME`, `PASSWORD`), SSH 4001, VNC 12001, RDP 14001,
  MySQL 9003, anything else 18005. Extras go in `logdata` as `WATCHGOOSE_TRAP`,
  `WATCHGOOSE_TITLE`, `WATCHGOOSE_SEVERITY`, `WATCHGOOSE_REPEATS`.
- `json`: the event in watchgoose's own fields.

Each target has a `min_severity` (`any` = every connection, trap or not: on a home
network any touch is suspicious). Repeats of the same source and trap within 10
minutes fold into the next alert ("+N similar"), and `max_per_hour` caps the rest.
Alerts queue on the SAMD51 and go out one at a time through the radio, never during a
trap download; a network failure or 5xx is retried twice, 30 s apart, a 4xx is not.
Failures are logged as `alert_failed` (format and reason, never the URL or token).
Telnet and FTP logins are also written to the SD log (`username`, `password`).

Over HTTPS the radio verifies the server against the roots in
`boards/wio/radio/ca_roots.h` (ISRG X1/X2, Go Daddy G2, GTS R1/R4, DigiCert G2,
USERTrust RSA, Amazon 1; regenerate with `tools/make_ca_roots.sh`), including the host
name. A server whose chain ends elsewhere, or with a self-signed certificate, is
refused; plain `http://` works for a collector on the LAN.

## Roadmap

Compared with [OpenCanary](https://github.com/thinkst/opencanary), the mature
software canary for Linux and Raspberry Pi:

- **OpenCanary-compatible SD log**: alerts already speak OpenCanary's format; the SD
  log could too (`"log_format": "opencanary"`).
- **Custom CA** for alert collectors with a private certificate (a PEM on the card).
- **More protocols** where the port budget allows (Redis, SMB negotiation; SNMP,
  if UDP is worth it).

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
  Bundles are signed (Ed25519, Monocypher on the device); see Updating traps.
- **Physical access.** The Wi-Fi password is plain text on the SD card, and the USB
  `!` commands can write any file on it.

## Flashing from the browser

`web/samba.js` flashes the SAMD51 over Web Serial the way `bossac` does (recorded
from an `arduino-cli upload` to a Wio): open the running sketch's port at 1200 baud
and drop DTR, and the Arduino core restarts into the bootloader (USB `2886:002d`
instead of `2886:802d`, a different port for the browser). The bootloader (UF2
Bootloader v3.7, `v1.1 [Arduino:XYZ]`) speaks SAM-BA: `S` stages 4 KB in SRAM at
0x20004034, the 8 KB flash block is erased through the NVM controller (ADDR
0x41004014, CTRLB 0x41004004 = 0xA501, poll STATUS 0x41004012 bit 0), `Y` writes it,
`Z` returns a CRC-16/XMODEM per 4 KB for verification, and a write of 0x05FA0004 to
AIRCR (0xE000ED0C) starts the new firmware. The application starts at 0x4000; the
bootloader below it is never touched. A full flash takes about 2.5 s.

- The reply to `V#` ends with a NUL after `\n\r`; replies arrive split across USB
  reads (`Z00009A08` then `#\n\r`).
- Only one serial read may be pending at a time: a read abandoned after a timeout
  still completes later and would swallow the next reply.
- On the development Linux machine the bootloader's USB drive never answers a read;
  about 7 s after it appears the kernel resets the device and the serial port dies
  with it, until a power cycle. Flashing is quick enough to finish first, but the
  first time the user has to pick the bootloader port within about 5 s; after that
  the browser remembers the permission and the page connects by itself. Copying a
  UF2 to that drive could not be tested there for the same reason.
- ModemManager probes new serial ports and upsets the bootloader: Linux users need
  the udev rule on the setup page (`ID_MM_DEVICE_IGNORE`).

