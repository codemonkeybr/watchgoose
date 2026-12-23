# watchgoose

> In 390 BC the Gauls climbed the Capitoline Hill of Rome by night. They moved so
> quietly that not even the dogs woke. But the hill was also home to the geese
> sacred to Juno, which the starving garrison had refused to eat. The geese heard
> the climbers, honked and flapped, and woke Marcus Manlius, who threw the first
> Gaul off the wall. Rome's citadel held. (Livy, *History of Rome*, book 5.)
>
> Geese have guarded farms ever since: they notice everything, they are loud about
> it, and they cannot be bribed. Anyone who has met a Canada goose knows you do not
> walk past one unannounced.

watchgoose is that goose for your network. It is a small, cheap device that sits on
your LAN pretending to be a vulnerable server, router or camera. Nothing on your
network has a reason to talk to it, so whoever does is scanning or attacking. The
goose recognises known attacks, honks (buzzer), shows them on its screen and writes
every attempt to its SD card.

## Screenshots

| Cheap Yellow Display, idle | Wio Terminal, after a trap update |
|---|---|
| <img src="docs/images/cyd-idle.jpg" alt="watchgoose on the Cheap Yellow Display: five decoy ports shown as breakers, all quiet" width="420"> | <img src="docs/images/wio-bundle-update.jpg" alt="watchgoose on the Wio Terminal: a new signed trap bundle was installed" width="420"> |

<img src="docs/images/cyd-bundle-update.jpg" alt="watchgoose on the Cheap Yellow Display announcing a new trap bundle" width="420">

## What it does

- Pretends to be several machines at once: an old Apache, a Telnet/SSH/FTP box, an
  ISP router's TR-069 and UPnP services (the ports Mirai-family botnets go for).
- Recognises over 500 attacks: every exploited CVE (CISA KEV) with a usable public
  detection template, plus hand-written traps for attack families (Log4Shell,
  Shellshock, path traversal, command injection, router botnets, web shells...).
- Answers like the vulnerable product would, so an attacker moves on to the next
  step, and records that too.
- Logs each event as one JSON line: time, source, port, traps hit, request, user
  agent, captured credentials.
- Rotates which ports are open (one at a time on the Wio, two on the CYD), and keeps a
  port open while it is being attacked.
- Shows each decoy port as a circuit breaker that trips when attacked, a full-screen
  alarm with the goose honking, the history of captures, stats and system status.
- Traps are data on the SD card, not firmware; new ones arrive online, signed.

It only listens and answers. It never scans, attacks or calls anyone back.

## Alerts on your phone

Put a `config/alerts.json` on the card (see `sdcard/config/alerts.example.json`) and
the goose also tells you remotely: a notification through [ntfy](https://ntfy.sh), a
Telegram message from your bot, or the event in [OpenCanary](https://github.com/thinkst/opencanary)'s
JSON format for whatever already reads OpenCanary logs. Each target can ask only for
the attacks that matter (`min_severity`), repeats are folded, and the number of alerts
per hour is capped, so a port scan does not empty your battery. Every target except
OpenCanary is also told when a new trap bundle is installed (`"updates": false` to
turn that off), and the screen says so until you dismiss it. Alerts go out over
HTTPS with the server's certificate checked.

## Boards

| Board | Status |
|---|---|
| Seeed Wio Terminal (SAMD51 + RTL8720DN) | working |
| Cheap Yellow Display, ESP32-2432S028R | working |

## Setting up a Wio Terminal

The easy way: the setup page at **https://codemonkeybr.github.io/watchgoose/** has a
template of the SD card to download and edit (Wi-Fi, time zone, alerts), and flashes the
main chip from Chrome or Edge through Web Serial, with the firmware of the latest release.
The Wi-Fi chip is flashed once with Seeed's Python tool; the page shows the commands.

From source, on Linux:

1. **Toolchain.** `tools/setup-toolchain.sh --flash-tools` installs arduino-cli, both
   board cores (Seeed SAMD for the main chip, Realtek AmebaD for the Wi-Fi chip), the
   libraries and Seeed's flash tool into `../.toolchain` (or `$TOOLCHAIN`), about
   1.5 GB. Or skip building: download the firmware from the latest release.
2. **SD card.** Copy `sdcard/config/` and `sdcard/cves/bundle.jsonl` +
   `manifest.json` to the card. Create `config/wifi.json` from `wifi.example.json`
   with your network's name and password. Set your time zone in
   `config/honeypot.json` (POSIX TZ string, e.g. `"CST6"`). Optionally create
   `config/alerts.json` from `alerts.example.json`.
3. **Flash.** Connect the Wio by USB and run `boards/wio/flash.sh`. This replaces
   the Wi-Fi chip's factory firmware and the main sketch. (`boards/wio/build.sh` only
   builds, into `boards/wio/dist/`.)
4. **Watch.** The screen shows the goose's IP address. Try
   `curl http://<ip>/.env` from another machine.

New traps arrive by themselves: once a day the goose checks this repository and
installs a new trap bundle only if it carries a valid signature from the maintainer's
key, which is compiled into the firmware. They can also be pushed over USB without
removing the card: `python3 tools/sdpush.py sdcard/cves/bundle.jsonl:/cves/bundle.jsonl`.

If you fork watchgoose, create your own key (`python3 tools/sign_traps.py --init`),
point `update_url` in `config/honeypot.json` at your fork, and sign what you publish.

## Setting up a Cheap Yellow Display

One ESP32 does everything, so there is one file to flash. Prepare the SD card as above
(the setup page has a template). The setup page also flashes the board from Chrome or
Edge. From a terminal instead, with `watchgoose-cyd.bin` from the latest release:

```bash
pip install esptool
esptool write-flash 0 watchgoose-cyd.bin
```

This replaces everything on the board; `esptool read-flash 0 0x400000 backup.bin` saves
it first. From source: `tools/setup-toolchain.sh`, then `boards/cyd/build.sh`.

Touch: swipe left or right to change screens, tap a row to open an event, tap the top
bar to mute, hold 1 s to reset the breakers, 3 s to turn the screen off. If your panel's
touch is mounted differently, or you want the screen upside down, see the "Cheap Yellow
Display only" section of the setup page (`touch` and `rotate_180` in `honeypot.json`).

## Repository

```
core/        board-independent logic
boards/wio/  Wio Terminal firmware (two chips), build and flash scripts
boards/cyd/  Cheap Yellow Display firmware and build script
app/         the honeypot itself: config, traps, answers, log, alerts, updates
decoys/      the decoy servers: ports, clients, HTTP(S) downloads
sdcard/      SD card contents: config examples, traps
tools/       trap generator and signing, USB upload, toolchain setup
web/         the setup page: instructions and Web Serial flasher
ui/          the screens (shared by every 320x240 board)
tests/       trap matcher, update, alert and flasher tests and fuzzing, on a PC
docs/        design notes
```

How it works, the trap format and what we learned about the hardware:
[docs/DESIGN.md](docs/DESIGN.md).

## Credits

- Trap requests are derived from
  [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
  (MIT License, Copyright (c) 2025 ProjectDiscovery, Inc.; full text in
  [docs/licenses/nuclei-templates.md](docs/licenses/nuclei-templates.md)).
- Signatures are checked with [Monocypher](https://monocypher.org) (BSD-2-Clause or
  CC0; [docs/licenses/monocypher.md](docs/licenses/monocypher.md)).
- The list of exploited vulnerabilities comes from CISA's
  [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

## Use it responsibly

Put it on networks you own or are allowed to monitor. Exposing it to the internet
invites real attacks: understand what that means before you forward a port to it.

## License

MIT, see [LICENSE](LICENSE). The trap data derived from nuclei-templates keeps its
own MIT notice (see Credits).
