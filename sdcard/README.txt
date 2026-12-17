watchgoose SD card
==================

Format a microSD card as FAT32 and copy the "config" and "cves" folders to its root.
Then edit the files in "config" with any plain text editor. Keep the quotes, commas and
brackets as they are.

config/wifi.json  (required)
  "ssid"      your network's name
  "password"  its password
  WPA2. A Wio Terminal joins 2.4 or 5 GHz; a Cheap Yellow Display only 2.4 GHz.

config/honeypot.json  (works as it is)
  "timezone"       for the clock on screen. Examples:
                     UTC0                        UTC
                     PST8PDT,M3.2.0,M11.1.0      US/Canada Pacific
                     MST7MDT,M3.2.0,M11.1.0      US/Canada Mountain
                     CST6CDT,M3.2.0,M11.1.0      US/Canada Central
                     EST5EDT,M3.2.0,M11.1.0      US/Canada Eastern
                     <-03>3                      Brasilia, Buenos Aires
                     GMT0BST,M3.5.0/1,M10.5.0    London, Lisbon
                     CET-1CEST,M3.5.0,M10.5.0/3  Central Europe
                     JST-9                       Japan, Korea
  "fixed"          up to 3 ports that are always open
  "rotate"         up to 12 ports that take turns
  "rotate_minutes" how long each one stays open
  You can also add, after a comma:
  "name": "living-room"        shown on screen (23 characters)
  "hold_minutes": 10           keep a port open this long after an attack
  "screen_sleep_minutes": 0    turn the screen off after this long (0 = never)

  Cheap Yellow Display only:
  "rotate_180": true           screen upside down (USB port on the right)
  "touch": {"swap_xy": true, "flip_x": true, "flip_y": true}
                               change these if taps land in the wrong place

config/alerts.example.json  (optional: remote alerts)
  Rename it to alerts.json. Keep only the targets you use and delete the others,
  put in your own addresses or tokens, and watch the commas between targets.
  "min_severity": any, low, medium, high or critical
  "updates": false             do not tell this target about new traps
  "max_per_hour"               at most this many alerts an hour

The card then holds your Wi-Fi password and tokens: do not share it.

"cves" holds the traps. Leave it alone: the device updates it by itself.
