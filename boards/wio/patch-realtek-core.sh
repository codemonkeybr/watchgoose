#!/usr/bin/env bash
# Fixes three things in Realtek's AmebaD 3.1.9 Arduino core that watchgoose needs.
#   boards/wio/patch-realtek-core.sh <path to .../hardware/AmebaD/<version>>
# Safe to run more than once; fails loudly if the core is not what it expects.
#
# 1. cores/ambd/RingBuffer.h fixes SERIAL_BUFFER_SIZE at 128 bytes. A full HTTP request
#    from the SAMD51 overflows that; flash.sh builds with -DSERIAL_BUFFER_SIZE=2048, and
#    the define gets an #ifndef so the flag takes effect (as in 3.0.x).
# 2. SSLDrv::setSockRecvTimeout (cores/ambd/ssl_drv.cpp) calls itself instead of the
#    socket function: WiFiSSLClient::setRecvTimeout() recurses until the radio hangs.
# 3. start_ssl_client (cores/ambd/ard_ssl.c) sets no socket timeouts (the code is
#    commented out), so a server that stops answering hangs the TLS handshake, and the
#    whole radio with it. Apply the client's receive timeout (3 s by default) and a
#    30 s send timeout right after connecting.
set -euo pipefail
platform="$1"
[[ -f "$platform/cores/ambd/RingBuffer.h" ]] || { echo "no AmebaD core at $platform" >&2; exit 1; }
python3 - "$platform/cores/ambd" <<'EOF'
import pathlib, sys

core = pathlib.Path(sys.argv[1])

def patch(name, marker, old, new):
    path = core / name
    text = path.read_bytes().decode("latin-1")
    if marker in text:
        return
    eol = "\r\n" if "\r\n" in text else "\n"
    old, new = old.replace("\n", eol), new.replace("\n", eol)
    if text.count(old) != 1:
        sys.exit(f"{path}: expected code not found; is this AmebaD 3.1.9?")
    path.write_bytes(text.replace(old, new).encode("latin-1"))
    print(f"patched {path}")

patch("RingBuffer.h", "#ifndef SERIAL_BUFFER_SIZE",
      "#define SERIAL_BUFFER_SIZE 128\n",
      "#ifndef SERIAL_BUFFER_SIZE\n#define SERIAL_BUFFER_SIZE 128\n#endif\n")

patch("ssl_drv.cpp", "watchgoose: was recursive",
      "#include \"platform_stdlib.h\"\n",
      "#include \"platform_stdlib.h\"\n"
      "extern \"C\" int set_sock_recv_timeout(int sock, int timeout);  // watchgoose: was recursive\n")
patch("ssl_drv.cpp", "return set_sock_recv_timeout(sock, timeout);",
      "    return setSockRecvTimeout(sock, timeout);\n",
      "    return set_sock_recv_timeout(sock, timeout);\n")

patch("ard_ssl.c", "watchgoose: socket timeouts",
      "            printf(\"ERROR: Connect to Server failed! \\r\\n\");\n"
      "            ret = -1;\n"
      "            break;\n"
      "        } else {\n",
      "            printf(\"ERROR: Connect to Server failed! \\r\\n\");\n"
      "            ret = -1;\n"
      "            break;\n"
      "        } else {\n"
      "            {  // watchgoose: socket timeouts, so a silent server cannot hang the handshake\n"
      "                int t = ssl_client->recvTimeout > 0 ? ssl_client->recvTimeout : 3000;\n"
      "                lwip_setsockopt(ssl_client->socket, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof(t));\n"
      "                t = 30000;\n"
      "                lwip_setsockopt(ssl_client->socket, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof(t));\n"
      "            }\n")
EOF
