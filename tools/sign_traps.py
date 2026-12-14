#!/usr/bin/env python3
"""Sign trap updates so devices accept them.

    python3 tools/sign_traps.py --init   # once: create the key pair, write the public key
    python3 tools/sign_traps.py          # after gen_traps.py: sign sdcard/cves/update.json

The private key (Ed25519, encrypted with a passphrase) lives outside the repository,
in ~/.config/watchgoose/signing.key or $WATCHGOOSE_KEY. Never commit it. The public
key goes into core/src/update_key.h and is compiled into the firmware: a device only
installs a bundle whose update.json carries a valid signature from this key.

Uses the openssl command-line tool (OpenSSL 3), which asks for the passphrase.
"""
import argparse
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
UPDATE = ROOT / "sdcard" / "cves" / "update.json"
SIGNATURE = ROOT / "sdcard" / "cves" / "update.sig"
KEY_HEADER = ROOT / "core" / "src" / "update_key.h"
DEFAULT_KEY = pathlib.Path.home() / ".config" / "watchgoose" / "signing.key"
# DER prefix of an Ed25519 SubjectPublicKeyInfo; the raw 32-byte key follows it.
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def key_path():
    return pathlib.Path(os.environ.get("WATCHGOOSE_KEY", DEFAULT_KEY))


def openssl(*args, **kw):
    return subprocess.run(["openssl", *args], check=True, **kw)


def header_key():
    """The public key compiled into the firmware, from update_key.h."""
    text = KEY_HEADER.read_text()
    inside = text[text.index("{") + 1:text.index("}")]
    raw = bytes(int(x, 16) for x in inside.replace("\n", " ").split(",") if x.strip().startswith("0x"))
    return raw if len(raw) == 32 and any(raw) else None


def init():
    key = key_path()
    if key.exists():
        sys.exit(f"{key} already exists; refusing to replace it (devices trust its public key)")
    key.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(key.parent, 0o700)
    print(f"Creating {key}. Choose a passphrase you will not lose.")
    openssl("genpkey", "-algorithm", "ed25519", "-aes-256-cbc", "-out", str(key))
    os.chmod(key, 0o600)
    der = openssl("pkey", "-in", str(key), "-pubout", "-outform", "DER", capture_output=True).stdout
    raw = der[-32:]
    assert der[:-32] == SPKI_PREFIX, "unexpected public key format"
    rows = [", ".join(f"0x{b:02x}" for b in raw[i:i + 8]) for i in range(0, 32, 8)]
    KEY_HEADER.write_text(
        "// Public key that trap updates must be signed with (Ed25519, 32 bytes).\n"
        "// Written by tools/sign_traps.py --init. All zeros: no key yet, online updates off.\n"
        "#pragma once\n#include <stdint.h>\n\n"
        "static const uint8_t UPDATE_KEY[32] = {\n    " + ",\n    ".join(rows) + "};\n")
    print(f"Public key written to {KEY_HEADER.relative_to(ROOT)}: commit it and reflash the devices.")
    print(f"Back up {key} and its passphrase somewhere safe. Without them, devices flashed with")
    print("this public key cannot receive trap updates until they are reflashed.")


def sign():
    key = key_path()
    if not key.exists():
        sys.exit(f"no private key at {key}: run with --init first")
    public = header_key()
    if not public:
        sys.exit(f"{KEY_HEADER.relative_to(ROOT)} has no public key: run with --init first")
    openssl("pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(UPDATE), "-out", str(SIGNATURE))
    # Check against the key the firmware holds, not the one we just used.
    with tempfile.NamedTemporaryFile(suffix=".der") as pub:
        pub.write(SPKI_PREFIX + public)
        pub.flush()
        ok = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey",
                             pub.name, "-rawin", "-in", str(UPDATE), "-sigfile", str(SIGNATURE)],
                            capture_output=True)
    if ok.returncode != 0:
        SIGNATURE.unlink()
        sys.exit("signature does not match the public key in update_key.h: wrong private key?")
    print(f"Signed {UPDATE.relative_to(ROOT)}; commit update.json and update.sig to publish.")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--init", action="store_true", help="create the key pair (once)")
    args = ap.parse_args()
    init() if args.init else sign()


if __name__ == "__main__":
    main()
