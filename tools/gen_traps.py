#!/usr/bin/env python3
"""Generate watchgoose trap files from CISA KEV + nuclei-templates.

    python3 -I tools/gen_traps.py            # use cached sources
    python3 -I tools/gen_traps.py --fetch    # refresh the cache first

Reads   .cache/kev.json, .cache/nuclei-templates/http/cves/
Writes  sdcard/cves/CVE-*.json, sdcard/cves/manifest.json, traps-report.md

A trap lists what an attack request looks like; the Wio compares each request it
receives against them. Only CVEs that CISA lists as exploited (KEV) and that have an
HTTP template are converted. Traps with "source": "manual" are never touched.

"added" is the day (UTC) a trap entered the bundle, kept from then on; the changelog
page (web/changelog.html) lists traps by it. A trap without one, including a new
hand-written one, gets today's date.
"""
import argparse
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import time

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CACHE = ROOT / ".cache"
TRAPS = ROOT / "sdcard" / "cves"
REPORT = ROOT / "docs" / "traps-report.md"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NUCLEI_URL = "https://github.com/projectdiscovery/nuclei-templates"

FORMAT = 1
MIN_TOKEN = 6          # shorter static fragments match too much ("/api/")
STRONG = 12            # an alternative this long is unlikely to be a coincidence
MAX_ALTERNATIVES = 8
MAX_CONDITIONS = 3
MAX_TOKEN = 120
MAX_BODY = 512         # fake response body, bytes
VAR = re.compile(r"\{\{.*?\}\}|§.*?§")


def fetch():
    CACHE.mkdir(exist_ok=True)
    subprocess.run(["curl", "-sSf", "-m", "60", "-o", str(CACHE / "kev.json"), KEV_URL], check=True)
    repo = CACHE / "nuclei-templates"
    if repo.exists():
        # A shallow clone has no history to merge: take the newest commit as it is.
        subprocess.run(["git", "-C", str(repo), "fetch", "-q", "--depth", "1", "origin", "HEAD"], check=True)
        subprocess.run(["git", "-C", str(repo), "checkout", "-q", "--detach", "FETCH_HEAD"], check=True)
    else:
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse",
                        NUCLEI_URL, str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "sparse-checkout", "set", "http/cves"], check=True)


def static_parts(text):
    """The fixed pieces of a templated string, longest first."""
    parts = [p.strip() for p in VAR.split(text)]
    parts = [p[:MAX_TOKEN] for p in parts if len(p.strip("/?&=")) >= MIN_TOKEN]
    return sorted(set(parts), key=lambda p: (-len(p), p))  # stable: same input, same file


def parse_raw(raw):
    lines = [l for l in raw.strip("\n").split("\n") if not l.startswith("@")]
    if not lines:
        return None
    request = lines[0].split(" ")
    if len(request) < 2:
        return None
    body = ""
    if "" in lines:
        body = "\n".join(lines[lines.index("") + 1:])
    return request[0].upper(), request[1], body


def requests_of(block):
    """(method, path, body) for each request a template sends."""
    out = []
    for raw in block.get("raw", []) or []:
        parsed = parse_raw(raw)
        if parsed:
            out.append(parsed)
    for path in block.get("path", []) or []:
        path = path.replace("{{BaseURL}}", "").replace("{{RootURL}}", "")
        out.append((str(block.get("method", "GET")).upper(), path or "/", str(block.get("body", ""))))
    return out


def conditions(method, path, body):
    path = path.replace("{{BaseURL}}", "").replace("{{RootURL}}", "")
    # Attackers vary the payload but must hit the same endpoint: match the part of
    # the path before the query string or the first templated value.
    endpoint = VAR.split(path.split("?")[0])[0].strip()
    if len(endpoint.strip("/")) >= MIN_TOKEN:
        conds = [{"in": "path", "contains": endpoint[:MAX_TOKEN]}]
        # Query parameters narrow a shared endpoint (/index.php?option=com_x). Keep a
        # fixed value, but only the name when the value is the payload.
        query = path.split("?", 1)[1] if "?" in path else ""
        for key, value in re.findall(r"([A-Za-z0-9_.\[\]-]+)=([^&]*)", query):
            text = f"{key}={value}" if value and not VAR.search(value) else f"{key}="
            if len(text) >= 4:
                conds.append({"in": "path", "contains": text[:MAX_TOKEN]})
        return {"method": method, "all": conds[:MAX_CONDITIONS]}
    conds = [{"in": "path", "contains": p} for p in static_parts(path)]
    if not conds and body:
        # The path alone is generic (e.g. POST /): fall back to the body.
        conds = [{"in": "body", "contains": p} for p in static_parts(body)]
    if not conds:
        return None
    return {"method": method, "all": conds[:MAX_CONDITIONS]}


def fake_response(block, own_markers):
    """A reply that makes the attacker's scanner believe the target is vulnerable.

    Words the template plants itself (its variables, its own id) are left out: a real
    attacker sends a different payload and would never see them.
    """
    status, words = None, []
    for m in block.get("matchers", []) or []:
        if m.get("negative"):
            continue
        if m.get("type") == "status" and status is None:
            status = m["status"][0]
        elif m.get("type") == "word" and m.get("part", "body") == "body":
            words += [w for w in m.get("words", []) if isinstance(w, str) and "{{" not in w
                      and not own_markers(w)]
    body = "\n".join(dict.fromkeys(words))
    if len(body.encode()) > MAX_BODY:
        body = ""
    if status is None and not body:
        return None
    return {"status": status or 200, "body": body}


def slug(*words):
    return re.sub(r"[^a-z0-9]+", "-", " ".join(words).lower()).strip("-")


def convert(path, kev):
    t = yaml.safe_load(path.read_text())
    info = t.get("info", {})
    blocks = t.get("http") or []
    if not blocks:
        return None, "no HTTP request in the template"
    if "flow" in t or "javascript" in t:
        # Several steps: the first ones only check what the target is (often GET /),
        # which would raise false alarms. The attack is the last one.
        blocks = blocks[-1:]
    alternatives, response = [], None
    planted = [str(v) for v in (t.get("variables") or {}).values()] + [t["id"]]
    own = lambda w: any(w in v or w[::-1] in v or v in w for v in planted) or "poc" in w.lower()
    for block in blocks:
        if response is None:
            response = fake_response(block, own)
        for req in requests_of(block):
            alt = conditions(*req)
            if alt and alt not in alternatives:
                alternatives.append(alt)
    if not alternatives:
        return None, "no fixed text in the request"
    alternatives = alternatives[:MAX_ALTERNATIVES]
    k = kev[t["id"]]
    cls = info.get("classification", {}) or {}
    trap = {
        "format": FORMAT,
        "id": t["id"],
        "source": "nuclei",
        "title": info.get("name", k["vulnerabilityName"]),
        "severity": info.get("severity", "unknown"),
        "kev": {"added": k["dateAdded"], "ransomware": k.get("knownRansomwareCampaignUse") == "Known"},
        "epss": cls.get("epss-score"),
        "persona": slug(k["vendorProject"], k["product"]),
        "service": "http",
        "match": alternatives,
    }
    if response:
        trap["response"] = response
    return trap, None


def drop_shared(made, skipped, multi):
    """Remove alternatives that only use text other products send too.

    A request for /index.php says nothing about which CVE is being tried; labelling
    it as one would be a false alarm with the wrong name.

    Multi-step templates (`multi`) are read less faithfully, so they never take a
    pattern away from a single-step one: those are judged among themselves.
    """
    def senders(traps):
        found = {}
        for t in traps:
            for alt in t["match"]:
                for c in alt["all"]:
                    found.setdefault(c["contains"], set()).add(t["persona"])
        return found

    everyone = senders(made.values())
    single = senders([t for cve, t in made.items() if cve not in multi])
    for cve in list(made):
        t = made[cve]
        personas = everyone if cve in multi else single
        t["match"] = [a for a in t["match"]
                      if any(len(personas[c["contains"]]) == 1 for c in a["all"])]
        if not t["match"]:
            del made[cve]
            skipped[cve] = "only text other products share"
            continue
        strong = all(sum(len(c["contains"]) for c in a["all"]) >= STRONG for a in t["match"])
        t["confidence"] = "high" if strong else "low"


def recent_gaps(kev, made, skipped, manual, days=30):
    """Exploited CVEs added to KEV lately that no trap covers, and why.

    The window ends at the newest KEV entry, not today: same sources, same report.
    """
    end = max(datetime.date.fromisoformat(v["dateAdded"]) for v in kev.values())
    start = (end - datetime.timedelta(days=days)).isoformat()
    rows = []
    for v in sorted(kev.values(), key=lambda v: (v["dateAdded"], v["cveID"]), reverse=True):
        cve = v["cveID"]
        if v["dateAdded"] < start or cve in made or cve in manual:
            continue
        why = skipped.get(cve, "no public HTTP template yet")
        rows.append(f"- {v['dateAdded']} {cve} {v['vendorProject']} {v['product']}: {why}")
    return ["", f"## Added to KEV in the last {days} days, without a trap", ""] + (rows or ["- none"])


def publish_update(bundle):
    """Writes update.json, what devices fetch to decide whether to download the bundle.

    The version only changes when the bundle does: YYYYMMDDNN, always above the last
    one. A changed update.json invalidates update.sig, which is then removed: run
    tools/sign_traps.py to publish (devices ignore an unsigned update).
    """
    path = TRAPS / "update.json"
    sha = hashlib.sha512(bundle).hexdigest()
    old = json.loads(path.read_text()) if path.exists() else {}
    if old.get("sha512") == sha:
        return
    today = int(time.strftime("%Y%m%d", time.gmtime())) * 100
    version = max(today, old.get("version", 0) + 1)
    path.write_text(json.dumps({"format": 1, "version": version, "bundle": "bundle.jsonl",
                                "size": len(bundle), "sha512": sha},
                               sort_keys=True, separators=(",", ":")) + "\n")
    (TRAPS / "update.sig").unlink(missing_ok=True)
    print(f"update.json: version {version}. Sign it to publish: python3 tools/sign_traps.py")


def write_json(path, data):
    # One line per file: the device parses it with little RAM.
    text = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    if not path.exists() or path.read_text() != text:
        path.write_text(text)
    return hashlib.sha256(text.encode()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fetch", action="store_true", help="refresh KEV and nuclei-templates")
    args = ap.parse_args()
    if args.fetch:
        fetch()

    kev_doc = json.loads((CACHE / "kev.json").read_text())
    kev = {v["cveID"]: v for v in kev_doc["vulnerabilities"]}
    repo = CACHE / "nuclei-templates"
    commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True, check=True).stdout.strip()

    TRAPS.mkdir(parents=True, exist_ok=True)
    made, skipped, multi = {}, {}, set()
    for path in sorted((repo / "http" / "cves").rglob("*.yaml")):
        if path.stem not in kev:
            continue
        try:
            if re.search(r"^(flow|javascript):", path.read_text(), re.M):
                multi.add(path.stem)
            trap, why = convert(path, kev)
        except Exception as e:  # one odd template must not stop the run
            trap, why = None, f"unreadable ({type(e).__name__})"
        if trap:
            made[trap["id"]] = trap
        else:
            skipped[path.stem] = why

    drop_shared(made, skipped, multi)

    today = time.strftime("%Y-%m-%d", time.gmtime())
    files, manual = {}, set()
    for old in TRAPS.glob("*.json"):
        if old.name in ("manifest.json", "update.json"):  # not traps
            continue
        data = json.loads(old.read_text())
        if data.get("source") == "manual":
            if "added" not in data:  # the only change ever made to a hand-written trap
                write_json(old, data | {"added": today})
            files[old.name] = hashlib.sha256(old.read_bytes()).hexdigest()
            made.pop(old.stem, None)  # a hand-written trap wins over a generated one
            manual.add(old.stem)
        elif old.stem not in made:
            old.unlink()  # no longer generated
        elif "added" in data:
            made[old.stem]["added"] = data["added"]
    for cve, trap in made.items():
        trap.setdefault("added", today)
        files[f"{cve}.json"] = write_json(TRAPS / f"{cve}.json", trap)

    # Every trap again, one per line, in one file: the device loads this instead of
    # opening hundreds of files (57 s on FAT). The per-trap files stay the source.
    lines = [json.dumps(json.loads((TRAPS / name).read_text()), ensure_ascii=False, sort_keys=True,
                        separators=(",", ":")) for name in sorted(files)]
    bundle = "\n".join(lines) + "\n"
    if not (TRAPS / "bundle.jsonl").exists() or (TRAPS / "bundle.jsonl").read_text() != bundle:
        (TRAPS / "bundle.jsonl").write_text(bundle)

    publish_update(bundle.encode())

    index_bytes = sum(len(c["contains"]) + 8 for t in made.values() for a in t["match"] for c in a["all"])
    write_json(TRAPS / "manifest.json", {
        "format": FORMAT,
        "kev_version": kev_doc["catalogVersion"],
        "nuclei_commit": commit,
        "count": len(files),
        "bundle": hashlib.sha256(bundle.encode()).hexdigest(),
        "files": dict(sorted(files.items())),
    })

    reasons = {}
    for why in skipped.values():
        reasons[why] = reasons.get(why, 0) + 1
    high = sum(t["confidence"] == "high" for t in made.values())
    ransom = sum(t["kev"]["ransomware"] for t in made.values())
    lines = [
        "# Trap generation report", "",
        f"- KEV catalog {kev_doc['catalogVersion']}: {len(kev)} exploited CVEs",
        f"- nuclei-templates {commit}: {len(made) + len(skipped)} of them have an HTTP template",
        f"- traps written: {len(made)} ({high} high confidence, {ransom} used by ransomware)",
        f"- match strings, approx. RAM if all loaded: {index_bytes} bytes",
        "", "## Skipped", "",
    ] + [f"- {n} x {why}" for why, n in sorted(reasons.items(), key=lambda x: -x[1])]
    lines += recent_gaps(kev, made, skipped, manual)
    lines += ["", "## Newest traps", ""]
    for t in sorted(made.values(), key=lambda t: t["kev"]["added"], reverse=True)[:15]:
        lines.append(f"- {t['kev']['added']} {t['id']} ({t['confidence']}) {t['title']}")
    REPORT.write_text("\n".join(lines) + "\n")
    print("\n".join(lines[2:7]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
