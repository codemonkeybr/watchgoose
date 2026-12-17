// Lists the traps of the bundle by the day they were added. The bundle on the main
// branch is what devices update from, so read that; the copy published with the site
// (as old as the last release) is the fallback.
const SOURCES = [
  "https://raw.githubusercontent.com/codemonkeybr/watchgoose/main/sdcard/cves/bundle.jsonl",
  "sdcard/cves/bundle.jsonl",
];
const SEVERITY = ["critical", "high", "medium", "low", "info"];
const OPEN_ROWS = 50;  // a day with more traps than this starts closed
const $ = (id) => document.getElementById(id);

async function load() {
  for (const url of SOURCES) {
    try {
      const r = await fetch(url);
      if (r.ok) return (await r.text()).split("\n").filter(Boolean).map(JSON.parse);
    } catch { /* try the next one */ }
  }
  throw new Error("could not fetch the trap bundle");
}

// Trap text comes from outside sources: only ever set it as text.
function el(tag, text, className) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (className) e.className = className;
  return e;
}

function row(t) {
  const tr = el("tr");
  const id = el("td");
  if (/^CVE-\d{4}-\d+$/.test(t.id)) {
    const a = el("a", t.id);
    a.href = `https://nvd.nist.gov/vuln/detail/${t.id}`;
    id.append(a);
  } else {
    id.textContent = t.id;
  }
  tr.append(id, el("td", t.severity, `sev-${t.severity}`), el("td", t.title));
  return tr;
}

function render(traps) {
  const q = $("q").value.trim().toLowerCase();
  const found = traps.filter((t) => !q || `${t.id} ${t.title} ${t.persona || ""}`.toLowerCase().includes(q));
  const days = new Map();
  for (const t of found) {
    const day = t.added || "unknown";
    if (!days.has(day)) days.set(day, []);
    days.get(day).push(t);
  }
  const rank = (t) => (SEVERITY.indexOf(t.severity) + 1) || SEVERITY.length + 1;
  $("days").replaceChildren(...[...days.keys()].sort().reverse().map((day) => {
    const list = days.get(day).sort((a, b) => rank(a) - rank(b) || b.id.localeCompare(a.id, "en", { numeric: true }));
    const box = el("details");
    box.open = q !== "" || list.length <= OPEN_ROWS;
    const table = el("table");
    table.append(...list.map(row));
    box.append(el("summary", `${day} · ${list.length} ${list.length === 1 ? "trap" : "traps"}`), table);
    return box;
  }));
  $("summary").textContent = q ? `${found.length} of ${traps.length} traps` : `${traps.length} traps`;
}

load().then((traps) => {
  $("q").addEventListener("input", () => render(traps));
  render(traps);
}).catch((e) => { $("summary").textContent = e.message; });
