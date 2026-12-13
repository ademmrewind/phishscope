import "./style.css";
import { analyze, type Finding, type Report } from "./analyze";
import { LEGIT, PHISHING, PHISHING_TR } from "./samples";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const input = $<HTMLTextAreaElement>("raw");
const results = $("results");

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const LEVEL_LABEL = { danger: "High risk", warning: "Warning", info: "Note", good: "Good sign" } as const;
const LEVEL_ICON = { danger: "▲", warning: "◆", info: "●", good: "✓" } as const;

function badge(level: Finding["level"]) {
  return `<span class="badge ${level}"><span aria-hidden="true">${LEVEL_ICON[level]}</span>${LEVEL_LABEL[level]}</span>`;
}

function authChip(method: string, result: string | undefined) {
  const r = result ?? "missing";
  const cls = r === "pass" ? "good" : /fail|softfail|none|missing/.test(r) ? (r === "missing" ? "info" : "danger") : "warning";
  return `<span class="chip ${cls}" title="${esc(method.toUpperCase())}: ${esc(r)}"><b>${method.toUpperCase()}</b> ${esc(r)}</span>`;
}

function bytes(n: number) {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

function render(r: Report, scroll = true) {
  const verdictCls = r.verdict === "Likely phishing" ? "danger" : r.verdict === "Suspicious" ? "warning" : "good";
  const auth = (m: string) => r.auth.find((a) => a.method === m)?.result;
  const sender = r.from
    ? `<dl class="kv">
        <dt>From</dt><dd>${r.from.name ? `<span class="muted">${esc(r.from.name)}</span><br>` : ""}<code>${esc(r.from.address)}</code></dd>
        ${r.replyTo ? `<dt>Reply-To</dt><dd><code>${esc(r.replyTo.address)}</code></dd>` : ""}
        ${r.returnPath ? `<dt>Return-Path</dt><dd><code>${esc(r.returnPath.address)}</code></dd>` : ""}
        ${r.date ? `<dt>Date</dt><dd>${esc(r.date)}</dd>` : ""}
      </dl>`
    : `<p class="muted">No sender address found.</p>`;

  results.innerHTML = `
    <section class="card verdict ${verdictCls}">
      <div class="score" role="img" aria-label="Risk score ${r.score} out of 100">
        <svg viewBox="0 0 120 70" aria-hidden="true"><path d="M10 60 A50 50 0 0 1 110 60" class="track"/><path d="M10 60 A50 50 0 0 1 110 60" class="fill" style="stroke-dasharray:${(r.score / 100) * 157} 157"/></svg>
        <strong>${r.score}</strong><span>/ 100</span>
      </div>
      <div>
        <p class="eyebrow">Verdict</p>
        <h2>${r.verdict}</h2>
        <p class="subject">“${esc(r.subject)}”</p>
        <div class="chips">${authChip("spf", auth("spf"))}${authChip("dkim", auth("dkim"))}${authChip("dmarc", auth("dmarc"))}</div>
      </div>
    </section>

    <section class="card">
      <h3>Why <span class="muted">(${r.findings.length} signal${r.findings.length === 1 ? "" : "s"})</span></h3>
      ${
        r.findings.length
          ? `<ul class="findings">${r.findings
              .map((f) => `<li class="${f.level}">${badge(f.level)}<div><strong>${esc(f.title)}</strong><p>${esc(f.detail)}</p></div><span class="weight" title="Score contribution">${f.weight > 0 ? "+" : ""}${f.weight}</span></li>`)
              .join("")}</ul>`
          : `<p class="muted">Nothing suspicious found.</p>`
      }
    </section>

    <div class="grid">
      <section class="card"><h3>Sender</h3>${sender}</section>
      <section class="card">
        <h3>Route <span class="muted">(${r.hops.length} hop${r.hops.length === 1 ? "" : "s"}, oldest first)</span></h3>
        ${
          r.hops.length
            ? `<ol class="hops">${r.hops
                .map((h) => `<li><code>${esc(h.from)}</code>${h.ip ? ` <span class="muted">[${esc(h.ip)}]</span>` : ""} → <code>${esc(h.by)}</code>${h.delaySeconds !== undefined ? ` <span class="muted">+${h.delaySeconds}s</span>` : ""}</li>`)
                .join("")}</ol>`
            : `<p class="muted">No Received headers.</p>`
        }
      </section>
    </div>

    <section class="card">
      <h3>Links <span class="muted">(${r.links.length})</span></h3>
      ${
        r.links.length
          ? `<div class="table-wrap"><table><thead><tr><th>Shown as</th><th>Goes to</th><th>Concerns</th></tr></thead><tbody>${r.links
              .map(
                (l) => `<tr class="${l.reasons.length ? "bad" : ""}"><td>${esc(l.text || "—")}</td><td><code class="url">${esc(l.href)}</code></td><td>${
                  l.reasons.length ? `<ul class="reasons">${l.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : `<span class="muted">none</span>`
                }</td></tr>`,
              )
              .join("")}</tbody></table></div>`
          : `<p class="muted">No links.</p>`
      }
    </section>

    <section class="card">
      <h3>Attachments <span class="muted">(${r.attachments.length})</span></h3>
      ${
        r.attachments.length
          ? `<ul class="attachments">${r.attachments
              .map((a) => `<li class="${a.reasons.length ? "bad" : ""}"><code>${esc(a.filename)}</code> <span class="muted">${esc(a.contentType)} · ${bytes(a.size)}</span>${a.reasons.map((x) => `<p>⚠ ${esc(x)}</p>`).join("")}</li>`)
              .join("")}</ul>`
          : `<p class="muted">No attachments.</p>`
      }
    </section>

    <section class="card">
      <details><summary><h3>Message text</h3><span class="muted">shown as plain text, never rendered</span></summary>
      <pre class="body">${esc(r.bodyText.slice(0, 6000))}${r.bodyText.length > 6000 ? "\n…" : ""}</pre></details>
    </section>`;
  results.hidden = false;
  if (scroll) results.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
}

function run(scroll = true) {
  const raw = input.value;
  if (!raw.trim()) {
    input.focus();
    return;
  }
  render(analyze(raw), scroll);
}

$("analyze").addEventListener("click", () => run());
input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) run();
});
for (const [id, sample] of [
  ["sample-phish", PHISHING],
  ["sample-tr", PHISHING_TR],
  ["sample-legit", LEGIT],
] as const) {
  $(id).addEventListener("click", () => {
    input.value = sample;
    run();
  });
}

const drop = $("drop");
const openFile = async (file?: File) => {
  if (!file) return;
  if (file.size > 25 * 1024 * 1024) return alert("That file is larger than 25 MB.");
  input.value = await file.text();
  run();
};
$<HTMLInputElement>("file").addEventListener("change", (e) => openFile((e.target as HTMLInputElement).files?.[0]));
for (const ev of ["dragenter", "dragover"]) drop.addEventListener(ev, (e) => (e.preventDefault(), drop.classList.add("over")));
for (const ev of ["dragleave", "drop"]) drop.addEventListener(ev, () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => {
  e.preventDefault();
  openFile((e as DragEvent).dataTransfer?.files[0]);
});

const demo = new URLSearchParams(location.search).get("sample");
if (demo) {
  input.value = demo === "tr" ? PHISHING_TR : demo === "legit" ? LEGIT : PHISHING;
  run(false);
}
