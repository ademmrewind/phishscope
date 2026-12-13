import { header, headerAll, parseAddress, parseEmail, walk, type Email, type Part } from "./mime";

/*
 * Turns a parsed email into findings. Each finding has a weight; the score
 * is the sum, capped at 100. Weights are deliberately simple and listed in
 * one place so the verdict is explainable.
 */

export type Level = "danger" | "warning" | "info" | "good";
export type Finding = { id: string; level: Level; title: string; detail: string; weight: number };

export type AuthResult = { method: "spf" | "dkim" | "dmarc"; result: string; detail: string };
export type Hop = { from: string; by: string; ip?: string; date?: Date; delaySeconds?: number };
export type Link = { href: string; text: string; host: string; reasons: string[] };
export type Attachment = { filename: string; contentType: string; size: number; reasons: string[] };

export type Report = {
  subject: string;
  from: ReturnType<typeof parseAddress>;
  replyTo: ReturnType<typeof parseAddress>;
  returnPath: ReturnType<typeof parseAddress>;
  date?: string;
  auth: AuthResult[];
  hops: Hop[];
  links: Link[];
  attachments: Attachment[];
  findings: Finding[];
  score: number;
  verdict: "Likely safe" | "Suspicious" | "Likely phishing";
  bodyText: string;
};

// Brands that phishing most often imitates (for lookalike-domain checks).
export const BRANDS: Record<string, string[]> = {
  paypal: ["paypal.com"],
  microsoft: ["microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com"],
  apple: ["apple.com", "icloud.com"],
  google: ["google.com", "gmail.com", "youtube.com"],
  amazon: ["amazon.com", "amazon.com.tr", "amazon.de", "amazon.co.uk", "amazonaws.com"],
  netflix: ["netflix.com"],
  facebook: ["facebook.com", "facebookmail.com", "meta.com"],
  instagram: ["instagram.com", "mail.instagram.com"],
  linkedin: ["linkedin.com"],
  dhl: ["dhl.com", "dhl.de", "dhl.com.tr"],
  fedex: ["fedex.com"],
  ups: ["ups.com"],
  docusign: ["docusign.com", "docusign.net"],
  dropbox: ["dropbox.com"],
  adobe: ["adobe.com"],
  binance: ["binance.com"],
  coinbase: ["coinbase.com"],
  "e-devlet": ["turkiye.gov.tr"],
  ptt: ["ptt.gov.tr"],
  "yurtici": ["yurticikargo.com"],
  trendyol: ["trendyol.com"],
  hepsiburada: ["hepsiburada.com"],
  garanti: ["garantibbva.com.tr"],
  "is bankasi": ["isbank.com.tr"],
  akbank: ["akbank.com"],
  ziraat: ["ziraatbank.com.tr"],
};

const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "s.id", "tiny.cc"]);
const RISKY_TLDS = new Set(["zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "rest", "cam", "icu", "monster", "support", "live", "sbs", "cfd"]);
const RISKY_EXT = /\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|msi|lnk|iso|img|vhd|one|html?|svg|jar|apk|docm|xlsm|pptm|xlam)$/i;
const ARCHIVE_EXT = /\.(zip|rar|7z|gz|tar|cab|ace)$/i;

const URGENCY: [RegExp, string][] = [
  [/\b(urgent|immediately|within 24 hours|act now|final notice|last warning)\b/i, "urgency"],
  [/\b(suspend(ed)?|locked|deactivat(ed|ion)|unusual (sign[- ]?in|activity)|security alert)\b/i, "threat of account loss"],
  [/\b(verify|confirm|update) (your )?(account|identity|payment|details|information)\b/i, "request to verify details"],
  [/\b(password|passcode|one[- ]time code|card number|cvv|pin)\b/i, "asks about credentials"],
  [/\b(gift ?cards?|wire transfer|bitcoin|crypto wallet|invoice (is )?overdue)\b/i, "payment pressure"],
  [/\b(acil|hemen|derhal|24 saat içinde|son uyarı)\b/i, "urgency (Turkish)"],
  [/(askıya alın|kapatılacak|bloke|olağandışı giriş)/i, "threat of account loss (Turkish)"],
  [/(hesab[ıi]n[ıi]z[ıi]? doğrula|bilgilerinizi güncelle|kimliğinizi doğrula)/i, "request to verify details (Turkish)"],
  [/(şifre|parola|kart numara|cvv|tek kullanımlık kod)/i, "asks about credentials (Turkish)"],
];

// ------------------------------------------------------------ helpers

export function levenshtein(a: string, b: string): number {
  const dp = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = dp[j];
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return dp[b.length];
}

const HOMOGLYPHS: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ο": "o", "ν": "v", "ı": "i",
  "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s",
};

/** Normalise look-alike characters so "pаypa1" (Cyrillic а, digit 1) becomes "paypal". */
export function skeleton(s: string): string {
  return [...s.toLowerCase()]
    .map((c) => HOMOGLYPHS[c] ?? c)
    .join("")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w")
    .replace(/[-_.]/g, "");
}

export function registrable(host: string): string {
  const labels = host.toLowerCase().replace(/\.$/, "").split(".");
  if (labels.length <= 2) return labels.join(".");
  const sld = labels.slice(-2).join(".");
  if (/^(com|net|org|gov|edu|co|gen|bel|av|k12|ac)\.(tr|uk|au|jp|br|nz|za|in|kr)$/.test(sld)) return labels.slice(-3).join(".");
  return sld;
}

/** If `host` looks like, but is not, a well-known brand domain, return that brand. */
export function lookalikeBrand(host: string): { brand: string; official: string } | null {
  const site = registrable(host);
  const label = site.split(".")[0];
  for (const domains of Object.values(BRANDS)) {
    if (domains.some((d) => site === d || host.endsWith("." + d))) return null;
  }
  for (const [brand, domains] of Object.entries(BRANDS)) {
    const key = brand.replace(/[^a-z]/g, "");
    if (key.length < 4) continue;
    const sk = skeleton(label);
    const official = domains[0];
    if (sk === key && label !== key) return { brand, official }; // homoglyph / digit swap
    if (key.length >= 5 && levenshtein(sk, key) === 1) return { brand, official }; // typo-squat
    if (sk.includes(key) && label !== key) return { brand, official }; // paypal-secure-login, rnicrosoft-support
    // Brand as a subdomain of something else: paypal.com.account-check.io
    if (host.toLowerCase().split(".").slice(0, -2).some((l) => l === key || skeleton(l) === key)) return { brand, official };
  }
  return null;
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

// ------------------------------------------------------------- parsing

function parseAuth(email: Email): AuthResult[] {
  const out: AuthResult[] = [];
  for (const value of headerAll(email.headers, "authentication-results")) {
    for (const method of ["spf", "dkim", "dmarc"] as const) {
      const m = new RegExp(`\\b${method}=(\\w+)([^;]*)`, "i").exec(value);
      if (m && !out.some((a) => a.method === method)) out.push({ method, result: m[1].toLowerCase(), detail: m[2].trim() });
    }
  }
  const received = header(email.headers, "received-spf");
  if (received && !out.some((a) => a.method === "spf")) {
    out.push({ method: "spf", result: received.split(/\s/)[0].toLowerCase(), detail: received.split(/\s/).slice(1).join(" ") });
  }
  return out;
}

function parseHops(email: Email): Hop[] {
  const hops = headerAll(email.headers, "received").map((value): Hop => {
    const from = /\bfrom\s+(\S+)/i.exec(value)?.[1] ?? "?";
    const by = /\bby\s+(\S+)/i.exec(value)?.[1] ?? "?";
    const ip = /\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]+:[0-9a-f:.]+)\]/i.exec(value)?.[1];
    const dateText = value.split(";").pop()?.trim();
    const date = dateText ? new Date(dateText) : undefined;
    return { from, by, ip, date: date && !Number.isNaN(date.getTime()) ? date : undefined };
  });
  // Headers are newest first; show the path in travel order.
  hops.reverse();
  for (let i = 1; i < hops.length; i++) {
    const a = hops[i - 1].date;
    const b = hops[i].date;
    if (a && b) hops[i].delaySeconds = Math.round((b.getTime() - a.getTime()) / 1000);
  }
  return hops;
}

function htmlToText(html: string): string {
  return html
    .replace(/<(script|style|head)[\s\S]*?<\/\1>/gi, " ")
    .replace(/<br\s*\/?>|<\/(p|div|tr|li|h\d)>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/[ \t]+/g, " ")
    .replace(/\n\s*\n+/g, "\n\n")
    .trim();
}

function extractLinks(html: string, text: string): Link[] {
  const links: Link[] = [];
  const seen = new Set<string>();
  const anchor = /<a\b[^>]*?\bhref\s*=\s*(["']?)([^"'\s>]+)\1[^>]*>([\s\S]*?)<\/a>/gi;
  for (const m of html.matchAll(anchor)) {
    const href = m[2].replace(/&amp;/g, "&");
    const label = htmlToText(m[3]).replace(/\s+/g, " ").trim();
    const key = href + "|" + label;
    if (seen.has(key)) continue;
    seen.add(key);
    links.push({ href, text: label, host: hostOf(href), reasons: [] });
  }
  // Forms submit somewhere too: treat their action URL as a link.
  for (const m of html.matchAll(/<form\b[^>]*?\baction\s*=\s*(["']?)([^"'\s>]+)\1/gi)) {
    links.push({ href: m[2].replace(/&amp;/g, "&"), text: "(form submits here)", host: hostOf(m[2]), reasons: [] });
  }
  for (const m of text.matchAll(/\bhttps?:\/\/[^\s<>"')\]]+/gi)) {
    const href = m[0].replace(/[.,;:!?]+$/, "");
    if (links.some((l) => l.href === href)) continue;
    links.push({ href, text: "", host: hostOf(href), reasons: [] });
  }
  return links;
}

function judgeLink(link: Link) {
  const r = link.reasons;
  const href = link.href.trim();
  if (/^(javascript|data|vbscript):/i.test(href)) r.push(`${href.split(":")[0]}: URL`);
  if (!link.host) return;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(link.host) || link.host.startsWith("[")) r.push("points to a raw IP address");
  if (href.startsWith("http://")) r.push("not encrypted (http)");
  if (link.host.startsWith("xn--") || link.host.includes(".xn--")) r.push("internationalised (punycode) domain");
  if (/@/.test(href.replace(/^mailto:/i, "").split("?")[0].split("//")[1]?.split("/")[0] ?? "")) r.push("contains '@' before the host (the real destination is after it)");
  if (SHORTENERS.has(registrable(link.host))) r.push("URL shortener hides the destination");
  const tld = link.host.split(".").pop() ?? "";
  if (RISKY_TLDS.has(tld)) r.push(`.${tld} domain, often abused`);
  if (link.host.split(".").length > 4) r.push("unusually many subdomains");
  const look = lookalikeBrand(link.host);
  if (look) r.push(`imitates ${look.brand} (real domain: ${look.official})`);
  // Visible text shows one domain, the link goes to another.
  const shown = /([a-z0-9-]+\.)+[a-z]{2,}/i.exec(link.text)?.[0]?.toLowerCase();
  if (shown && registrable(shown) !== registrable(link.host)) r.push(`text says ${shown} but the link goes to ${link.host}`);
}

function attachmentsOf(parts: Part[]): Attachment[] {
  return parts
    .filter((p) => p.filename || (p.disposition === "attachment" && !p.contentType.startsWith("multipart/")))
    .map((p) => {
      const filename = p.filename ?? "(unnamed)";
      const reasons: string[] = [];
      const lower = filename.toLowerCase();
      if (RISKY_EXT.test(lower)) reasons.push("file type that can run code or open a phishing page");
      if (/\.(pdf|docx?|xlsx?|jpe?g|png|txt)\.[a-z0-9]{2,4}$/i.test(lower)) reasons.push("double extension hides the real file type");
      if (ARCHIVE_EXT.test(lower)) reasons.push("archive: often used to smuggle executables past filters");
      if (/[‮‭]/.test(filename)) reasons.push("right-to-left override character disguises the extension");
      const declared = p.contentType;
      if (lower.endsWith(".pdf") && declared !== "application/pdf" && declared !== "application/octet-stream") reasons.push(`named .pdf but declared as ${declared}`);
      return { filename, contentType: p.contentType, size: p.size, reasons };
    });
}

// -------------------------------------------------------------- report

export function analyze(raw: string): Report {
  const email = parseEmail(raw);
  const parts = walk(email.root);
  const html = parts.filter((p) => p.contentType === "text/html" && p.text).map((p) => p.text!).join("\n");
  const plain = parts.filter((p) => p.contentType === "text/plain" && p.text).map((p) => p.text!).join("\n");
  const bodyText = plain.trim() || htmlToText(html);

  const subject = header(email.headers, "subject") ?? "(no subject)";
  const from = parseAddress(header(email.headers, "from"));
  const replyTo = parseAddress(header(email.headers, "reply-to"));
  const returnPath = parseAddress(header(email.headers, "return-path"));
  const auth = parseAuth(email);
  const hops = parseHops(email);
  const links = extractLinks(html, plain);
  links.forEach(judgeLink);
  const attachments = attachmentsOf(parts);
  const findings: Finding[] = [];
  const add = (f: Finding) => findings.push(f);

  // Authentication
  const result = (m: AuthResult["method"]) => auth.find((a) => a.method === m)?.result;
  const dmarc = result("dmarc");
  const spf = result("spf");
  const dkim = result("dkim");
  if (!auth.length) {
    add({ id: "auth-missing", level: "info", title: "No authentication results", detail: "The headers carry no SPF/DKIM/DMARC verdicts (common when a message is copied rather than exported with full headers).", weight: 5 });
  } else {
    if (dmarc === "fail") add({ id: "dmarc-fail", level: "danger", title: "DMARC failed", detail: "The sender's own domain policy says this message is not from them.", weight: 35 });
    else if (dmarc === "pass") add({ id: "dmarc-pass", level: "good", title: "DMARC passed", detail: "The From domain authorised this message.", weight: -10 });
    if (spf && /fail|softfail/.test(spf)) add({ id: "spf-fail", level: "warning", title: `SPF ${spf}`, detail: "The sending server is not authorised by the envelope sender's domain.", weight: 15 });
    if (dkim && /fail|none/.test(dkim)) add({ id: "dkim-fail", level: "warning", title: `DKIM ${dkim}`, detail: "No valid signature from the sender's domain: the content may have been altered or forged.", weight: 10 });
  }

  // Sender identity
  if (from) {
    const look = lookalikeBrand(from.domain);
    if (look) add({ id: "from-lookalike", level: "danger", title: "Sender domain imitates a brand", detail: `${from.domain} looks like ${look.brand}, whose real domain is ${look.official}.`, weight: 35 });
    const nameEmail = /[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/i.exec(from.name);
    if (nameEmail && registrable(nameEmail[1]) !== registrable(from.domain)) {
      add({ id: "display-spoof", level: "danger", title: "Display name contains a different address", detail: `Shown as "${from.name}" but actually sent from ${from.address}.`, weight: 25 });
    } else {
      for (const [brand, domains] of Object.entries(BRANDS)) {
        if (brand.length >= 4 && new RegExp(`\\b${brand}\\b`, "i").test(from.name) && !domains.some((d) => registrable(from.domain) === registrable(d))) {
          add({ id: "display-brand", level: "warning", title: `Display name says "${brand}" but the domain does not`, detail: `"${from.name}" <${from.address}> is not sent from ${domains[0]}.`, weight: 20 });
          break;
        }
      }
    }
    if (replyTo && registrable(replyTo.domain) !== registrable(from.domain)) {
      add({ id: "reply-to", level: "warning", title: "Replies go somewhere else", detail: `Reply-To is ${replyTo.address}, not the sender's domain ${from.domain}.`, weight: 15 });
    }
    if (returnPath && returnPath.domain && registrable(returnPath.domain) !== registrable(from.domain) && dmarc !== "pass") {
      add({ id: "return-path", level: "info", title: "Envelope sender differs", detail: `Bounces go to ${returnPath.domain} (normal for mailing services, suspicious otherwise).`, weight: 5 });
    }
    if (/^(gmail|yahoo|hotmail|outlook|live|icloud|yandex|proton|mail)\./.test(from.domain) && Object.keys(BRANDS).some((b) => b.length >= 4 && new RegExp(b, "i").test(from.name + " " + subject))) {
      add({ id: "freemail-brand", level: "warning", title: "Brand message from a free mailbox", detail: `Companies do not send account notices from ${from.domain}.`, weight: 15 });
    }
  } else {
    add({ id: "no-from", level: "warning", title: "No readable From address", detail: "The sender could not be determined.", weight: 10 });
  }

  // Links
  const badLinks = links.filter((l) => l.reasons.length);
  const mismatch = badLinks.filter((l) => l.reasons.some((r) => r.startsWith("text says")));
  const imitate = badLinks.filter((l) => l.reasons.some((r) => r.startsWith("imitates")));
  if (mismatch.length) add({ id: "link-mismatch", level: "danger", title: "Links lie about where they go", detail: `${mismatch.length} link(s) show one address but open another.`, weight: 25 });
  if (imitate.length) add({ id: "link-lookalike", level: "danger", title: "Links to look-alike domains", detail: imitate.map((l) => l.host).slice(0, 3).join(", "), weight: 30 });
  const otherBad = badLinks.filter((l) => !mismatch.includes(l) && !imitate.includes(l));
  if (otherBad.length) add({ id: "link-risky", level: "warning", title: "Risky links", detail: `${otherBad.length} link(s): ${[...new Set(otherBad.flatMap((l) => l.reasons))].slice(0, 3).join("; ")}.`, weight: Math.min(20, 8 * otherBad.length) });
  if (/<form\b/i.test(html)) add({ id: "html-form", level: "danger", title: "The email contains a form", detail: "Legitimate senders never ask you to type data into the email itself.", weight: 25 });

  // Attachments
  const risky = attachments.filter((a) => a.reasons.length);
  if (risky.length) add({ id: "attachments", level: "danger", title: "Dangerous attachments", detail: risky.map((a) => `${a.filename}: ${a.reasons[0]}`).join("; "), weight: Math.min(40, 25 * risky.length) });

  // Language
  const text = `${subject}\n${bodyText}`;
  const cues = URGENCY.filter(([re]) => re.test(text)).map(([, label]) => label);
  if (cues.length) add({ id: "pressure", level: cues.length >= 2 ? "warning" : "info", title: "Pressure tactics in the text", detail: [...new Set(cues)].join(", ") + ".", weight: Math.min(20, 7 * cues.length) });

  // Routing
  const slow = hops.find((h) => (h.delaySeconds ?? 0) < -300);
  if (slow) add({ id: "time-travel", level: "info", title: "Inconsistent Received timestamps", detail: "A hop is dated before the previous one: headers may have been forged or clocks are wrong.", weight: 5 });

  const score = Math.max(0, Math.min(100, findings.reduce((n, f) => n + f.weight, 0)));
  const verdict = score >= 50 ? "Likely phishing" : score >= 20 ? "Suspicious" : "Likely safe";
  const order: Record<Level, number> = { danger: 0, warning: 1, info: 2, good: 3 };
  findings.sort((a, b) => order[a.level] - order[b.level] || b.weight - a.weight);

  return { subject, from, replyTo, returnPath, date: header(email.headers, "date"), auth, hops, links, attachments, findings, score, verdict, bodyText };
}
