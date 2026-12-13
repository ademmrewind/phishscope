/*
 * A small, forgiving RFC 5322 / MIME parser: headers (with folding and
 * encoded-words), nested multiparts, quoted-printable and base64 bodies, and
 * charsets via TextDecoder. It never executes or renders anything.
 */

export type Header = { name: string; value: string };

export type Part = {
  headers: Header[];
  contentType: string; // lower-case "type/subtype"
  params: Record<string, string>;
  disposition: string;
  filename?: string;
  /** Decoded text for text/* parts. */
  text?: string;
  /** Decoded size in bytes. */
  size: number;
  children: Part[];
};

export type Email = {
  headers: Header[];
  root: Part;
};

const latin1 = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);

function decodeBytes(bytes: Uint8Array, charset = "utf-8"): string {
  try {
    return new TextDecoder(charset.toLowerCase().replace(/^(us-)?ascii$/, "utf-8"), { fatal: false }).decode(bytes);
  } catch {
    return new TextDecoder("utf-8").decode(bytes);
  }
}

export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/[^A-Za-z0-9+/=_-]/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  try {
    return latin1(atob(padded));
  } catch {
    return new Uint8Array();
  }
}

export function qpToBytes(input: string): Uint8Array {
  const s = input.replace(/=\r?\n/g, "");
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "=" && /^[0-9A-Fa-f]{2}$/.test(s.slice(i + 1, i + 3))) {
      out.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const code = c.charCodeAt(0);
      if (code < 128) out.push(code);
      else out.push(...new TextEncoder().encode(c));
    }
  }
  return Uint8Array.from(out);
}

/** RFC 2047 encoded-words: =?utf-8?B?...?= and =?iso-8859-9?Q?...?= */
export function decodeWords(value: string): string {
  return value
    .replace(/(=\?[^?]+\?[BbQq]\?[^?]*\?=)\s+(?==\?)/g, "$1") // whitespace between words is dropped
    .replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, charset: string, enc: string, data: string) => {
      const bytes = enc.toUpperCase() === "B" ? base64ToBytes(data) : qpToBytes(data.replace(/_/g, " "));
      return decodeBytes(bytes, charset.split("*")[0]);
    });
}

export function parseHeaders(block: string): Header[] {
  const headers: Header[] = [];
  for (const line of block.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && headers.length) {
      headers[headers.length - 1].value += " " + line.trim();
      continue;
    }
    const m = /^([!-9;-~]+):\s*(.*)$/.exec(line);
    if (m) headers.push({ name: m[1], value: m[2] });
  }
  return headers.map((h) => ({ name: h.name, value: decodeWords(h.value).trim() }));
}

export function header(headers: Header[], name: string): string | undefined {
  return headers.find((h) => h.name.toLowerCase() === name.toLowerCase())?.value;
}

export function headerAll(headers: Header[], name: string): string[] {
  return headers.filter((h) => h.name.toLowerCase() === name.toLowerCase()).map((h) => h.value);
}

/** "text/html; charset=utf-8; name=\"a b\"" -> value + params */
export function parseParams(value: string): { value: string; params: Record<string, string> } {
  const parts = value.match(/(?:[^;"]+|"(?:\\.|[^"])*")+/g) ?? [];
  const params: Record<string, string> = {};
  for (const p of parts.slice(1)) {
    const eq = p.indexOf("=");
    if (eq < 0) continue;
    const key = p.slice(0, eq).trim().toLowerCase();
    let val = p.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1).replace(/\\(.)/g, "$1");
    // RFC 2231: filename*=utf-8''na%C3%AFve.pdf
    if (key.endsWith("*")) {
      const m = /^([^']*)'[^']*'(.*)$/.exec(val);
      let decoded = val;
      try {
        decoded = m ? decodeURIComponent(m[2]) : val;
      } catch {
        /* keep the raw value */
      }
      params[key.slice(0, -1)] = decoded;
    } else {
      params[key] = decodeWords(val);
    }
  }
  return { value: (parts[0] ?? "").trim().toLowerCase(), params };
}

function splitHeadBody(raw: string): [string, string] {
  const m = /\r?\n\r?\n/.exec(raw);
  return m ? [raw.slice(0, m.index), raw.slice(m.index + m[0].length)] : [raw, ""];
}

function parsePart(raw: string, depth = 0): Part {
  const [head, body] = splitHeadBody(raw);
  const headers = parseHeaders(head);
  const ct = parseParams(header(headers, "content-type") ?? "text/plain; charset=us-ascii");
  const cd = parseParams(header(headers, "content-disposition") ?? "");
  const encoding = (header(headers, "content-transfer-encoding") ?? "7bit").toLowerCase().trim();
  const filename = cd.params.filename ?? ct.params.name;
  const part: Part = {
    headers,
    contentType: ct.value || "text/plain",
    params: ct.params,
    disposition: cd.value,
    filename,
    size: 0,
    children: [],
  };

  if (part.contentType.startsWith("multipart/") && ct.params.boundary && depth < 20) {
    const boundary = "--" + ct.params.boundary;
    const sections = body.split(new RegExp(`^${boundary.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:--)?[ \\t]*$`, "m"));
    for (const section of sections.slice(1)) {
      const trimmed = section.replace(/^\r?\n/, "");
      if (!trimmed.trim()) continue;
      part.children.push(parsePart(trimmed, depth + 1));
    }
    part.size = part.children.reduce((n, c) => n + c.size, 0);
    return part;
  }
  if (part.contentType === "message/rfc822" && depth < 20) {
    part.children.push(parsePart(body, depth + 1));
  }

  const bytes = encoding === "base64" ? base64ToBytes(body) : encoding === "quoted-printable" ? qpToBytes(body) : latin1(body);
  part.size = bytes.length;
  if (part.contentType.startsWith("text/") && !filename) part.text = decodeBytes(bytes, ct.params.charset ?? "utf-8");
  return part;
}

export function parseEmail(raw: string): Email {
  // Tolerate pasted mails that start with an mbox "From " line or blank lines.
  const cleaned = raw.replace(/^﻿/, "").replace(/^\s+/, "").replace(/^From [^\n]*\n/, "");
  const root = parsePart(cleaned);
  return { headers: root.headers, root };
}

export function walk(part: Part): Part[] {
  return [part, ...part.children.flatMap(walk)];
}

/** Parse "Name <a@b.c>" (first address only). */
export function parseAddress(value: string | undefined): { name: string; address: string; domain: string } | null {
  if (!value) return null;
  // The real address is the LAST <...> group: a display name can itself
  // contain a fake "<someone@trusted.com>" to fool readers.
  const angle = /^(.*)<\s*([^<>\s]+@[^<>\s]+)\s*>\s*$/.exec(value.trim());
  let name = "";
  let address = "";
  if (angle) {
    name = angle[1].trim().replace(/^"|"$/g, "").trim();
    address = angle[2];
  } else {
    const bare = /([^\s<>,;"]+@[^\s<>,;"]+)/.exec(value);
    if (!bare) return null;
    address = bare[1];
  }
  address = address.toLowerCase().replace(/^mailto:/, "");
  return { name, address, domain: address.split("@")[1] ?? "" };
}
