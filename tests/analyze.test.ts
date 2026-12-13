import { describe, expect, test } from "vitest";
import { analyze, levenshtein, lookalikeBrand, skeleton } from "../src/analyze";
import { decodeWords, parseAddress, parseEmail, qpToBytes, walk } from "../src/mime";
import { LEGIT, PHISHING, PHISHING_TR } from "../src/samples";

const ids = (raw: string) => analyze(raw).findings.map((f) => f.id);

describe("MIME", () => {
  test("encoded-word headers", () => {
    expect(decodeWords("=?utf-8?B?w6dpw6dlaw==?=")).toBe("çiçek");
    expect(decodeWords("=?iso-8859-9?Q?=FEeker_ba=FEl=FDk?=")).toBe("şeker başlık");
    expect(decodeWords("=?utf-8?Q?a?= =?utf-8?Q?b?=")).toBe("ab");
  });

  test("quoted-printable with soft breaks and UTF-8", () => {
    expect(new TextDecoder().decode(qpToBytes("caf=C3=A9 au=\nlait"))).toBe("café aulait");
  });

  test("nested multiparts, attachments and folded headers", () => {
    const email = parseEmail(PHISHING);
    const parts = walk(email.root);
    expect(parts.map((p) => p.contentType)).toEqual(["multipart/mixed", "multipart/alternative", "text/plain", "text/html", "text/html"]);
    expect(parts[4].filename).toBe("Password_Reset_Form.pdf.html");
    expect(parts[2].text).toContain("Verify your account immediately to avoid suspension");
    expect(email.headers.find((h) => h.name === "Authentication-Results")!.value).toContain("dmarc=fail");
  });

  test("addresses", () => {
    expect(parseAddress('"Ali Veli" <Ali@Example.COM>')).toEqual({ name: "Ali Veli", address: "ali@example.com", domain: "example.com" });
    expect(parseAddress("bob@example.org")?.domain).toBe("example.org");
    expect(parseAddress("nobody")).toBeNull();
  });
});

describe("lookalike domains", () => {
  test("skeleton and distance", () => {
    expect(skeleton("pаypa1")).toBe("paypal"); // Cyrillic а, digit 1
    expect(skeleton("rnicrosoft")).toBe("microsoft");
    expect(levenshtein("paypal", "paypai")).toBe(1);
  });

  test.each([
    ["paypa1.com", "paypal"],
    ["rnicrosoft-support.example", "microsoft"],
    ["secure-paypal-login.example", "paypal"],
    ["paypal.com.account-check.example", "paypal"],
    ["amazom.com", "amazon"],
    ["yurtici-kargo-teslimat.example", "yurtici"],
  ])("%s imitates %s", (host, brand) => expect(lookalikeBrand(host)?.brand).toBe(brand));

  test.each(["paypal.com", "www.paypal.com", "login.microsoftonline.com", "github.com", "example.org", "amazon.com.tr"])(
    "%s is not a lookalike",
    (host) => expect(lookalikeBrand(host)).toBeNull(),
  );
});

describe("verdicts", () => {
  test("English phishing sample", () => {
    const r = analyze(PHISHING);
    expect(r.verdict).toBe("Likely phishing");
    expect(r.score).toBe(100);
    expect(r.subject).toBe("Action required: your password expires in 24 hours ⚠");
    expect(ids(PHISHING)).toEqual(
      expect.arrayContaining(["dmarc-fail", "spf-fail", "dkim-fail", "from-lookalike", "display-spoof", "reply-to", "link-mismatch", "link-lookalike", "attachments", "pressure"]),
    );
    const deceptive = r.links.find((l) => l.text.includes("account.microsoft.com"))!;
    expect(deceptive.reasons.join(" ")).toContain("text says account.microsoft.com");
    expect(r.links.find((l) => l.host === "203.0.113.50")!.reasons).toContain("points to a raw IP address");
    expect(r.attachments[0].reasons).toContain("double extension hides the real file type");
    expect(r.hops.map((h) => h.ip)).toEqual(["203.0.113.50", "198.51.100.10"]);
    expect(r.hops[1].delaySeconds).toBe(3);
  });

  test("Turkish phishing sample", () => {
    const r = analyze(PHISHING_TR);
    expect(r.verdict).toBe("Likely phishing");
    expect(r.subject).toBe("Kargonuz teslim edilemedi – adres doğrulama gerekli");
    expect(ids(PHISHING_TR)).toEqual(expect.arrayContaining(["from-lookalike", "spf-fail", "html-form", "link-lookalike", "pressure"]));
    expect(r.links.some((l) => l.reasons.includes("URL shortener hides the destination"))).toBe(true);
  });

  test("legitimate notification", () => {
    const r = analyze(LEGIT);
    expect(r.verdict).toBe("Likely safe");
    expect(r.score).toBe(0);
    expect(r.findings.map((f) => f.id)).toContain("dmarc-pass");
    expect(r.links.every((l) => l.reasons.length === 0)).toBe(true);
  });

  test("garbage input does not throw", () => {
    for (const input of ["", "hello", "From: x\n\n", "Content-Type: multipart/mixed; boundary=b\n\n--b\n--b--"]) {
      expect(() => analyze(input)).not.toThrow();
    }
  });
});
