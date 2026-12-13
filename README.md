# PhishScope

**Is this email phishing? Paste it and find out why.** PhishScope reads the raw source of an email and gives you a verdict with a 0–100 risk score. It checks:

- SPF, DKIM and DMARC results;
- look-alike sender domains and display-name spoofing;
- where links *really* go;
- risky attachments;
- pressure tactics in the text.

Every point it raises is explained in plain language.

It runs **entirely in your browser**: the message is never uploaded, and nothing in it is rendered or executed.

**▶ Try it:** https://ademmrewind.github.io/phishscope/ · [with a phishing sample](https://ademmrewind.github.io/phishscope/?sample=phish) · [with a Turkish sample](https://ademmrewind.github.io/phishscope/?sample=tr)

[![CI & deploy](https://github.com/ademmrewind/phishscope/actions/workflows/ci.yml/badge.svg)](https://github.com/ademmrewind/phishscope/actions/workflows/ci.yml)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6)
![Dependencies](https://img.shields.io/badge/runtime_dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

![PhishScope analysing a phishing sample](docs/screenshot.png)

## What it checks

| Area | Signals |
| --- | --- |
| **Authentication** | `Authentication-Results` / `Received-SPF`: DMARC fail is a strong signal; SPF fail/softfail and DKIM fail/none are warnings; DMARC pass lowers the score |
| **Sender identity** | Look-alike sender domains; a display name that contains a *different* address (`"Microsoft <no-reply@microsoft.com>" <alert@evil.example>`); a brand name in the display name sent from another domain; `Reply-To` pointing elsewhere; brand notices sent from free mailboxes |
| **Look-alike domains** | Homoglyphs (Cyrillic `а`, Greek `ο`), digit swaps (`paypa1`), `rn`→`m`, one-letter typos, the brand name inside another domain (`secure-paypal-login…`) or as a subdomain (`paypal.com.account-check…`). The brand list covers about 25 brands, global and Turkish (banks, cargo companies, e-Devlet). |
| **Links** | Visible text that names one domain while the link opens another; raw IP addresses; plain `http`; punycode; `user@host` tricks; URL shorteners; abused TLDs (`.zip`, `.top`, `.xyz`…); many subdomains; `javascript:`/`data:` URLs; HTML **forms** inside the email and where they submit |
| **Attachments** | Executable and script types, HTML/SVG/ISO/OneNote files, macro documents, double extensions (`invoice.pdf.html`), archives, right-to-left-override tricks, and a `.pdf` name with a non-PDF type |
| **Text** | Urgency, threats of account loss, requests to "verify" details and credential or payment pressure, in English **and Turkish** |
| **Routing** | The `Received` chain in travel order, with relay IPs and per-hop delay; flags hops dated before the previous one |

The score is the sum of the signal weights, capped at 100:

- **≥ 50:** *Likely phishing*;
- **20–49:** *Suspicious*;
- **below 20:** *Likely safe*.

Every weight is shown next to its finding, so the verdict is never a black box.

## Getting the raw email

PhishScope needs the **original message with headers**, not just the visible text:

| Client | How |
| --- | --- |
| Gmail | ⋮ → *Show original* → *Copy to clipboard* (or *Download original* for an `.eml`) |
| Outlook (web) | ⋯ → *View* → *View message source* |
| Outlook (desktop) | *File* → *Properties* → *Internet headers* (headers only), or drag the mail to a folder to save a `.msg`/`.eml` |
| Thunderbird / Apple Mail | *View source* / *View → Message → Raw Source*, or save as `.eml` |

Paste the text, or drop the `.eml` file onto the page.

## How it works

```
raw text ─► mime.ts ─────────► headers, MIME tree, decoded text/html, attachments
               (folding, RFC 2047 encoded-words, multipart, QP/base64, charsets, RFC 2231 filenames)
            analyze.ts ──────► auth results · Received hops · links · attachments
                               lookalike detection · pressure cues · weighted findings
            main.ts ─────────► verdict, findings, sender, route, links, attachments
```

- **Self-contained.** The MIME parser is written from scratch, so there are no runtime dependencies.
- **Safe display.** HTML parts are only *read* to extract links and text. The message body is shown as escaped plain text, never rendered.
- **Tested samples.** The tests cover the parser, the look-alike detector (positive and negative cases) and three bundled samples: an English phishing mail, a Turkish cargo-delivery scam and a legitimate notification. Each sample must reach its expected verdict.
- **Harmless sample data.** All malicious sample domains use the reserved `.example` TLD and all IPs are documentation addresses, so nothing in the samples is live.

## Run locally

```bash
git clone https://github.com/ademmrewind/phishscope.git
cd phishscope
npm install
npm run dev     # http://localhost:5173/phishscope/
npm test
npm run build
```

## Limitations

- PhishScope reads the verdicts your mail provider already wrote into the headers. It does not query DNS or re-verify DKIM signatures itself, because a browser cannot do that privately.
- A clean result is not a guarantee. Well-crafted phishing from a compromised legitimate account can pass every check. When in doubt, contact the sender through a channel you already trust.

## License

[MIT](LICENSE) © Adem
