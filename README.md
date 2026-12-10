# Checker-Tool

[![CI](https://github.com/benjaminbrociner/Checker-Tool/actions/workflows/ci.yml/badge.svg)](https://github.com/benjaminbrociner/Checker-Tool/actions/workflows/ci.yml) ![license: MIT](https://img.shields.io/badge/license-MIT-green) ![python: 3.12+](https://img.shields.io/badge/python-3.12+-blue)

Threat triage for SOC analysts. Paste a URL, domain, IP, email address or file hash, or drop
in a suspicious email (`.eml`) or file, and get a **risk score**, a **verdict** (Clean / Suspicious / Malicious / Unknown) and **the evidence
behind it**. Every signal shows its source and how much it moved the score. It never claims
certainty, and "not enough data" is reported as **Unknown**, never as Clean.

You can use it three ways:

- **HUD app**: a desktop-style window (open "Checker-Tool" from your app menu)
- **CLI**: `checker scan <indicator>`, `checker scan-eml <file>`, `checker scan-file <file>`
  and `checker scan-bulk <text file>` for scripting, with exit codes per verdict
- **JSON / exports**: `--json` for SIEM/SOAR pipelines; `--format md|csv|stix` for tickets,
  IOC lists and threat-intel platforms

> **Status: active development.** URL, domain, IP, hash and email-address checks, `.eml`
> analysis, sandboxed static file analysis, the HUD, **offline decrypt & credential recovery**
> (unlock password-protected files, crack hashes), an **offline decode/deobfuscation lab**,
> **SIEM/SOAR alert intake**, **defensive exports** (blocklists, Suricata rules, ATT&CK layers)
> and a **typosquat finder**. See [Roadmap](#roadmap).

---

## Quick start

```bash
git clone https://github.com/benjaminbrociner/Checker-Tool.git
cd Checker-Tool
./scripts/setup.sh          # venv + dependencies + .env + app-menu entry
nano .env                   # paste your API keys (see below)
sudo apt install bubblewrap # sandbox for file analysis (preinstalled on most Ubuntu desktops)
.venv/bin/checker update-rules   # optional: ~5,000 YARA Forge rules for file analysis
```

Then open **Checker-Tool** from your app menu. Or run `.venv/bin/checker-app` from a terminal.

- If Chrome/Chromium is installed, the HUD opens in its own chromeless window. Closing the
  window stops the background server.
- Otherwise it opens in your default browser, and the server stops after 15 idle minutes.
- Opening it again while it's running just opens another window (even if you double-click
  the icon twice: launches are serialized).
- If its port (8765) is taken by another program, it uses the next free one automatically.
  A program squatting on the port can't pose as the HUD: the running instance must prove it
  knows a random secret stored (0600) in the data directory.

The app works without any keys, but only RDAP (domain age), Mail DNS and the local checks
(heuristics, lookalikes, email providers, `.eml` analysis) will run.

### HUD shortcuts

| Key | Action |
|---|---|
| `/` | Focus the input |
| `Enter` | Scan |
| `Esc` | Clear the input |

Tick **Fresh** to bypass the cache. Click a **History** entry to reopen a past report; type in
the search box above it to filter (indicator, type or verdict; `evil.com` also finds the
defanged `evil[.]com`).

**Bulk:** click **Bulk**, paste an alert, report or log (defanged is fine) and press **Scan all**
(or `Ctrl+Enter`). Up to 50 indicators are pulled out and scanned; results are sorted worst
first, and each one opens its full report.

**Exports:** every saved report has **Markdown** (ticket summary), **IOC CSV** and **STIX 2.1**
download links under the summary. **ATT&CK** technique IDs are shown under the summary and on
each signal.

**Files and emails:** click **Open file** or drag a file anywhere onto the window. Emails are
recognized by their content (a forwarded message saved as `.txt` works too) and get email
analysis; everything else gets file analysis. Tick **Offline** to
analyze it locally only, so nothing from the email is looked up anywhere. In an email report,
click any extracted indicator to open its full report, and **← Back to email** to return.
To get an `.eml`: Outlook → *File → Save As* (or drag the message to a folder); Gmail →
*⋮ → Download message*; Thunderbird → *File → Save As → File*.

---

## API keys

All four keys are **free** (urlscan.io's is optional). Put them in `.env`. Don't paste keys
into chats, tickets or commits.

| Key (`.env`) | Service | Get it | Free tier | Used for |
|---|---|---|---|---|
| `VT_API_KEY` | VirusTotal | [virustotal.com](https://www.virustotal.com/gui/join-us) → profile → *API key* | **4 lookups/min, 500/day** | URLs, domains, IPs, hashes |
| `ABUSEIPDB_API_KEY` | AbuseIPDB | [abuseipdb.com/register](https://www.abuseipdb.com/register) → *Account → API* | **1,000 checks/day** | IPs |
| `ABUSECH_AUTH_KEY` | abuse.ch (URLhaus + MalwareBazaar + **ThreatFox**) | [auth.abuse.ch](https://auth.abuse.ch/) | Free (fair use) | URLs, hosts, hashes, IOC database |
| `URLSCAN_API_KEY` (optional) | urlscan.io | [urlscan.io](https://urlscan.io/) → free account → API key | search works without a key; a key raises the quota | existing scans of a host/IP (search only); required for the opt-in `submit` |

Keyless:

- **crt.sh**: Certificate Transparency — a domain's logged TLS certificates and its subdomains,
  for infrastructure mapping and spotting freshly issued certs. Passive: it reads public CT logs,
  never doing a TLS handshake with the domain.
- **RDAP**: domain registration date, via the IANA bootstrap registry.
- **Mail DNS**: MX/SPF/DMARC through Cloudflare's public DNS-over-HTTPS resolver.
- **Disposable-email list**: bundled
  ([disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains),
  CC0). It's refreshed only when you run `checker update-lists`.

**Licensing caveats:**

- **VirusTotal's public API is for non-commercial use only.** Its terms forbid using it in
  commercial products or business workflows, and forbid multiple accounts to raise quotas. A
  company SOC should use VT Premium or check with VirusTotal.
- abuse.ch has required an `Auth-Key` header since mid-2025. Requests without one fail.
- Possible future sources: Google Safe Browsing (free but **non-commercial**; the commercial
  option is Google Web Risk) and GreyNoise Community (free with low limits).

Run `checker sources` (or look at the pills in the HUD header) to see which sources are active.
Run `checker doctor` for a one-screen health check of a new install: which file-analysis sandbox
is available, which API keys are loaded (presence only — never the values), which optional tools
are installed, and whether the data directory is writable. It contacts nothing.

---

## CLI

```bash
source .venv/bin/activate
checker scan 'hxxps://login-example[.]com/verify'      # defanged input is fine
checker scan 8.8.8.8
checker scan 44d88612fea8a8f36de82e1278abb02f --json
checker scan example.com --type url                    # skip auto-detection
checker scan 1.2.3.4 --no-cache                        # ignore cached answers
checker scan ceo@paypa1-secure.com                     # email address
checker scan-eml suspicious.eml                         # analyze an email file
checker scan-eml suspicious.eml --offline               # ...without looking anything up
checker scan-file invoice.zip                          # static analysis in the sandbox
checker scan-file payload.exe --offline                # ...hash lookups skipped too
checker scan-file sample.7z -p Acme2026                # try this archive password first
checker scan-bulk alert.txt                            # every indicator in a text file
pbpaste | checker scan-bulk - --format csv             # ...or from stdin, as CSV
checker scan evil.example --format md                  # ticket-ready Markdown
checker scan evil.example --format stix                # STIX 2.1 bundle for a TIP
checker scan evil.example --format blocklist           # firewall/EDR blocklist
checker scan evil.example --format attack              # MITRE ATT&CK Navigator layer
checker scan evil.example --format sigma --tlp amber   # Sigma hunt rules, TLP-marked
checker scan <sha256> --format yara                    # YARA hash rule for the sample
checker crack invoice.zip                              # unlock a password-protected file
checker crack locked.7z -c Acme -w rockyou.txt         # hint words + your own wordlist
checker crack-hash dump.txt                            # crack password hashes (one per line)
checker permutations your-company.com                  # find typosquats / look-alike domains
checker permutations your-company.com --check          # ...and passively scan which exist
checker alert alert.json                               # parse a SIEM/SOAR alert and triage it
checker alert - --no-scan                              # just pull out the indicators (no lookups)
checker decode "<blob>"                                # auto-decode base64/gzip/XOR/PS-enc…
checker decode payload.txt --from base64,gzip          # or a manual recipe
checker addons                                         # optional add-ons + install commands
checker update-rules                                   # install/refresh YARA Forge rules
checker update-lists                                   # refresh disposable-email domains
checker sources                                        # which keys are configured
checker doctor                                         # self-check: sandbox, keys, tools, storage
checker clear-cache                                    # drop cached API answers
checker submit https://new-phish.example/login         # ACTIVE: urlscan visits it (opt-in, off by default)
checker app                                            # open the HUD
```

**Exit codes:** `0` Clean · `10` Suspicious · `20` Malicious · `30` Unknown · `1` error ·
`2` invalid input. `scan-bulk` exits with the worst verdict it found. Reports go to stdout and
logs to stderr, so `--json | jq` is safe.

**Formats** (`--format`/`-f`): `text` (default), `json` (same as `--json`), `md`, `csv`
(one row per indicator, including everything found inside), `stix` (STIX 2.1 indicators for
Suspicious/Malicious results only; internal indicators and values too long to export intact are
left out). `scan-bulk` supports `text`, `json` and `csv`.

**Defensive exports** (also from the HUD, under a report's summary): `blocklist` (a plain IOC
list to import into a firewall / proxy / EDR), `suricata` (Suricata/Snort rules for the IPs,
domains and URLs), and `attack` (a **MITRE ATT&CK Navigator** layer JSON built from the signals'
technique mappings). Blocklists and rules use the **real** indicator values and include only
**Suspicious/Malicious, non-internal** indicators (your own IPs/domains are never emitted). They
walk the whole report, so a file or email also contributes the IOCs found inside it.

**Hunting rules:** `sigma` emits Sigma rules per IOC family — DNS queries (domain + its
subdomains), firewall connections (IPs), proxy requests (URL host + path) and process-creation
`Hashes` — tagged with the report's ATT&CK techniques, ready for `sigma-cli`/pySigma to convert to
Splunk, Elastic, Sentinel, QRadar… Rule ids are stable for the same IOC set. `yara` emits a
`hash`-module rule matching the exact flagged samples (MD5/SHA-1/SHA-256).

**TLP marking:** `--tlp clear|green|amber|amber+strict|red` on `scan`, `scan-eml` and
`scan-file` (or `CHECKER_TLP` as the default,
or the HUD's TLP selector next to the export buttons) stamps exports: STIX objects get the
standard TLP `object_marking_refs` (AMBER+STRICT → the AMBER marking plus a `tlp:amber+strict`
label), Markdown gets a header, rules/blocklists a comment, Sigma a `tlp.*` tag.

**Seen before:** every scan is correlated against your local history. If you (or a teammate on
the same machine) scanned the same IOC earlier, the report shows how many times, first/last
seen and the earlier verdicts — and a hash lookup matches a file scan of the same sample
(shared `sha256:` key). Nothing leaves the machine; it only covers what history still holds
(`CHECKER_HISTORY_LIMIT`).

### JSON output (schema_version 1)

```jsonc
{
  "schema_version": 1,
  "indicator": { "value": "hxxps://evil[.]com/x", "type": "url", "host": "evil[.]com", ... },
  "verdict": "Malicious", "score": 92.0, "confidence": "high",
  "summary": "Malicious (score 92/100, high confidence). Main drivers: ...",
  "signals": [ { "id": "urlhaus.url_listed", "source": "URLhaus", "detail": "...",
                 "weight": 70, "strength": 1.0, "contribution": 70.0, "evidence": {...} } ],
  "checks":  [ { "source": "VirusTotal", "status": "ok|not_found|skipped|rate_limited|error",
                 "message": "...", "facts": {...}, "cached": false, "duration_ms": 412 } ],
  "notes": [], "generated_at": "...", "tool_version": "0.1.0", "disclaimer": "..."
}
```

Email scans (`indicator.type` = `"eml"`, `indicator.value` = the subject) add two fields:
`email` (headers, auth results, received hops, links, attachments with hashes, body preview)
and `children` (one full report like the above per extracted indicator). Both are `null`/`[]`
for other scans.

All indicators in output are **defanged**. For SOAR actions that need the real value (such as
a firewall block), add `--raw-iocs`. That adds `indicator.raw_value` and `indicator.raw_host`.
Evidence text stays defanged either way.

---

## Email analysis

### Email addresses (`checker scan someone@domain`)

| Check | Where | Signals |
|---|---|---|
| **Mail DNS** | Cloudflare DNS-over-HTTPS | domain doesn't exist, no MX / null MX, no SPF, SPF `+all`, no DMARC (DMARC `p=reject/quarantine` is weak benign evidence) |
| **Email checks** | local | disposable (throwaway) provider; free webmail (context for BEC) |
| **Lookalike** | local | homoglyphs (`paypa1`, Cyrillic `а`, `rn`→`m`), 1–2-letter typos, brand in subdomain (`paypal.com.verify.net`, `paypal-login.github.io`), brand in name (`paypal-secure.com`), same name on another TLD |
| RDAP, Heuristics | as before | domain age, punycode, … |

A **free-mail address is never rated Clean on domain reputation**: gmail.com being reputable
says nothing about one gmail account. Lookalike checks also run on every URL and domain scan.
Protect your own domains with `CHECKER_PROTECTED_DOMAINS='["yourcompany.com"]'`. The brand
list and known-legitimate exceptions are in `scoring.yaml` (`params.lookalike`).

### Email files (`.eml`)

The file is parsed **offline**, in memory, inside the [sandbox](#the-sandbox). It's never
written to disk, and it's never rendered or executed. HTML is only tokenized to pull links
out. Attachments are hashed and get the full [static file analysis](#file-analysis) in the
same sandboxed pass (never executed). If no sandbox is available, headers and structure are
parsed in a restricted subprocess and attachments are only hashed (the report says so).

| Area | What's checked |
|---|---|
| **Headers** | SPF/DKIM/DMARC results; display-name spoofing (`"PayPal" <x@evil.com>`, `"support@bank.com" <x@evil.com>`); Reply-To on another domain (or another free-mail account); Return-Path mismatch; Received chain, sending IP and claimed origin IP |
| **Content** | links whose visible text names a different domain; HTML forms; remote images and tracking pixels (counted, **never loaded**). Rewritten links are unwrapped first: Microsoft SafeLinks, Proofpoint v2/v3, Google redirects. |
| **Attachments** | MD5/SHA1/SHA256; real type from magic bytes; flags for executables/scripts, `invoice.pdf.exe`, bidi-spoofed names, content that doesn't match its extension (an HTML file named `.pdf`), ISO/IMG/OneNote/HTML/SVG/macro documents, archives and encrypted ZIPs |
| **Lookups** | attachment hashes, sender and Reply-To addresses, misleading links, sending/origin IPs, then one link per domain. These go through the normal checks in that priority order, up to `CHECKER_EML_MAX_INDICATORS` (15). Inline logo images are skipped. |

**Email verdict.** Score = header + content + attachment signals, plus `email.contains_malicious`
(+85) or `email.contains_suspicious` (+35) when an extracted indicator was rated that way. An
email is **Clean** only when nothing scores and something vouches for it:

- DMARC passed for a sender that isn't free webmail, or
- every link and attachment was assessed Clean.

If any link or attachment couldn't be assessed, the email is **Unknown**, never Clean.

**Authentication headers can be forged.** Anyone can write `dmarc=pass` into a message before
it reaches your server. By default the tool uses the top-most `Authentication-Results` header,
which is normally added by your own server, and marks it **unverified**. Set
`CHECKER_TRUSTED_AUTHSERV_IDS='["mx.google.com"]'` (Google Workspace) or your gateway's
authserv-id. Then only that header counts and it's marked **verified**. Microsoft 365 omits the
authserv-id, so for M365 the top-most header is used.

**Offline mode** (`--offline` / the HUD toggle) runs only local checks on the extracted
indicators and makes no network request at all. Use it for sensitive mail.

---

## File analysis

Drop any file into the HUD (or `checker scan-file`). It is **never executed and never
uploaded**: only its hashes, and indicators found inside it, are looked up. Its contents are
parsed **only inside a sandbox**.

| Type | What's checked |
|---|---|
| **Office** (doc/xls/ppt, docx/docm/xlsm…, RTF, exported `.bas`) | VBA and Excel 4.0 macros: auto-run, file writes, command execution, obfuscation (oletools olevba + mraptor). Remote template injection, DDE fields, embedded objects and packaged files (analyzed as items inside), the Equation Editor exploit (CVE-2017-11882), password-encrypted documents (tried with known passwords) |
| **PDF** | JavaScript, auto-run actions, `/Launch`, embedded files, forms that submit data, hex-obfuscated keywords (`/J#61vaScript`), inside compressed object streams too. Link targets are extracted. |
| **Programs** (PE) | Process-injection and downloader imports, packed/high-entropy sections, forged timestamps, signed or not, .NET, imphash |
| **Scripts** (js/vbs/ps1/bat/hta…) | Download cradles, base64-encoded PowerShell (decoded and re-scanned), abused Windows tools (certutil, mshta, regsvr32, hidden windows, Defender exclusions…), Telegram/Discord exfiltration, obfuscation |
| **Shortcuts** (`.lnk`) | The real command line (including whitespace-padded arguments hidden from the Properties dialog), the target, and document icons used as disguise |
| **HTML / SVG** | HTML smuggling: the embedded payload is decoded and analyzed. Also password forms (and where they send data), obfuscated JavaScript, redirects, scripts in SVG images. |
| **OneNote** (`.one`) | Embedded files are extracted and analyzed; pasted pictures (the fake "double-click to open" button) are counted but not treated as payloads. File names referenced in the notebook (`invoice.hta`) are listed. |
| **Archives** (zip, 7z, gzip, tar) | Unpacked in memory and each item analyzed. Encrypted archives are tried with a password you supply (`scan-file -p`, or the HUD's *Archive password* field), passwords quoted in the email they came with, and `infected`/`malware`/`virus`. An item that's too large, corrupt or uses an unsupported method (Deflate64) is listed and flagged, and the rest of the archive is still analyzed. Corrupt 7z files aren't mistaken for encrypted ones. Multi-member `.gz` files are read in full. RAR, ISO and CAB are hashed and flagged but not opened. |
| **Everything** | YARA (bundled rules + YARA Forge), file names (`invoice.pdf.exe`, bidi tricks, a type that doesn't match the extension), URLs/IPs inside (looked up, never visited) |

**Verdict.** A file is **Clean only when its hash is known-clean** (VirusTotal, 10+ engines).
A file nobody has seen, with no static findings, is **Unknown**: static analysis can't prove a
file is safe. Email attachments get this full analysis and feed the email's verdict.

### The sandbox

Parsers for hostile formats are where crafted files exploit bugs, so they never run in the app
itself. Each file goes to a separate worker process:

| Layer | bubblewrap (default) | Docker (fallback) |
|---|---|---|
| Network | none (own network namespace) | `--network none` |
| Your files | only system libraries and the Python environment, read-only. **No home directory, so no `.env` or API keys** | only the image |
| Environment | emptied (`--clearenv`) | only two limit settings |
| Writes | private throwaway `/tmp`; the worker can't create files (`RLIMIT_FSIZE=0`) | read-only root, small `noexec` tmpfs |
| Limits | 1 GB memory, CPU time, few file handles, set by the worker itself before reading input, irreversibly; partial results after `CHECKER_SANDBOX_TIMEOUT` (60 s), hard kill 15 s later | the same, plus memory/PID/CPU caps |
| Output | ≤ 4 MB, strictly schema-validated; treated as untrusted and sanitized like third-party data | same |

Unpacking limits: 2 nesting levels, 200 items, 50 MB per item, 200 MB in total, 100:1
compression ratio. Bombs and oversized items are reported, not unpacked.

There is **no unsandboxed mode**. If neither bubblewrap nor Docker is available, file contents
aren't parsed (the report says so) and only hash lookups run. Choose with `CHECKER_SANDBOX`
(`auto`, `bwrap`, `docker`). For Docker mode, build the image first:
`docker build -t checker-tool:latest .`

### YARA rules

- **Bundled:** a small set written for this project (`src/checker/data/yara/`). It covers
  EICAR, PowerShell cradles, Mimikatz, reverse shells, HTML smuggling, chat-bot exfiltration,
  malicious LNKs and Cobalt Strike.
- **YARA Forge "core":** about 5,000 quality-tested public rules. Install them with
  `checker update-rules` (downloads from GitHub only). Before replacing the current set, the
  download must pass two checks: no YARA modules outside an allowlist (`pe`, `elf`, `math`,
  `hash`, `dotnet`, `time`, `string`; `console` could write into the worker's output) and
  compiling **inside the sandbox**, so libyara never parses downloaded text in the app itself.
  `include` directives are refused. Each rule keeps its own licence (`meta.license_url`).
- **Weighting:** a match counts as `file.yara_match` (weight 70) × the rule's own `score`/100.

---

## Alert intake & triage

Paste a raw alert straight from the SIEM or SOAR and get a triage in one step. Checker-Tool
detects the format — **JSON**, **CEF**, **LEEF** or **syslog** — pulls out every indicator
**with its role** (source IP, destination, URL, file hash, sender…), scans them all, and gives
one **consolidated verdict** (worst-of) plus **recommended next steps**. Structured fields are
read directly; the whole blob is also swept for anything the structured parse missed, and
duplicates keep their labelled role. In the HUD (*Alert*) each indicator links to its full
report and lands in History; `checker alert <file>` does the same from the shell and exits with
the overall verdict's code (`--no-scan` just extracts). Parsing is passive — only the extracted
indicators are looked up, exactly as the rest of the tool would.

---

## Typosquat finder (offline, dnstwist-style)

Give it a domain you protect and it generates the look-alikes an attacker would register —
**homoglyphs** (`paypa1.com`), **typos** (omission/repetition/transposition/keyboard-neighbour),
**bitsquatting**, **vowel swaps**, **hyphenations**, **sub-domain splits** (`pay.pal.com`),
phishing **affixes** (`login-paypal.com`, `paypal-secure.com`) and **TLD swaps** (`paypal.net`).
Generation is pure Python and contacts nothing. In the HUD (*Typosquat*) or
`checker permutations <domain>`, tick **scan** / pass `--check` to then passively look up which of
them actually exist (registration via RDAP, reputation via the usual sources) — each result links
to its full report and lands in History. This mirrors the standalone `dnstwist` tool, kept passive.

---

## Decode / deobfuscation lab (offline)

Half of triage is staring at an encoded payload from a macro, a script or an email.
The decode lab peels it apart **offline** — paste the blob (HUD *Decode*, or
`checker decode`) and it auto-detects and chains the layers:

- **Encodings:** Base64 (standard + URL-safe), Base32, hex, URL-encoding, HTML entities,
  quoted-printable, char-codes (`String.fromCharCode`), backslash escapes, UTF-16, JWT.
- **Compression:** gzip, zlib, raw deflate, bzip2.
- **Script tricks:** PowerShell `-EncodedCommand` (Base64 of UTF-16LE), single-byte XOR
  (key brute-forced by picking the result that reads like text), ROT13/ROT47, reverse.

It searches layered combinations (`base64 → gzip → UTF-16`, `hex → XOR`, …), shows the
**recipe** it found, **defangs** the output, and **pulls out the indicators** — each with a
one-click *Scan* so you go straight from blob to verdict. Reliable structural decoders run
first; speculative ciphers (XOR/ROT) are a bounded fallback, so it won't turn noise into a
false "decode." Pure Python, bounded, nothing is executed. `checker decode --from base64,gzip`
runs a manual recipe instead of auto-detecting.

---

## Decrypt & credential recovery (offline)

Phishing attachments are often locked, and incident response turns up password hashes.
Checker-Tool recovers both — **offline, on artifacts you already have**. Nothing is ever
sent to the file's owner or anywhere else; this is cracking in hand, never an online attack
against a live service (so no Hydra-style brute-forcing of targets — that would break the
[passive-only rule](#core-rule-passive-only)).

**Unlock a file** (HUD *Decrypt → Unlock a file*, or `checker crack <file>`):

- Password-protected **ZIP (ZipCrypto), 7z, and Office** documents work with nothing extra
  installed. The container is parsed **inside the sandbox**, like any other hostile file.
- Candidates are tried cheapest-first: passwords you pass with `-p`, passwords quoted in the
  phishing email, **guesses built from context** (company, sender, subject, file name — with
  common mutations and year suffixes), the built-in common-password list, then your own
  wordlist (`-w rockyou.txt`, or `CHECKER_CRACK_WORDLIST`).

**Crack hashes** (HUD *Decrypt → Crack hashes*, or `checker crack-hash <hashes>`):

- **MD5, SHA-1/224/256/384/512 and NTLM** are built in (NTLM dumps in `user:rid:lm:ntlm:::`
  form are understood, and the account name is kept; accounts sharing a hash are all reported).
  A hash is just data, so this runs in-process and contacts nothing.

### Optional add-ons

The built-in engine needs nothing. These widen coverage; the HUD and `checker addons` show the
exact one-line install command next to each, so you can enable one and reopen the app:

| Add-on | Adds | Install |
|---|---|---|
| **John the Ripper** | slow/salted hashes (bcrypt, sha512crypt, md5crypt, …) | `sudo apt install john` |
| **pyzipper** | AES-encrypted ZIPs (ZipCrypto already works) | `python -m pip install pyzipper` |
| **pikepdf** | encrypted PDFs | `python -m pip install pikepdf` |

Both pip add-ons together: `python -m pip install "checker-tool[crack]"`.

Everything here is bounded (candidate cap, wall-clock budget) and offline. Exit codes:
`checker crack` returns `0` when the password is found (or the file isn't encrypted) and `10`
when it isn't; `checker crack-hash` returns `20` when any hash cracks.

---

## How scoring works

The profile is [`src/checker/data/scoring.yaml`](src/checker/data/scoring.yaml). Override it
with `CHECKER_SCORING_CONFIG=/path/to/yours.yaml`.

```
contribution = weight (YAML) × strength (0..1, reported by the checker)
score        = sum of contributions, clamped to 0..100
```

| Condition | Verdict |
|---|---|
| score ≥ `thresholds.malicious` (70) | **Malicious** |
| score ≥ `thresholds.suspicious` (30) | **Suspicious** |
| at least `clean.min_vouching_sources` sources actually assessed it | **Clean** |
| otherwise | **Unknown** |

- **Vouching:** only sources that really analysed the indicator count toward "Clean".
  Examples: VirusTotal with at least 10 engines, or AbuseIPDB returning a profile. Not being
  on a blocklist (URLhaus/MalwareBazaar) never makes something Clean.
- **Confidence** depends on how many external sources answered (low <2, medium 2, high ≥3).
  Unknown is always low confidence.
- **Saturation:** count-based signals reach full strength at a threshold you can configure.
  For example, VT malicious detections saturate at 10, so 1 detection = +8 and 10+ = +80.
  This keeps a single noisy engine from deciding the verdict.
- **Negative weights** are benign evidence (AbuseIPDB whitelist, long-registered domain). They
  can lower the score but never below 0.
- **Shared platforms** (GitHub, Google Drive, Dropbox, Discord CDN...) appear in URLhaus because
  they get abused. Host-level listings for them score low, so the specific URL decides.
- A signal with no weight in the YAML still shows up in the report, at weight 0.

---

## Core rule: passive only

> **Checker-Tool never touches the infrastructure it investigates.** Scanning an IP, URL,
> domain or email sends **zero packets** to it: no connection, port probe, HTTP fetch,
> TLS handshake or screenshot. The adversary sees nothing, and our traffic can't look like an
> attack or tip anyone off.

How it works, and how it's enforced in code rather than by convention:

- Every check is a **lookup in a third-party intelligence database** (VirusTotal, AbuseIPDB,
  abuse.ch, domain registries via RDAP). The lookups only tell that service what we searched
  for. The target never sees them.
- **Egress whitelist:** each checker declares the only hosts it may contact (`egress_hosts`).
  The shared HTTP client checks every request before sending it: HTTPS only, approved hosts
  only. Anything else, including the target, raises `EgressBlockedError` and the request is
  never sent.
- **Never submit (by default):** an ordinary scan never asks VirusTotal or urlscan to scan or
  visit a URL. There is one deliberate, opt-in exception — the `submit` action — described in
  [Active lookup](#active-lookup-the-one-opt-in-exception) below; it is off unless you enable it.
- **The HUD can't fetch target content.** The browser's CSP allows only the local server. No
  images, favicons or link previews are loaded from scanned indicators.
- **Tests prove it.** [`tests/test_passive.py`](tests/test_passive.py) runs the full pipeline
  for every indicator type and fails if any request reaches the target or a non-approved host.

### Active lookup (the one opt-in exception)

Sometimes a URL is so new that **no one has scanned it yet**, so there's nothing to look up. The
passive metadata (a cert issued minutes ago via crt.sh, a domain registered today via RDAP, the
hosting reputation, lookalike/structure heuristics) usually still lets you triage it. When it
doesn't and you need the live content, the only honest option is to have a **third-party sandbox**
fetch it for you:

- **`checker submit <url>`** (and a *Request live scan* button in the HUD) asks **urlscan.io** to
  scan the URL — **urlscan's** browser visits the target, not yours.
- This is **not passive**: the operator can see that their page was scanned (not by whom), so it is
  **off unless you set `CHECKER_ALLOW_ACTIVE_SUBMIT=true`**, it is **never** part of an ordinary
  scan, it defaults to **unlisted** visibility (kept off urlscan's public feed), and it prints a
  plain warning and asks for confirmation every time.
- You get back urlscan's verdict, a screenshot link, and the **domains/IPs the target contacted** —
  which you then scan passively. The tool itself still only ever connects to urlscan.io.

What the tool deliberately does **not** do: contact the target directly, or try to make such
contact "untraceable." Hiding *who* looked doesn't hide *that* someone looked, so it wouldn't help;
and attribution-evasion for active probing isn't what a defensive triage tool should be.

- **DNS** goes through Cloudflare's DNS-over-HTTPS resolver. The domain's own
  nameserver at most sees a routine MX/TXT query from Cloudflare, the same lookup every mail
  server makes, and never our IP.
- **`.eml` files** are parsed offline. Links, tracking pixels and remote images are never
  loaded, and attachments are never executed (only parsed, inside the sandbox). Only the
  extracted values are looked up, and
  offline mode skips even that. `test_passive.py` scans a phishing sample and fails if any
  host from the email is contacted.
- `checker update-lists` is the only command that downloads anything other than lookups. It
  fetches the disposable-domain list from GitHub (its own egress allowlist), validates it, and
  never runs during a scan.
- **TLS certificates** come from Certificate Transparency logs (crt.sh), never from a
  handshake with the target.

## Security design

Checker-Tool handles hostile input, so it is built to resist abuse:

| Risk | Mitigation |
|---|---|
| Leaking indicators to third parties | **Lookups only.** Nothing is ever submitted to VirusTotal or URLhaus, and no samples are uploaded. Submitting would share the indicator with other users of those services. Phishing URLs often contain victim emails or tokens. |
| Leaking internal infrastructure | Private, loopback, link-local and reserved IPs, and internal domain suffixes (`.local`, `.corp`, `.internal`, ...), are **never sent out**. Only local heuristics run on them. |
| SSRF | The tool never fetches user-supplied URLs. HTTP redirects are off. RDAP follows a few redirects, https only. |
| Malicious API responses | Response size is capped (5 MB). JSON shapes are validated. Control and bidi characters are stripped. Terminal output never interprets markup. |
| XSS in the HUD | Strict CSP (no inline script), `textContent`-only rendering, and data is sanitized and defanged server-side. |
| CSRF / DNS rebinding against the local server | Binds to `127.0.0.1` by default and refuses any non-loopback address unless `CHECKER_ALLOW_REMOTE=true`. A Host-header allowlist and a required custom header plus Origin check on state-changing calls. The Docker image keeps the loopback default; `docker compose` binds `0.0.0.0` *inside* the container and publishes the port on the host's `127.0.0.1` only (see [Docker](#docker)). |
| Secret leakage | Keys are kept as `SecretStr`. Logs scrub key values and `?key=` query params. httpx request logging is muted. `.env` is 0600 and git-ignored. |
| Quota burn | Local per-source rate guard (VT: 4/min). The SQLite cache (TTL per source) never caches errors. |
| Local data exposure | Cache and history DB in `~/.local/share/checker-tool` with directory 0700 and file 0600. Cache keys are hashed. History stores defanged reports. |
| Malicious `.eml` | Size-capped (25 MB) while streaming the upload. Kept in memory only. Parsed in the sandbox (or, without one, a restricted subprocess). Caps on MIME parts, links, hops and text. Deep nesting is rejected. HTML is tokenized, never rendered. Attachments are hashed and statically analyzed in the sandbox, never saved to disk or executed. The HUD shows the body as plain text. The upload is raw bytes with no multipart parser, and needs the anti-CSRF header. |
| "Trojan Source" | No literal bidi control characters in the code; a test enforces it. File names shown in reports have them stripped. |
| Hostile files | Parsed only in the sandbox (above). Never executed, never uploaded, never written to disk by the app. Hashed in memory. |
| Offline-only cracking | Decrypt/credential recovery works only on artifacts already in hand: no online brute-forcing, no contact with any target (a test asserts no sockets are opened). Encrypted containers are parsed in the sandbox. Add-ons run locally. |
| Malicious YARA downloads | GitHub-only egress allowlist, size caps, module allowlist, compiled in the sandbox first, `include` refused. |
| Port squatting / double launch | The launcher only reuses a running HUD that answers an HMAC challenge with the per-instance secret; a lock file serializes launches and the socket is bound before it's handed to the server. Only requests carrying the HUD's header keep the server from idling out. |
| Memory exhaustion via uploads | Uploads are size-capped while streaming and only a few may be buffered at once. |
| Clickable IOCs in file names | Archive item paths and file names are defanged too (`paypal[.]com`, `hxxps://…`), while ordinary names stay readable (`invoice.pdf.exe`). Internationalized domains and full-width dots are defanged. |
| Malicious YAML config | `yaml.safe_load` plus schema validation. |
| Plugin injection | Only checker classes defined inside `checker.checkers` are loaded. |

---

## Architecture

```
input ─► detect.py (refang → validate → type) ─► pipeline.py ─┬─► checkers/* (concurrent, timeouts,
                                                               │     cache, rate guard, never raise)
                                                               └─► scoring.py (YAML weights)
                                                                     └─► report/serialize.py (sanitize + defang)
                                                                           ├─► CLI text / JSON
                                                                           ├─► web HUD (FastAPI)
                                                                           └─► history (SQLite)
```

```
src/checker/
├── cli.py               Typer CLI (scan, scan-eml, scan-file, scan-bulk, crack, decode, alert, …)
├── config.py            Settings from env/.env (pydantic-settings)
├── models.py            Indicator, Signal, CheckResult, Report
├── detect.py            refang, validation, type detection, normalization
├── defang.py            output defanging
├── sanitize.py          strips control/bidi chars from third-party strings
├── http.py              bounded JSON requests, retry, rate guard
├── store.py             SQLite cache + history
├── scoring.py           weights → score → verdict/confidence
├── pipeline.py          orchestration + graceful degradation (+ offline/local-only mode)
├── lookalike.py         homoglyph / typosquat / brand-abuse detection (pure, offline)
├── permutations.py      typosquat/look-alike domain generator (dnstwist-style, offline)
├── maillists.py         disposable + free-webmail lists, `update-lists`
├── eml/                 parse.py (offline .eml parser), analyze.py (evidence), scan.py (verdict)
├── files/               sandbox.py (bwrap/Docker runner), worker.py (runs inside), engine.py +
│                        one analyzer per type (office, pdf, pe, scripts, lnk, web, onenote,
│                        archives), yarascan.py, iocs.py, rules.py (update-rules), scan.py
├── filetypes.py         type detection from content (magic bytes)
├── aggregate.py         rolls extracted-indicator reports into one check
├── checkers/            one module per source (auto-discovered)
├── report/              serialize.py (output dict), text.py (rich), export.py (md/csv/stix),
│                        defensive.py (blocklist/Suricata/ATT&CK), hunting.py (Sigma/YARA)
├── alerts/              SIEM/SOAR alert parsing (JSON/CEF/LEEF/syslog) and triage
├── crack/               offline archive unlock + hash cracking (John add-on)
├── decode/              decode/deobfuscation lab
├── active/              opt-in urlscan.io submission (off by default)
├── addons.py, doctor.py optional-tool registry, `checker doctor` self-check
├── web/                 app.py (FastAPI), launcher.py (checker-app), static/ (HUD)
└── data/                scoring.yaml, disposable_domains.txt, bundled YARA rules, wordlist
```

### Adding a data source

1. Create `src/checker/checkers/<name>.py` with a `Checker` subclass. Set `name`,
   `display_name`, `supported_types`, `egress_hosts` (the service's API hosts, never anything
   derived from the indicator), `key_setting`/`key_env` if it needs a key, and implement
   `async def check(indicator) -> CheckResult`. The source must be **passive**: a lookup in
   someone else's data, never a connection to the indicator.
2. Add the key to `Settings` and `.env.example` if needed.
3. Add weights for its signal ids under `signals:` in `scoring.yaml`, plus `sources.<name>`
   (cache TTL, rate limit).
4. Add tests with mocked responses in `tests/test_checkers.py`.

The pipeline, scoring, CLI and HUD need no changes. Discovery is automatic.

---

## Development

```bash
.venv/bin/pytest                 # 555 tests; all HTTP mocked (respx), no live calls
.venv/bin/ruff check src tests   # lint
.venv/bin/ruff format src tests  # format
.venv/bin/mypy src               # strict type checking
```

In the tests, any HTTP request that isn't explicitly mocked fails, so a test can never reach a
real API.

## Docker

```bash
docker compose up -d --build     # HUD at http://127.0.0.1:8765 (loopback only)
docker compose run --rm checker checker scan 8.8.8.8 --json
```

The container runs as a non-root user (uid 10001) with a read-only root filesystem, all
capabilities dropped, `no-new-privileges`, and memory/PID limits. Keys come from `.env`.

**The HUD has no login.** The image itself listens on the container's loopback only, so a
plain `docker run -p 8765:8765 checker-tool` exposes nothing (and serves nothing). Compose
opts in with `CHECKER_WEB_HOST=0.0.0.0` / `CHECKER_ALLOW_REMOTE=true` *inside* the container
and publishes the port on the host's `127.0.0.1` only. Without compose, do the same
explicitly and always bind the published port to loopback:

```bash
docker build -t checker-tool .
docker run --rm -p 127.0.0.1:8765:8765 --env-file .env \
  -e CHECKER_WEB_HOST=0.0.0.0 -e CHECKER_ALLOW_REMOTE=true checker-tool
docker run --rm --env-file .env checker-tool checker scan 8.8.8.8 --json   # CLI only
```

Never publish it as `-p 8765:8765` (all host interfaces) unless an authenticating proxy is in
front of it.

## Configuration reference

See [`.env.example`](.env.example). Highlights:

| Variable | Default | Meaning |
|---|---|---|
| `CHECKER_DATA_DIR` | `~/.local/share/checker-tool` | cache/history DB location |
| `CHECKER_SCORING_CONFIG` | packaged YAML | custom scoring profile |
| `CHECKER_CHECK_TIMEOUT` | `25` | per-source timeout (s) |
| `CHECKER_HISTORY_LIMIT` | `200` | scans kept in history (0 = off) |
| `CHECKER_INTERNAL_DOMAIN_SUFFIXES` | `.local`, `.corp`, ... | JSON list; never sent out |
| `CHECKER_PROTECTED_DOMAINS` | `[]` | JSON list of your org's domains for lookalike checks |
| `CHECKER_TRUSTED_AUTHSERV_IDS` | `[]` | your mail server's authserv-id(s); wildcards OK |
| `CHECKER_MAX_EML_BYTES` | `25000000` | largest `.eml` accepted |
| `CHECKER_EML_MAX_INDICATORS` | `15` | lookups per email (VT allows 4/min) |
| `CHECKER_SANDBOX` | `auto` | `auto`, `bwrap` or `docker` (no unsandboxed option) |
| `CHECKER_CRACK_ENABLED` | `true` | offline decrypt/credential recovery on/off |
| `CHECKER_CRACK_WORDLIST` | (none) | path to an extra wordlist (rockyou etc.) |
| `CHECKER_CRACK_TIMEOUT` | `45` | seconds budget per unlock/crack |
| `CHECKER_CRACK_MAX_CANDIDATES` | `50000` | most passwords tried per run |
| `CHECKER_SANDBOX_IMAGE` | `checker-tool:latest` | image for Docker mode |
| `CHECKER_SANDBOX_TIMEOUT` | `60` | seconds per file |
| `CHECKER_SANDBOX_MEMORY_MB` | `1024` | memory cap per file |
| `CHECKER_MAX_FILE_BYTES` | `50000000` | largest file accepted |
| `CHECKER_FILE_MAX_INDICATORS` | `10` | lookups of items/URLs/IPs found inside a file |
| `CHECKER_WEB_PORT` | `8765` | HUD port |
| `CHECKER_APP_WINDOW` | `true` | use a Chrome/Chromium app window if available |

## Known limitations

- **VirusTotal URL lookups** use the base64 URL identifier. VT's canonicalization may not match
  exactly how a URL was originally submitted (trailing slash, case of the path). A "not found"
  for a URL doesn't mean VT has never seen the domain, so scan the domain too.
- **RDAP** is not offered by every ccTLD registry. TLDs missing from the IANA bootstrap file
  report "no RDAP service". There is no WHOIS fallback yet.
- **Rate guard** is per process. Separate CLI runs don't share it, but VirusTotal's own 429 is
  handled and reported.
- **Email lookups and VirusTotal's 4/min:** an email with many links quickly reaches the
  limit. Later lookups show "rate limited" and the report says to rescan in a minute. Answers
  already received are cached.
- **Mail DNS privacy:** Cloudflare sees which domains you look up (never the target's data,
  and never the full address).
- **Static analysis has blind spots.** Packed programs, heavily obfuscated scripts and
  payloads fetched at run time can hide their behaviour. "Unknown" means exactly that.
  Checker-Tool itself **never executes a file** (no local detonation). For *behaviour* it
  instead reads the **dynamic-analysis report from sandboxes that already detonated the sample**:
  when VirusTotal has a flagged hash, its `behaviour_summary` is pulled in (processes spawned,
  files/registry touched, **domains/IPs contacted**, and observed **MITRE ATT&CK** techniques) —
  so you see what it does with zero risk and zero contact. Brand-new samples nobody has run have
  no such report; local detonation in a disposable VM is a possible future add-on, kept off the
  analyst's own machine.
- **RAR, ISO and CAB** are hashed and flagged, but their contents aren't unpacked yet.
  AES-encrypted ZIPs and Deflate64 entries can't be opened (ZipCrypto and 7z AES can); they're
  listed and flagged.
- **urlscan.io** is searched by host. For a URL, page details come from a scan of that exact
  URL when one exists; otherwise the report says they describe another page on the same host.
- **Names ending in `.com`** (`eicar.com`) are shown defanged, since `.com` is far more often a
  domain than a DOS program.
- **Docker deployment:** inside the `docker compose` container neither bubblewrap nor Docker
  is available, so file contents aren't parsed there. Run the HUD natively for file analysis.
- **Lookalike detection** compares against a list of brands plus your own domains. It won't
  catch impersonation of a brand that isn't on the list.
- Field names follow each API's public documentation. AbuseIPDB `isTor`, for example, is read
  defensively: a missing field means no signal, never a crash.

## Roadmap

1. ✅ **MVP:** CLI, type detection, VirusTotal / AbuseIPDB / URLhaus / MalwareBazaar / RDAP,
   heuristics, scoring, text + JSON, **HUD**
2. ✅ **Email:** address checks (MX/SPF/DMARC, disposable, free webmail, lookalikes) and
   `.eml` analysis (headers, links, attachments, extracted-indicator lookups, offline mode)
3. ✅ **Files:** static analysis (Office, PDF, PE, scripts, LNK, HTML, OneNote, archives,
   YARA) in a bubblewrap/Docker sandbox; email attachments analyzed in full
4. 🚧 **Tier-3 toolkit:** ✅ offline decrypt & credential recovery (archive/Office/PDF unlock,
   hash workbench, John/pyzipper/pikepdf add-ons with install cards in the UI); ✅
   decode/deobfuscation lab; ✅ SIEM/SOAR alert intake (JSON/CEF/LEEF/syslog → triage); ✅
   blocklist / Suricata / ATT&CK-Navigator / Sigma / YARA exports with TLP marking; ✅ local
   "seen before" correlation; ✅ passive enrichment sources (ThreatFox IOC database, crt.sh
   Certificate Transparency). Planned: more offline tools run in the sandbox (e.g. capa, FLOSS,
   ClamAV, ExifTool), PCAP and memory-image triage, offline GeoIP/ASN enrichment
5. Hardened multi-user web deployment (auth, uploads)
6. Optional AI summary (explains evidence only; never sets the verdict)
7. SIEM integration: auto-enrich indicators from alerts

## License

[MIT](LICENSE)
