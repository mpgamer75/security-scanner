<p align="center">
  <img src="images_readme/logo7.png" alt="Logo" width="250"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-2.5.1-red?style=for-the-badge&logo=security&logoColor=white" alt="Version">
  <img src="https://img.shields.io/badge/Platform-Linux-blue?style=for-the-badge&logo=linux&logoColor=white" alt="Platform">
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker">
</p>

**Security Scanner v2.5.1** — a reconnaissance and assessment tool for **authorized**
security testing. It runs an OSINT → Network → Web → Guidance workflow inside the scope of an
engagement, and produces a self-contained offline HTML report plus machine-readable exports.

> **It does not run exploits, brute-force or denial-of-service checks**, in any mode. Checks
> tagged *intrusive* are off unless you pass `--allow-intrusive`. Nuclei and Nikto still send
> proof-of-concept requests to confirm a flaw, so expect alerts on the target's side. Use it only against systems
> you own or are explicitly authorized to test.

---

## Highlights

- **Scope enforcement** — nothing is sent to a target that the scope file does not list.
  Exclusions, a time window and a rate cap are applied to the tools it launches.
- **Audit trail** — every command is recorded in a hash-chained log, with the SHA-256 of
  every result; `security verify` detects later changes.
- **Adaptive targeting** — auto-detects IP, CIDR, hostname, URL or IPv6.
- **Low-noise mode** — timing, fragmentation, source-port and capped rate; the web scan slows
  down when a WAF is detected.
- **MITRE ATT&CK alignment** — findings are tagged with technique IDs; the report includes
  an ATT&CK coverage matrix and exports a Navigator layer (`navigator.json`).
- **Modular engine** — the bash scanner is split into sourced `lib/*.sh` modules; all
  parsing, correlation, and reporting live in a pure-stdlib Python `report/` package.
- **Clean, honest running UI** — a TTY-aware, `NO_COLOR`-aware progress display with a
  smooth spinner tied to real completion, aligned phase headers, and per-step counters.
  On a pipe/CI it degrades to plain line-per-event output (no control characters).
- **Offline HTML report** — self-contained (no CDN/fonts), light/dark, with client-side
  search / severity-filter / sort, an animated risk gauge, evidence expanders, and JSON /
  Markdown / ATT&CK-layer exports.
- **Optional API enrichment** — Shodan, Censys, hunter.io, VirusTotal, SecurityTrails
  (plus keyless Shodan InternetDB). Missing keys are skipped cleanly.
- **Bounded parallelism** — independent scan steps run concurrently with a configurable cap.
- **Resume** — continue an interrupted run and skip already-completed steps.

## Installation

### Automatic (recommended)

```bash
curl -fsSLO https://raw.githubusercontent.com/mpgamer75/security-scanner/main/install.sh
less install.sh      # read it first
bash install.sh
```

The installer detects your distribution, installs the required tools, downloads the release
and checks every file against a pinned SHA-256 before copying it to `/usr/local/bin`, and **optionally** prompts you for API keys (every key is skippable, and
you can configure them later — see [API keys](#api-keys)).

### Manual

```bash
git clone https://github.com/mpgamer75/security-scanner.git
cd security-scanner
chmod +x install.sh
./install.sh
```

### Docker

```bash
git clone https://github.com/mpgamer75/security-scanner.git
cd security-scanner
mkdir -p output && cp scope.txt.example output/scope.txt    # then edit it
docker compose run --rm scanner --scope scope.txt -t TARGET
```

The container runs as an unprivileged user (uid 1000) with `NET_RAW` as its only capability.
`./output` must be writable by that uid.

## Uninstall

```bash
# If you cloned the repo:
./uninstall.sh

# Or remove manually:
sudo rm -f /usr/local/bin/security /usr/local/bin/html_generator.py
sudo rm -rf /usr/local/bin/lib /usr/local/bin/report
rm -rf ~/.config/security-scanner        # deletes saved API keys
```

`uninstall.sh` is interactive: it removes the executable, `lib/`, and the `report/`
package, and (with confirmation) can also remove Go tools, scan-result directories
(`redteam_*/`), the config directory (**this deletes saved API keys**), and downloaded
wordlists. Scan results and wordlists are preserved unless you opt in.

## Authorization and scope

Every run needs an authorization. Describe it in a scope file:

```bash
cp scope.txt.example scope.txt     # then edit it
security --scope scope.txt -t 192.0.2.5
```

```
engagement: ACME-2026-01
authorized-by: Jane Doe, CISO, ACME Corp
window: 22:00-06:00          # optional, local time
max-rate: 100                # optional, requests or packets per second
192.0.2.0/24
example.com
*.example.com
!192.0.2.10                  # exclusions always win
```

- `example.com` covers that name only; `*.example.com` covers its subdomains only.
- A host name that resolves to an excluded address is refused.
- A host on a known cloud provider or CDN is refused until its address is listed or it is named
  in a `third-party-ok:` line. Detection relies on DNS and published CDN ranges, so treat it as
  a safety net: it can miss a provider.
- Discovered subdomains outside the scope go to `osint/out_of_scope_subdomains.txt`.
- Without `--scope`, at a terminal, you are asked to retype the target to declare that you are
  authorized. Without a terminal, or with `-y`, a scope file is mandatory.

`max-rate` is passed to nmap, masscan, Gobuster, Nuclei, Nikto and WhatWeb, which then run one
at a time. nmap applies it to its port-scan packets, not to its service probes and scripts.

### Audit trail

`reports/audit.jsonl` chains one entry per step (time, command, exit code, output hash) and
`reports/MANIFEST.sha256` lists every result. API keys never appear in it.

```bash
security verify redteam_20260725_143022
```

The chain reveals edits, but someone who can rewrite the whole directory could rebuild it. Use
`--sign` to sign the log with your GPG key when it must stand as evidence.

## Quick start

```bash
security                                            # interactive
security -t 192.0.2.5                               # asks you to confirm authorization
security -y --scope scope.txt -t 192.0.2.5          # unattended
security -q --scope scope.txt -t 192.0.2.5          # quick recon
security -s --scope scope.txt -t www.example.com    # low-noise mode
security -p osint,web --scope scope.txt -t www.example.com -u https://www.example.com
security --resume redteam_20260725_143022 --scope scope.txt -t 192.0.2.5
security diff redteam_OLD redteam_NEW               # what changed between two runs
```

### Options

| Flag | Description |
|------|-------------|
| `-t, --target VAL` | Target: IP / CIDR / hostname / URL (auto-detected) |
| `-u, --url VAL` | Target URL for web testing |
| `-d, --domain VAL` | Target domain for OSINT |
| `-q` / `-s` / `-a` | Quick / Stealth / Aggressive mode |
| `-o, --output DIR` | Output directory (default `redteam_TIMESTAMP`) |
| `-p, --phases LIST` | Run only these phases: `osint,network,web,guidance` |
| `--evasion LEVEL` | Override evasion: `none \| low \| med \| high` |
| `--max-parallel N` | Max concurrent independent scan steps (default 4) |
| `--resume DIR` | Reuse a previous output dir; skip completed steps |
| `--no-color` | Disable color (also honors the `NO_COLOR` env var) |
| `-y, --yes` | Non-interactive full assessment (needs `--scope`) |
| `--scope FILE` | Authorized targets, exclusions, window and rate cap |
| `--engagement-id ID` | Engagement reference, if not in the scope file |
| `--allow-intrusive` | Also run checks tagged *intrusive* |
| `--decoys LIST` | nmap decoys: IPv4 addresses **you control**, plus `ME` |
| `--update-templates` | Refresh Nuclei templates first (never done implicitly) |
| `--diff DIR` | Compare the results with a previous run |
| `--sign` | GPG-sign the audit log |

Running with `sudo` is recommended for SYN scans (`-sS`), UDP scans, and OS detection.

## API keys

Optional integrations enrich the OSINT phase. Keys are stored in
`~/.config/security-scanner/config.env` (created `0600` in a `0700` directory) and are
**never** committed. Set them during installation or any time afterwards:

```bash
security config set SHODAN_API_KEY      # prompts, input hidden
security config list          # review which keys are set (values masked)
security config path          # print the config file path
```

The file is parsed, never executed, and keys are handed to curl on stdin so they do not show
up in the process list.

Recognized keys: `SHODAN_API_KEY`, `CENSYS_API_TOKEN` (personal access token),
`CENSYS_ORG_ID` (optional, paid accounts), `HUNTER_API_KEY`,
`VIRUSTOTAL_API_KEY`, `SECURITYTRAILS_API_KEY`. Without a key, the corresponding enricher
is skipped with a clear notice (Shodan's keyless InternetDB lookup still runs for IPs).

## What it does

1. **OSINT** — WHOIS, DNS, subdomain enumeration (subfinder/assetfinder, and findomain if installed),
   certificate transparency (crt.sh), Google-dork generation, Wayback URLs, reverse DNS,
   geolocation, and optional key-gated enrichment.
2. **Network** — privilege-aware port scanning (`-sS` as root, `-sT` otherwise),
   service/version detection, OS fingerprinting, NSE vulnerability scripts, SMB/SNMP
   enumeration, and banner grabbing, with mode- and evasion-aware flags.
3. **Web** — technology fingerprinting (WhatWeb), WAF detection (wafw00f) with adaptive
   throttling, SSL/TLS analysis, directory enumeration (Gobuster), and vulnerability
   scanning (Nuclei, Nikto).
4. **Guidance** — per-service defensive indicators and MITRE ATT&CK mappings (detection +
   remediation). No exploits are generated or run.

## Reports

Every run writes to `redteam_TIMESTAMP/reports/`:

| File | Description |
|------|-------------|
| `assessment.html` | Self-contained, offline, interactive report (open in any browser) |
| `assessment.json` / `findings.json` | Normalized, machine-readable findings model |
| `assessment.md` | Markdown summary |
| `findings.sarif` | SARIF 2.1.0 |
| `defectdojo.json` | DefectDojo "Generic Findings Import" |
| `diff.md` | Comparison with a previous run (`--diff`) |
| `scope.txt`, `audit.jsonl`, `MANIFEST.sha256` | Authorization and audit trail |
| `navigator.json` | MITRE ATT&CK Navigator layer (load at mitre-attack.github.io/attack-navigator) |
| `summary_report.txt` | Plain-text summary |
| `scanner.log` | Timestamped run log |

If a tool is missing, fails or times out, the reports say so under **Incomplete coverage**: the
absence of findings there proves nothing. `--resume` runs those steps again.

The HTML report is organized by **severity** (a left "severity spine" that doubles as a
filter), with a calibrated risk score, an ATT&CK coverage matrix, an attack-surface table,
OSINT assets, defensive **guidance**, and findings-conditioned
recommendations. It works fully offline — no network requests, no external fonts.

### Output layout

```
redteam_20260725_143022/
├── osint/      whois, dns, subdomains, crt.sh, dorks, geolocation, enrichers…
├── network/    nmap_ports, nmap_services, nmap_vulns, smb_enum, snmp_enum…
├── web/        whatweb, wafw00f, ssl_analysis, gobuster, nuclei, nikto…
├── guidance/   *_indicators.txt (defensive/MITRE guidance — no attack artifacts)
└── reports/    assessment.{html,json,md}, findings.json, navigator.json, scanner.log
```

## Architecture

```
security            # thin orchestrator: arg parsing, target profiling, phase dispatch
lib/
  ui.sh             # colors/TTY/NO_COLOR, aligned headers, the spinner + execute_scan
  config.sh         # ~/.config/security-scanner/config.env, get/set keys
  targeting.sh      # profile_target(): ip|cidr|hostname|url → phase plan
  evasion.sh scan.sh# nmap/web evasion flag builders (mode + WAF aware)
  parallel.sh       # bounded concurrent job pool + run_scan_group
  scope.sh scope.py audit.py              # authorization gate, limits, audit trail
  osint.sh network.sh web.sh guidance.sh  # the phase functions
report/             # pure-stdlib Python package (offline; no pip install)
  models.py severity.py parsers/*.py mitre.py collect.py render.py exports.py diff.py
  templates/{styles.css,app.js}           # inlined into the HTML (no CDN)
html_generator.py   # backward-compatible CLI shim → report.render
```

## Testing

```bash
bash tests/run.sh        # bash lib unit tests + python report unit tests
shellcheck -e SC1091,SC2034,SC2154 security install.sh uninstall.sh lib/*.sh scripts/*.sh
scripts/update-checksums.sh   # after changing any shipped file
```

The end-to-end tests run the real script against fake tools, so they send no traffic.

The Python report package is pure standard library, so the report generates on any system
with Python 3 — no dependencies, air-gap friendly.

## Ethics & authorization

This tool is for **authorized** testing only. Obtain written authorization, keep to the scope,
and disclose responsibly. The checks above help you respect an agreement; they do not replace
one. The author disclaims all responsibility for misuse.

## License

MIT — see [LICENSE](LICENSE).

## Author

**mpgamer75** — [github.com/mpgamer75](https://github.com/mpgamer75)

## Acknowledgments

- [ProjectDiscovery](https://github.com/projectdiscovery) — subfinder, nuclei
- [Nmap](https://nmap.org/) — network scanning
- [SecLists](https://github.com/danielmiessler/SecLists) — wordlists
- [MITRE ATT&CK](https://attack.mitre.org/) — technique framework
- The open-source security community

---

<p align="center"><strong>Security Scanner v2.5.1</strong><br>Adaptive · MITRE-aligned · Offline-first</p>
