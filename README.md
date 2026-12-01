<div align="center">

<img src="images/noxentra-banner.jpg" alt="Noxentra" width="600">

### Noxentra — AI-Guided Reconnaissance & Security Assessment Platform

**309 curated tools across 22 categories** — recon, OSINT, web, wireless, phishing,
forensics, post-exploitation and more — with an **AI layer that turns plain English
into the right tool and the exact command**.

**Built for** penetration testers · red teamers · blue-team/SOC and DFIR analysts ·
OSINT researchers · bug-bounty hunters · CTF players · security researchers and
students — all working **legally, on systems they own or are authorised to test**.

<br/>


![](https://img.shields.io/badge/22_Categories-7B61FF?style=for-the-badge&labelColor=0D1117) &nbsp;![](https://img.shields.io/badge/309_Tools-7B61FF?style=for-the-badge&labelColor=0D1117) &nbsp;![](https://img.shields.io/badge/64_Tags-7B61FF?style=for-the-badge&labelColor=0D1117) &nbsp;![](https://img.shields.io/badge/AI--Guided-7B61FF?style=for-the-badge&labelColor=0D1117&logo=openai&logoColor=white) &nbsp;![](https://img.shields.io/badge/Linux_%7C_Kali_%7C_Parrot_%7C_macOS-7B61FF?style=for-the-badge&labelColor=0D1117&logo=linux&logoColor=white)

<br/>

<a href="#installation"><img src="https://img.shields.io/badge/Install_Now-7B61FF?style=for-the-badge&logo=rocket&logoColor=white" alt="Install Now"></a>&nbsp; <a href="website/index.html"><img src="https://img.shields.io/badge/Website-30363D?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Website"></a>&nbsp; <a href="docs/HOW-TO-USE.md"><img src="https://img.shields.io/badge/How_to_Use-30363D?style=for-the-badge&logo=gnometerminal&logoColor=white" alt="How to Use"></a>&nbsp; <a href="docs/TOOLS.md"><img src="https://img.shields.io/badge/Tool_Catalog-30363D?style=for-the-badge&logo=github&logoColor=white" alt="Tool Catalog"></a>

</div>

---

## Contents

- [Why noxentra](#why-noxentra)
- [Tool Categories](#tool-categories)
- [Installation](#installation)
  - [From source with pipx (recommended)](#from-source-with-pipx-recommended)
  - [For development](#for-development)
  - [Docker](#docker)
  - [Optional runtimes](#optional-runtimes)
- [Quick Commands](#quick-commands)
  - [Command reference](#command-reference)
- [Features](#features)
  - [🔎 `/find` — a tool for a need you don't have yet](#-find--a-tool-for-a-need-you-dont-have-yet)
  - [🎯 `/goal` — plan an objective, run it one step at a time](#-goal--plan-an-objective-run-it-one-step-at-a-time)
  - [🛡️ Platform Intelligence, Policy, Evidence & CI/CD](#-platform-intelligence-policy-evidence--cicd)
  - [🧪 AppSec, API & Traffic Intelligence](#-appsec-api--traffic-intelligence)
  - [🔁 Monitoring, Templates & Ecosystem](#-monitoring-templates--ecosystem)
  - [🧠 Recommendations — say what you want in plain English](#-recommendations--say-what-you-want-in-plain-english)
  - [🏷 Tags and search](#-tags-and-search)
  - [▶ Background panes (tmux)](#-background-panes-tmux)
  - [⚙ Settings and the AI layer](#-settings-and-the-ai-layer)
  - [🛰 `/engage` & `/report` — live pipelines, findings browser, and exports](#-engage--report--live-pipelines-findings-browser-and-exports)
  - [📋 Headless engagements](#-headless-engagements)
- [Documentation](#documentation)

---

## Why noxentra

- **🧠 AI-guided workflow** — describe what you want ("find subdomains of example.com")
  and it maps your intent to the right tools, hands you the exact documented command,
  plans an objective step by step, then summarizes findings and drafts an engagement
  report. Bring your own key or run a local model — nothing auto-executes and nothing
  is fabricated.
- **🗂 309 curated tools, one interactive console** — type to search every tool, then
  install and run across 22 categories without hunting down Git repos; a fixed tag
  taxonomy (64 tags in use) makes every tool discoverable.
- **🔎 It knows what it doesn't have** — `/find` searches your catalog first, then the
  GitHub API, and shows real maintained projects with the reason each was ranked.
- **🛡 Safe by default** — standard installs, **no `curl | bash`**, downloads pinned +
  SHA-256 verified, list-form `subprocess`, no forced `sudo`, and
  [signed releases with an SBOM](SECURITY.md#verifying-a-release).
- **🧪 From recon to application security** — DNS/DNSSEC and email-security checks,
  OSI-layer coverage, asset lifecycle tracking, SAST/SCA/secret/SBOM ingestion, API and
  traffic analysis, compliance evidence, continuous monitoring, and tamper-evident
  engagement exports.
- **🎯 For the whole spectrum** — red team, blue team, OSINT, bug bounty, CTF/THM,
  forensics/IR — all on **authorized targets only**.

<div align="center">
<img src="images/screenshots/1.png" alt="noxentra interactive TUI: categories with live tool counts, type to search all tools, / opens the command palette" width="900">
<br/>
<sub>The interactive console on launch — browse categories, type to search every tool, and <code>/</code> opens the command palette.</sub>
</div>

---

## Tool Categories

**309 tools across 22 categories** — the full list, with links and tags, is in
**[docs/TOOLS.md](docs/TOOLS.md)**.

<div align="center">

| # | Category | Tools | | # | Category | Tools |
|:---:|---|:---:|---|:---:|---|:---:|
| 1 | 🛡 [Anonymously Hiding Tools](docs/TOOLS.md#-anonymously-hiding) | 7 | | 12 | 🔁 [Reverse engineering tools](docs/TOOLS.md#-reverse-engineering) | 16 |
| 2 | 🔍 [Information gathering tools](docs/TOOLS.md#-information-gathering) | 39 | | 13 | ⚡ [DDOS Attack Tools](docs/TOOLS.md#-ddos-attack) | 7 |
| 3 | 📚 [Wordlist Generator](docs/TOOLS.md#-wordlist-generator) | 9 | | 14 | 🖥 [Remote Administrator Tools (RAT)](docs/TOOLS.md#-remote-admin-rat) | 6 |
| 4 | 📡 [Wireless attack tools](docs/TOOLS.md#-wireless-attack) | 17 | | 15 | 🧪 [XSS Attack Tools](docs/TOOLS.md#-xss-attack) | 9 |
| 5 | 💉 [SQL Injection Tools](docs/TOOLS.md#-sql-injection) | 7 | | 16 | 🖼 [Steganography Tools](docs/TOOLS.md#-steganography) | 11 |
| 6 | 🎣 [Phishing attack tools](docs/TOOLS.md#-phishing-attack) | 13 | | 17 | 🏢 [Active Directory Tools](docs/TOOLS.md#-active-directory) | 15 |
| 7 | 🌐 [Web Attack tools](docs/TOOLS.md#-web-attack) | 37 | | 18 | ☁ [Cloud Security Tools](docs/TOOLS.md#-cloud-security) | 19 |
| 8 | 🔧 [Post exploitation tools](docs/TOOLS.md#-post-exploitation) | 17 | | 19 | 📱 [Mobile Security Tools](docs/TOOLS.md#-mobile-security) | 11 |
| 9 | 🕵 [Forensic tools](docs/TOOLS.md#-forensics) | 19 | | 20 | ✨ [Other tools](docs/TOOLS.md#-other-tools) | 17 |
| 10 | 📦 [Payload creation tools](docs/TOOLS.md#-payload-creation) | 8 | | 21 | 🔑 [Password / Hash Cracking](docs/TOOLS.md#-hash-cracking) | 12 |
| 11 | 🧰 [Exploit framework](docs/TOOLS.md#-exploit-framework) | 10 | | | | |

</div>

<sub>44 further entries are archived (unmaintained or dead upstream) and hidden unless
you set `show_archived true` via `/config`. The in-app header counts 22 categories /
308 tools because it also counts the built-in Update / Uninstall menu.</sub>

---

## Installation

Requires **Python 3.10+** on **Linux or macOS** (Kali, Parrot, Debian/Ubuntu, Arch,
…). The interactive TUI/REPL is not supported on native Windows (it explains and
exits); headless commands (`--help`, pipelines, reports, and the offline
intelligence/AppSec/monitoring commands) run under Git Bash or WSL and are covered
by CI. No `curl | bash`: every path below is a standard, verifiable install.

### Windows

The interactive TUI and `--classic` REPL are not supported on native Windows — they
print a short notice and exit. For headless use, run the CLI under **WSL**
(recommended) or **Git Bash**: pipelines, reports, and the offline
intelligence/AppSec/monitoring commands work there, and the Windows CI job runs the
same `scripts/check.sh` gate as Linux/macOS. The interactive modes are blocked because
they rely on POSIX PTY/tmux behaviour.

### From source with pipx (recommended)

[pipx](https://pipx.pypa.io) installs noxentra into its own isolated environment
and puts the `noxentra` command on your PATH, so you can launch it from any
directory.

```bash
# 1 — get the code
git clone https://github.com/taha123618/noxentra.git
cd noxentra

# 2 — install it onto your PATH (isolated venv, no system Python touched)
pipx install .

# 3 — run it from anywhere
noxentra
```

No pipx yet?

```bash
# macOS
brew install pipx && pipx ensurepath

# Debian / Ubuntu / Kali
sudo apt install pipx && pipx ensurepath
```

Open a new shell after `pipx ensurepath` so the PATH change takes effect.
To update later: `git pull && pipx install . --force`. To remove it:
`pipx uninstall noxentra`.

<details>
<summary>Alternative: <code>uv tool install .</code> (same result, uses uv instead of pipx)</summary>

```bash
git clone https://github.com/taha123618/noxentra.git
cd noxentra
uv tool install .        # installs the `noxentra` executable on your PATH
noxentra
```
</details>

<details>
<summary>Alternative: plain venv + pip (no PATH changes)</summary>

```bash
git clone https://github.com/taha123618/noxentra.git
cd noxentra
python3 -m venv .venv && . .venv/bin/activate
pip install .            # or: pip install -e .   for an editable dev install
noxentra
```

The command is only on your PATH while that venv is activated.
</details>

### For development

[uv](https://docs.astral.sh/uv/) creates the virtualenv and installs everything from
`pyproject.toml` / `uv.lock` in one step:

```bash
git clone https://github.com/taha123618/noxentra.git
cd noxentra
uv sync
uv run noxentra
```

No uv yet? `pipx install uv` (or see the
[uv install docs](https://docs.astral.sh/uv/getting-started/installation/)).

### Docker

Pull and run the published image:

```bash
docker run -it --rm taha123618/noxentra:latest
```

Or build it locally from a checkout:

```bash
git clone https://github.com/taha123618/noxentra.git && cd noxentra
docker build -t noxentra .
docker run -it --rm noxentra
```

<!-- Hidden until these distribution channels are live. Restore when the package
     is published to PyPI and the .deb is attached to a release.

### pipx / pip from PyPI

```bash
pipx install noxentra
noxentra
```

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install noxentra
noxentra
```

### Debian / Ubuntu / Kali (.deb)

Grab the `.deb` from the [latest release](https://github.com/taha123618/noxentra/releases/latest):

```bash
sudo apt install ./noxentra_*.deb
noxentra
```
-->

### Optional runtimes

Some individual tools need a language runtime to install/run; the core app doesn't.

| Dependency | Version | Needed for |
|---|---|---|
| Go | 1.21+ | nuclei, ffuf, amass, httpx, katana, dalfox, gobuster, subfinder |
| Ruby | any | haiti, evil-winrm |
| tmux | any | background panes (`/run … &`, `/panes`, `/attach`) |
| Docker | any | Mythic, MobSF (optional) |

---

## Quick Commands

`noxentra` opens an **interactive terminal UI**: browse the categories, **type to
search every tool** across all of them, `↑↓` to move, `Enter` to open, `←`/`Esc` to go
back, and `/` for the command palette (`/engage`, `/recommend`, `/find`, `/goal`,
`/tags`, `/skill`, `/report`, `/config`, `/update`, `/menu`, `/quit`). Running a tool
or pipeline streams live output, progress, and elapsed time into the built-in live
panel (`c` cancels). When a newer release is out it shows an *update available* line on
launch, and `/update` detects how you installed noxentra and shows the exact upgrade
command to run.

For a keyboard-driven REPL instead, `noxentra --classic` takes three kinds of input:

| You type | It means | Example |
|---|---|---|
| `/…` | a command you run | `/search subdomain` |
| `@…` | a thing you name | `@nmap`, `@tag:osint` |
| anything else | plain English "what I want to do" | `crack a wifi handshake` |

<div align="center">
<img src="images/screenshots/4.png" alt="typing @ in the noxentra console completes tool names" width="900">
<br/>
<sub><code>@</code> completes tool names — <code>@tag:</code> completes tags, <code>/</code> completes commands.</sub>
</div>

### Command reference

| Command | Aliases | What it does |
|---|---|---|
| `/run <tool> [args] [&]` | `/open` | open a tool's menu; with a trailing `&` it runs in a background tmux pane instead (that's where `args` are used) |
| `/search <keyword>` | | search tools by name, description or tag |
| `/tags` | | list every tag with its tool count |
| `/ai <goal>` | `/recommend`, `/r` | recommend tools for a goal |
| `/goal <objective>` | | AI-plan an objective and run it step by step, with per-step confirmation |
| `/find <need>` | `/discover` | find tools for a need — your catalog first, then GitHub (suggest-only) |
| `/panes` | `/jobs` | list background panes |
| `/attach` | | attach to the background session (`Ctrl-b` `d` to return) |
| `/kill <label\|all>` | | kill one background pane, or all of them |
| `/config [key value]` | | view/change settings; `/config test` checks the AI connection, `/config github` checks the GitHub token |
| `/skill` | | show the operator playbook |
| `/update` · `/uninstall` | `/remove` | update system packages or noxentra · remove noxentra and its tools |
| `/clear` | `/cls` | clear the screen |
| `/back` | `/b` | leave the current tool and go back |
| `/help` | `/?`, `/h` | quick reference card |
| `/quit` | `/q`, `/exit` | exit (also `q`, `Ctrl-C`, `Ctrl-D`) |
| `@<tool>` | | open a tool (case-insensitive, fuzzy fallback) |
| `@tag:<tag>` | | list and pick from the tools carrying that tag |

Inside a category: `1–N` pick a tool · `97` install everything not yet installed ·
`98` archived tools · `99` back.
Inside a tool: `1` install · `2` run · `c` ask for the exact command for your goal ·
`98` project page · `99` back.

<div align="center">
<img src="images/screenshots/5.png" alt="noxentra /help quick reference card" width="900">
<br/>
<sub><code>/help</code> — the same card, in the app.</sub>
</div>

The command set above is the `--classic` REPL. On a non-interactive terminal noxentra
falls back to the classic numbered menu, where `/` or `s` searches, `t` filters by tag,
`r` or `a` recommends, `?` helps and `q` quits.

> **New here?** [docs/HOW-TO-USE.md](docs/HOW-TO-USE.md) walks through each of these
> start to finish with numbered steps.

---

## Features

> **TUI & `--classic`.** The default TUI supports `/engage`, `/recommend`, `/find`,
> `/goal`, `/tags`, `/skill`, `/report`, `/config`, `/update`, `/menu`, and `/quit` via
> the `/` command palette. Background tmux panes and `@tool` / `@tag:` shortcuts also run
> in **`--classic`** (`noxentra --classic`). The intelligence, AppSec, monitoring,
> plugin, template, and export commands are headless CLI (`noxentra <command>`). The
> screenshots below showing a `/` prompt are from `--classic`.

### 🔎 `/find` — a tool for a need you don't have yet

Searches the 309 curated tools first, then the GitHub search API, and ranks the
results explainably. **Suggest-only** — it never clones, installs or runs anything —
and it makes **zero model calls**.

```
/find crack a wpa handshake

In your toolbox (vetted)
  • aircrack-ng (WiFi security suite)
  • Kismet (wireless detector / WIDS)
  • Reaver (WPS PIN attack)
  • WiGLE (wardriving map & API)
  • hashcat example hashes (WPA mode 22000)

Found on GitHub — NOT vetted by us

  wifiphisher/wifiphisher  14713★  GPL-3.0
    The Rogue Access Point Framework
    14713★ · trusted author (ships in our catalog) · active · matches: security, wifi
    git clone https://github.com/wifiphisher/wifiphisher
  …
```

Press `a` to keep a result: it is saved to `~/.noxentra/found.yaml` as a
"Discovered tools" entry — title, tags, description, link, and **no install or run
command**, so a discovered entry can never execute anything. It shows up in your menu
and in `/search` next launch.

Out-of-scope asks (jamming, DoS, mass-targeting, malware) are refused **before any
network call**, with an authorized alternative where one exists. Defensive/DFIR
phrasing is never refused.

Works anonymously at 10 GitHub searches/minute; a **no-scope, no-permission** token
raises that to 30 — see
[`/config github`](docs/HOW-TO-USE.md#7-add-a-github-token-for-find-config-github).

### 🎯 `/goal` — plan an objective, run it one step at a time

```
/goal find live subdomains of example.com
```

noxentra drafts a short plan of real commands (with the reason for each step and
an install hint for tools you don't have), asks you to confirm you are **authorized**
to test the target, then walks the steps: `[y]` run · `[s]` skip · `[e]` edit ·
`[q]` abort. Every step runs list-form — never through a shell — and each goal gets a
timestamped workspace under `~/.noxentra/goals/` holding `plan.json`, a
UTC-stamped `run.log`, and the raw output of each step.

The model is called **once**, for planning; tool output is never fed back to it. When a
step produces output a parser understands, `/goal` normalizes it into findings and
offers **evidence-aware follow-ups** (for example, a discovered subdomain proposes an
`httpx` probe). Those follow-ups come from the deterministic `workflow next` planner,
or from a model given only the sanitized findings inside `<scan_data>` — and they still
require explicit approval. With no model configured, `/goal` degrades to tool
recommendations for the same objective.

### 🛡️ Platform Intelligence, Policy, Evidence & CI/CD

```bash
noxentra doctor                                        # environment & binary diagnostics
noxentra --engagement acme --targets example.com --profile safe_active --pipeline recon --enrich
noxentra assets list --engagement acme                 # or: assets graph / assets diff
noxentra dns security example.com                      # records, DNSSEC, SPF/DMARC/DKIM, delegation
noxentra osi tools --layer L7 --protocol DNS           # OSI layer/protocol tool discovery
noxentra --api-spec openapi.json                       # OpenAPI/Swagger, Postman & JWT audit
noxentra --engagement acme --fail-on-critical 0 --report --format sarif
```

- **Assessment profiles (`--profile`)**: `passive_recon`, `safe_active`, `full_authorized`, `lab_ctf`, `defensive_forensic`.
- **Evidence & assets**: Raw tool outputs are SHA-256 hashed under `evidence/manifest.json` and linked to findings; discovered assets and relationships are persisted to `assets.json` with first/last-seen history, discovery sources, confidence, and retirement state. `assets diff` reports added, removed, changed, and reappearing assets.
- **DNS & OSI intelligence**: `dns` checks records, DNSSEC, SPF/DMARC/DKIM, nameserver delegation and dangling CNAMEs, and snapshots/diffs zones per engagement; `osi` maps catalog tools and findings onto layers L1–L7, and reports include layer coverage.
- **Reports**: the Markdown report adds **Prioritized Risks** (risk-scored top findings), **Compliance Coverage** (OWASP, OWASP API, CWE, ATT&CK, NIST 800-53, CIS touch points), **Remediation Tracking** (finding status plus CWE remediation guidance), and **OSI Layer Coverage**.
- **CI/CD templates**: Ready-to-use workflows in `.github/workflows/noxentra-scan.yml` and `templates/gitlab-ci.noxentra.yml`.

### 🧪 AppSec, API & Traffic Intelligence

```bash
noxentra capabilities                     # list operator capabilities resolved from catalog tags
noxentra capabilities subdomain-enum dns-resolution  # rank catalog tools that satisfy both
noxentra correlate --engagement acme      # group findings by CVE, host, or duplicate evidence
noxentra workflow next --engagement acme  # deterministic next steps from real findings
noxentra appsec ./artifacts --engagement acme   # Semgrep, Trivy, OSV, Gitleaks, CycloneDX, CI workflows
noxentra api inventory openapi.json       # endpoint inventory, auth matrix, sensitive parameters
noxentra api graphql schema.graphql       # queries, mutations, subscriptions
noxentra api grpc service.proto           # services, methods, streaming calls
noxentra api diff old.json new.json       # auth regressions and added/removed endpoints
noxentra api jwt "$TOKEN"                 # algorithm, claim, and expiry audit
noxentra traffic pcap capture.pcap        # DNS tunneling, beaconing, cleartext auth, obsolete TLS
noxentra traffic zeek ./zeek-logs/ --engagement acme
```

- **Capabilities over tags**: `capabilities` describes what the operator needs to do
  (`subdomain-enum`, `http-probe`, `vuln-scan`, …) and resolves it to catalog tools
  through the fixed taxonomy, so tool selection follows intent instead of a hardcoded list.
- **Correlation & workflow**: `correlate` collapses tool-specific rows into one issue per
  root cause (shared CVE, host, or evidence); `workflow next` turns findings into
  deterministic follow-up commands, and the same module can validate plan dependencies
  and order steps before anything runs.
- **AppSec ingestion**: `appsec` normalizes Semgrep SAST, Trivy container results, OSV/SCA,
  Gitleaks secrets, CycloneDX SBOM components/licenses, dependency paths, and CI workflow
  misconfigurations into the same `Finding` schema, optionally merging into an engagement.
- **API surface**: OpenAPI/Swagger and Postman inventories, GraphQL SDL, gRPC protos,
  version diffs, and JWT audits — all offline, no requests to the target, and
  optionally merged into an engagement with `--engagement`.
- **Traffic analysis**: `traffic` reads PCAP or Zeek logs with no third-party dependency
  and never sends traffic; it flags DNS tunneling, suspicious beaconing, cleartext
  credentials, and obsolete TLS versions.

### 🔁 Monitoring, Templates & Ecosystem

```bash
noxentra compliance report --engagement acme
noxentra monitor baseline --engagement acme
noxentra monitor changes --engagement acme --notify-webhook "$WEBHOOK"
noxentra monitor schedule nightly --engagement acme --every-hours 24 --pipeline recon
noxentra monitor list                 # or: monitor due
noxentra template list
noxentra template run appsec-review --engagement acme
noxentra plugin list
noxentra plugin verify ./my-plugin
noxentra plugin install ./my-plugin --approve
noxentra plugin run ./my-plugin example.com --approve
noxentra export bundle --engagement acme
```

- **Compliance coverage**: `compliance report` writes `compliance.md` with the controls
  touched by actual findings. It is evidence coverage, not a compliance verdict.
- **Continuous monitoring**: `monitor` baselines assets, findings, and DNS; later runs
  report new/resolved findings, added/removed/changed assets, and DNS changes, with a
  trend history under `~/.noxentra/monitoring/`. `schedule` stores recurring check
  metadata and `due` lists what has elapsed; `--notify-webhook` posts a secret-redacted
  summary, using native Slack/Teams payloads for those URLs and JSON otherwise.
- **Assessment templates**: built-ins include `external-recon`, `web-review`,
  `api-review`, `cloud-review`, `appsec-review`, and `lab-full`; drop your own
  JSON/YAML template into `~/.noxentra/templates/` to add one.
- **Plugin SDK 1.0**: a `plugin.json` manifest declares `sdk_version`, entry file,
  binary, `sha256`, capabilities, and risk level. Install and run require `--approve`,
  the entry digest is verified before import, argv must be a list, and shell
  metacharacters are rejected. `plugin run … --engagement <name>` merges its findings.
- **Engagement exports**: `export bundle` writes a ZIP with the engagement record,
  redacted findings, Markdown/HTML/SARIF reports, compliance appendix, assets, evidence,
  DNS snapshots, `manifest.json`, and `SHA256SUMS.txt` for chain-of-custody checks.

### 🧠 Recommendations — say what you want in plain English

Bare text (or `/ai`) maps intent to tools. The model may only return tags from the
fixed taxonomy, and the catalog resolves tags → tools, so a tool can never be
invented; with no model reachable a stdlib keyword matcher answers instead.

<div align="center">
<img src="images/screenshots/3.png" alt="noxentra /ai — pick a common task or describe your own" width="900">
<br/>
<sub><code>/ai</code> — pick one of the common tasks, or type the job in your own words.</sub>
</div>

### 🏷 Tags and search

`/tags` prints every tag in use with its live tool count; `@tag:<name>` opens the
tools carrying it; `/search <keyword>` matches names, descriptions and tags.

<div align="center">
<img src="images/screenshots/2.png" alt="noxentra /tags — every tag with its tool count" width="900">
<br/>
<sub><code>/tags</code> — 64 tags in use, with the number of tools behind each.</sub>
</div>

### ▶ Background panes (tmux)

Long scans shouldn't block your console. With tmux installed, `/run <tool> … &` opens
a labeled window in one detached `noxentra` session:

```
/run nmap -sV -oA scan 10.0.0.5 &
▶ started 'nmap' in background — /attach to view
```

`/panes` lists them, `/attach` watches one (`Ctrl-b` `d` to come back), `/kill <label>`
or `/kill all` stops them, and the status line under the prompt shows `▶ N running`.
No tmux? It says so and opens the tool inline instead; disable it entirely with
`/config background_runner off`.

### ⚙ Settings and the AI layer

`/config` opens a searchable settings screen — type to filter, `↑↓` move, `Enter` cycles
a choice or edits a value (auto-saved), `←`/`Esc` back; in `--classic` it's a full-screen
editor with `t` to test the AI connection. `/config <key> <value>` sets one key directly.
Settings live in `~/.noxentra/config.json`.

The AI layer is **opt-in and bring-your-own-key**: an OpenAI-compatible endpoint when
`ai_base_url` + an API key are set, else a local [Ollama](https://ollama.com), else
nothing — every feature degrades to a deterministic offline behaviour instead of
guessing. Your API key is written only to `~/.noxentra/.env` (mode 600), never to
`config.json`, and never printed back. `/config test` reports the real failure if a
probe fails.

### 🛰 `/engage` & `/report` — live pipelines, findings browser, and exports

- **`/engage`** opens the interactive engagement workspace: create or select an
  engagement (name, comma-separated targets, optional `scope_in` / `scope_out`
  exclusions), see pre-flight tool readiness (`X/Y ready`) per pipeline (`recon`,
  `full_recon`, `web_enum`, `dns_enum`, `web_deep`, `passive_urls`, `tls_recon`,
  `cloud_scan`, `container_scan`, `iac_scan`, `k8s_scan`, `secret_scan`, `sast_scan`), and watch live streamed execution inside the TUI (`c` cancels mid-run). Findings from
  multiple runs on the same engagement are merged, deduplicated, and diffed
  (`+N new, M total`) in `findings.json`.
- **`/report`** exports deterministic Markdown (`report.md`), self-contained HTML with
  severity summary cards and live filtering (`report.html`), or SARIF v2.1.0
  (`report.sarif.json`), and includes **Browse findings** to search findings by
  severity, tool, target, or name and inspect raw details in-app. The Markdown report
  also carries prioritized risks, compliance coverage, remediation tracking, and OSI
  layer coverage.

### 📋 Headless engagements

The same catalog and pipeline orchestrator drive a non-interactive CLI that normalizes
output from `nmap`, `subfinder`, `dnsx`, `tlsx`, `httpx`, `nuclei`, `gobuster`, `ffuf`,
`feroxbuster`, `whatweb`, `gau`, `katana`, `trivy`, `grype`, `terrascan`, `kube-hunter`, `cloudsplaining`, `kube-linter`, `gitleaks`, and `semgrep` into `findings.json`:

```bash
noxentra --list-pipelines
noxentra --list-engagements
noxentra --engagement acme --targets example.com,10.0.0.1 --scope-out admin.example.com --pipeline full_recon
noxentra --engagement acme --report --format all   # report.md, report.html, report.sarif.json
noxentra --engagement acme --ai-summary            # opt-in triage of the REAL findings
noxentra --engagement acme --ai-report             # opt-in narrative draft (report.draft.md)
```

`--targets` and `--scope-out` accept either comma-separated values or a file path (one
entry per line). Out-of-scope targets are flagged and logged before anything runs, and
the AI passes only ever summarize findings that exist.

---

## Documentation

| Document | What's in it |
|---|---|
| [Website & Interactive Docs](website/index.html) | multi-page static site (`website/`): interactive catalog, pipeline builder, workflows, reports, safety, and docs |
| [How to use noxentra](docs/HOW-TO-USE.md) | numbered walkthroughs: first run, `/find`, `/goal`, `/config`, background panes, headless mode |
| [Tool catalog](docs/TOOLS.md) | every tool, by category, with links and tags |
| [Operator playbook](src/noxentra/skill/OPERATOR.md) | the charter and grounding rules the AI layer runs under (also `/skill`) |
| [SECURITY.md](SECURITY.md) | disclosure policy, release verification, threat model |
| [CONTRIBUTING.md](CONTRIBUTING.md) | how to set up dev, add catalog tools, and run checks |

---

## License & Credits

Released under the [MIT License](LICENSE).

Noxentra builds upon the open-source foundation of [Z4nzu/hackingtool](https://github.com/Z4nzu/hackingtool) (MIT) with an interactive Textual TUI, YAML-first tool catalog, AI-guided workflows, and headless engagement orchestration.
