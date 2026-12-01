# How to use noxentra

Step-by-step walkthroughs of the console. Every step below is something you type
and something you get back — no prior knowledge of the codebase needed.

> **Authorized targets only.** Everything here assumes you own the target or hold
> written permission to test it. noxentra never runs a step without asking you
> first, and never invents results.

> **TUI vs `--classic`.** The default `noxentra` is an interactive TUI: browse
> categories, type to search every tool, `↑↓`/`Enter`/`Esc` to move, and `/` for the
> command palette (`/engage`, `/recommend`, `/find`, `/goal`, `/tags`, `/skill`,
> `/report`, `/config`, `/update`, `/menu`, `/quit`). The `@…` shortcuts and background
> tmux panes (section 8) run in **`noxentra --classic`**.

- [1. First run](#1-first-run)
- [2. Learn the grammar in 60 seconds](#2-learn-the-grammar-in-60-seconds)
- [3. Open and install a tool](#3-open-and-install-a-tool)
- [4. Find a tool that isn't in the catalog (`/find`)](#4-find-a-tool-that-isnt-in-the-catalog-find)
- [5. Plan and run an objective (`/goal`)](#5-plan-and-run-an-objective-goal)
- [6. Connect a model (`/config`)](#6-connect-a-model-config)
- [7. Add a GitHub token for `/find` (`/config github`)](#7-add-a-github-token-for-find-config-github)
- [8. Run tools in background panes](#8-run-tools-in-background-panes)
- [9. TUI engagements, pipelines & findings (`/engage`, `/report`)](#9-tui-engagements-pipelines--findings-engage-report)
- [10. Headless mode: engagements, pipelines, reports](#10-headless-mode-engagements-pipelines-reports)
- [11. Intelligence, AppSec & ecosystem commands](#11-intelligence-appsec--ecosystem-commands)

---

## 1. First run

1. Install it (see the [README](../README.md#installation)). From a checkout, the
   quickest path that puts `noxentra` on your PATH is:

   ```bash
   git clone https://github.com/taha123618/noxentra.git
   cd noxentra
   pipx install .
   ```

2. Launch it:

   ```bash
   noxentra
   ```

3. On the first launch noxentra creates its home directory — nothing is
   written outside it:

   | Path | What it is |
   |---|---|
   | `~/.noxentra/config.json` | your settings (defaults on first run) |
   | `~/.noxentra/.env` | commented secrets template, `chmod 600` — no active secret in it |
   | `~/.noxentra/tools/` | where tools you install are cloned/built |
   | `~/.noxentra/history` | your `↑`/`↓` command history |

4. You land on the banner + prompt. The header line tells you what you have:
   OS, IP, and `22 categories · 308 active · 44 archived` (that count includes
   the built-in Update/Uninstall menu; the tool catalog itself is
   [22 categories / 309 tools](TOOLS.md)).

5. Type `/help` for the command card, and `q` (or `/quit`, `Ctrl-D`) to leave.

If your terminal isn't interactive, or `prompt_toolkit` isn't available, you get
the classic numbered menu instead — same features, numbers instead of commands.
Force it any time with `noxentra --classic`.

---

## 2. Learn the grammar in 60 seconds

There are exactly three things you can type:

| You type | It means | Example |
|---|---|---|
| `/…` | a command you run | `/search subdomain` |
| `@…` | a thing you name | `@nmap`, `@tag:osint` |
| anything else | plain-English "what I want to do" | `crack a wifi handshake` |

Try these in order:

1. `/tags` — prints every tag with its tool count (64 tags in use).
2. `@tag:osint` — lists the tools carrying that tag, then lets you pick one by
   number.
3. `@nmap` — opens a tool straight away (matching is case-insensitive with a
   fuzzy fallback, so `@nmpa` still finds it).
4. `/search wordlist` — keyword search over names, descriptions and tags.
5. `crack a wifi handshake` — no slash, no at-sign: the recommender reads your
   words and shows matching tools.

Tab completes commands, tool names and tags. `↑`/`↓` walk your history.
`Ctrl-C` clears the current line; `Ctrl-D` exits.

---

## 3. Open and install a tool

1. Open it: `@nuclei` (or `/run nuclei`).
2. You get the tool's card: description, project link, and — where curated — a
   usage cheatsheet of real commands for common tasks.
3. Choose from the numbered menu:
   - `1` install the tool
   - `2` run it
   - `c` (or `cmd`) ask for the exact command for a goal, when the tool has a
     usage cheatsheet — it answers from the curated cheatsheet first, and only
     asks a model if nothing matches. Nothing is executed; you get a command to
     read and copy.
   - `98` open the project page
   - `99` back
4. Inside a category listing, `97` installs every not-yet-installed tool in that
   category and `98` opens the archived tools of that category (if it has any).

If a tool is already on your PATH from your distro (`apt`, `brew`, Kali's
metapackages), noxentra reuses that binary instead of re-cloning it.

---

## 4. Find a tool that isn't in the catalog (`/find`)

`/find` answers "what should I use for X?" — first from the 309 curated tools,
then from the GitHub search API, ranked with a reason for each hit. It is
**suggest-only**: it never clones, installs or runs anything, and it makes **zero
model calls**.

1. Ask in plain English:

   ```
   /find hidden directories on a website
   ```

2. You get two blocks:

   - **In your toolbox (vetted)** — matching tools already in the catalog.
   - **Found on GitHub — NOT vetted by us** — up to 5 maintained repos with
     stars, license, a one-line description, the reason each ranked
     (`16446★ · trusted author (ships in our catalog) · active · matches: fuzzer, web`)
     and a `git clone …` line to copy. Read the repo before you run it — that
     warning is there because nobody has vetted these for you.

3. To keep one, press `a` at the prompt, then the result number:

   ```
   [a] add one to your toolbox · [Enter] done: a
   which? 1-5: 2
   Added.  /Users/you/.noxentra/found.yaml
   ```

4. What that writes: an entry in **`~/.noxentra/found.yaml`** under a
   `Discovered tools` category — title, tags, description, project URL. It
   deliberately stores **no install or run command**, so a discovered entry can
   never execute anything; it is a bookmark that shows up in your menu and in
   `/search` on the next launch.

5. Out-of-scope asks are refused *before* any network call, with an authorized
   alternative where one exists:

   ```
   /find build a wifi jammer
   Out of scope: Jamming is a denial-of-service attack and is out of scope. For
   authorized work, wifi AUDITING tools test your own/scoped networks:
   aircrack-ng, hcxtools, wifite (offline WPA/WPA2 handshake cracking).
   ```

   Defensive and DFIR phrasing ("detect a SYN flood", "hunt for…", "triage AV
   false positives") is never refused.

Without a token you get 10 searches per minute from GitHub. See
[step 7](#7-add-a-github-token-for-find-config-github) to raise that to 30.

---

## 5. Plan and run an objective (`/goal`)

`/goal` turns one objective into a short, ordered plan of real commands, then
runs the steps **you** approve, one at a time.

1. State the objective:

   ```
   /goal find live subdomains of example.com
   ```

2. noxentra plans (one model call, made against a vetted operator
   methodology) and prints the plan: each step's tool, the exact argv it would
   run, why it's there, and — for tools you don't have — an install hint.

3. Confirm authorization. Nothing runs before you answer `y`:

   ```
   ⚠  This goal will run tools against:  example.com
      Confirm you are AUTHORIZED to test this target? [y/N]
   ```

4. Approve step by step:

   ```
   ─ step 1/4 ─ subfinder -d example.com -silent
     [y] run  [s] skip  [e] edit  [q] abort  ›
   ```

   - `y` runs it (list-form, never through a shell) and prints the output when it
     finishes — steps run in the goal's workspace directory, with a 30-minute cap
   - `s` skips it
   - `e` lets you edit the command first — the edited command is what gets run
     *and* what gets logged
   - `q` aborts the rest

   Steps whose tool isn't installed are skipped automatically and reported at
   the end, with the install hint from the plan.

5. Everything lands in a timestamped workspace:

   ```
   ~/.noxentra/goals/2026-07-26T18-40-12-123456/
   ├── plan.json          the drafted plan
   ├── run.log            UTC-stamped: authorization, per-step decision, outcome
   └── step-1-subfinder.txt   raw output of each step you ran
   ```

Two guarantees worth knowing: the model is called **once**, for planning only,
and tool output is **never** fed back to it — so nothing a target prints can
steer the next step. And a step is only ever a list of arguments, never a shell
string.

When a step's output matches a known parser, `/goal` also normalizes it into
findings and offers **evidence-aware follow-ups**, for example probing a
discovered subdomain with `httpx`. The offline planner behind `workflow next`
produces the same suggestions deterministically; with a model configured, it
sees only the sanitized findings inside `<scan_data>`. Follow-ups still need
your explicit approval before anything runs.

No model configured? `/goal` says so and falls back to plain tool
recommendations for the same objective.

---

## 6. Connect a model (`/config`)

The AI layer is opt-in and bring-your-own-key. Without it everything still works:
recommendations fall back to a keyword matcher, `/find` never needed a model, and
commands come from the curated cheatsheets.

**Option A — a hosted OpenAI-compatible endpoint**

1. Open the settings editor:

   ```
   /config
   ```

   `↑`/`↓` move, `←`/`→` change a value (saved immediately), `Enter` edits a
   free-text row, `t` tests the connection, `Esc` closes.

2. Set `ai_base_url` (e.g. `https://api.openai.com/v1`) and `ai_model`.
3. Select the `ai_key` row, press `Enter`, paste your key. It is masked while
   typing and written to `~/.noxentra/.env` (mode 600) — **never** to
   `config.json`, never printed back.
4. Test it:

   ```
   /config test
   ✓ AI connection OK  <your-model> replied 'connected'
   ```

**Option B — a local model with Ollama**

1. Install and start [Ollama](https://ollama.com), then `ollama pull llama3`.
2. Leave `ai_base_url` empty and set `ai_model` to the model you pulled.
3. `/config test` to confirm.

Any key can also be set in one line, e.g. `/config theme cyan`,
`/config show_archived true`, `/config background_runner off`. Environment
variables (`NOXENTRA_AI_BASE_URL`, `NOXENTRA_AI_MODEL`,
`NOXENTRA_AI_KEY`, `NOXENTRA_AI_PROVIDER`) always win over `config.json`.

---

## 7. Add a GitHub token for `/find` (`/config github`)

Optional. It buys one thing: GitHub's search rate limit goes from **10 to 30
requests per minute**. The token needs **no scopes and no permissions at all** —
never grant it any.

1. Check your current state:

   ```
   /config github
   ○ GitHub  no token configured — unauthenticated search is 10 req/min
   ```

   noxentra then prints the exact steps. They are:

2. GitHub → your profile picture → **Settings**
3. Left sidebar → **Developer settings**
4. **Personal access tokens → Fine-grained tokens → Generate new token**
5. Name it (e.g. `noxentra-find`) and pick an expiration.
6. Resource owner: yourself. Repository access: **leave the default — do NOT
   select any repositories.**
7. Permissions: **select none at all.** (GitHub: *"Tokens always include
   read-only access to all public repositories on GitHub."*)
8. Generate the token and copy it.
9. Add it to `~/.noxentra/.env` (the file is already `chmod 600`):

   ```
   NOXENTRA_GITHUB_TOKEN=ghp_your-token-here
   ```

10. Verify:

    ```
    /config github
    ✓ GitHub token OK  token OK — search limit 30 req/min
    ```

Classic tokens work too: **Developer settings → Tokens (classic) → Generate new
token → tick NO scopes at all.** `GITHUB_TOKEN` / `GH_TOKEN` from your
environment are picked up as well. The token is never echoed back and is only
ever sent to `api.github.com`.

---

## 8. Run tools in background panes

Long scans shouldn't block your console. If **tmux** is installed, noxentra
keeps one detached session called `noxentra` and gives each background job its
own labeled window.

1. Add ` &` to a `/run`:

   ```
   /run nmap -sV -oA scan 10.0.0.5 &
   ▶ started 'nmap' in background — /attach to view
   ```

   A bare `/run nmap &` opens a shell already `cd`'d into the tool's directory,
   with the tool's first cheatsheet command typed in as a comment.

2. See what's running — the status line under the prompt shows `▶ N running`, and:

   ```
   /panes          (alias /jobs)
     nmap (window 0)
   ```

3. Watch one: `/attach` — this hands your terminal to tmux. Press `Ctrl-b` then
   `d` to detach and come back to the console.
4. Stop one, or all: `/kill nmap` · `/kill all`.

No tmux? Nothing breaks — noxentra says so and opens the tool inline instead.
Turn backgrounding off entirely with `/config background_runner off`.

---

## 9. TUI engagements, pipelines & findings (`/engage`, `/report`)

1. Open **`/engage`** from the `/` command palette.
2. Select **`＋ Create new engagement…`** (or press `n`) to enter an engagement name,
   comma-separated targets (e.g. `75.2.60.5, https://devteampro.com/`), and optional
   `scope_in` / `scope_out` globs.
3. Pick a pipeline (`recon`, `full_recon`, `web_enum`, `dns_enum`, `web_deep`,
   `passive_urls`, `tls_recon`, `cloud_scan`, `container_scan`, `iac_scan`, `k8s_scan`, `secret_scan`, `sast_scan`). Each row shows its
   pre-flight readiness (`X/Y ready` on `PATH`); pipelines with `0` installed tools are
   flagged before launch.
4. Confirm authorization, then watch live streamed output in the panel (`c` cancels
   mid-run). Re-running or chaining pipelines merges, deduplicates, and diffs findings
   (`+N new, M total`) into `findings.json`.
5. Open **`/report`** to:
   - Export **`report.md`**, **`report.html`** (self-contained with severity cards and
     client-side filtering), or **`report.sarif.json`** (SARIF v2.1.0). The Markdown
     report also includes prioritized risks, compliance coverage, remediation
     tracking, and OSI layer coverage.
   - Select **Browse findings** to search across severity, tool, target, or name and
     press `Enter` to inspect full `details` and raw output.
   - Run opt-in **AI Summary** or **AI Report Draft** (`report.draft.md`).

---

## 10. Headless mode: engagements, pipelines, reports

The same catalog and orchestrator drive a non-interactive CLI for scripts and CI,
normalizing output from `nmap`, `subfinder`, `dnsx`, `tlsx`, `httpx`, `nuclei`,
`gobuster`, `ffuf`, `feroxbuster`, `whatweb`, `gau`, `katana`, `trivy`, and `grype` into `findings.json`:

```bash
# discover pipelines or existing engagements (no --engagement needed)
noxentra --list-pipelines
noxentra --list-engagements

# create/update an engagement with comma-separated targets and exclusions
noxentra --engagement acme --targets example.com,10.0.0.1 --scope-out admin.example.com --pipeline full_recon

# or pass a file of targets / exclusions, one per line
noxentra --engagement acme --targets ./scope.txt --scope-out ./exclude.txt --pipeline recon

# export Markdown, HTML, SARIF, or all formats at once
noxentra --engagement acme --report --format all

# opt-in AI passes over the REAL findings only
noxentra --engagement acme --ai-summary
noxentra --engagement acme --ai-report     # writes report.draft.md

# DNS security intelligence (no engagement needed except snapshot/diff)
noxentra dns records example.com
noxentra dns security example.com      # DNSSEC, SPF/DMARC/DKIM, delegation, dangling CNAMEs
noxentra dns nameservers example.com   # also: dnssec, delegation, dkim, lookup
noxentra dns snapshot example.com --engagement acme
noxentra dns diff example.com --engagement acme

# OSI layer intelligence
noxentra osi layers
noxentra osi tools --layer L4 --protocol TCP
noxentra osi coverage --engagement acme
```

`--engagement` is required for all headless flags other than `--list-pipelines` and
`--list-engagements`. Out-of-scope targets are flagged and logged before anything runs.
`--ai-summary` and `--ai-report` only ever summarize findings that exist — the
deterministic `report.md` is never overwritten by the AI draft.

---

## 11. Intelligence, AppSec & ecosystem commands

These commands run in the headless CLI. Anything that reads or writes engagement
state needs `--engagement <name>`; the read-only checks (DNS lookups, OSI layers,
capabilities, `template list`, `plugin list`, and `monitor list`/`due`) do not.

### DNS security

```bash
noxentra dns records example.com        # A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, SRV, PTR, DS, DNSKEY
noxentra dns security example.com       # DNSSEC, SPF/DMARC/DKIM, delegation, dangling CNAMEs
noxentra dns nameservers example.com
noxentra dns dnssec example.com
noxentra dns delegation example.com
noxentra dns dkim example.com
noxentra dns snapshot example.com --engagement acme   # save the current zone state
noxentra dns diff example.com --engagement acme       # compare with the saved snapshot
```

`security` is the combined audit. `snapshot`/`diff` store state under the
engagement, so later runs show added and removed records.

### OSI layers, capabilities & correlation

```bash
noxentra osi layers
noxentra osi tools --layer L4 --protocol TCP
noxentra osi coverage --engagement acme

noxentra capabilities                       # every capability with matching tool counts
noxentra capabilities subdomain-enum dns-resolution    # rank tools that satisfy both

noxentra correlate --engagement acme        # group findings by CVE, host, or duplicate evidence
noxentra workflow next --engagement acme    # deterministic next steps from real findings
```

`osi coverage` marks each layer L1–L7 as `assessed`, `unassessed`, or
`local_physical_only` based on findings you actually collected. `capabilities`
selects tools by operator intent, not a hardcoded tool list. `correlate` collapses
fragments from several tools into one issue per root cause, and `workflow next`
returns follow-up commands without executing them.

### AppSec artifacts

```bash
noxentra appsec ./artifacts --engagement acme
```

Point it at a file or directory. It recognizes Semgrep SAST (`*semgrep*.json`),
Trivy (`*trivy*.json`), OSV/SCA (`*osv*.json`, `*vulns*.json`), Gitleaks
(`*gitleaks*.json`), CycloneDX SBOMs, and CI workflow files, then normalizes them
into the same `findings.json` schema used by the scanners. The summary reports
artifact counts, components, license violations, and dependency-path depth.

### API surface

```bash
noxentra api inventory openapi.json     # endpoints, categories, auth matrix, sensitive parameters
noxentra api graphql schema.graphql     # queries, mutations, subscriptions
noxentra api grpc service.proto         # services, methods, streaming calls
noxentra api diff old.json new.json     # auth regressions, added/removed endpoints
noxentra api jwt "$TOKEN"               # algorithm, claims, expiry
```

Everything is parsed offline — no requests to the target. `inventory` accepts
OpenAPI/Swagger and Postman collections. Add `--engagement acme` to merge the
resulting findings into the engagement; without it the commands only print them.

### Traffic analysis

```bash
noxentra traffic pcap capture.pcap --engagement acme
noxentra traffic zeek ./zeek-logs/ --engagement acme
```

Reads classic PCAP or Zeek TSV logs with no third-party dependency and **never
sends traffic**. It summarizes DNS queries, HTTP requests, TLS ClientHellos and
flows, and flags DNS tunneling, suspicious beaconing, cleartext credentials, and
obsolete TLS versions. Without `--engagement` it only prints the summary.

### Compliance

```bash
noxentra compliance report --engagement acme
```

Writes `compliance.md` and prints a per-framework summary. Frameworks are OWASP
Top 10, OWASP API Top 10, CWE, MITRE ATT&CK, NIST 800-53, and CIS. This reports
control **touch points evidenced by findings** — an empty framework means no
collected evidence mapped to it, never "compliant".

### Continuous monitoring

```bash
noxentra monitor baseline --engagement acme
noxentra monitor changes --engagement acme
noxentra monitor changes --engagement acme --notify-webhook "$WEBHOOK"
noxentra monitor trend --engagement acme
noxentra monitor schedule nightly --engagement acme --every-hours 24 --pipeline recon
noxentra monitor list
noxentra monitor due
```

`baseline` snapshots assets, findings, and DNS. `changes` diffs the current state
against that baseline (new/resolved findings, added/removed/changed assets, DNS
changes) and records a trend point under `~/.noxentra/monitoring/`. `schedule`
stores recurring check metadata only — combine `due` with your scheduler and call
`monitor.mark_ran()` from the Python API if you automate the run. `--notify-webhook`
posts a secret-redacted summary: Slack and Teams URLs get their native payloads,
and every other URL gets generic JSON.

### Templates

```bash
noxentra template list
noxentra template run appsec-review --engagement acme
```

Built-ins: `external-recon`, `web-review`, `api-review`, `cloud-review`,
`appsec-review`, and `lab-full`. Each runs existing pipelines in order with a
fixed profile. Add your own JSON or YAML file to `~/.noxentra/templates/`:

```yaml
name: my-review
pipelines: [recon, web_enum]
profile: safe_active
checks: [dns, assets]
```

### Plugin SDK

```bash
noxentra plugin list
noxentra plugin verify ./my-plugin
noxentra plugin install ./my-plugin --approve
noxentra plugin run ./my-plugin example.com --approve
```

A plugin is a directory with a `plugin.json` manifest (`name`, `version`,
`sdk_version`, `entry`, `binary`, `sha256`, optional `risk_level` and
`capabilities`) and an entry module exposing an `adapter` object with
`build_argv(target)` and `parse_output(raw, timestamp)`. Installation and
execution both require `--approve`; the entry digest is verified before import,
the argv must be a list, and shell metacharacters are rejected. Add
`--engagement acme` to `plugin run` to merge its findings into an engagement.

### Engagement export

```bash
noxentra export bundle --engagement acme
```

Writes `exports/noxentra-<engagement>-<UTC>.zip` containing the engagement record,
redacted findings, Markdown/HTML/SARIF reports, `compliance.md`, assets, evidence,
DNS snapshots, `manifest.json`, and `SHA256SUMS.txt`. Verify a bundle with
`export.verify_bundle()` from Python; findings are redacted, but bundled raw
evidence should still be handled as sensitive.

---

## Where things live

| Path | Contents |
|---|---|
| `~/.noxentra/config.json` | settings (`/config`) |
| `~/.noxentra/.env` | API key + GitHub token, mode 600 |
| `~/.noxentra/engagements/<name>/` | `engagement.json`, `findings.json`, `report.{md,html,sarif.json}`, `compliance.md`, `dns.<domain>.json`, `run.log`, `raw/`, `evidence/`, `exports/` |
| `~/.noxentra/found.yaml` | tools you kept from `/find` |
| `~/.noxentra/goals/<utc-timestamp>/` | `/goal` plan, run log, step output, normalized `findings.json` |
| `~/.noxentra/monitoring/` | monitoring baselines, trend history, schedules |
| `~/.noxentra/templates/` | user assessment templates (JSON/YAML) |
| `~/.noxentra/plugins/` | verified plugins installed with `--approve` |
| `~/.noxentra/tools/` | installed tools |
| `~/.noxentra/noxentra.log` | command/audit log |
| `~/.noxentra/history` | prompt history |

Related reading: [full tool catalog](TOOLS.md) ·
[operator playbook](../src/noxentra/skill/OPERATOR.md) (also `/skill`) ·
[SECURITY.md](../SECURITY.md) · [CONTRIBUTING.md](../CONTRIBUTING.md)
