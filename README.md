# FortiSec — Fortinet FW Security Audit

A small, offline tool that audits a **FortiGate firewall** from files you export
from it. It reads the exports, runs 53 security checks, and writes an easy-to-read
report. It never connects to the firewall or the internet, and it never copies
passwords or keys into the report.

```
    __|__|__|__|__|__|__|__|       _____               _     _  ____
    _|__|__|__|__|__|__|__|_      |  ___|  ___   _ __ | |_  (_)/ ___|   ___    ___
    __|__|__|__|__|__|__|__|      | |_    / _ \ | '__|| __| | |\___ \  / _ \  / __|
    _|__|__|__|__|__|__|__|_      |  _|  | (_) || |   | |_  | | ___) ||  __/ | (__
    __|__|__|__|__|__|__|__|      |_|     \___/ |_|    \__| |_||____/  \___|  \___|
    _|__|__|__|__|__|__|__|_
                                  Fortinet FW Security Audit  -  v1.0
```

---

## What it does

You give it one, two, or three export files from a FortiGate. It checks them
against known security best practices and known-exploited vulnerabilities, then
produces:

- a **report** you can open and read, and
- a short **summary in the terminal**.

The checks cover six areas:

| Area | What it looks at |
|---|---|
| **FW** | FortiOS version, known-exploited CVEs, support lifecycle, patch level |
| **MG** | Admin access, trusted hosts, MFA, passwords, SNMP, certificates |
| **VP** | SSL VPN and IPsec VPN: MFA, exposure, encryption, who can connect |
| **PO** | Firewall policies: exposed ports, overly broad rules, logging, clean-up |
| **SS** | Security profiles: AntiVirus, IPS, web/DNS filter, SSL inspection |
| **LG** | Logging, backup, time sync, HA, FortiManager |

---

## What's in this project

| File | What it is |
|---|---|
| `fgt_audit.py` | The scanner. This is the program you run. |
| `fw_audit_agent_instructions.md` | Guide for an **AI agent** to scan many firewalls (e.g. one per city) and merge the results. |
| `fw_audit_maintainer_skill.md` | Guide for an **AI agent** to keep the tool current (add new CVEs, update dates, add checks). |
| `README.md` | This file. |

You only need `fgt_audit.py` to run an audit. The two `.md` guides are for when
you want an AI assistant to help (see **Using it with AI**).

---

## Requirements

- **Python 3.8 or newer.** That's it.
- No libraries to install — it uses only Python's standard library.
- Works on macOS, Linux and Windows.

Check your Python:

```bash
python3 --version
```

---

## Install

```bash
git clone <repository-url>
cd <repository-folder>
```

(Replace `<repository-url>` with the actual address. Once cloned, the tool is
ready — there is nothing to build or install.)

---

## The files it scans

You export these from the FortiGate (any one, two, or all three):

| # | File | Format | FortiGate source |
|---|---|---|---|
| 1 | **Config backup** | `.conf` (plain text) | System → export the configuration backup |
| 2 | **FW policy list** | `.json` | Policy & Objects → export the policy list |
| 3 | **Security Posture** | `.json` | Security Fabric → export the Security Rating |

**You do not need all three.** The tool runs with whatever you give it. Checks
that need a file you did not provide are simply marked *"not assessed"* in the
report — they are not counted as passed or failed. The report clearly states
which files were scanned and which were missing.

> Tip: export the config **without a password** (an encrypted backup can't be
> read). The tool never stores or shows passwords, keys or hashes.

---

## Quick start

Run an audit with all three files:

```bash
python3 fgt_audit.py --config fw.conf --policies policyList.json --rating security_rating.json --out audit_report
```

This creates **`audit_report.html`** and **`audit_report.json`**, and prints a
summary in the terminal. Open the `.html` file in any web browser to read the
report.

### Only have one file? That's fine:

```bash
# config only
python3 fgt_audit.py --config fw.conf --out audit_report

# policy list only
python3 fgt_audit.py --policies policyList.json --out audit_report

# Security Posture only
python3 fgt_audit.py --rating security_rating.json --out audit_report
```

### See all the checks without running an audit:

```bash
python3 fgt_audit.py --list-checks
```

---

## The report

Each run produces two files (use `--out <name>` to choose the name):

- **`<name>.html`** — the report for people. Open it in a browser. It shows a
  summary, a "fix first" list, every finding with evidence and how to fix it, a
  full policy table, and which files were scanned.
- **`<name>.json`** — the same results in a machine-readable form, handy for
  other tools or for merging reports.

A finding can be: **failed** (with a severity), **needs review** (a person must
decide), **not assessed** (the files didn't contain the needed info), **passed**,
or **not applicable**.

---

## Options

| Option | What it does |
|---|---|
| `--config <file>` | FortiGate configuration backup (`.conf`) |
| `--policies <file>` | Policy list export (`.json`) |
| `--rating <file>` | Security Rating / Posture export (`.json`) |
| `--out <name>` | Output name without extension (default: `fgt_audit_<hostname>_<date>`) |
| `--format html,json` | Which reports to write (default: both) |
| `--as-of YYYY-MM-DD` | Date used for expiry/lifecycle checks (default: today) |
| `--vdom <name>` | Which VDOM to audit in a multi-VDOM backup (default: root) |
| `--fortios-version X.Y.Z` | Set the FortiOS version when you have no config file |
| `--kb <file.json>` | Override entries of the built-in knowledge base |
| `--fail-on critical\|high\|medium\|low` | Exit with code 2 if a failure at that level or worse is found (useful in pipelines) |
| `--list-checks` | Print the full list of checks and exit |
| `--debug` | Show the full error if a check crashes |

See everything with:

```bash
python3 fgt_audit.py --help
```

---

## Using it with AI

Two guide files let an AI assistant do the heavy lifting. Point your AI agent at
the relevant guide and the firewall exports.

### 1. Audit many firewalls and merge the results
Guide: **`fw_audit_agent_instructions.md`**

Put each firewall's exports in its own folder (for example, one folder per city).
The AI agent then:

1. looks in every folder and finds the config / policy / posture files,
2. runs `fgt_audit.py` on whatever is present in each folder,
3. writes a report named **`Final`** into that same folder,
4. tells you which files were scanned and which were missing per folder, and
5. merges all the per-folder reports into **one Word (`.docx`) document**, make and use your own skill template for merging since agent reads from it.

### 2. Keep the tool up to date
Guide: **`fw_audit_maintainer_skill.md`**

Security facts change. This guide tells an AI agent how to:

- add new known-exploited CVEs and update FortiOS version/support dates, and
- add new checks or adjust existing ones,

then verify the change still works. It's grounded in how `fgt_audit.py` is built,
so the agent makes correct, safe edits.

---

## Good to know

- **Offline and read-only.** The tool never talks to the firewall or the network.
  It only reads the files you give it.
- **No secrets in the report.** Passwords, keys and hashes are never written out.
- **Still confidential.** The report does name accounts, addresses and policies,
  so treat it as sensitive.
- **Knowledge base has a date.** Version and CVE checks use a built-in knowledge
  base with a review date (shown in the report). A flaw published after that date
  won't be known until the knowledge base is updated (see guide #2 above).

---

## Example

```bash
# audit a single device, name the report after the site
python3 fgt_audit.py \
    --config office-fw.conf \
    --policies office-policies.json \
    --rating office-rating.json \
    --out Office-Final

# open Office-Final.html in your browser
```
