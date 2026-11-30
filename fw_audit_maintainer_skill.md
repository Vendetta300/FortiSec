# Skill: FortiSec Audit Tool Maintainer (Knowledge Base + Checks)

A skill for an AI agent that **keeps `fgt_audit.py` current**: it updates the
built-in knowledge base (versions, dates, known-exploited CVEs, thresholds) and
modifies the script directly (adds or edits checks and their proof blocks).

This is a *maintenance* skill. It is separate from the run/merge skill in
`fw_audit_agent_instructions.md`, which only *runs* audits. Use this one when
the facts age or the check set needs to change.

- **Target file:** `fgt_audit.py` (single file, Python 3.8+, standard library only).
- **Do not add third-party dependencies.** No `pip install`. If a change needs a
  library outside the standard library, stop and ask.
- **Never write secrets into the report or the code.** Secrets are masked by the
  tool's proof engine; keep it that way (see "Safety rules").

---

## Contents

1. When to use this skill
2. Safety rules (read first)
3. Part A — Update the knowledge base
4. Part B — Modify the script (add / edit a check)
5. The `Device` object: helper reference for check authors
6. Verification (always run before you finish)
7. Where the facts come from (sources)
8. Appendix A — Current check catalog
9. Appendix B — Reference material (10 misconfigurations, tools, adaptable code)

---

## 1. When to use this skill

Use it when any of these happen:

- A new FortiOS CVE lands on CISA's KEV catalog or a Fortinet PSIRT advisory.
- Fortinet publishes new release dates, a new patch, or a lifecycle extension.
- A branch reaches End of Engineering Support / End of Support.
- A new FortiGate hardware model's End of Support date is known.
- A new class of misconfiguration should become a check, or an existing check's
  logic/severity/wording needs to change.
- A threshold (password length, idle timeout, cert warning window) must change.

Two update paths exist and both are in scope:

| Change | Edit in `fgt_audit.py` (`KB` dict) | `--kb overlay.json` (no code change) |
|---|---|---|
| New CVE, new patch, new date | yes (permanent) | yes (temporary / per-run) |
| New or changed check logic | **only here** | not possible |

Prefer editing `KB` in the script for permanent changes so every run and every
report is consistent. The `--kb` overlay is for quick or site-specific tweaks.

---

## 2. Safety rules (read first)

1. **Bump `KB["kb_date"]`** to today on every knowledge-base change. Report text
   ("knowledge base dated …") and several checks read this date. If you forget,
   the report claims freshness it does not have.
2. **Standard library only.** The tool imports `argparse, base64, datetime,
   html, ipaddress, json, os, re, sys`. Do not add others.
3. **Never emit secrets.** The proof engine masks `password`, `psksecret`,
   `private-key`, etc. (see `Device.SECRET_KEYS`) and `ENC …` blobs. When you
   quote config in a new proof, use `d.cite(...)` — it masks for you. Never build
   evidence strings that contain a raw secret value.
4. **Keep the "defaults-aware" contract.** A FortiGate backup only lists settings
   that differ from the default. Every check that reads a setting must assume the
   correct FortiOS default when it is absent, and say so in its evidence.
5. **One broken check must not break the audit.** Checks run inside a
   `try/except` and degrade to "not assessed" on error. Do not rely on that —
   write defensively (`.get`, `aslist(...)`, guard `d.version`), but know it is
   there. Use `--debug` to see tracebacks while developing.
6. **Make scoped edits.** Change the `KB` entry or the one check you are asked to
   change. Do not reformat or "tidy" unrelated code.
7. **`--kb` overlay is a shallow, top-level merge.** `main()` does
   `kb = dict(KB); kb.update(load_json(a.kb))`. So an overlay key *replaces* the
   whole value for that key. To add one CVE via overlay you must supply the
   **entire** `kev` list; to change one branch you must supply the **entire**
   `branches` dict. In-script edits do not have this limitation — prefer them for
   anything partial.

---

## 3. Part A — Update the knowledge base

The knowledge base is the `KB = { ... }` dict in **Section 1** of `fgt_audit.py`.
It is the only part that ages. Keys and how to update each:

### `kb_date`
The review date. **Set it to today on every change.**
```python
"kb_date": "2026-11-30",
```

### `branches` — FortiOS lifecycle and newest patch
One entry per branch: `ga` (general availability), `eoes` (End of Engineering
Support), `eos` (End of Support), `latest` (newest patch released).
```python
"7.4": {"ga": "2023-05-11", "eoes": "2027-05-11", "eos": "2028-11-11", "latest": "7.4.14"},
```
- **New patch released:** bump `latest` (e.g. `7.4.13` → `7.4.14`). Drives FW-04.
- **New branch (e.g. 8.2):** add a full entry. Dates come from Fortinet's product
  lifecycle page. FW-01/02/04/06 read these.
- Keep dates as `YYYY-MM-DD` strings; the tool parses them with `parse_date`.

### `kev` — FortiOS flaws on CISA's Known Exploited Vulnerabilities list
A list of dicts. Adding one entry is the most common update.
```python
{"cve": "CVE-2026-XXXXX", "name": "Short human description of the flaw", "area": "sslvpn",
 "affected": {"7.6": [0, 5], "7.4": [0, 10], "7.2": [0, 12]}},
```
- `area` ∈ `sslvpn | mgmt | forticloud-sso | capwap | fgfm | cli`. It controls
  exposure reasoning (e.g. an `sslvpn` flaw is noted as not reachable when SSL VPN
  is off). If a flaw fits none, pick the closest and keep the set small.
- `affected` maps **branch → `[first_patch, last_patch]`** (inclusive, patch =
  the third version number). `[0, 4]` means `x.y.0`–`x.y.4`. Use **`[0, 999]`**
  to mean "every release of that branch" (no fix in-branch; must move branch).
- The report auto-shows the fix as "fixed in `<branch>.<last+1>`" or, for `999`,
  "no fix in this branch, move to a newer one". Drives FW-01 (and VP-02, FW-03,
  MG-04 via `kev_hits(d, {area})`).

### `symlink_fix` — first release per branch that removes the April 2025 SSL VPN symlink
```python
"symlink_fix": {"7.6": "7.6.2", "7.4": "7.4.7", "7.2": "7.2.11", "7.0": "7.0.17", "6.4": "6.4.16"},
```
Drives FW-03. Add a branch key when Fortinet documents its fix release.

### `pbkdf2_min` — first release per branch storing admin passwords as PBKDF2
```python
"pbkdf2_min": {"7.6": "7.6.1", "7.4": "7.4.8", "7.2": "7.2.11"},
```
Drives MG-08.

### `sslvpn_tunnel_removed` — the release SSL VPN tunnel mode disappears
```python
"sslvpn_tunnel_removed": "7.6.3",
```
Drives VP-03 and `sslvpn_enabled()`.

### `hardware_eos` — hardware End of Support by model code
Empty by default (the report then asks the operator to confirm). Add entries as
dates become known. The model code is read from the backup header (e.g. `FG200F`).
```python
"hardware_eos": {"FG100D": "2022-08-18", "FG100F": "2029-09-30"},
```
Drives FW-02.

### `risky_ports` — ports that should never face the internet
Nested `tcp` / `udp` maps of `port: "label"`.
```python
"tcp": {..., 2375: "Docker API", 2379: "etcd"},
```
Drives PO-01 and MG-01 (VIPs). Add an emerging ransomware/scanner target here.

### `wf_must_block` — FortiGuard web-filter categories SS-04 expects blocked
`category_id: "label"` (ids are FortiGuard category numbers, as strings).
```python
"wf_must_block": {"26": "Malicious Websites", "61": "Phishing", "88": "Dynamic DNS",
                  "90": "Newly Observed Domain", "91": "Newly Registered Domain"},
```

### Thresholds and name list
Plain scalars / a list. Change the number; the dependent check picks it up.
```python
"max_admin_timeout_min": 15, "max_lockout_threshold": 5, "min_lockout_seconds": 60,
"min_password_length": 12, "cert_warn_days": 60, "cert_urgent_days": 30,
"stale_user_password_days": 365, "counter_window_days": 90,
"generic_admin_names": ["admin", "administrator", "root", "test", ...],
```

### Example: a complete KEV + patch update
A new SSL VPN RCE `CVE-2026-31337` is on the KEV list, fixed in 7.6.6 / 7.4.11,
and Fortinet shipped 7.6.6 as the newest 7.6 patch. Make three edits:
```python
# 1. bump the review date
"kb_date": "2026-11-30",
# 2. in "branches", bump the newest 7.6 patch
"7.6": {"ga": "2024-07-25", "eoes": "2028-07-25", "eos": "2030-01-25", "latest": "7.6.6"},
# 3. in "kev", add the entry (fixed in 7.6.6 -> last vulnerable patch is 7.6.5; 7.4.11 -> 7.4.10)
{"cve": "CVE-2026-31337", "name": "SSL VPN pre-auth RCE", "area": "sslvpn",
 "affected": {"7.6": [0, 5], "7.4": [0, 10]}},
```

---

## 4. Part B — Modify the script (add / edit a check)

Checks live in **Section 5** of `fgt_audit.py`. Each is one function with a
`@check(...)` decorator; the engine auto-discovers it, so there is **no central
list to register in**. An optional matching `@proof(...)` function in Section 5b
chooses which source lines to quote as evidence.

### The `@check` decorator
```python
def check(cid, title, sev, why, how, needs=("config",), origin="catalog", rating=(), fix=""):
```
- `cid` — unique id `"<CAT>-NN"`. **`<CAT>` must be one of** `FW, MG, VP, PO, SS,
  LG` (the keys in `CATEGORIES`). Use the next free number in that category.
- `title` — the failing condition, stated plainly.
- `sev` — default severity: `"critical" | "high" | "medium" | "low"`.
- `why` — one or two sentences: why it matters.
- `how` — how the check decides, naming the config sections / exports it reads.
- `needs` — tuple of inputs required. Tokens: `"config"`, `"policies"` (config
  **or** policy export), `"export"` (policy export specifically), `"rating"`,
  `"version"`. If a needed input is absent, the engine reports the check as
  "not assessed" and never calls your function.
- `origin` — `"catalog"` (from the agreed catalog) or `"added"` (extra check).
- `rating` — tuple of Security Rating control names that look at the same thing;
  shown beside the result and auto-cited.
- `fix` — remediation text. Lines that look like CLI (`config`, `set`, `edit`,
  `end`, two-space indent) render as a code block in the report.

### The function and its return value
The function receives the `Device` `d` and returns one result helper:
```python
ok(summary, evidence=())        # passed
fail(summary, evidence=(), sev=None, note="")   # failed; sev overrides the default
review(summary, evidence=(), sev=None, note="") # facts gathered, needs a human decision
manual(summary, evidence=())    # the files cannot answer this
na(summary, evidence=())        # feature not in use, check does not apply
```
- `evidence` is a list of strings (falsy items are dropped, so
  `cond and "text"` is a common idiom).
- Override severity to fit the finding with `fail(..., sev="high", note="Lowered: …")`.
  Always explain a non-default severity in `note`.
- **State the assumed default** when a setting is absent, e.g.
  `d.val("system global", "x", "disable")` and mention "(FortiOS default)" in evidence.

### The matching `@proof`
```python
@proof("MG-15")
def _p_mg15(d, r):
    d.cite("system global", keys=["strong-crypto"],
           note="No strong-crypto line means the FortiOS default applies.")
```
- Register with `@proof("ID")` (or `@proof("ID1", "ID2")` to share one function).
- Use `d.cite(section, entries=, keys=, note=, deep=, max_entries=)` and friends
  (`cite_policies`, `cite_policy_rows`, `cite_rating`, `cite_header`, `cite_note`).
  These copy the exact file lines with line numbers and **mask secrets**.
- A proof is optional. Even without one, the engine auto-cites the backup header
  (for `version` checks), any policies named `#id` in the evidence, and the mapped
  `rating` controls.

### Worked example — add MG-15 "strong-crypto not enforced"
Place the check next to the other `MG` checks (Section 5, Management access), and
the proof next to the other `@proof` functions (Section 5b):
```python
@check("MG-15", "Strong cryptography not enforced for the FortiGate's own TLS/SSH services", "medium",
       "With strong-crypto off, the device still negotiates weak TLS ciphers and SSH algorithms on its admin, SSL VPN and other local services.",
       "'system global' strong-crypto (FortiOS default is disable on older builds).",
       origin="added", rating=(),
       fix="config system global\n    set strong-crypto enable\nend")
def mg15(d):
    state = d.val("system global", "strong-crypto", "disable")
    ev = ["system global strong-crypto: %s%s." % (state, "" if "strong-crypto" in d.sec("system global") else " (FortiOS default, not set)")]
    if state == "enable":
        return ok("strong-crypto is enabled.", ev)
    return fail("strong-crypto is disabled, so weak ciphers are still offered.", ev)
```
```python
@proof("MG-15")
def _p_mg15(d, r):
    d.cite("system global", keys=["strong-crypto"],
           note="No strong-crypto line means the FortiOS default (disable) applies.")
```
Nothing else to wire. After saving, `--list-checks` shows `MG-15` under
"Management access and administrators", and the report includes it.

### Editing an existing check
- Changing wording/severity: edit the `@check` arguments or the `return` call.
- Changing logic: edit the function body; keep the same `cid`.
- Changing what it reads: update `needs` to match, or the engine may call it
  without the input it relies on.

---

## 5. The `Device` object: helper reference for check authors

`d` answers questions about the three inputs. The most useful members:

**Raw config access**
- `d.sec("system global")` → dict of one section (`{}` if absent).
- `d.val("system global", "hostname", default)` → one value.
- `d.table("firewall policy")` / `d.table("system admin")` → `{entry: {settings}}`.
- `aslist(v)` → normalise a FortiOS value (str or list) to a list.

**Identity / version**
- `d.version` (tuple like `(7,4,13)` or `None`), `d.branch` (`"7.4"`), `d.model`,
  `d.hostname`, `d.build`. Guard `if d.version:` before indexing.
- `d.has_cfg`, `d.has_export`, `d.has_rating` — which inputs are present.
- `d.kb` — the knowledge base (read thresholds via `d.kb["..."]`).

**Interfaces / zones**
- `d.ifaces` → `{name: {ip, access(set), role, type, up, alias, mgmt, ...}}`.
- `d.wan_ifaces`, `d.sdwan_zones`, `d.zones`, `d.dialup_tunnels`, `d.s2s_tunnels`,
  `d.own_ips`.
- `d.intf_kind(name)` → `wan|sslvpn|dialup|s2s|any|internal`; `d.kinds(names)` → set.

**Addresses / services**
- `d.addr_networks(name)`, `d.is_all(names)`, `d.geo_countries(name)`.
- `d.service_ports(names)` → `(is_everything, {(proto,lo,hi)})`; `d.risky_services(names)`.

**Policies**
- `d.policies` (normalised list), `d.allow_policies(enabled_only=True)`,
  `d.plabel(p, with_bytes=True)`. Each policy dict has `id, name, enabled, action,
  srcintf, dstintf, srcaddr, dstaddr, service, groups, users, nat, log, schedule,
  profiles, ssl, bytes, ...`.

**VPN / auth**
- `d.sslvpn_enabled()`, `d.group_auth(group_name)`.

**Security Rating**
- `d.rating_result(control)`, `d.rating_failed_psirt()`, `d.rating_by_name`.

**KEV helpers (module-level)**
- `kev_hits(d, areas=None)` → KEV entries affecting `d.version`; `kev_line(d, k)`.

**Proof / cite (use inside `@proof`)**
- `d.cite(section, entries=None, keys=None, note="", deep=False, max_entries=8)`
- `d.cite_policies(ids, keys=, note=)`, `d.cite_policy_rows(ids, note=)`
- `d.cite_rating(controls, note=)`, `d.cite_header()`, `d.cite_note(text)`

---

## 6. Verification (always run before you finish)

From the project folder, after any edit:
```bash
# 1. it still parses
python3 -m py_compile fgt_audit.py

# 2. the catalog loads and new/edited check appears with the right id/category/severity
python3 fgt_audit.py --list-checks

# 3. it runs end to end on real inputs, with tracebacks on (catches check bugs that
#    would otherwise be silently swallowed into "not assessed")
python3 fgt_audit.py --config <city>/*.conf --policies <city>/*.json --rating <city>/*.json \
    --out /tmp/verify --debug

# 4. sanity-check the finding you changed in the JSON (status/severity/evidence)
python3 - <<'PY'
import json; r=json.load(open("/tmp/verify.json"))
print([f for f in r["findings"] if f["id"]=="MG-15"])
PY
```
For a pure KB change, also confirm the affected lifecycle/KEV checks moved as
expected (e.g. FW-01 now flags the new CVE) and that the report's "knowledge base
dated …" line shows the new `kb_date`.

Checklist:
- [ ] `py_compile` clean.
- [ ] `--list-checks` shows the change; id is unique; category prefix valid.
- [ ] A real scan with `--debug` runs without a traceback.
- [ ] The changed finding reads correctly (status, severity, evidence, fix).
- [ ] `kb_date` bumped (for any KB change).
- [ ] No new imports; no secret values in code or evidence.

---

## 7. Where the facts come from (sources)

When updating the KB, confirm against primary sources (use web search for current
data and cite what you used in the commit message):

- **CISA Known Exploited Vulnerabilities catalog** — whether a CVE is actually
  exploited in the wild (drives everything in `kev`).
- **Fortinet PSIRT advisories** (FortiGuard PSIRT) — affected versions, fixed
  releases, the `area`, and the human description.
- **Fortinet release notes / product lifecycle page** — `ga/eoes/eos/latest`
  dates and hardware End of Support.

Record the source and date in the change note so the next maintainer can re-verify.

---

## 8. Appendix A — Current check catalog

The authoritative list is the decorated functions in the script; this table is a
human-readable mirror. Keep it in sync when you add or change a check. Severity is
the catalog default (the report may raise/lower it per device).

### FortiOS lifecycle (FW)
| ID | What we check | Severity |
|---|---|---|
| FW-01 | FortiOS version affected by a vulnerability on CISA's KEV list | Critical |
| FW-02 | FortiOS release past End of Support, or hardware past its End of Support | Critical |
| FW-03 | Ever ran SSL VPN on a vulnerable release, not upgraded past the April 2025 symlink | Critical |
| FW-04 | FortiOS not on the latest patch of its branch | High |
| FW-05 | FortiCare or FortiGuard subscriptions expired | High |
| FW-06 | Automatic firmware upgrade on without a tested plan, or off with no schedule | Medium |

### Management access and administrators (MG)
| ID | What we check | Severity |
|---|---|---|
| MG-01 | Admin access (HTTPS/SSH/…) on an internet-facing interface | Critical |
| MG-02 | Administrators without trusted hosts | High |
| MG-03 | Administrator sign-in without MFA | High |
| MG-04 | FortiCloud SSO for admins enabled when not needed | High |
| MG-05 | Shared accounts, or everyone on super_admin | Medium |
| MG-06 | Default admin ports, no lockout threshold, or long idle timeout | Medium |
| MG-07 | SNMP v1/v2c with a default or guessable community | Medium |
| MG-08 | Legacy SHA-256 admin password hashes, or accounts with no password | High |
| MG-09 | Admin password policy missing or weak | Medium |
| MG-10 | HTTP or Telnet administration enabled on any interface | Medium |
| MG-11 | Admin accounts whose password already expired (unused) | Medium |
| MG-12 | USB auto-install of firmware and configuration enabled | Low |
| MG-13 | Secrets protected only by FortiOS's built-in key (private-data-encryption off) | Medium |
| MG-14 | Certificates for GUI/VPN/SAML expired or expiring | Medium |

### SSL VPN and IPsec VPN (VP)
| ID | What we check | Severity |
|---|---|---|
| VP-01 | SSL VPN or IPsec dial-up sign-in without MFA | Critical |
| VP-02 | SSL VPN enabled on a release affected by an SSL VPN KEV flaw | Critical |
| VP-03 | SSL VPN tunnel mode still used with no plan before 7.6.3 | High |
| VP-04 | VPN users can reach all internal networks | High |
| VP-05 | VPN access to broad LDAP/RADIUS groups or stale accounts | High |
| VP-06 | VPN portal/gateway open to every country | Medium |
| VP-07 | Site-to-site IPsec with weak PSK, aggressive mode or old ciphers | Medium |
| VP-08 | SSL VPN accepts TLS < 1.2, or SAML signs with SHA-1 | Medium |

### Firewall policy (PO)
| ID | What we check | Severity |
|---|---|---|
| PO-01 | VIPs/policies exposing RDP, SMB, SSH, DB or camera ports to the internet | Critical |
| PO-02 | Inbound policies with source all and service ALL | High |
| PO-03 | Flat internal network (segments can all reach each other) | High |
| PO-04 | Outbound allow-all policies with no security profiles | Medium |
| PO-05 | Unused (no hits), disabled, duplicate or shadowed policies | Low |
| PO-06 | Policies with no name, comment or owner | Low |
| PO-07 | Allow rules with source all, destination all and service ALL | High |
| PO-08 | Allow rules with logging off, or implicit deny not logged | Medium |
| PO-09 | Clear-text/legacy protocols allowed (Telnet, FTP, TFTP) or catch-all service | Low |
| PO-10 | Dial-up VPN policy whose source is not the tunnel's own pool | Low |
| PO-11 | WAN interface without a DoS policy | Low |

### Security profiles (SS)
| ID | What we check | Severity |
|---|---|---|
| SS-01 | AntiVirus and IPS not applied to the policies in use | High |
| SS-02 | FortiGuard updates not current | High |
| SS-03 | Certificate inspection only, no deep inspection for general web | Medium |
| SS-04 | Web filter not blocking malicious/phishing/newly-registered domains | Medium |
| SS-05 | DNS filter, botnet blocking and application control unused | Medium |
| SS-06 | Outbreak prevention or sandbox inspection off where licensed | Low |

### Logging, backup and FortiManager (LG)
| ID | What we check | Severity |
|---|---|---|
| LG-01 | Logs not sent to FortiAnalyzer, FortiCloud or a SIEM | High |
| LG-02 | FortiCloud/FortiCare accounts without MFA, or shared (manual) | High |
| LG-03 | No recent encrypted off-device configuration backup | Medium |
| LG-04 | No alerts for admin sign-ins, config changes or VPN failures | Medium |
| LG-05 | HA cluster out of sync, or failover never tested | Medium |
| LG-06 | FortiManager admin access and device trust not reviewed | Medium |
| LG-07 | Time not synchronized with NTP | Low |
| LG-08 | Logs sent to the collector without encryption | Medium |

---

## 9. Appendix B — Reference material

Background the agent can draw on when deciding whether a change is warranted and
where it belongs. Provided as examples/context; the script already implements most
of it. Content condensed and attributed for licensing compliance.

### B.1 Ten critical FortiGate misconfigurations → mapped to check IDs
From a field-audit write-up of the most common, confirmed FortiGate
misconfigurations (condensed). The CLI snippets are the remediations the authors
recommend; the last column shows where `fgt_audit.py` already covers it.

| # | Misconfiguration | Severity | Remediation (FortiOS CLI) | Covered by |
|---|---|---|---|---|
| 1 | Default admin account with no password | Critical | `config system admin / edit "admin" / set password <strong>` | MG-08, MG-09 |
| 2 | HTTP/Telnet management on WAN | Critical | `config system interface / edit "wan1" / set allowaccess ping https ssh` | MG-01, MG-10 |
| 3 | No trusted-host restriction for admins | High | `set trusthost1 10.10.10.0 255.255.255.0` | MG-02 |
| 4 | No MFA for admin logins | High | `set two-factor fortitoken / set fortitoken <serial>` | MG-03 |
| 5 | SSL VPN unpatched or needlessly exposed | Critical | disable if unused (`config vpn ssl settings / set status disable`) or restrict source IPs | VP-02, FW-03, VP-06 |
| 6 | Overly permissive any/any/any rules | High | replace with specific src/dst/service; enable UTM on allow rules | PO-07, PO-02 |
| 7 | Unused, shadow and redundant policies | Medium | review hit counts, delete after review | PO-05 |
| 8 | FortiGuard subscriptions expired | High | `diagnose autoupdate status` / renew | FW-05, SS-02 |
| 9 | Logging disabled or memory-only | Medium | enable disk logging + FortiAnalyzer/syslog, 180-day retention | LG-01, LG-03 |
| 10 | Firmware not updated / EOL FortiOS (6.0/6.2/6.4) | Critical | upgrade along Fortinet's supported path | FW-02, FW-01 |

If a future reference item is **not** in the right-hand column, that is the signal
to add a new check (Part B) or extend an existing one.

### B.2 Reference tools (prior art to borrow ideas from)
- **Forti-audit** — a broad FortiGate auditing toolkit. (Caveat the authors give:
  counters reset on a recent factory reset, so "unused rule" signals are unreliable
  right after one — the same reason `fgt_audit.py` reads a counter window from the
  last recorded upgrade in PO-05.)
- **PolicyCheck** — a policy analyzer (unused ACCEPT rules with zero bytes, ALL-ALL
  "critical" vs single-ALL "high" permissive rules, duplicate rules, rules missing
  logging) that emits a JSON report with prioritized recommendations. Maps to
  PO-01/02/05/07/08 here.
- **ObjectsCheck** — pings the IPs behind address objects to find dead objects and a
  network-health rate. Out of scope for an *offline* tool (it needs network access),
  but a good idea for a future online companion — do not add network calls to
  `fgt_audit.py`.
- **FCFAT (FortiGate Config File Audit Tool)** — a config-file compliance checker
  across Authentication & Access Control, Network & Firewall Security, Logging &
  Monitoring, and System Hardening (password policy, MFA, RBAC, SSHv2-only,
  explicit deny-all, least-privilege rules, centralized logging + retention,
  IPS/IDS logging, trusted management IPs, NTP, non-default SNMP, strong SSL VPN
  crypto). Useful as a checklist when expanding MG/PO/LG/SS coverage.

### B.3 Adaptable code pattern (external example)
An external policy-analyzer script (JSON policy export in, JSON findings out;
attributed to its author "XoTourLiff") classifies permissive rules like this —
the pattern worth reusing is the ALL-ALL vs single-ALL split and the byte-count
parse:
```python
def _extract_bytes_value(bytes_str):
    import re
    m = re.search(r'(\d+(?:\.\d+)?)', str(bytes_str))
    return float(m.group(1)) if m else 0

# per policy: src_any / dst_any / srv_any -> CRITICAL if all three, else HIGH
```
`fgt_audit.py` already does this more completely: byte parsing in `parse_bytes`
(decimal units, e.g. "258.87 MB"), permissive detection in PO-02/PO-07, and
unused/duplicate/shadow analysis in PO-05 — with a counter-window caveat and
config-vs-export reconciliation the simpler script lacks. Reuse ideas from such
tools, but implement them against the `Device` model, not as a parallel parser.
