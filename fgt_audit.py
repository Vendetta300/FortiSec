#!/usr/bin/env python3
"""
fgt_audit.py - offline FortiGate audit from three exports.

Inputs (any subset; checks that lack their input are reported as "not assessed"):
  --config    FortiGate configuration backup (.conf, plain text)
  --policies  Policy list exported from the GUI (JSON: Policy / Source / Bytes ...)
  --rating    Security Rating exported from the GUI (JSON: Security Control / Result ...)

Outputs: <out>.html (report for people), <out>.json (report for tools), console summary.

    python fgt_audit.py --config fw.conf --policies policyList.json \
                        --rating security_rating.json --out audit_report

Standard library only, Python 3.8+. Nothing is sent anywhere; no network access.
Password hashes, pre-shared keys and private keys are never written to the report.
"""
import argparse
import base64
import datetime as dt
import html
import ipaddress
import json
import os
import re
import sys

__version__ = "1.0"
TOOL_NAME = "Fortinet FW Security Audit"

BANNER = r"""
    __|__|__|__|__|__|__|__|       _____               _     _  ____
    _|__|__|__|__|__|__|__|_      |  ___|  ___   _ __ | |_  (_)/ ___|   ___    ___
    __|__|__|__|__|__|__|__|      | |_    / _ \ | '__|| __| | |\___ \  / _ \  / __|
    _|__|__|__|__|__|__|__|_      |  _|  | (_) || |   | |_  | | ___) ||  __/ | (__
    __|__|__|__|__|__|__|__|      |_|     \___/ |_|    \__| |_||____/  \___|  \___|
    _|__|__|__|__|__|__|__|_
                                  {name}  -  v{ver}
"""

# =============================================================================
# 1. KNOWLEDGE BASE - the only part that ages. Review it before each audit run,
#    or keep it in a JSON file and pass --kb file.json (same keys, merged over this).
#    Sources: Fortinet release notes, FortiGuard PSIRT advisories, CISA KEV catalog.
# =============================================================================
KB = {
    "kb_date": "2026-11-27",
    # FortiOS branches: lifecycle dates and newest patch.
    # 7.4 and 7.6 dates include the one-year extension from bulletin CSB-260330-1.
    "branches": {
        "8.0": {"ga": "2026-04-21", "eoes": "2029-04-21", "eos": "2030-10-21", "latest": "8.0.2"},
        "7.6": {"ga": "2024-07-25", "eoes": "2028-07-25", "eos": "2030-01-25", "latest": "7.6.7"},
        "7.4": {"ga": "2023-05-11", "eoes": "2027-05-11", "eos": "2028-11-11", "latest": "7.4.13"},
        "7.2": {"ga": "2022-03-31", "eoes": "2025-03-31", "eos": "2026-09-30", "latest": "7.2.14"},
        "7.0": {"ga": "2021-03-30", "eoes": "2024-03-30", "eos": "2025-09-30", "latest": "7.0.19"},
        "6.4": {"ga": "2020-03-31", "eoes": "2023-03-31", "eos": "2024-09-30", "latest": "6.4.16"},
        "6.2": {"ga": "2019-03-28", "eoes": "2022-03-28", "eos": "2023-09-28", "latest": "6.2.17"},
        "6.0": {"ga": "2018-03-29", "eoes": "2021-03-29", "eos": "2022-09-29", "latest": "6.0.18"},
    },
    # FortiOS flaws on CISA's Known Exploited Vulnerabilities list.
    # affected: branch -> [first_patch, last_patch]; [0, 999] means every release of the branch.
    # area: sslvpn | mgmt | forticloud-sso | capwap | fgfm | cli  (used to judge exposure)
    "kev": [
        {"cve": "CVE-2018-13379", "name": "SSL VPN path traversal (credential leak)", "area": "sslvpn",
         "affected": {"6.0": [0, 4], "5.6": [3, 7], "5.4": [6, 12]}},
        {"cve": "CVE-2020-12812", "name": "SSL VPN two-factor bypass by changing username case", "area": "sslvpn",
         "affected": {"6.4": [0, 0], "6.2": [0, 3], "6.0": [0, 9]}},
        {"cve": "CVE-2022-40684", "name": "Authentication bypass on the admin interface", "area": "mgmt",
         "affected": {"7.2": [0, 1], "7.0": [0, 6]}},
        {"cve": "CVE-2022-41328", "name": "Path traversal in CLI", "area": "cli",
         "affected": {"7.2": [0, 3], "7.0": [0, 9], "6.4": [0, 11], "6.2": [0, 999], "6.0": [0, 999]}},
        {"cve": "CVE-2022-42475", "name": "SSL VPN heap overflow (remote code execution)", "area": "sslvpn",
         "affected": {"7.2": [0, 2], "7.0": [0, 8], "6.4": [0, 10], "6.2": [0, 11], "6.0": [0, 15]}},
        {"cve": "CVE-2023-27997", "name": "SSL VPN pre-auth heap overflow (XORtigate)", "area": "sslvpn",
         "affected": {"7.2": [0, 4], "7.0": [0, 11], "6.4": [0, 12], "6.2": [0, 13], "6.0": [0, 16]}},
        {"cve": "CVE-2024-21762", "name": "SSL VPN out-of-bounds write (remote code execution)", "area": "sslvpn",
         "affected": {"7.4": [0, 2], "7.2": [0, 6], "7.0": [0, 13], "6.4": [0, 14], "6.2": [0, 15], "6.0": [0, 999]}},
        {"cve": "CVE-2024-23113", "name": "Format string in fgfmd (FortiManager protocol)", "area": "fgfm",
         "affected": {"7.4": [0, 2], "7.2": [0, 6], "7.0": [0, 13]}},
        {"cve": "CVE-2024-55591", "name": "Admin websocket authentication bypass (super-admin)", "area": "mgmt",
         "affected": {"7.0": [0, 16]}},
        {"cve": "CVE-2025-24472", "name": "Authentication bypass through CSF proxy requests", "area": "mgmt",
         "affected": {"7.0": [0, 16]}},
        {"cve": "CVE-2025-59718", "name": "FortiCloud SSO login bypass (SAML signature)", "area": "forticloud-sso",
         "affected": {"7.6": [0, 3], "7.4": [0, 8], "7.2": [0, 11], "7.0": [0, 17]}},
        {"cve": "CVE-2025-25249", "name": "Heap overflow in CAPWAP daemon cw_acd (remote code execution)", "area": "capwap",
         "affected": {"7.6": [0, 3], "7.4": [0, 8], "7.2": [0, 11], "7.0": [0, 17], "6.4": [0, 16]}},
        {"cve": "CVE-2026-24858", "name": "FortiCloud SSO authentication bypass (alternate path)", "area": "forticloud-sso",
         "affected": {"7.6": [0, 5], "7.4": [0, 10], "7.2": [0, 12], "7.0": [0, 18]}},
        {"cve": "CVE-2025-68686", "name": "SSL VPN symlink persistence patch bypass", "area": "sslvpn",
         "affected": {"7.6": [0, 1], "7.4": [0, 6], "7.2": [0, 999], "7.0": [0, 999], "6.4": [0, 999]}},
        {"cve": "CVE-2025-61624", "name": "CLI path traversal used to plant implants (needs admin login)", "area": "cli",
         "affected": {"7.6": [0, 4], "7.4": [0, 9], "7.2": [0, 999], "7.0": [0, 999], "6.4": [0, 999]}},
    ],
    # First release per branch that removes the April 2025 SSL VPN symlink at upgrade.
    "symlink_fix": {"7.6": "7.6.2", "7.4": "7.4.7", "7.2": "7.2.11", "7.0": "7.0.17", "6.4": "6.4.16"},
    # First release per branch that stores admin passwords as PBKDF2.
    "pbkdf2_min": {"7.6": "7.6.1", "7.4": "7.4.8", "7.2": "7.2.11"},
    # SSL VPN tunnel mode is gone from this release on.
    "sslvpn_tunnel_removed": "7.6.3",
    # Hardware End of Support by model code, e.g. {"FG100D": "2022-08-18"}. Empty = ask the operator.
    "hardware_eos": {},
    # Ports that should never face the internet (PO-01).
    "risky_ports": {
        "tcp": {21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "MS SQL",
                1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM",
                6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB", 554: "RTSP camera", 8000: "camera/DVR",
                37777: "Dahua DVR", 34567: "DVR"},
        "udp": {161: "SNMP", 69: "TFTP", 137: "NetBIOS"},
    },
    # FortiGuard web filter categories SS-04 expects to be blocked.
    "wf_must_block": {"26": "Malicious Websites", "61": "Phishing", "88": "Dynamic DNS",
                      "90": "Newly Observed Domain", "91": "Newly Registered Domain"},
    # Thresholds.
    "max_admin_timeout_min": 15, "max_lockout_threshold": 5, "min_lockout_seconds": 60,
    "min_password_length": 12, "cert_warn_days": 60, "cert_urgent_days": 30,
    "stale_user_password_days": 365, "counter_window_days": 90,
    # Account names that look shared rather than personal (MG-05).
    "generic_admin_names": ["admin", "administrator", "root", "test", "temp", "support", "backup", "fortinet",
                            "redteam", "pentest", "audit", "monitor", "noc", "soc", "it", "helpdesk", "service"],
}

SEVERITIES = ["critical", "high", "medium", "low"]
STATUSES = ["fail", "review", "manual", "pass", "na"]
STATUS_LABEL = {"fail": "Failed", "review": "Needs review", "manual": "Not assessed", "pass": "Passed",
                "na": "Not applicable"}
CATEGORIES = [
    ("FW", "FortiOS lifecycle"),
    ("MG", "Management access and administrators"),
    ("VP", "SSL VPN and IPsec VPN"),
    ("PO", "Firewall policy"),
    ("SS", "Security profiles"),
    ("LG", "Logging, backup and FortiManager"),
]
CATEGORY_INTRO = {
    "FW": "This section asks whether the FortiOS release on the device is still safe to run. It checks if the version is affected by a "
          "flaw attackers are already exploiting, if the branch and the hardware are still supported, if the device is on the newest patch, "
          "if the support subscriptions are valid, and if someone owns the upgrade schedule. The version is read from the first line of "
          "the backup; release dates and known-exploited flaws come from the knowledge base inside the script.",
    "MG": "This section asks who can administer the FortiGate and from where. It checks which interfaces accept admin logins, whether "
          "accounts are limited to trusted addresses and protected by MFA, how admin passwords are stored and enforced, and whether shared "
          "or unused accounts, default ports, SNMP, USB auto-install or expiring certificates leave a gap. Everything is read from the "
          "configuration backup.",
    "VP": "This section covers remote access and tunnels. It checks how VPN users prove who they are, whether the SSL VPN is exposed to "
          "known-exploited flaws or will be removed by the next upgrade, what VPN users can reach once connected, which countries can reach "
          "the VPN, and whether IPsec tunnels still accept old algorithms.",
    "PO": "This section reviews the rule base. It checks what is published to the internet, which rules are wider than they need to be, "
          "how internal segments are separated, which rules pass traffic without inspection or logging, and which rules are unused, "
          "duplicated or undocumented. The rules come from the configuration backup; traffic volumes come from the policy list export.",
    "SS": "This section asks whether the protection that is licensed is actually switched on where traffic flows. It checks AntiVirus, "
          "IPS, web filter, DNS filter, application control and SSL inspection on the policies in use, and whether FortiGuard signature "
          "updates are scheduled.",
    "LG": "This section asks what would be left to work with after an incident or a hardware failure. It checks where logs are sent and "
          "how, which events raise an alert, whether backups and time synchronisation are in place, and how high availability and central "
          "management are set up. Some of these are procedures rather than settings, so several results ask for a manual check.",
}

# What each result on the check map means. (key, css classes of the sample box, label, meaning)
RESULT_LEGEND = [
    ("critical", "fail sev-critical", "Critical", "Failed. The weakness can be used directly, usually from the internet, or hands over control of "
     "the firewall or the network behind it. Fix these first."),
    ("high", "fail sev-high", "High", "Failed. A serious weakness that needs one more thing to go wrong before it is used, such as a stolen "
     "password or access from an allowed address. Fix these next."),
    ("medium", "fail sev-medium", "Medium", "Failed. It weakens protection or visibility but is not a way in by itself. Plan the fix."),
    ("low", "fail sev-low", "Low", "Failed. Hardening and housekeeping: little risk today, but it makes the device harder to run and audit."),
    ("review", "review", "Needs review", "Dashed box. The script collected the facts, but the answer depends on something outside the files or "
     "on a decision, so a person has to judge it. The finding says what to confirm."),
    ("manual", "manual", "Not assessed", "Dotted box. The files do not hold the information this check needs. It has to be checked by hand."),
    ("pass", "pass", "Passed", "Outlined box. The files show the setting is in place."),
    ("na", "na", "Not applicable", "Grey box. The check does not apply because the feature is not used on this device."),
]

# What each Security Rating result means, and the colour it gets in the report.
RATING_STATUS = [
    ("Failed", "failed", "FortiOS evaluated the control and this device does not meet it. It lowers the rating score."),
    ("Unmet Dependencies", "unmet", "FortiOS could not evaluate the control because something it depends on is missing: another control "
     "it builds on failed, or a required feature, licence or connected product is not in place. The export still carries a negative "
     "score, so treat it as open until the dependency is fixed and the rating is run again."),
    ("Unlicensed", "unlic", "The control needs the Security Rating and CIS Compliance licence (part of the Attack Surface Security Rating "
     "service). Without it FortiOS does not run the control at all. It is not a pass."),
    ("Exempt", "exempt", "The control was left out of the scoring, either by an administrator or because it does not apply to this device. "
     "It neither adds nor removes points."),
    ("Passed", "passed", "FortiOS evaluated the control and the device meets it. Passed controls are counted here but not listed."),
]


# =============================================================================
# 2. SMALL UTILITIES
# =============================================================================
def aslist(v):
    """FortiOS 'set' values come back as str (one token) or list (several). Normalise to list."""
    if v is None or v == "":
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def ver_tuple(s):
    return tuple(int(x) for x in re.findall(r"\d+", str(s))[:3])


def ver_str(t):
    return ".".join(str(x) for x in t)


def parse_date(s):
    return dt.datetime.strptime(s, "%Y-%m-%d").date()


def human_bytes(n):
    if n is None:
        return ""
    for unit in ("B", "kB", "MB", "GB", "TB", "PB"):
        if n < 1000 or unit == "PB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1000.0


def parse_bytes(text):
    """'258.87 MB' -> 258870000. The GUI export uses decimal units."""
    m = re.match(r"\s*([\d.]+)\s*([kKMGTP]?)i?B", str(text or ""))
    if not m:
        return None
    mult = {"": 1, "k": 1e3, "K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15}[m.group(2)]
    return int(float(m.group(1)) * mult)


def plural(n, word, suffix="s"):
    return "%d %s%s" % (n, word, "" if n == 1 else suffix)


def cap(s):
    return s[:1].upper() + s[1:]


def advisories(n):
    return "%d PSIRT advisor%s" % (n, "y" if n == 1 else "ies")


def short_list(items, limit=8):
    items = list(items)
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + " and %d more" % (len(items) - limit)


# =============================================================================
# 3. PARSERS
# =============================================================================
def _tokenize(line, carry=None):
    """Split one config line into tokens, honouring double quotes and backslash escapes.
    Quoted values may span lines (certificates, replacement messages): 'carry' holds the open token."""
    toks, cur, inq = [], carry, carry is not None
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if inq:
            if c == "\\" and i + 1 < n:
                cur += line[i + 1]
                i += 2
                continue
            if c == '"':
                toks.append(cur)
                cur, inq = None, False
            else:
                cur += c
        elif c == '"':
            cur, inq = "", True
        elif c.isspace():
            if cur is not None:
                toks.append(cur)
                cur = None
        else:
            cur = (cur or "") + c
        i += 1
    if inq:
        return toks, cur + "\n"          # still inside a quoted value
    if cur is not None:
        toks.append(cur)
    return toks, None


class Node:
    """Where a config block sits in the backup file, so findings can quote the exact lines.
    kind: 'root' | 'config' | 'edit'.  items: ('set', key, first_line, last_line) or ('kid', Node), in file order."""
    __slots__ = ("kind", "name", "start", "end", "items", "kids")

    def __init__(self, kind, name, start):
        self.kind, self.name, self.start, self.end = kind, name, start, start
        self.items, self.kids = [], {}

    def child(self, kind, name, line):
        node = self.kids.get(name)
        if node is None:
            node = self.kids[name] = Node(kind, name, line)
            self.items.append(("kid", node))
        return node


def parse_fortios_config(text):
    """FortiOS CLI config -> nested dicts, plus an index of line numbers.

      config <path>            -> dict stored under "<path>"
        edit <name>            -> dict stored under "<name>"
          set <key> <v...>     -> str (one value) or list (several values)
          unset <key>          -> None
    Returns (header_lines, tree, index_root, raw_lines)."""
    if text.startswith("#FGBK") or "\x00" in text[:200]:
        raise ValueError("This backup is encrypted or binary. Export it without a password "
                         "(or decrypt it by restoring to a lab unit) and run again.")
    raw = text.split("\n")
    root, index = {}, Node("root", "", 0)
    stack, nodes = [root], [index]
    header, pending, carry, first = [], [], None, 0
    for lineno, line in enumerate(raw, 1):
        if carry is None:
            s = line.strip()
            if not s:
                continue
            if s.startswith("#"):
                if len(stack) == 1:
                    header.append(s)
                continue
            first = lineno
            toks, carry = _tokenize(s)
            if carry is not None:
                pending = toks
                continue
        else:
            toks, carry = _tokenize(line, carry)
            if carry is not None:
                pending += toks
                continue
            toks = pending + toks
            pending = []
        if not toks:
            continue
        cmd = toks[0]
        if cmd in ("config", "edit"):
            name = " ".join(toks[1:]) if cmd == "config" else (toks[1] if len(toks) > 1 else "")
            stack.append(stack[-1].setdefault(name, {}))
            nodes.append(nodes[-1].child(cmd, name, first))
        elif cmd == "next":
            if nodes[-1].kind == "edit":
                nodes[-1].end = lineno
                stack.pop(), nodes.pop()
        elif cmd == "end":
            if nodes[-1].kind == "edit":          # "end" without "next" (VDOM blocks)
                nodes[-1].end = lineno
                stack.pop(), nodes.pop()
            if nodes[-1].kind == "config":
                nodes[-1].end = lineno
                stack.pop(), nodes.pop()
        elif cmd == "set" and len(toks) >= 2:
            vals = toks[2:]
            stack[-1][toks[1]] = vals[0] if len(vals) == 1 else (vals if vals else "")
            nodes[-1].items.append(("set", toks[1], first, lineno))
        elif cmd == "unset" and len(toks) >= 2:
            stack[-1][toks[1]] = None
            nodes[-1].items.append(("set", toks[1], first, lineno))
    return header, root, index, raw


def flatten_vdoms(tree, vdom=None):
    """Multi-VDOM backups nest everything under 'global' and 'vdom'. Merge global + one VDOM
    into the flat shape a single-VDOM backup has. Returns (tree, vdom_name, all_vdom_names)."""
    if "vdom" not in tree or "global" not in tree:
        return tree, "root", ["root"]
    names = list(tree["vdom"].keys())
    pick = vdom if vdom in names else ("root" if "root" in names else names[0])
    flat = dict(tree["global"])
    flat.update(tree["vdom"].get(pick, {}))
    return flat, pick, names


def cert_validity(pem):
    """(not_before, not_after) of an X.509 certificate in PEM, using a minimal DER walk."""
    def tlv(d, p):
        tag, ln = d[p], d[p + 1]
        p += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(d[p:p + n], "big")
            p += n
        return tag, p, p + ln
    body = "".join(x for x in pem.splitlines() if "-----" not in x)
    d = base64.b64decode(body)
    _, s, _ = tlv(d, 0)            # Certificate
    _, s, _ = tlv(d, s)            # tbsCertificate
    tag, _, e = tlv(d, s)
    if tag == 0xA0:                # [0] version
        tag, _, e = tlv(d, e)
    p = e                          # after serialNumber
    for _ in range(2):             # signature algorithm, issuer
        _, _, p = tlv(d, p)
    _, q, _ = tlv(d, p)            # validity
    out = []
    for _ in range(2):
        tag, a, q = tlv(d, q)
        s2 = d[a:q].decode()
        if tag == 0x17:            # UTCTime has a two-digit year
            s2 = ("20" if int(s2[:2]) < 50 else "19") + s2
        out.append(dt.datetime.strptime(s2[:14], "%Y%m%d%H%M%S"))
    return out[0], out[1]


def load_json(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


def read_lines(path):
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        return f.read().split("\n")


def load_policy_export(path):
    """GUI policy list export. Accepts a bare list or {'policies': [...]} / {'Policy': [...]}."""
    data = load_json(path)
    if isinstance(data, dict):
        data = data.get("policies") or data.get("Policy") or data.get("results") or []
    return [r for r in data if isinstance(r, dict)]


def load_rating_export(path):
    data = load_json(path)
    if isinstance(data, dict):
        data = data.get("results") or data.get("controls") or []
    return [r for r in data if isinstance(r, dict) and "Security Control" in r]


# =============================================================================
# 4. DEVICE MODEL - one object that answers questions about the three inputs.
#    A FortiGate backup lists only non-default settings, so every lookup names
#    the FortiOS default it falls back to.
# =============================================================================
MGMT_PROTOCOLS = {"https", "http", "ssh", "telnet", "snmp"}
PROFILE_KEYS = {"av": "av-profile", "ips": "ips-sensor", "web": "webfilter-profile", "dns": "dnsfilter-profile",
                "app": "application-list", "file": "file-filter-profile", "email": "emailfilter-profile",
                "waf": "waf-profile", "dlp": "dlp-profile"}
PROFILE_NAMES = {"av": "AntiVirus", "ips": "IPS", "web": "Web filter", "dns": "DNS filter",
                 "app": "Application control", "file": "File filter", "email": "Email filter",
                 "waf": "WAF", "dlp": "DLP"}
# Well-known service names, used only when the config (and its service objects) is not supplied.
BUILTIN_SERVICES = {"RDP": ("tcp", 3389), "SMB": ("tcp", 445), "SAMBA": ("tcp", 139), "SSH": ("tcp", 22),
                    "TELNET": ("tcp", 23), "FTP": ("tcp", 21), "MYSQL": ("tcp", 3306), "MS-SQL": ("tcp", 1433),
                    "VNC": ("tcp", 5900), "TFTP": ("udp", 69), "SNMP": ("udp", 161), "HTTP": ("tcp", 80),
                    "HTTPS": ("tcp", 443)}


class Device:
    def __init__(self, cfg=None, header=None, policy_rows=None, rating_rows=None, files=None,
                 as_of=None, kb=None, version=None, vdom_info=None, index=None, raw_lines=None):
        self.kb = kb or KB
        self.cfg = cfg or {}
        self.has_cfg = bool(cfg)
        self.policy_rows = policy_rows or []
        self.has_export = bool(policy_rows)
        self.rating = rating_rows or []
        self.has_rating = bool(rating_rows)
        self.files = files or {}
        self.vdom, self.vdoms = vdom_info or ("root", ["root"])
        self.as_of = as_of or dt.date.today()
        self.debug = False
        # for quoting the source files as proof
        self.index, self.raw_lines, self._proof = index, raw_lines or [], []
        self.policy_lines = read_lines(self.files["policies"]) if self.files.get("policies") else []
        self.rating_lines = read_lines(self.files["rating"]) if self.files.get("rating") else []
        self._read_header(header or [], version)
        self._build_interfaces()
        self._build_policies()
        self.rating_by_name = {r.get("Security Control", ""): r for r in self.rating}

    # ---- generic lookups ----------------------------------------------------
    def sec(self, name):
        v = self.cfg.get(name)
        return v if isinstance(v, dict) else {}

    def val(self, section, key, default=None):
        v = self.sec(section).get(key)
        return default if v is None else v

    def table(self, name):
        """Entries of a config table: {name: {settings}}."""
        return {k: v for k, v in self.sec(name).items() if isinstance(v, dict)}

    # ---- header / identity --------------------------------------------------
    def _read_header(self, header, version_override):
        self.model = self.build = self.backup_user = None
        self.version = ver_tuple(version_override) if version_override else None
        self.build_date = None
        for line in header:
            m = re.match(r"#config-version=([A-Za-z0-9]+)-(\d+\.\d+\.\d+)-FW-build(\d+)-(\d+)(.*)", line)
            if m:
                self.model = m.group(1)
                self.version = self.version or ver_tuple(m.group(2))
                self.build = m.group(3)
                try:
                    self.build_date = dt.datetime.strptime(m.group(4), "%y%m%d").date()
                except ValueError:
                    pass
                u = re.search(r"user=([^:]+)", m.group(5))
                self.backup_user = u.group(1) if u else None
        self.hostname = self.val("system global", "hostname") or next(
            (r.get("Device") for r in self.rating if r.get("Device")), None) or "unknown device"
        self.alias = self.val("system global", "alias")
        self.branch = "%d.%d" % self.version[:2] if self.version else None
        # backup time: from the standard file name suffix _YYYYMMDDHHMM.conf, else file mtime
        self.backup_time = None
        path = self.files.get("config")
        if path:
            m = re.search(r"_(\d{12})\.conf$", os.path.basename(path))
            if m:
                self.backup_time = dt.datetime.strptime(m.group(1), "%Y%m%d%H%M")
            elif os.path.exists(path):
                self.backup_time = dt.datetime.fromtimestamp(os.path.getmtime(path))
        # last firmware upgrade the config remembers (policy counters restart at reboot)
        self.last_upgrade = None
        for node in self.table("system federated-upgrade").get("node-list", {}).values():
            for tok in aslist(node.get("setup-time")):
                m = re.match(r"(\d{4})/(\d{2})/(\d{2})", tok)
                if m:
                    self.last_upgrade = dt.date(*map(int, m.groups()))

    # ---- interfaces ---------------------------------------------------------
    def _build_interfaces(self):
        self.ifaces = {}
        for name, i in self.table("system interface").items():
            ip = None
            ipv = aslist(i.get("ip"))
            if len(ipv) == 2 and ipv[0] != "0.0.0.0":
                try:
                    ip = ipaddress.ip_interface("%s/%s" % (ipv[0], ipv[1]))
                except ValueError:
                    pass
            self.ifaces[name] = {"ip": ip, "access": set(aslist(i.get("allowaccess"))),
                                 "role": i.get("role", "undefined"), "type": i.get("type", "vlan" if i.get("vlanid") else "physical"),
                                 "up": i.get("status", "up") != "down", "alias": i.get("alias", ""),
                                 "parent": i.get("interface"), "mgmt": i.get("dedicated-to") == "management"}
        sdwan = self.sec("system sdwan")
        self.sdwan_zones = set((sdwan.get("zone") or {}).keys())
        self.sdwan_members = {m.get("interface") for m in (sdwan.get("members") or {}).values() if m.get("interface")}
        self.zones = {z: aslist(v.get("interface")) for z, v in self.table("system zone").items()}
        wan = {n for n, i in self.ifaces.items() if i["role"] == "wan"} | self.sdwan_members
        for r in self.table("router static").values():          # default routes point at WAN
            if "dst" not in r and "dstaddr" not in r and r.get("device"):
                wan.add(r["device"])
        self.wan_ifaces = {w for w in wan if w in self.ifaces or not self.ifaces}
        p1 = self.table("vpn ipsec phase1-interface")
        self.dialup_tunnels = {n for n, v in p1.items() if v.get("type") == "dynamic"}
        self.s2s_tunnels = set(p1) - self.dialup_tunnels
        self.own_ips = {str(i["ip"].ip): n for n, i in self.ifaces.items() if i["ip"]}

    def intf_kind(self, name):
        """wan | sslvpn | dialup | s2s | any | internal"""
        if name == "any":
            return "any"
        if name in self.wan_ifaces or name in self.sdwan_zones:
            return "wan"
        if name in self.zones:
            kinds = {self.intf_kind(m) for m in self.zones[name]}
            return "wan" if "wan" in kinds else (kinds.pop() if len(kinds) == 1 else "internal")
        if name.startswith("ssl."):
            return "sslvpn"
        if name in self.dialup_tunnels:
            return "dialup"
        if name in self.s2s_tunnels:
            return "s2s"
        if not self.has_cfg and re.search(r"wan|internet|virtual-wan-link|isp", name, re.I):
            return "wan"
        return "internal"

    def kinds(self, names):
        return {self.intf_kind(n) for n in names}

    # ---- addresses ----------------------------------------------------------
    def addr_members(self, name, _seen=None):
        """Expand an address group to its leaf address objects."""
        _seen = _seen or set()
        grp = self.table("firewall addrgrp").get(name)
        if grp is None or name in _seen:
            return [name]
        _seen.add(name)
        out = []
        for m in aslist(grp.get("member")):
            out += self.addr_members(m, _seen)
        return out

    def addr_networks(self, name):
        """ip_network list for an address or group; None when it is not a plain IP object (FQDN, geo...)."""
        nets = []
        for leaf in self.addr_members(name):
            if leaf in ("all", "any"):
                nets.append(ipaddress.ip_network("0.0.0.0/0"))
                continue
            a = self.table("firewall address").get(leaf)
            if a is None:
                return None
            try:
                if a.get("type", "ipmask") in ("ipmask", "interface-subnet") and a.get("subnet"):
                    s = aslist(a["subnet"])
                    nets.append(ipaddress.ip_network("%s/%s" % (s[0], s[1]), strict=False))
                elif a.get("type") == "iprange":
                    nets += list(ipaddress.summarize_address_range(
                        ipaddress.ip_address(a["start-ip"]), ipaddress.ip_address(a["end-ip"])))
                else:
                    return None
            except (ValueError, KeyError, IndexError):
                return None
        return nets

    def is_all(self, names):
        for n in names:
            if n.lower() in ("all", "any"):
                return True
            nets = self.addr_networks(n) if self.has_cfg else None
            if nets and any(x.prefixlen == 0 for x in nets):
                return True
        return False

    def geo_countries(self, name):
        addrs = self.table("firewall address")
        return [m for m in self.addr_members(name) if addrs.get(m, {}).get("type") == "geography"]

    # ---- services -----------------------------------------------------------
    def service_ports(self, names, _depth=0):
        """Destination ports a list of service names opens: (is_everything, {(proto, lo, hi), ...})."""
        everything, ports = False, set()
        custom, groups = self.table("firewall service custom"), self.table("firewall service group")
        for n in names:
            if n.upper() in ("ALL", "ANY"):
                everything = True
            elif n in groups and _depth < 5:
                e, p = self.service_ports(aslist(groups[n].get("member")), _depth + 1)
                everything, ports = everything or e, ports | p
            elif n in custom:
                s = custom[n]
                if s.get("protocol") == "IP" and str(s.get("protocol-number", "0")) == "0":
                    everything = True
                for proto in ("tcp", "udp"):
                    for rng in aslist(s.get(proto + "-portrange")):
                        dst = rng.split(":")[0]
                        lo, _, hi = dst.partition("-")
                        try:
                            ports.add((proto, int(lo), int(hi or lo)))
                        except ValueError:
                            pass
            elif n.upper() in BUILTIN_SERVICES:
                proto, port = BUILTIN_SERVICES[n.upper()]
                ports.add((proto, port, port))
        return everything, ports

    def risky_services(self, names):
        """Names of dangerous services reachable through this service list."""
        everything, ports = self.service_ports(names)
        if everything:
            return ["every port"]
        hits = []
        for proto, table in self.kb["risky_ports"].items():
            mine = [(lo, hi) for p, lo, hi in ports if p == proto]
            if any(hi - lo >= 1000 for lo, hi in mine):
                hits.append("most %s ports" % proto.upper())
            for port, label in table.items():
                if any(lo <= port <= hi and hi - lo < 1000 for lo, hi in mine):
                    hits.append("%s (%s/%d)" % (label, proto, port))
        return sorted(set(hits))

    # ---- policies -----------------------------------------------------------
    def _build_policies(self):
        """One normalised list. The config is the authority (ids, status, profiles);
        the GUI export adds the hit counters. With no config, the export alone is used."""
        export = {}
        self.implicit_row = None
        for row in self.policy_rows:
            m = re.match(r"^(.*)\s\((\d+)\)\s*$", str(row.get("Policy", "")))
            pid = int(m.group(2)) if m else None
            if pid == 0 or str(row.get("Interface Pair", "")).lower() == "implicit":
                self.implicit_row = row
                continue
            if pid is not None:
                export[pid] = row
        self.policies = []
        groups = self.table("firewall profile-group")
        if self.has_cfg:
            for seq, (pid, p) in enumerate(self.table("firewall policy").items()):
                utm_on = p.get("utm-status") == "enable"
                prof = {}
                src = groups.get(p.get("profile-group"), {}) if p.get("profile-type") == "group" else p
                if utm_on or p.get("profile-type") == "group":
                    for k, key in PROFILE_KEYS.items():
                        if src.get(key):
                            prof[k] = src[key]
                row = export.get(int(pid)) if pid.isdigit() else None
                self.policies.append({
                    "id": int(pid) if pid.isdigit() else pid, "seq": seq, "name": p.get("name", ""),
                    "enabled": p.get("status", "enable") != "disable", "action": p.get("action", "deny"),
                    "srcintf": aslist(p.get("srcintf")), "dstintf": aslist(p.get("dstintf")),
                    "srcaddr": aslist(p.get("srcaddr")), "dstaddr": aslist(p.get("dstaddr")),
                    "isdb": aslist(p.get("internet-service-name")) + aslist(p.get("internet-service-src-name")),
                    "service": aslist(p.get("service")), "groups": aslist(p.get("groups")), "users": aslist(p.get("users")),
                    "nat": p.get("nat") == "enable", "log": p.get("logtraffic", "utm"),
                    "schedule": p.get("schedule", "always"), "comments": p.get("comments", "") or "",
                    "profiles": prof, "ssl": src.get("ssl-ssh-profile", "no-inspection"),
                    "profiles_known": True,
                    "bytes": parse_bytes(row.get("Bytes")) if row else None,
                    "in_export": row is not None,
                })
        else:
            for seq, (pid, row) in enumerate(export.items()):
                m = re.match(r"^(.*)\s\((\d+)\)\s*$", row.get("Policy", ""))
                pair = str(row.get("Interface Pair", "")).split(",")
                profs = aslist(row.get("Security Profiles"))
                ssl = next((x for x in profs if "inspection" in x.lower()), "no-inspection")
                log = str(row.get("Log", "")).lower()
                self.policies.append({
                    "id": pid, "seq": seq, "name": m.group(1) if m else row.get("Policy", ""),
                    "enabled": True, "action": str(row.get("Action", "")).lower(),
                    "srcintf": pair[:1], "dstintf": pair[1:2] or pair[:1],
                    "srcaddr": aslist(row.get("Source")), "dstaddr": aslist(row.get("Destination")), "isdb": [],
                    "service": aslist(row.get("Service")), "groups": [], "users": [],
                    "nat": str(row.get("NAT", "")).lower() not in ("disabled", "", "none"),
                    "log": "disable" if log in ("disabled", "none", "") else log,
                    "schedule": ",".join(aslist(row.get("Schedule"))), "comments": "",
                    "profiles": {"other": [x for x in profs if x != ssl]} if [x for x in profs if x != ssl] else {},
                    "ssl": ssl, "profiles_known": False,
                    "bytes": parse_bytes(row.get("Bytes")), "in_export": True,
                })

    def allow_policies(self, enabled_only=True):
        return [p for p in self.policies if p["action"] == "accept" and (p["enabled"] or not enabled_only)]

    def plabel(self, p, with_bytes=False):
        s = "#%s %s" % (p["id"], p["name"] or "(unnamed)")
        if with_bytes and p["bytes"] is not None:
            s += " [%s]" % human_bytes(p["bytes"])
        return s

    def counter_window(self):
        """Days the hit counters can cover, when the config tells us; else None."""
        if self.last_upgrade and self.backup_time:
            return (self.backup_time.date() - self.last_upgrade).days
        return None

    # ---- VPN ----------------------------------------------------------------
    def sslvpn_enabled(self):
        s = self.sec("vpn ssl settings")
        if not s or s.get("status") == "disable" or not aslist(s.get("source-interface")):
            return False
        if self.version and self.version >= ver_tuple(self.kb["sslvpn_tunnel_removed"]) and \
                not any(v.get("web-mode") == "enable" for v in self.table("vpn ssl web portal").values()):
            return False
        return True

    def group_auth(self, gname):
        """How members of a user group prove who they are.
        Returns {'local_pw': [...], 'local_2fa': [...], 'disabled': [...], 'servers': {name: kind}, 'unmatched': [...]}"""
        g = self.table("user group").get(gname, {})
        local = self.table("user local")
        servers = {}
        for kind in ("saml", "ldap", "radius", "tacacs+"):
            for n in self.table("user " + kind):
                servers[n] = kind
        out = {"local_pw": [], "local_2fa": [], "disabled": [], "servers": {}, "unmatched": []}
        matched = {m.get("server-name") for m in (g.get("match") or {}).values() if isinstance(m, dict)}
        for m in aslist(g.get("member")):
            if m in local:
                u = local[m]
                if u.get("status") == "disable":
                    out["disabled"].append(m)
                elif u.get("two-factor") and u.get("two-factor") != "disable":
                    out["local_2fa"].append(m)
                else:
                    out["local_pw"].append(m)
            elif m in servers:
                out["servers"][m] = servers[m]
                if m not in matched:
                    out["unmatched"].append(m)
        return out

    # ---- proof: quote the exact lines of the source files -------------------
    SECRET_KEYS = {"password", "passwd", "old-password", "psksecret", "private-key", "secret", "key", "secondary-secret",
                   "tertiary-secret", "ppk-secret", "group-password", "auth-pwd", "priv-pwd", "passphrase", "keytab"}
    NOISE_KEYS = {"uuid", "snmp-index"}

    def _find(self, path):
        """Index node for a config path, e.g. ('system admin',) or ('vpn ssl settings', 'authentication-rule')."""
        if self.index is None:
            return None
        roots = [self.index]
        vd, gl = self.index.kids.get("vdom"), self.index.kids.get("global")
        if gl is not None:
            roots.insert(0, gl)
        if vd is not None and self.vdom in vd.kids:
            roots.insert(0, vd.kids[self.vdom])
        for node in roots:
            for name in path:
                node = node.kids.get(name) if node is not None else None
            if node is not None:
                return node
        return None

    def _src(self, n):
        return self.raw_lines[n - 1].rstrip("\r")

    def _set_line(self, key, first, last):
        """One 'set' line as it stands in the file, with secrets masked and long values cut."""
        text = self._src(first)
        m = re.match(r"^(\s*(?:set|unset)\s+\S+\s*)(.*)$", text)
        head, val = (m.group(1), m.group(2)) if m else (text, "")
        if val.startswith("ENC "):
            val = "ENC %s[redacted]" % (val[4:7] if val[4:7] in ("SH2", "PB2") else "")     # keep only the hash type
        elif key in self.SECRET_KEYS:
            val = "[redacted]"
        elif last > first:
            val = val[:60] + " ... [%d more lines not shown]" % (last - first)
        text = head + val
        return first, (text if len(text) <= 200 else text[:200] + " ...")

    def _emit(self, node, out, keys=None, deep=False, entries=None, max_entries=8):
        out.append((node.start, self._src(node.start)))
        shown = skipped = 0
        for item in node.items:
            if item[0] == "set":
                _, key, first, last = item
                if (keys is None and key not in self.NOISE_KEYS) or (keys is not None and key in keys):
                    out.append(self._set_line(key, first, last))
                continue
            kid = item[1]
            if kid.kind == "edit":
                if entries is not None and kid.name not in entries:
                    continue
                if shown >= max_entries:
                    skipped += 1
                    continue
                shown += 1
                self._emit(kid, out, keys, deep)
            elif deep or (keys is not None and kid.name in keys):
                self._emit(kid, out, None, True, None, 12)
            elif keys is None:
                out.append((kid.start, "%s   ... [%d lines not shown]" % (self._src(kid.start), max(kid.end - kid.start - 1, 0))))
        if skipped:
            out.append((None, "... %d more entr%s not shown" % (skipped, "y" if skipped == 1 else "ies")))
        out.append((node.end, self._src(node.end)))

    def cite(self, section, entries=None, keys=None, note=None, deep=False, max_entries=8):
        """Quote a config section (or some of its entries, or some of its keys) as proof for the current check."""
        if not self.has_cfg or self.index is None:
            return
        path = (section,) if isinstance(section, str) else tuple(section)
        item = {"source": "config", "file": os.path.basename(self.files.get("config") or ""), "label": "config " + " / ".join(path),
                "lines": [], "note": note or ""}
        node = self._find(path)
        if node is None:
            item["note"] = ("This section does not appear in the backup, so its settings are at the FortiOS default. " + (note or "")).strip()
        else:
            entries = [str(e) for e in entries] if entries is not None else None
            chain = [self._find(path[:i]) for i in range(1, len(path))]
            for anc in chain:
                item["lines"].append((anc.start, self._src(anc.start)))
            self._emit(node, item["lines"], keys, deep, entries, max_entries)
            for anc in reversed(chain):
                item["lines"].append((anc.end, self._src(anc.end)))
            if entries is not None and not any(e in node.kids for e in entries):
                return
        self._proof.append(item)

    def cite_policies(self, ids, keys=None, note=None, max_entries=8):
        if ids:
            self.cite("firewall policy", entries=ids, keys=keys, note=note, max_entries=max_entries)

    def _json_lines(self, lines, field):
        """{value: line number} for a field in a pretty-printed JSON export."""
        found = {}
        for n, line in enumerate(lines, 1):
            m = re.match(r'^\s*"%s":\s*(".*?"),?\s*$' % re.escape(field), line)
            if m:
                try:
                    found.setdefault(json.loads(m.group(1)), n)
                except ValueError:
                    pass
        return found

    def cite_policy_rows(self, ids, note=None, max_rows=12):
        """Quote rows of the policy list export (the only place traffic counters live)."""
        if not self.has_export or not ids:
            return
        where = self._json_lines(self.policy_lines, "Policy")
        want, lines = [int(i) for i in ids], []
        for row in self.policy_rows:
            m = re.match(r"^.*\((\d+)\)\s*$", str(row.get("Policy", "")))
            if m and int(m.group(1)) in want:
                if len(lines) >= max_rows:
                    lines.append((None, "... %d more rows not shown" % (len(want) - max_rows)))
                    break
                short = {k: row.get(k) for k in ("Policy", "Bytes", "Action", "Log", "Interface Pair", "Security Profiles") if k in row}
                lines.append((where.get(row.get("Policy")), json.dumps(short, ensure_ascii=False)))
        if lines:
            self._proof.append({"source": "policies", "file": os.path.basename(self.files["policies"]), "label": "policy list export",
                                "lines": lines, "note": note or ""})

    def cite_rating(self, controls, note=None):
        """Quote rows of the Security Rating export."""
        if not self.has_rating:
            return
        where = self._json_lines(self.rating_lines, "Security Control")
        lines = [(where.get(n), json.dumps({k: self.rating_by_name[n].get(k) for k in ("Security Control", "Result", "Score", "Compliance")},
                                           ensure_ascii=False)) for n in controls if n in self.rating_by_name]
        if lines:
            self._proof.append({"source": "rating", "file": os.path.basename(self.files["rating"]), "label": "Security Rating export",
                                "lines": lines, "note": note or ""})

    def cite_header(self):
        for n, line in enumerate(self.raw_lines[:10], 1):
            if line.startswith("#config-version"):
                self._proof.append({"source": "config", "file": os.path.basename(self.files.get("config") or ""), "label": "backup header",
                                    "lines": [(n, line.rstrip("\r"))],
                                    "note": "Model, FortiOS version, build number and build date are read from this line."})
                return

    def cite_note(self, text):
        self._proof.append({"source": "note", "file": "", "label": "", "lines": [], "note": text})

    # ---- security rating ----------------------------------------------------
    def rating_result(self, control):
        r = self.rating_by_name.get(control)
        return r.get("Result") if r else None

    def rating_failed_psirt(self):
        return [r["Security Control"].replace("PSIRT-", "", 1) for r in self.rating
                if r.get("Result") == "Failed" and r.get("Security Control", "").startswith("PSIRT-")]


# =============================================================================
# 5. CHECKS
#    Each check is one function decorated with @check. To change the audit, edit
#    or add a function here; the report picks it up automatically.
#      sev     default severity (the function may return a different one that fits the setup)
#      needs   inputs required: "config", "policies" (config or export), "export", "rating", "version"
#      origin  "catalog" = from the agreed check list, "added" = extra check from the other sources
#      rating  Security Rating controls that look at the same thing (shown next to the result)
# =============================================================================
CHECKS = []


def check(cid, title, sev, why, how, needs=("config",), origin="catalog", rating=(), fix=""):
    def register(fn):
        CHECKS.append({"id": cid, "title": title, "sev": sev, "why": why, "how": how, "needs": needs,
                       "origin": origin, "rating": rating, "fix": fix.strip("\n"), "fn": fn})
        return fn
    return register


def _result(status, summary, evidence=(), sev=None, note=""):
    return {"status": status, "summary": summary, "evidence": [e for e in evidence if e], "sev": sev, "sev_note": note}


def fail(summary, evidence=(), sev=None, note=""):
    return _result("fail", summary, evidence, sev, note)


def ok(summary, evidence=()):
    return _result("pass", summary, evidence)


def review(summary, evidence=(), sev=None, note=""):
    return _result("review", summary, evidence, sev, note)


def manual(summary, evidence=()):
    return _result("manual", summary, evidence)


def na(summary, evidence=()):
    return _result("na", summary, evidence)


def kev_hits(d, areas=None):
    out = []
    for k in d.kb["kev"]:
        rng = k["affected"].get(d.branch)
        if rng and rng[0] <= d.version[2] <= rng[1] and (areas is None or k["area"] in areas):
            out.append(k)
    return out


def kev_line(d, k):
    rng = k["affected"][d.branch]
    fixed = "no fix in this branch, move to a newer one" if rng[1] >= 999 else "fixed in %s.%d" % (d.branch, rng[1] + 1)
    return "%s: %s (%s)" % (k["cve"], k["name"], fixed)


# ----------------------------------------------------------------------------- FortiOS lifecycle
@check("FW-01", "FortiOS version affected by a vulnerability on CISA's Known Exploited Vulnerabilities list", "critical",
       "These are flaws attackers already use. Only the fixed release closes them.",
       "Version from the backup header, matched against the KEV table in the knowledge base (branch and patch ranges).",
       needs=("version",), fix="Upgrade to the newest patch of a supported branch, following Fortinet's upgrade path tool.")
def fw01(d):
    b = d.kb["branches"].get(d.branch)
    hits = kev_hits(d)
    ev = [kev_line(d, k) + ("" if k["area"] != "sslvpn" or d.sslvpn_enabled() or not d.has_cfg
                           else " - SSL VPN is off here, so not reachable right now") for k in hits]
    if hits:
        return fail("FortiOS %s is affected by %s on the KEV list." % (ver_str(d.version), plural(len(hits), "flaw")), ev)
    if b is None:
        return review("Branch %s is not in the knowledge base, so KEV exposure could not be judged." % d.branch)
    if d.as_of > parse_date(b["eos"]):
        return fail("Branch %s is past End of Support: any KEV flaw found since then stays open." % d.branch)
    psirt = d.rating_failed_psirt()
    return ok("No KEV entry affects FortiOS %s." % ver_str(d.version),
              ["%d FortiOS KEV entries checked; knowledge base dated %s." % (len(d.kb["kev"]), d.kb["kb_date"]),
               psirt and "Not on the KEV list, but the Security Rating reports %s still open on this build: %s (see FW-04)."
               % (advisories(len(psirt)), "; ".join(psirt))])


@check("FW-02", "FortiOS release past End of Support, or a FortiGate model past its hardware End of Support", "critical",
       "After End of Support there are no fixes, so the next flaw stays open.",
       "Branch dates from the knowledge base compared with the audit date. Hardware dates only if the model is listed in the knowledge base.",
       needs=("version",), rating=("End-of-Support",),
       fix="Plan the move to a branch with at least 18 months of support left. Replace hardware that cannot run it.")
def fw02(d):
    b = d.kb["branches"].get(d.branch)
    if b is None:
        return review("Branch %s is not in the knowledge base." % d.branch)
    eoes, eos = parse_date(b["eoes"]), parse_date(b["eos"])
    ev = ["FortiOS %s: End of Engineering Support %s, End of Support %s." % (d.branch, eoes, eos)]
    hw = d.kb["hardware_eos"].get(d.model or "")
    if hw:
        ev.append("%s hardware End of Support: %s." % (d.model, hw))
        if d.as_of > parse_date(hw):
            return fail("%s hardware is past End of Support (%s)." % (d.model, hw), ev)
    else:
        ev.append("Hardware End of Support for %s is not in the knowledge base - confirm it on Fortinet's product "
                  "life cycle page and add it to KB['hardware_eos']." % (d.model or "this model"))
    if d.as_of > eos:
        return fail("FortiOS %s reached End of Support on %s." % (d.branch, eos), ev)
    left = (eos - d.as_of).days
    if left < 365:
        return fail("FortiOS %s reaches End of Support in %d days (%s)." % (d.branch, left, eos), ev, sev="medium",
                    note="Lowered: still supported, but the upgrade needs planning now.")
    if d.as_of > eoes:
        ev.append("Past End of Engineering Support: the branch now gets security fixes only.")
    else:
        ev.append("Engineering support ends in %d days; after that the branch gets security fixes only." % (eoes - d.as_of).days)
    return ok("FortiOS %s is supported until %s." % (d.branch, eos), ev)


@check("FW-03", "A FortiGate that ever ran SSL VPN on a vulnerable release, not upgraded to a release that removes the April 2025 symlink",
       "critical",
       "Attackers kept read-only access to configuration files through a hidden link that ordinary patches did not remove.",
       "SSL VPN presence from the config; version compared with the first release per branch that removes the symlink and with the fix for its bypass (CVE-2025-68686).",
       needs=("version", "config"), rating=("PSIRT-SSL-VPN Symlink Persistence Patch Bypass",),
       fix="Upgrade to a release that removes the symlink, then treat every secret in the config as exposed: reset admin, "
           "VPN and service-account passwords, pre-shared keys and certificates.")
def fw03(d):
    ssl_seen = d.sslvpn_enabled() or bool(d.sec("vpn ssl settings").get("source-interface"))
    if not ssl_seen:
        return ok("No SSL VPN listener in this config, so the symlink technique had no entry point.",
                  ["If SSL VPN was enabled in the past and later removed, this still applies - check the change history."])
    fixv = d.kb["symlink_fix"].get(d.branch)
    bypass = [k for k in kev_hits(d, {"sslvpn"}) if k["cve"] == "CVE-2025-68686"]
    caveat = ("A config backup cannot show whether the device was compromised before it was upgraded. If it ran SSL VPN "
              "on an older, vulnerable build, check Fortinet's symlink guidance and rotate the secrets held in the config.")
    if fixv and d.version < ver_tuple(fixv):
        return fail("SSL VPN is configured and FortiOS %s is older than %s, the first %s release that removes the symlink."
                    % (ver_str(d.version), fixv, d.branch), [caveat])
    if bypass:
        return fail("SSL VPN is configured and this release is open to the symlink patch bypass (CVE-2025-68686).",
                    [kev_line(d, bypass[0]), caveat])
    if fixv is None and d.version < (7, 6, 0):
        return fail("SSL VPN is configured on branch %s, which never received the symlink clean-up." % d.branch, [caveat])
    return ok("FortiOS %s includes the symlink clean-up%s and the fix for its bypass." %
              (ver_str(d.version), " (from %s)" % fixv if fixv else ""), [caveat])


@check("FW-04", "FortiOS not on the latest patch of its branch", "high",
       "Later patches carry security fixes that never reach older builds.",
       "Version from the backup header compared with the newest patch per branch in the knowledge base. Failed PSIRT items from the Security Rating are listed as proof of what the gap leaves open.",
       needs=("version",),
       fix="Upgrade to the newest patch of the branch (check the release notes and upgrade path first).")
def fw04(d):
    b = d.kb["branches"].get(d.branch)
    if b is None:
        return review("Branch %s is not in the knowledge base." % d.branch)
    latest = ver_tuple(b["latest"])
    psirt = d.rating_failed_psirt()
    ev = ["Running %s%s; newest %s patch in the knowledge base (%s): %s." %
          (ver_str(d.version), " build %s" % d.build if d.build else "", d.branch, d.kb["kb_date"], b["latest"])]
    if d.build_date:
        ev.append("This build was compiled on %s." % d.build_date)
    if d.last_upgrade:
        ev.append("The config records its last firmware upgrade on %s." % d.last_upgrade)
    if psirt:
        ev.append("Security Rating: %s open on this build - %s." % (advisories(len(psirt)), "; ".join(psirt)))
    if d.version > latest:
        return review("Running %s, newer than the knowledge base knows (%s). Update the knowledge base."
                      % (ver_str(d.version), b["latest"]), ev)
    if d.version < latest:
        return fail("%s behind: running %s, latest is %s." %
                    (plural(latest[2] - d.version[2], "patch", "es"), ver_str(d.version), b["latest"]), ev)
    return ok("On the newest %s patch (%s)." % (d.branch, b["latest"]), ev)


@check("FW-05", "FortiCare or FortiGuard subscriptions expired", "high",
       "Without them, firmware downloads and signature updates stop.",
       "Subscription controls in the Security Rating export. Contract dates are not in a config backup.",
       needs=("rating",), rating=("Firmware & General Updates", "IPS License Subscription", "FortiGuard IoT Detection Subscription"),
       fix="Renew the lapsed contract, or remove the feature if it is not needed. To have every entitlement checked, "
           "also capture 'get system fortiguard-service status' and 'diagnose autoupdate versions'.")
def fw05(d):
    rows = [r for r in d.rating if re.search(r"Subscription|License|Firmware & General Updates", r.get("Security Control", ""), re.I)
            and not r["Security Control"].startswith("PSIRT-")]
    failed = [r["Security Control"] for r in rows if r.get("Result") == "Failed"]
    passed = [r["Security Control"] for r in rows if r.get("Result") == "Passed"]
    unlic = sum(1 for r in d.rating if r.get("Result") == "Unlicensed")
    ev = [passed and "Valid: %s." % ", ".join(passed), failed and "Failed: %s." % ", ".join(failed),
          unlic and "%d rating controls returned 'Unlicensed': the Attack Surface Security Rating service is not "
                    "licensed, so FortiOS did not run them." % unlic,
          "AntiVirus, Web Filter and Outbreak Prevention entitlements are not reported in this export."]
    core_failed = [f for f in failed if not re.search(r"IoT|OT |Industrial", f)]
    if core_failed:
        return fail("Subscription checks failed: %s." % ", ".join(core_failed), ev)
    if failed:
        return review("Core subscriptions report valid; optional service not licensed: %s." % ", ".join(failed), ev, sev="low",
                      note="Lowered: only an optional service is missing.")
    if not rows:
        return manual("The Security Rating export has no subscription controls.", ev)
    return ok("Subscription controls in the Security Rating passed.", ev)


@check("FW-06", "Automatic firmware upgrade on without a tested plan, or off with no update schedule", "medium",
       "Fortinet enables automatic patch upgrades by default on recent releases; either way someone must own the schedule.",
       "'system fortiguard' auto-firmware-upgrade settings, plus the upgrade the config remembers and how far behind the build is.",
       needs=("config", "version"),
       fix="Either:\nconfig system fortiguard\n    set auto-firmware-upgrade enable\n    set auto-firmware-upgrade-day <day>\n"
           "    set auto-firmware-upgrade-start-hour <h>\nend\nor keep it off and name an owner and a monthly patch window.")
def fw06(d):
    fg = d.sec("system fortiguard")
    default = "enable" if d.version >= (7, 4, 1) else "disable"
    state = fg.get("auto-firmware-upgrade", default)
    b = d.kb["branches"].get(d.branch)
    behind = ver_tuple(b["latest"])[2] - d.version[2] if b else 0
    ev = ["auto-firmware-upgrade: %s%s." % (state, "" if "auto-firmware-upgrade" in fg else " (FortiOS default, not set)"),
          d.last_upgrade and "Last upgrade the config records: %s, to %s." % (d.last_upgrade, ver_str(d.version))]
    if state == "enable":
        sched = {k: v for k, v in fg.items() if k.startswith("auto-firmware-upgrade-")}
        ev.append("Schedule settings: %s." % (", ".join("%s=%s" % kv for kv in sched.items()) or "FortiOS defaults"))
        return review("Automatic upgrade is on. Confirm the window is agreed and a rollback has been tested.", ev)
    if behind > 0:
        ev.append("The device is %s behind the newest %s release." % (plural(behind, "patch", "es"), d.branch))
        return fail("Automatic upgrade is off and the device is %s behind, so no working schedule is visible." %
                    plural(behind, "patch", "es"), ev)
    return review("Automatic upgrade is off. The files do not show who owns the patch schedule.", ev)


# ----------------------------------------------------------------------------- Management access
def _admins(d):
    return d.table("system admin")


@check("MG-01", "HTTPS, SSH or other administrative access enabled on an internet-facing interface", "critical",
       "Several FortiOS flaws on the KEV list are reached through the management interface, including CVE-2024-55591, which gave attackers super-admin rights.",
       "allowaccess on every WAN interface (role wan, SD-WAN members, default-route interfaces), and virtual IPs that forward "
       "an internet address to one of the FortiGate's own addresses on an admin port.",
       rating=("Administrative Access",),
       fix="Remove the exposure and manage through VPN or a jump host:\nconfig system interface\n    edit <wan>\n"
           "        set allowaccess ping\n    next\nend\nDelete any VIP that points at the FortiGate's own address.")
def mg01(d):
    ev, sev = [], None
    for n in sorted(d.wan_ifaces):
        acc = d.ifaces.get(n, {}).get("access", set())
        bad = sorted(acc & MGMT_PROTOCOLS)
        if bad:
            ev.append("%s%s allows %s from the internet." % (n, " (%s)" % d.ifaces[n]["alias"] if d.ifaces[n]["alias"] else "",
                                                             ", ".join(bad).upper()))
            sev = "critical"
        extra = sorted(acc & {"fgfm", "fabric", "ftm"})
        if extra:
            ev.append("%s also answers %s (FortiManager / Security Fabric / FortiToken push)." % (n, ", ".join(extra)))
    g = d.sec("system global")
    admin_ports = {int(g.get("admin-sport", 443)): "admin HTTPS", int(g.get("admin-port", 80)): "admin HTTP",
                   int(g.get("admin-ssh-port", 22)): "admin SSH", int(g.get("admin-telnet-port", 23)): "admin Telnet"}
    vipgrp = d.table("firewall vipgrp")
    for name, vip in d.table("firewall vip").items():
        mapped = aslist(vip.get("mappedip"))[:1]
        if not mapped or mapped[0].split("-")[0] not in d.own_ips:
            continue
        owner = d.own_ips[mapped[0].split("-")[0]]
        if vip.get("portforward") == "enable":
            lo, _, hi = str(vip.get("mappedport", "0")).partition("-")
            hit = [lbl for port, lbl in admin_ports.items() if int(lo) <= port <= int(hi or lo)]
            what = "%s:%s" % (mapped[0], vip.get("mappedport"))
        else:
            hit, what = ["every admin service"], "%s (all ports)" % mapped[0]
        if not hit:
            continue
        used = [p for p in d.allow_policies() if d.kinds(p["srcintf"]) & {"wan", "any"} and
                (name in p["dstaddr"] or any(name in aslist(vipgrp.get(x, {}).get("member")) for x in p["dstaddr"]))]
        srcf = aslist(vip.get("src-filter"))
        limited = bool(srcf) or any(not d.is_all(p["srcaddr"]) for p in used)
        if used:
            ev.append("VIP '%s' forwards %s:%s on %s to the FortiGate itself, %s = %s on interface %s. Allowed by policy %s. %s"
                      % (name, vip.get("extip"), vip.get("extport", "any"), vip.get("extintf"), what, " / ".join(hit), owner,
                         ", ".join(d.plabel(p) for p in used),
                         "Sources limited to %s by the VIP's src-filter." % plural(len(srcf), "address", "es") if srcf
                         else ("Sources limited by the policy." if limited else "Open to every source address.")))
            sev = "critical" if not limited else (sev or "high")
        else:
            ev.append("VIP '%s' also points at the FortiGate's own admin port (%s), but no enabled policy uses it. Delete it." % (name, what))
    if not ev or sev is None:
        quiet = ["%s: %s" % (n, ", ".join(sorted(d.ifaces[n]["access"])) or "nothing") for n in sorted(d.wan_ifaces) if n in d.ifaces]
        return ok("No admin protocol answers on the WAN interfaces.", ["allowaccess per WAN interface - " + "; ".join(quiet) + "."] + ev)
    if not any(k.startswith("trusthost") for a in _admins(d).values() for k in a):
        ev.append("No administrator has trusted hosts (MG-02), so every allowed source can try every admin account.")
    note = "Lowered from critical: reachable only from the listed source addresses." if sev == "high" else ""
    return fail("The admin interface is reachable from the internet side.", ev, sev=sev, note=note)


@check("MG-02", "Administrators without trusted hosts, so they can sign in from any address", "high",
       "Trusted hosts limit each admin account to known management networks.",
       "trusthost1-10 on every 'system admin' entry and on REST API admins.", rating=("Trusted Hosts",),
       fix="config system admin\n    edit <name>\n        set trusthost1 <mgmt-subnet> <mask>\n    next\nend\n"
           "Set at least one trusted host on every account - one account without it keeps the login page open to all.")
def mg02(d):
    admins = _admins(d)
    if not admins:
        return review("No administrator accounts found in the config.")
    def has_th(a):
        return any(k.startswith(("trusthost", "ip6-trusthost")) and aslist(v)[:1] not in ([], ["0.0.0.0"], ["::/0"]) for k, v in a.items())
    missing = sorted(n for n, a in admins.items() if not has_th(a))
    api = sorted(n for n, a in d.table("system api-user").items() if not a.get("trusthost"))
    ev = [missing and "Without trusted hosts: %s." % ", ".join(missing), api and "REST API admins without trusted hosts: %s." % ", ".join(api)]
    if missing or api:
        return fail("%d of %d administrators can sign in from any address." % (len(missing), len(admins)), ev)
    return ok("All %d administrators are limited to trusted hosts." % len(admins))


@check("MG-03", "Administrator sign-in without MFA", "high",
       "A stolen admin password gives full control of the FortiGate.",
       "two-factor on every 'system admin' entry; remote (RADIUS/LDAP/SAML) admins are listed for manual confirmation.",
       rating=("Two Factor Authentication",),
       fix="config system admin\n    edit <name>\n        set two-factor fortitoken\n        set fortitoken <serial>\n    next\nend\n"
           "Or move admins to SAML/RADIUS with MFA enforced at the identity provider.")
def mg03(d):
    admins = _admins(d)
    if not admins:
        return review("No administrator accounts found in the config.")
    none = sorted(n for n, a in admins.items() if a.get("two-factor", "disable") == "disable" and a.get("remote-auth") != "enable")
    remote = sorted(n for n, a in admins.items() if a.get("remote-auth") == "enable")
    tokens = d.table("user fortitoken")
    used = {a.get("fortitoken") for a in admins.values()} | {u.get("fortitoken") for u in d.table("user local").values()}
    ev = [none and "Password only: %s." % ", ".join(none),
          remote and "Remote authentication (MFA decided by the server - confirm): %s." % ", ".join(remote),
          tokens and "%s on the device, %d assigned." % (plural(len(tokens), "FortiToken"), len([t for t in tokens if t in used]))]
    if none:
        return fail("%d of %d administrators sign in with a password only." % (len(none), len(admins)), ev)
    if remote:
        return review("Local admins use MFA; remote admins depend on the authentication server.", ev)
    return ok("Every administrator has two-factor authentication.", ev)


@check("MG-04", "FortiCloud single sign-on for administrators enabled when it is not needed", "high",
       "CVE-2025-59718 and CVE-2026-24858, both on the KEV list, abuse FortiCloud SSO administrator login.",
       "'system global' admin-forticloud-sso-login (default: disable) and the matching PSIRT controls in the Security Rating.",
       rating=("PSIRT-Administrative FortiCloud SSO authentication bypass",
               "PSIRT-Multiple Fortinet Products' FortiCloud SSO Login Authentication Bypass"),
       fix="config system global\n    set admin-forticloud-sso-login disable\nend")
def mg04(d):
    state = d.val("system global", "admin-forticloud-sso-login", "disable")
    sso_admins = list(d.table("system sso-forticloud-admin")) + list(d.table("system sso-admin"))
    ev = ["admin-forticloud-sso-login: %s%s." % (state, "" if "admin-forticloud-sso-login" in d.sec("system global") else " (not set, FortiOS default)"),
          sso_admins and "SSO administrator entries: %s." % ", ".join(sso_admins)]
    if state == "enable":
        hits = [kev_line(d, k) for k in kev_hits(d, {"forticloud-sso"})] if d.version else []
        return fail("FortiCloud SSO admin login is enabled.", ev + hits, sev="critical" if hits else None,
                    note="Raised: this release is affected by a FortiCloud SSO flaw on the KEV list." if hits else "")
    return ok("FortiCloud SSO admin login is off.", ev)


@check("MG-05", "Shared accounts, or every administrator on the super_admin profile", "medium",
       "Named accounts and limited profiles show who changed what and limit the damage of one stolen login.",
       "accprofile per administrator; account names compared with a list of generic words (admin, test, redteam ...).",
       fix="Give each person a named account, move day-to-day work to a limited profile, and delete shared or leftover accounts.")
def mg05(d):
    admins = _admins(d)
    if not admins:
        return review("No administrator accounts found in the config.")
    generic_words = set(d.kb["generic_admin_names"])
    generic = sorted(n for n in admins if set(re.split(r"[._\-\s]+", n.lower())) & generic_words)
    supers = sorted(n for n, a in admins.items() if a.get("accprofile") == "super_admin")
    profiles = {}
    for n, a in admins.items():
        profiles.setdefault(a.get("accprofile", "?"), []).append(n)
    ev = ["%s: %s." % (p, ", ".join(sorted(v))) for p, v in sorted(profiles.items())]
    if generic:
        ev.append("Names that look shared, generic or left over from a project: %s." % ", ".join(generic))
    watched = sorted({f.get("value") for t in d.table("system automation-trigger").values() for f in (t.get("fields") or {}).values()
                      if isinstance(f, dict) and f.get("name") == "user" and f.get("value") in admins})
    if watched:
        ev.append("A sign-in alert exists for %s, which suggests a break-glass account. If so, record that purpose and keep its password sealed." % ", ".join(watched))
    too_many = len(admins) >= 2 and len(supers) * 2 > len(admins)
    if generic or too_many:
        bits = []
        if too_many:
            bits.append("%d of %d administrators are super_admin" % (len(supers), len(admins)))
        if generic:
            bits.append("%s not tied to a person" % plural(len(generic), "account name"))
        return fail(cap("; ".join(bits)) + ".", ev)
    return ok("Accounts are named and most use limited profiles.", ev)


@check("MG-06", "Default admin port numbers, no lockout threshold or a long idle timeout", "medium",
       "These settings slow password guessing and close sessions left open.",
       "'system global' admin-sport, admin-ssh-port, admin-lockout-threshold, admin-lockout-duration, admintimeout, with FortiOS defaults for anything not set.",
       rating=("Default Port HTTPS", "Default Port SSH", "Admin Idle Timeout", "Failed Login Attempts"),
       fix="config system global\n    set admin-sport <non-default>\n    set admin-ssh-port <non-default>\n"
           "    set admin-lockout-threshold 3\n    set admin-lockout-duration 300\n    set admintimeout 10\nend")
def mg06(d):
    g = d.sec("system global")
    sport, ssh = int(g.get("admin-sport", 443)), int(g.get("admin-ssh-port", 22))
    thr, dur, idle = int(g.get("admin-lockout-threshold", 3)), int(g.get("admin-lockout-duration", 60)), int(g.get("admintimeout", 5))
    ssh_on = sorted(n for n, i in d.ifaces.items() if "ssh" in i["access"])
    https_on = sorted(n for n, i in d.ifaces.items() if "https" in i["access"])
    hard, soft = [], []
    if thr > d.kb["max_lockout_threshold"]:
        hard.append("lockout only after %d failed logins" % thr)
    if dur < d.kb["min_lockout_seconds"]:
        hard.append("lockout lasts %d seconds" % dur)
    if idle > d.kb["max_admin_timeout_min"]:
        hard.append("idle timeout is %d minutes" % idle)
    if sport == 443 and https_on:
        soft.append("admin HTTPS on default port 443 (%s)" % ", ".join(https_on))
    if ssh == 22 and ssh_on:
        soft.append("admin SSH on default port 22 (%s)" % ", ".join(ssh_on))
    ev = ["HTTPS port %d, SSH port %d, lockout after %d failures for %d s, idle timeout %d min." % (sport, ssh, thr, dur, idle)]
    if hard:
        return fail("Weak admin session settings: %s." % "; ".join(hard + soft), ev)
    if soft:
        return fail("Lockout and idle timeout are fine; %s." % "; ".join(soft), ev, sev="low",
                    note="Lowered: only a default port number remains, on internal interfaces.")
    return ok("Admin ports, lockout and idle timeout are hardened.", ev)


@check("MG-07", "SNMP v1 or v2c enabled with a default or guessable community", "medium",
       "SNMP can reveal the network layout to anyone who guesses the string.",
       "'system snmp community' entries (v1/v2c status, name, hosts) and interfaces that allow SNMP.", rating=("SNMP Polling",),
       fix="Use SNMPv3 with authentication and privacy, restrict hosts, and remove v1/v2c communities:\n"
           "config system snmp community\n    delete <id>\nend")
def mg07(d):
    comms = d.table("system snmp community")
    ifs = sorted(n for n, i in d.ifaces.items() if "snmp" in i["access"])
    weak_words = {"public", "private", "community", "snmp", "fortinet", "fortigate", "admin", "monitor", "read", "write",
                  (d.hostname or "").lower()}
    weak, v12 = [], []
    for cid, c in comms.items():
        if c.get("status") == "disable":
            continue
        if c.get("query-v1-status", "enable") == "enable" or c.get("query-v2c-status", "enable") == "enable":
            name = str(c.get("name", ""))
            v12.append(cid)
            if name.lower() in weak_words or len(name) < 8:
                weak.append("community #%s (%s, %d characters)" % (cid, "default word" if name.lower() in weak_words else "short", len(name)))
    if weak:
        return fail("SNMP v1/v2c is enabled with a guessable community.", ["Weak: %s." % ", ".join(weak),
                                                                          ifs and "SNMP allowed on: %s." % ", ".join(ifs)])
    if v12:
        return review("SNMP v1/v2c is in use with a non-trivial community. Prefer SNMPv3.", [ifs and "SNMP allowed on: %s." % ", ".join(ifs)], sev="low")
    return ok("SNMP v1/v2c is not configured.", [ifs and "Note: SNMP is still in allowaccess on %s with nothing to answer it." % ", ".join(ifs)])


@check("MG-08", "Administrator passwords stored as legacy SHA-256 hashes, or accounts with no password", "high",
       "Config files stolen in the 2026 'FortiBleed' campaign were cracked offline because old SHA-256 admin hashes stay in the backup, even after the live password moved to PBKDF2.",
       "Hash type of each admin 'password' (SH2 = SHA-256, PB2 = PBKDF2), presence of the hidden 'old-password' field, and the password-policy switch that purges it. Hashes are never printed.",
       origin="added", rating=("Admin Password Security",),
       fix="Have every admin sign in once (converts to PBKDF2), change the passwords, then purge the old hashes:\n"
           "config system password-policy\n    set login-lockout-upon-weaker-encryption enable\nend\n"
           "(named login-lockout-upon-downgrade on some builds). Treat earlier backups as exposed.")
def mg08(d):
    admins = _admins(d)
    def kind(v):
        v = aslist(v)
        return v[1][:3] if len(v) >= 2 and v[0] == "ENC" else ("plain" if v else None)
    nopw = sorted(n for n, a in admins.items() if not a.get("password") and a.get("remote-auth") != "enable")
    legacy = sorted(n for n, a in admins.items() if kind(a.get("password")) == "SH2")
    old = sorted(n for n, a in admins.items() if a.get("old-password"))
    pol = d.sec("system password-policy")
    purge = "enable" in (pol.get("login-lockout-upon-weaker-encryption"), pol.get("login-lockout-upon-downgrade"))
    minv = d.kb["pbkdf2_min"].get(d.branch or "")
    ev = [nopw and "No password set: %s." % ", ".join(nopw),
          legacy and "Live password still SHA-256 (has not signed in since PBKDF2 arrived): %s." % ", ".join(legacy),
          old and "PBKDF2 password, but the old SHA-256 hash is still kept in 'old-password': %s." % ", ".join(old),
          "Purge switch (login-lockout-upon-weaker-encryption): %s." % ("on" if purge else "off"),
          minv and d.version and d.version < ver_tuple(minv) and "This release cannot store PBKDF2 hashes; %s is the first %s release that can." % (minv, d.branch)]
    if nopw:
        return fail("%d administrator account%s no password." % (len(nopw), " has" if len(nopw) == 1 else "s have"),
                    ev, sev="critical", note="Raised: an account without a password is an open door.")
    if legacy or old:
        n = len(set(legacy) | set(old))
        return fail("%d of %d administrators still have a legacy SHA-256 password hash in this backup." % (n, len(admins)), ev)
    return ok("All admin passwords are PBKDF2 and no legacy hashes remain.", ev)


@check("MG-09", "Administrator password policy missing or weak", "medium",
       "Short or never-changed admin passwords are what offline cracking and password guessing rely on.",
       "'system password-policy': status, minimum length, character classes, expiry.", origin="added", rating=("Admin Password Policy",),
       fix="config system password-policy\n    set status enable\n    set minimum-length 12\n    set min-lower-case-letter 1\n"
           "    set min-upper-case-letter 1\n    set min-number 1\n    set min-non-alphanumeric 1\n    set expire-status enable\nend")
def mg09(d):
    p = d.sec("system password-policy")
    if p.get("status") != "enable":
        return fail("No admin password policy is enforced.", ["system password-policy status: %s." % p.get("status", "disable (default)")])
    ln = int(p.get("minimum-length", 8))
    classes = [k for k in ("min-lower-case-letter", "min-upper-case-letter", "min-number", "min-non-alphanumeric") if int(p.get(k, 0)) > 0]
    ev = ["Minimum length %d, %d of 4 character classes required, expiry %s." %
          (ln, len(classes), "%s days" % p.get("expire-day", 90) if p.get("expire-status") == "enable" else "off")]
    if ln < d.kb["min_password_length"] or len(classes) < 3:
        return fail("The password policy is on but weak.", ev, sev="low")
    return ok("Password policy enforced.", ev)


@check("MG-10", "HTTP or Telnet administration enabled on any interface", "medium",
       "Both send credentials in clear text to anyone on the path.",
       "allowaccess on every interface for http and telnet; 'system global' admin-https-redirect.", origin="added",
       rating=("Unsecure Protocol - HTTP", "Unsecure Protocol - Telnet"),
       fix="config system interface\n    edit <name>\n        set allowaccess ping https ssh\n    next\nend")
def mg10(d):
    http = sorted(n for n, i in d.ifaces.items() if "http" in i["access"])
    telnet = sorted(n for n, i in d.ifaces.items() if "telnet" in i["access"])
    redirect = d.val("system global", "admin-https-redirect", "enable") == "enable"
    ev = [http and "HTTP on: %s.%s" % (", ".join(http), " Requests are redirected to HTTPS (admin-https-redirect is on)." if redirect else ""),
          telnet and "Telnet on: %s." % ", ".join(telnet)]
    if telnet or (http and not redirect):
        return fail("Clear-text administration is enabled.", ev)
    if http:
        return fail("HTTP is still listed on %s; it only redirects to HTTPS." % plural(len(http), "interface"), ev, sev="low",
                    note="Lowered: HTTP redirects to HTTPS, so no login is sent in clear text.")
    return ok("No interface allows HTTP or Telnet administration.")


@check("MG-11", "Administrator accounts whose password has already expired (unused accounts)", "medium",
       "An account nobody has signed in to since its password expired is an account nobody is watching.",
       "'password-expire' on each admin compared with the audit date.", origin="added",
       fix="Delete accounts that are no longer needed:\nconfig system admin\n    delete <name>\nend")
def mg11(d):
    stale = []
    for n, a in sorted(_admins(d).items()):
        pe = aslist(a.get("password-expire"))
        if pe and re.match(r"\d{4}-\d\d-\d\d", pe[0]) and pe[0] != "0000-00-00" and parse_date(pe[0]) < d.as_of:
            stale.append("%s (expired %s, %d days ago, profile %s)" % (n, pe[0], (d.as_of - parse_date(pe[0])).days, a.get("accprofile")))
    if stale:
        return fail("%d administrator account%s a password that expired and was never renewed, so nobody appears to have signed in since." %
                    (len(stale), " has" if len(stale) == 1 else "s have"),
                    ["; ".join(stale) + ".", "FortiOS forces a password change at the first sign-in after expiry, so an expired date means no sign-in since then."])
    return ok("No administrator has an expired password.")


@check("MG-12", "USB auto-install of firmware and configuration enabled", "low",
       "Anyone with physical access can load a config or image from a USB stick at boot.",
       "'system auto-install' auto-install-config and auto-install-image (default: enable).", origin="added", rating=("USB Auto Configuration",),
       fix="config system auto-install\n    set auto-install-config disable\n    set auto-install-image disable\nend")
def mg12(d):
    a = d.sec("system auto-install")
    on = [k for k in ("auto-install-config", "auto-install-image") if a.get(k, "enable") == "enable"]
    if on:
        return fail("USB auto-install is enabled (%s)." % ", ".join(on))
    return ok("USB auto-install is disabled.")


@check("MG-13", "Secrets in the configuration protected only by FortiOS's built-in key", "medium",
       "Passwords and pre-shared keys in a backup are encrypted with a key you do not control unless private-data-encryption is on, so a leaked backup leaks them.",
       "'system global' private-data-encryption (default: disable).", origin="added",
       fix="config system global\n    set private-data-encryption enable\nend\n"
           "Store the key safely first: it is needed to restore a backup on a replacement unit and on HA members.")
def mg13(d):
    if d.val("system global", "private-data-encryption", "disable") == "enable":
        return ok("private-data-encryption is enabled.")
    secrets = sum(1 for _ in _walk_enc(d.cfg))
    return fail("private-data-encryption is off.", ["This backup holds %d encrypted secrets (passwords, pre-shared keys, private keys)." % secrets])


def _walk_enc(node):
    for k, v in node.items():
        if isinstance(v, dict):
            for x in _walk_enc(v):
                yield x
        elif isinstance(v, list) and v[:1] == ["ENC"]:
            yield k


@check("MG-14", "Certificates used by the admin GUI, VPN or SAML expired or about to expire", "medium",
       "When the certificate lapses, VPN and SAML sign-in break and admins get used to clicking through warnings.",
       "Expiry date parsed from the certificates the config actually references (admin-server-cert, SSL VPN servercert, SAML, IPsec), plus expired ones still stored.",
       origin="added", rating=("Certificate Expiration Date", "Valid HTTPS Certificate - Administrative GUI", "Valid HTTPS Certificate - SSL-VPN"),
       fix="Import the renewed certificate, point the settings at it, then delete expired certificates and their private keys.")
def mg14(d):
    local, remote = d.table("vpn certificate local"), d.table("vpn certificate remote")
    uses = {}
    def use(name, where):
        if name:
            uses.setdefault(name, []).append(where)
    use(d.val("system global", "admin-server-cert"), "admin GUI")
    if d.sslvpn_enabled():
        use(d.val("vpn ssl settings", "servercert"), "SSL VPN")
    use(d.val("user setting", "auth-cert"), "user authentication portal")
    for n, s in d.table("user saml").items():
        use(s.get("cert"), "SAML SP (%s)" % n)
        use(s.get("idp-cert"), "SAML IdP (%s)" % n)
    for n, p in d.table("vpn ipsec phase1-interface").items():
        for c in aslist(p.get("certificate")):
            use(c, "IPsec %s" % n)
    def expiry(name):
        pem = (local.get(name) or {}).get("certificate") or (remote.get(name) or {}).get("remote")
        try:
            return cert_validity(pem)[1].date() if pem else None
        except Exception:
            return None
    ev, worst = [], None
    for name, where in sorted(uses.items()):
        exp = expiry(name)
        if exp is None:
            continue
        left = (exp - d.as_of).days
        ev.append("%s expires %s (%s) - used by %s." % (name, exp, "%d days left" % left if left >= 0 else "EXPIRED %d days ago" % -left,
                                                        ", ".join(sorted(set(where)))))
        if left <= d.kb["cert_urgent_days"]:
            worst = "high"
        elif left <= d.kb["cert_warn_days"] and worst is None:
            worst = "medium"
    dead = sorted(n for n in local if n not in uses and not n.startswith("Fortinet_") and expiry(n) and expiry(n) < d.as_of)
    if dead:
        ev.append("%s still stored with private keys and no longer used: %s." % (plural(len(dead), "expired certificate"), ", ".join(dead)))
    if not d.val("system global", "admin-server-cert"):
        ev.append("The admin GUI uses the factory self-signed certificate.")
    if worst:
        return fail("A certificate in use expires within %d days." % (d.kb["cert_urgent_days"] if worst == "high" else d.kb["cert_warn_days"]),
                    ev, sev=worst, note="Raised: 30 days or less left." if worst == "high" else "")
    if dead:
        return fail("Certificates in use are valid, but expired ones are still stored.", ev, sev="low", note="Lowered: clean-up only.")
    return ok("Certificates in use are valid for more than %d days." % d.kb["cert_warn_days"], ev)


# ----------------------------------------------------------------------------- VPN
def _vpn_entries(d):
    """Remote-access entry points and the user groups allowed through each: {label: (kind, set(groups))}."""
    out = {}
    if d.sslvpn_enabled():
        groups = set()
        for r in (d.sec("vpn ssl settings").get("authentication-rule") or {}).values():
            groups |= set(aslist(r.get("groups")))
        for p in d.allow_policies():
            if "sslvpn" in d.kinds(p["srcintf"]):
                groups |= set(p["groups"])
        out["SSL VPN"] = ("sslvpn", groups)
    for name in sorted(d.dialup_tunnels):
        p1 = d.table("vpn ipsec phase1-interface")[name]
        groups = set(aslist(p1.get("authusrgrp")))
        for p in d.allow_policies():
            if name in p["srcintf"]:
                groups |= set(p["groups"])
        out["IPsec dial-up %s" % name] = ("dialup", groups)
    return out


@check("VP-01", "SSL VPN or IPsec dial-up VPN sign-in without MFA", "critical",
       "A password alone is the easiest way into the network.",
       "For every remote-access entry point (SSL VPN, each dial-up IPsec tunnel): the user groups allowed in, then how each member authenticates - local password, local with token, or a remote server. SAML/RADIUS MFA happens outside the FortiGate and is flagged for confirmation.",
       rating=("Two-Factor Authentication - IPsec and SSL-VPN users",),
       fix="Move local VPN users to the SAML group (MFA at the identity provider) or give each a FortiToken:\n"
           "config user local\n    edit <user>\n        set two-factor fortitoken-cloud\n    next\nend\nThen delete the password-only accounts.")
def vp01(d):
    entries = _vpn_entries(d)
    if not entries:
        return na("No SSL VPN or dial-up IPsec VPN is configured.")
    ev, bad, unsure = [], 0, 0
    p1s = d.table("vpn ipsec phase1-interface")
    merged = {}                                   # entry points with identical groups are reported once
    for label, (kind, groups) in entries.items():
        if kind == "dialup":
            p1 = p1s[label.split()[-1]]
            if p1.get("eap") != "enable" and p1.get("xauthtype", "disable") == "disable" and p1.get("authmethod", "psk") == "psk":
                ev.append("%s: no per-user sign-in at all, only the shared pre-shared key." % label)
                bad += 1
                continue
        merged.setdefault((kind, frozenset(groups)), []).append(label)
    for (kind, groups), labels in merged.items():
        label = labels[0] if len(labels) == 1 else "%s and %s" % (", ".join(labels[:-1]), labels[-1].replace("IPsec dial-up ", ""))
        pw, servers = {}, {}
        for g in sorted(groups):
            a = d.group_auth(g)
            if a["local_pw"]:
                pw[g] = a["local_pw"]
            for srv, k in a["servers"].items():
                servers.setdefault((srv, k), []).append(g)
        for g, users in pw.items():
            ev.append("%s: group '%s' has %s that sign in with a password only (%s)." %
                      (label, g, plural(len(users), "local account"), short_list(users, 5)))
            bad += len(users)
        for (srv, k), gs in sorted(servers.items()):
            unsure += 1
            who = "%d group%s" % (len(gs), " authenticates" if len(gs) == 1 else "s authenticate")
            if k == "saml":
                ev.append("%s: %s through SAML '%s'. MFA is decided by the identity provider - confirm it is required there "
                          "(for Entra ID: a Conditional Access policy on this enterprise app)." % (label, who, srv))
            else:
                ev.append("%s: %s against %s server '%s': password only unless that server adds MFA." % (label, who, k.upper(), srv))
        if not groups:
            unsure += 1
            ev.append("%s: no user group found in its rules or policies, so how users authenticate could not be determined." % label)
    if bad:
        return fail("Remote users can sign in to the VPN with a password alone.", ev)
    if unsure:
        return review("No password-only local account found; MFA depends on an external identity provider or could not be determined.", ev)
    return ok("Every VPN account found uses two-factor authentication.", ev)


@check("VP-02", "SSL VPN still enabled on a release affected by an SSL VPN flaw on the KEV list", "critical",
       "FortiOS SSL VPN flaws such as CVE-2022-42475, CVE-2023-27997 and CVE-2024-21762 were used in ransomware campaigns.",
       "SSL VPN state from 'vpn ssl settings' (enabled unless status is disable or no listening interface), version matched against SSL VPN entries of the KEV table.",
       needs=("config", "version"), fix="Upgrade first. If that cannot happen today:\nconfig vpn ssl settings\n    set status disable\nend")
def vp02(d):
    if not d.sslvpn_enabled():
        return ok("SSL VPN is not enabled.")
    hits = kev_hits(d, {"sslvpn"})
    s = d.sec("vpn ssl settings")
    where = "SSL VPN listens on %s, port %s." % (", ".join(aslist(s.get("source-interface"))), s.get("port", "10443 (default)"))
    if hits:
        return fail("SSL VPN is enabled on a release with %s." % plural(len(hits), "known-exploited SSL VPN flaw"), [where] + [kev_line(d, k) for k in hits])
    return ok("SSL VPN is enabled, and FortiOS %s is not affected by an SSL VPN flaw on the KEV list." % ver_str(d.version),
              [where, "Knowledge base dated %s." % d.kb["kb_date"]])


@check("VP-03", "SSL VPN tunnel mode still in use with no plan to move to IPsec before upgrading to FortiOS 7.6.3 or later", "high",
       "FortiOS 7.6.3 removed tunnel mode and does not carry those settings over, so an unplanned upgrade cuts off remote staff.",
       "Portals with tunnel-mode enabled that the SSL VPN authentication rules use; whether dial-up IPsec already exists; traffic still flowing through SSL VPN policies.",
       needs=("config", "version"), rating=("Disable SSL-VPN Settings",),
       fix="Finish the move to dial-up IPsec (or ZTNA), migrate the users, then:\nconfig vpn ssl settings\n    set status disable\nend")
def vp03(d):
    removed = ver_tuple(d.kb["sslvpn_tunnel_removed"])
    if d.version >= removed:
        return na("This release no longer has SSL VPN tunnel mode.")
    if not d.sslvpn_enabled():
        return ok("SSL VPN is not enabled.")
    s = d.sec("vpn ssl settings")
    used = {r.get("portal") for r in (s.get("authentication-rule") or {}).values()} | {s.get("default-portal")}
    tunnel = sorted(n for n, p in d.table("vpn ssl web portal").items() if n in used and p.get("tunnel-mode") == "enable")
    if not tunnel:
        return ok("SSL VPN is enabled for web mode only; no tunnel-mode portal is in use.")
    traffic = [p for p in d.allow_policies() if "sslvpn" in d.kinds(p["srcintf"]) and p["bytes"]]
    total = sum(p["bytes"] for p in traffic)
    ev = ["Tunnel-mode portals in use: %s." % ", ".join(tunnel),
          traffic and "SSL VPN still carries traffic: %s through %s." % (human_bytes(total), _pol(len(traffic)))]
    if d.dialup_tunnels:
        ev.append("Dial-up IPsec already exists (%s), so the migration has started. No plan or cut-over date is visible in a config." % ", ".join(sorted(d.dialup_tunnels)))
        return fail("SSL VPN tunnel mode is still in use alongside the new IPsec dial-up.", ev, sev="medium",
                    note="Lowered: an IPsec replacement is already configured.")
    return fail("SSL VPN tunnel mode is in use and no IPsec dial-up replacement exists.", ev)


@check("VP-04", "VPN users can reach all internal networks", "high",
       "Remote users should reach only the systems they need.",
       "Enabled allow policies from SSL VPN or dial-up IPsec interfaces to internal or site-to-site interfaces where the service is ALL.",
       needs=("policies",),
       fix="Replace service ALL with the services each group needs and split the destination into the servers they use. "
           "Give different groups different policies.")
def vp04(d):
    vpn = [p for p in d.allow_policies() if d.kinds(p["srcintf"]) & {"sslvpn", "dialup"} and not d.kinds(p["dstintf"]) & {"wan"}]
    broad = [p for p in vpn if d.service_ports(p["service"])[0]]
    if not vpn:
        return na("No policy from a remote-access VPN interface to internal networks.")
    if not broad:
        return ok("All %s from VPN users to internal networks name specific services." % _pol(len(vpn)))
    ev = []
    for p in sorted(broad, key=lambda x: -(x["bytes"] or 0)):
        extra = []
        if p["ssl"] == "no-inspection" and not p["profiles"]:
            extra.append("no inspection")
        if p["groups"]:
            extra.append(plural(len(p["groups"]), "user group"))
        ev.append("%s: %s -> %s (%s), every service%s." % (d.plabel(p, True), ", ".join(p["srcintf"]), ", ".join(p["dstintf"]),
                                                           short_list(p["dstaddr"], 3), "; " + ", ".join(extra) if extra else ""))
    ev.append("%d other VPN-to-internal policies are limited to named services." % (len(vpn) - len(broad)))
    return fail("%d of %d VPN-to-internal policies allow every service to a whole network." % (len(broad), len(vpn)), ev)


@check("VP-05", "VPN access given to broad LDAP or RADIUS groups, or to former-employee and service accounts", "high",
       "Every account in the group becomes a remote way in.",
       "Groups allowed into the VPN: remote-server groups with no group match (admits every user of that server), disabled or long-unchanged local accounts still in VPN groups. Whether a person has left the company is not in the config.",
       fix="Remove stale groups and accounts from the VPN rules, and match remote groups to one dedicated 'VPN users' directory group.")
def vp05(d):
    entries = _vpn_entries(d)
    if not entries:
        return na("No SSL VPN or dial-up IPsec VPN is configured.")
    groups = set().union(*[g for _, g in entries.values()])
    local = d.table("user local")
    unmatched, dead_groups, disabled, old = [], [], set(), []
    locals_in = set()
    for g in sorted(groups):
        a = d.group_auth(g)
        unmatched += ["'%s' admits every user of %s" % (g, s) for s in a["unmatched"]]
        disabled |= set(a["disabled"])
        locals_in |= set(a["local_pw"]) | set(a["local_2fa"])
        if a["disabled"] and not a["local_pw"] and not a["local_2fa"] and not a["servers"]:
            dead_groups.append(g)
    limit = d.kb["stale_user_password_days"]
    for u in sorted(locals_in):
        pt = aslist(local[u].get("passwd-time"))
        if pt and re.match(r"\d{4}-\d\d-\d\d", pt[0]) and (d.as_of - parse_date(pt[0])).days > limit:
            old.append("%s (%s)" % (u, pt[0]))
    servicey = sorted(u for u in locals_in if re.search(r"svc|service|test|guest|temp|vendor|admin|scan|backup", u, re.I))
    ev = ["%s allowed into the VPN: %d matched to a remote directory group, %d local." %
          (plural(len(groups), "user group"), sum(1 for g in groups if d.group_auth(g)["servers"]), sum(1 for g in groups if not d.group_auth(g)["servers"])),
          "%s are members of VPN groups." % plural(len(locals_in), "active local account"),
          unmatched and "No group match: %s." % "; ".join(unmatched),
          dead_groups and "Groups whose only members are disabled accounts but which the VPN rules still reference: %s." % ", ".join(dead_groups),
          disabled and "Disabled accounts still in VPN groups: %s." % ", ".join(sorted(disabled)),
          old and "Local passwords unchanged for more than %d days: %s." % (limit, short_list(old)),
          servicey and "Local account names that look like service or shared accounts: %s." % ", ".join(servicey),
          "Whether each person still works here cannot be read from a config - compare the list with HR or the directory."]
    if unmatched:
        return fail("A VPN group admits every user of an authentication server.", ev)
    if dead_groups or disabled or old or servicey:
        return fail("Stale entries remain in the VPN access lists.", ev, sev="low", note="Lowered: left-overs to clean up, no broad group found.")
    return review("No broad or stale group found by the script; membership needs a human check.", ev)


@check("VP-06", "VPN portal or gateway open to every country", "medium",
       "Geo-IP restrictions and threat feeds cut most password-guessing traffic.",
       "SSL VPN source-address; local-in policies on WAN that deny or allow by geography address (they also cover IKE for dial-up IPsec); external threat feeds.",
       fix="config vpn ssl settings\n    set source-address <allowed-countries>\nend\nFor IPsec dial-up, add a local-in policy on the WAN "
           "interface that allows IKE/ESP from the allowed countries and denies the rest.")
def vp06(d):
    entries = _vpn_entries(d)
    if not entries:
        return na("No SSL VPN or dial-up IPsec VPN is configured.")
    ev, open_ = [], []
    if "SSL VPN" in entries:
        src = aslist(d.val("vpn ssl settings", "source-address"))
        if not src or d.is_all(src):
            open_.append("SSL VPN")
            ev.append("SSL VPN accepts connections from any address.")
        else:
            c = sum(len(d.geo_countries(s)) for s in src)
            ev.append("SSL VPN source-address: %s%s." % (", ".join(src), " (%d countries)" % c if c else ""))
    lin = []
    for pid, p in d.table("firewall local-in-policy").items():
        if p.get("status", "enable") == "disable" or d.intf_kind(p.get("intf", "")) not in ("wan", "any"):
            continue
        c = sum(len(d.geo_countries(s)) for s in aslist(p.get("srcaddr")))
        if c:
            lin.append((pid, p.get("action", "deny"), c, p))
    for pid, action, c, p in lin:
        ev.append("Local-in policy %s on %s: %s %s (%d countries), service %s." %
                  (pid, p.get("intf"), action, ", ".join(aslist(p.get("srcaddr"))), c, ", ".join(aslist(p.get("service")))))
    dial = [k for k, v in entries.items() if v[0] == "dialup"]
    if dial:
        denies = [x for x in lin if x[1] == "deny"]
        if not denies:
            open_ += dial
            ev.append("Dial-up IPsec (%s): no local-in policy denies IKE by country." % ", ".join(d.dialup_tunnels))
        else:
            total = sum(1 for a in d.table("firewall address").values() if a.get("type") == "geography")
            denied = max(x[2] for x in denies)
            ev.append("Dial-up IPsec relies on a country deny-list: %d of the %d country objects are denied, so %d can reach IKE. "
                      "An 'accept' local-in policy does not block anything by itself; only a deny does." % (denied, total, total - denied))
    feeds = d.table("system external-resource")
    ev.append("External threat feeds configured: %d." % len(feeds))
    if open_:
        return fail("Open to every country: %s." % ", ".join(open_), ev)
    return ok("VPN entry points are restricted by country.", ev)


WEAK_CRYPTO = re.compile(r"(^|-)(des|3des|md5|sha1|null)(-|$|\d)")


def _weak_props(props):
    return sorted({p for p in props if WEAK_CRYPTO.search(p)})


@check("VP-07", "Site-to-site IPsec using weak pre-shared keys, aggressive mode or old ciphers", "medium",
       "DES, 3DES, MD5 or low Diffie-Hellman groups weaken the tunnel.",
       "Phase 1 and phase 2 proposals, DH groups, IKE version and mode for every IPsec tunnel. Key strength itself cannot be read from a backup (keys are encrypted).",
       rating=("Valid Certificate - IPsec Tunnels",),
       fix="config vpn ipsec phase1-interface\n    edit <tunnel>\n        set ike-version 2\n        set proposal aes256-sha256 aes256gcm-prfsha384\n"
           "        set dhgrp 21 20 14\n    next\nend\nMirror it in phase 2 (and on the peer), and rotate the pre-shared key to 24+ random characters.")
def vp07(d):
    p1s, p2s = d.table("vpn ipsec phase1-interface"), d.table("vpn ipsec phase2-interface")
    if not p1s:
        return na("No IPsec tunnel is configured.")
    ev, weak_tunnels = [], []
    for name, p in sorted(p1s.items()):
        issues = []
        wp = _weak_props(aslist(p.get("proposal")))
        if wp:
            issues.append("phase 1 offers %s" % ", ".join(wp))
        dh = aslist(p.get("dhgrp"))
        if set(dh) & {"1", "2", "5"}:
            issues.append("DH group %s" % ", ".join(sorted(set(dh) & {"1", "2", "5"})))
        elif not dh:
            issues.append("DH group not set (the FortiOS default includes group 5)")
        if p.get("mode") == "aggressive":
            issues.append("aggressive mode")
        if str(p.get("ike-version", "1")) == "1":
            issues.append("IKEv1")
        for n2, q in sorted(p2s.items()):
            if q.get("phase1name") != name:
                continue
            wq = _weak_props(aslist(q.get("proposal")))
            if wq:
                issues.append("phase 2 '%s' offers %s" % (n2, ", ".join(wq)))
            if q.get("pfs") == "disable":
                issues.append("phase 2 '%s' has PFS off" % n2)
        kind = "dial-up" if name in d.dialup_tunnels else "site-to-site to %s" % p.get("remote-gw", "?")
        if [i for i in issues if i != "IKEv1"] or (issues and name in d.s2s_tunnels and len(issues) > 1):
            weak_tunnels.append(name)
            ev.append("%s (%s): %s." % (name, kind, "; ".join(issues)))
        else:
            ev.append("%s (%s): %s, %s, DH %s - fine." % (name, kind, "IKEv%s" % p.get("ike-version", "1"),
                                                         " ".join(aslist(p.get("proposal"))) or "default proposal", " ".join(dh) or "default"))
    psk = sorted(n for n, p in p1s.items() if p.get("authmethod", "psk") == "psk")
    ev.append("Pre-shared keys (%s) are encrypted in the backup, so their length cannot be checked here." % ", ".join(psk) if psk else "")
    if weak_tunnels:
        return fail("%d of %d IPsec tunnels accept weak algorithms: %s." % (len(weak_tunnels), len(p1s), ", ".join(weak_tunnels)), ev)
    return ok("All %d IPsec tunnels use current algorithms." % len(p1s), ev)


@check("VP-08", "SSL VPN accepts TLS older than 1.2, or SAML signs with SHA-1", "medium",
       "Old protocol versions and SHA-1 signatures are downgrade targets on a service that faces the internet.",
       "'vpn ssl settings' ssl-min-proto-ver and algorithm; 'user saml' digest-method.", origin="added",
       fix="config vpn ssl settings\n    set ssl-min-proto-ver tls1-2\nend\nconfig user saml\n    edit <name>\n        set digest-method sha256\n    next\nend")
def vp08(d):
    ev, bad = [], False
    if d.sslvpn_enabled():
        v = d.val("vpn ssl settings", "ssl-min-proto-ver", "default")
        ev.append("SSL VPN minimum TLS version: %s." % v)
        if v in ("ssl3", "tls1-0", "tls1-1"):
            bad = True
        if d.val("vpn ssl settings", "algorithm", "high") != "high":
            bad = True
            ev.append("SSL VPN cipher strength: %s." % d.val("vpn ssl settings", "algorithm"))
    sha1 = sorted(n for n, s in d.table("user saml").items() if s.get("digest-method") == "sha1")
    if sha1:
        ev.append("SAML servers signing with SHA-1: %s." % ", ".join(sha1))
    if not ev:
        return na("SSL VPN is off and no SAML server is configured.")
    if bad:
        return fail("The SSL VPN accepts TLS versions older than 1.2.", ev)
    if sha1:
        return fail("SAML requests are signed with SHA-1.", ev, sev="low", note="Lowered: TLS settings are fine.")
    return ok("SSL VPN TLS and SAML signature settings are current.", ev)


# ----------------------------------------------------------------------------- Firewall policy
def _vips_of(d, p):
    vips, grp = d.table("firewall vip"), d.table("firewall vipgrp")
    out = []
    for n in p["dstaddr"]:
        for m in (aslist(grp[n].get("member")) if n in grp else [n]):
            if m in vips:
                out.append((m, vips[m]))
    return out


def _pol(n, verb=None):
    """'1 policy' / '3 policies', optionally with a verb pair: _pol(2, ("allows", "allow")) -> '2 policies allow'."""
    s = "%d polic%s" % (n, "y" if n == 1 else "ies")
    return s if not verb else "%s %s" % (s, verb[0] if n == 1 else verb[1])


@check("PO-01", "Virtual IPs or policies exposing RDP, SMB, SSH, database or camera ports to the internet", "critical",
       "These services are scanned for constantly and are a common start of ransomware.",
       "Enabled allow policies whose source interface is WAN: the ports of each virtual IP (or of the policy's services) compared with a list of risky ports. Source restrictions lower the severity.",
       needs=("policies",),
       fix="Remove the VIP and publish the service through VPN or ZTNA. If it must stay, restrict the source addresses and add IPS.")
def po01(d):
    ev, sev, inbound = [], None, 0
    for p in d.allow_policies():
        if not d.kinds(p["srcintf"]) & {"wan", "any"} or d.kinds(p["dstintf"]) <= {"wan"}:
            continue
        inbound += 1
        vips = _vips_of(d, p)
        targets = []
        for name, v in vips:
            if aslist(v.get("mappedip"))[:1] and aslist(v.get("mappedip"))[0].split("-")[0] in d.own_ips:
                continue                                  # points at the firewall itself: MG-01
            if v.get("portforward") == "enable":
                proto = v.get("protocol", "tcp")
                lo, _, hi = str(v.get("mappedport", v.get("extport", "0"))).partition("-")
                table = d.kb["risky_ports"].get(proto, {})
                hits = ["%s (%s/%d)" % (lbl, proto, port) for port, lbl in table.items() if int(lo) <= port <= int(hi or lo)]
            else:
                hits = d.risky_services(p["service"])
            if hits:
                targets.append(("VIP '%s' -> %s" % (name, " ".join(aslist(v.get("mappedip")))), hits, bool(v.get("src-filter"))))
        if not vips:
            hits = d.risky_services(p["service"])
            if hits:
                targets.append(("destination %s" % short_list(p["dstaddr"], 3), hits, False))
        for what, hits, filtered in targets:
            limited = filtered or not d.is_all(p["srcaddr"])
            ev.append("%s: %s exposes %s%s." % (d.plabel(p, True), what, ", ".join(hits),
                                                " - sources restricted" if limited else " to any source"))
            sev = "critical" if not limited else (sev or "high")
    if ev:
        return fail("Risky services are published to the internet.", ev, sev=sev,
                    note="Lowered from critical: every exposure is limited to listed source addresses." if sev == "high" else "")
    return ok("No inbound policy publishes RDP, SMB, SSH, database or camera ports.",
              ["%s from the internet side checked." % _pol(inbound)])


@check("PO-02", "Inbound policies with source all and service ALL", "high",
       "A rule meant for one partner ends up open to the whole internet.",
       "Enabled allow policies from WAN with source 'all' and a service list that covers every port.", needs=("policies",),
       fix="Name the partner's addresses as the source and only the ports in use as the service.")
def po02(d):
    hits = []
    for p in d.allow_policies():
        if d.kinds(p["srcintf"]) & {"wan", "any"} and not d.kinds(p["dstintf"]) <= {"wan"} and d.is_all(p["srcaddr"]) \
                and d.service_ports(p["service"])[0]:
            filtered = all(v.get("src-filter") for _, v in _vips_of(d, p)) and _vips_of(d, p)
            if not filtered:
                hits.append("%s: %s -> %s, destination %s." % (d.plabel(p, True), ", ".join(p["srcintf"]), ", ".join(p["dstintf"]), short_list(p["dstaddr"], 3)))
    if hits:
        return fail("%s every source and every service in from the internet." % _pol(len(hits), ("allows", "allow")), hits)
    return ok("No inbound policy combines source 'all' with service ALL.")


@check("PO-03", "Servers, staff, guest Wi-Fi and devices such as cameras can all reach each other", "high",
       "One infected laptop can reach every server and device.",
       "Enabled allow policies between two internal interfaces: which pairs can talk and whether any pair is allowed every service. Traffic inside one interface or VLAN never reaches the policy table and is not visible here.",
       needs=("policies",), rating=("LAN Segment Servers", "VLAN Management", "Device Discovery"),
       fix="Keep one interface or VLAN per trust level and allow only named services between them.")
def po03(d):
    pairs, broad = {}, []
    for p in d.allow_policies():
        if d.kinds(p["srcintf"]) <= {"internal"} and d.kinds(p["dstintf"]) <= {"internal"}:
            key = "%s -> %s" % (", ".join(p["srcintf"]), ", ".join(p["dstintf"]))
            everything = d.service_ports(p["service"])[0]
            pairs.setdefault(key, []).append("every service" if everything else short_list(p["service"], 4))
            if everything:
                broad.append("%s: %s, destination %s." % (d.plabel(p, True), key, short_list(p["dstaddr"], 3)))
    used = {i for p in d.policies for i in p["srcintf"] + p["dstintf"]}
    lonely = sorted(n for n, i in d.ifaces.items() if i["ip"] and i["up"] and not i["mgmt"] and n not in used
                    and i["type"] not in ("tunnel", "aggregate", "loopback") and n not in d.wan_ifaces)
    ev = ["Allowed between internal segments: %s." % ("; ".join("%s (%s)" % (k, " / ".join(sorted(set(v)))) for k, v in sorted(pairs.items())) or "nothing"),
          lonely and "Segments with an address but no policy in either direction (isolated, or unused): %s." %
          ", ".join("%s%s" % (n, " '%s'" % d.ifaces[n]["alias"] if d.ifaces[n]["alias"] and d.ifaces[n]["alias"] != n else "") for n in lonely)]
    if broad:
        return fail("%s every service between internal segments." % _pol(len(broad), ("allows", "allow")), broad + ev)
    return ok("No policy allows every service between internal segments.", ev)


def _outbound(d):
    return [p for p in d.allow_policies() if d.kinds(p["dstintf"]) & {"wan"} and (d.is_all(p["dstaddr"]) or p["isdb"])]


@check("PO-04", "Outbound policies allow all with no security profiles applied", "medium",
       "Outbound traffic is how malware calls home and how data leaves.",
       "Enabled allow policies to WAN with destination 'all': which have no AntiVirus, IPS, web filter, DNS filter or application control. Sorted by traffic volume from the policy export.",
       needs=("policies",),
       fix="config firewall policy\n    edit <id>\n        set utm-status enable\n        set av-profile <profile>\n        set ips-sensor <sensor>\n"
           "        set webfilter-profile <profile>\n        set dnsfilter-profile <profile>\n        set application-list <list>\n    next\nend")
def po04(d):
    out = _outbound(d)
    if not out:
        return na("No outbound policy to the internet with destination 'all'.")
    bare = sorted([p for p in out if not p["profiles"]], key=lambda x: -(x["bytes"] or 0))
    ev = ["%s: %s -> %s, service %s, SSL profile %s." % (d.plabel(p, True), ", ".join(p["srcintf"]), ", ".join(p["dstintf"]),
                                                       short_list(p["service"], 3), p["ssl"]) for p in bare]
    total = sum(p["bytes"] or 0 for p in bare)
    if bare:
        if total:
            ev.append("Together these carry %s with no content inspection." % human_bytes(total))
        return fail("%d of %d outbound internet policies have no security profile at all." % (len(bare), len(out)), ev)
    return ok("All %d outbound internet policies carry at least one security profile." % len(out))


AUTO_COMMENT = re.compile(r"\(Copy of [^)]*\)|\(Reverse of [^)]*\)|VPN: \S+ \(Created by VPN wizard\)|\(Created by [^)]*\)")


@check("PO-05", "Policies with no hits in 90 days, disabled policies and duplicates", "low",
       "Old rules hide real exposure and make every change riskier.",
       "Zero byte counters from the policy export (the export has no date, so the window is taken from the last upgrade the config records), disabled policies, policies identical in interfaces, addresses, services and users, and policies that sit below a broader one.",
       needs=("policies",), rating=("Expired Policy",),
       fix="Review each candidate with its owner, disable it for a few weeks, then delete:\nconfig firewall policy\n    delete <id>\nend")
def po05(d):
    pols = d.policies
    zero = [p for p in d.allow_policies() if p["bytes"] == 0]
    disabled = [p for p in pols if not p["enabled"]]
    sig = {}
    for p in d.allow_policies():
        key = (tuple(sorted(p["srcintf"])), tuple(sorted(p["dstintf"])), tuple(sorted(p["srcaddr"])), tuple(sorted(p["dstaddr"])),
               tuple(sorted(p["service"])), tuple(sorted(p["groups"])))
        sig.setdefault(key, []).append(p)
    dups = [v for v in sig.values() if len(v) > 1]
    shadowed = []
    en = [p for p in pols if p["enabled"]]
    for i, p in enumerate(en):
        for q in en[:i]:
            if q["srcintf"] == p["srcintf"] and q["dstintf"] == p["dstintf"] and d.is_all(q["srcaddr"]) and d.is_all(q["dstaddr"]) \
                    and d.service_ports(q["service"])[0] and not q["groups"] and not q["users"] and q["schedule"] == "always":
                shadowed.append("%s can never match: %s above it already takes all traffic on %s -> %s" %
                                (d.plabel(p), d.plabel(q), ", ".join(p["srcintf"]), ", ".join(p["dstintf"])))
                break
    ev = []
    has_bytes = any(p["bytes"] is not None for p in pols)
    if d.has_export and not has_bytes:
        ev.append("The policy list export has no Bytes column, so unused policies could not be identified. Export it again with the Bytes column shown.")
    elif d.has_export:
        w = d.counter_window()
        if w is not None and w < d.kb["counter_window_days"]:
            ev.append("Counter window: the config records a firmware upgrade on %s, %d days before the backup. Counters restart at "
                      "reboot, so 'zero' means no hits in about %d days, not 90. Treat the list as candidates and re-export later." %
                      (d.last_upgrade, w, w))
        elif w is None:
            ev.append("The export does not say how long the counters have been running; check uptime before deleting anything.")
        ev.append("Zero bytes (%d of %d enabled allow policies): %s." % (len(zero), len(d.allow_policies()),
                                                                     short_list([d.plabel(p) for p in zero], 40)) if zero else "No enabled policy has zero bytes.")
    else:
        ev.append("Hit counters need the policy list export; not supplied.")
    ev += [disabled and "Disabled: %s." % ", ".join(d.plabel(p) for p in disabled),
           dups and "Duplicates: %s." % "; ".join(" = ".join(d.plabel(p) for p in grp) for grp in dups)]
    ev += shadowed
    if zero or disabled or dups or shadowed:
        parts = [(len(zero), "with zero traffic"), (len(disabled), "disabled"), (len(dups), "duplicated"), (len(shadowed), "shadowed")]
        return fail("Clean-up candidates: %s." % ", ".join("%d %s" % x for x in parts if x[0]), ev)
    if not has_bytes:
        return review("No disabled, duplicate or shadowed policies; unused policies could not be checked without hit counters.", ev)
    return ok("No unused, disabled, duplicate or shadowed policies.", ev)


@check("PO-06", "Policies with no name, comment or owner", "low",
       "Nobody can safely remove a policy when no one knows why it exists.",
       "Policy name and comments; comments that only contain text FortiOS generates ('Copy of ...', 'Created by VPN wizard') count as empty.",
       fix="Put the purpose, owner and ticket number in the comment:\nconfig firewall policy\n    edit <id>\n        set comments \"<why> / <owner> / <ticket>\"\n    next\nend")
def po06(d):
    if not d.has_cfg:
        return manual("Comments are not part of the policy list export; supply the config.")
    unnamed = [p for p in d.policies if not p["name"]]
    blank = [p for p in d.policies if p["name"] and not p["comments"].strip()]
    auto = [p for p in d.policies if p["comments"].strip() and not AUTO_COMMENT.sub("", p["comments"]).strip()]
    ev = [unnamed and "No name: %s." % ", ".join("#%s" % p["id"] for p in unnamed),
          blank and "No comment (%d): %s." % (len(blank), short_list([d.plabel(p) for p in blank], 40)),
          auto and "Only an auto-generated comment (%d): %s." % (len(auto), short_list([d.plabel(p) for p in auto], 40))]
    n = len(unnamed) + len(blank) + len(auto)
    if n:
        return fail("%d of %d policies say nothing about their purpose or owner." % (n, len(d.policies)), ev)
    return ok("Every policy has a name and a written comment.")


@check("PO-07", "Allow rules with source all, destination all and service ALL", "high",
       "A rule that matches everything is not a firewall rule; these are usually 'temporary' and never removed.",
       "Enabled allow policies where all three are unrestricted. Rules tied to user groups are excluded. Severity depends on direction.",
       needs=("policies",), origin="added",
       fix="Narrow at least the service list (web, DNS, mail, what the segment needs) and add security profiles.")
def po07(d):
    hits = [p for p in d.allow_policies() if d.is_all(p["srcaddr"]) and d.is_all(p["dstaddr"]) and not p["isdb"]
            and d.service_ports(p["service"])[0] and not p["groups"] and not p["users"]]
    if not hits:
        return ok("No allow rule is any / any / ALL.")
    def direction(p):
        s, t = d.kinds(p["srcintf"]), d.kinds(p["dstintf"])
        return "inbound" if s & {"wan", "any"} and not t <= {"wan"} else ("outbound" if t <= {"wan"} else "internal")
    dirs = {x: [p for p in hits if direction(p) == x] for x in ("inbound", "internal", "outbound")}
    ev = ["%s: %s." % (k.capitalize(), ", ".join(d.plabel(p, True) for p in sorted(v, key=lambda x: -(x["bytes"] or 0)))) for k, v in dirs.items() if v]
    sev = "critical" if dirs["inbound"] else ("high" if dirs["internal"] else "medium")
    note = {"critical": "Raised: an any/any/ALL rule faces the internet.", "medium": "Lowered: all of them are outbound internet access rules.", "high": ""}[sev]
    return fail("%s any / any / ALL." % _pol(len(hits), ("is", "are")), ev, sev=sev, note=note)


@check("PO-08", "Allow rules with logging off, or denied traffic not logged", "medium",
       "Without traffic logs there is nothing to investigate with after an incident.",
       "logtraffic on every allow policy; implicit-deny logging from 'log setting' and the implicit row of the policy export.",
       needs=("policies",), origin="added",
       fix="config firewall policy\n    edit <id>\n        set logtraffic all\n    next\nend\nconfig log setting\n    set fwpolicy-implicit-log enable\nend")
def po08(d):
    off = [p for p in d.allow_policies() if p["log"] == "disable"]
    utm_only = [p for p in d.allow_policies() if p["log"] == "utm"]
    implicit = d.val("log setting", "fwpolicy-implicit-log", "disable") if d.has_cfg else None
    row = d.implicit_row
    ev = [off and "Logging disabled: %s." % ", ".join(d.plabel(p) for p in off),
          utm_only and "Security events only (logtraffic utm), no session logs: %s." % ", ".join(d.plabel(p) for p in utm_only),
          implicit and "Implicit deny logging (fwpolicy-implicit-log): %s." % implicit,
          row and "Implicit deny row in the export: log %s, %s dropped." % (row.get("Log"), row.get("Bytes"))]
    if off:
        return fail("%s traffic without logging it." % _pol(len(off), ("allows", "allow")), ev)
    if implicit == "disable" or (row and str(row.get("Log", "")).lower() == "disabled"):
        return fail("Allowed traffic is logged, but traffic dropped by the implicit deny is not.", ev, sev="low",
                    note="Lowered: only the implicit deny is unlogged.")
    return ok("All allow policies log traffic and the implicit deny is logged.", ev)


@check("PO-09", "Clear-text or legacy protocols allowed by policy (Telnet, FTP, TFTP)", "low",
       "Credentials sent over these protocols can be read by anyone on the path, including across a VPN to another site.",
       "Services of enabled allow policies resolved to ports; also service lists where a catch-all (ALL_TCP) sits next to specific services.",
       needs=("policies",), origin="added",
       fix="Remove TELNET/FTP/TFTP from the service list (use SSH/SFTP), and drop catch-all services such as ALL_TCP.")
def po09(d):
    legacy = {("tcp", 23): "Telnet", ("tcp", 21): "FTP", ("udp", 69): "TFTP"}
    ev = []
    for p in d.allow_policies():
        everything, ports = d.service_ports(p["service"])
        if everything:
            continue
        found = sorted({lbl for (proto, port), lbl in legacy.items() if any(pr == proto and lo <= port <= hi and hi - lo < 1000 for pr, lo, hi in ports)})
        wide = [s for s in p["service"] if s.upper() in ("ALL_TCP", "ALL_UDP")]
        if found or (wide and len(p["service"]) > 1):
            ev.append("%s (%s -> %s): %s%s." % (d.plabel(p, True), ", ".join(p["srcintf"]), ", ".join(p["dstintf"]),
                                               "allows " + ", ".join(found) if found else "",
                                               ("; " if found else "") + "%s makes the other listed services redundant" % ", ".join(wide) if wide else ""))
    if ev:
        return fail("%s clear-text protocols or a catch-all service." % _pol(len(ev), ("allows", "allow")), ev)
    return ok("No policy names Telnet, FTP or TFTP.")


@check("PO-10", "Dial-up VPN policy whose source address is not the tunnel's own address pool", "low",
       "A rule copied from another tunnel and not corrected never matches, so access silently differs between the primary and backup VPN.",
       "For policies leaving a dial-up IPsec interface: the source address object compared with that tunnel's mode-config pool.",
       origin="added", fix="config firewall policy\n    edit <id>\n        set srcaddr <address object of this tunnel's pool>\n    next\nend")
def po10(d):
    pools = {}
    for name in d.dialup_tunnels:
        p1 = d.table("vpn ipsec phase1-interface")[name]
        try:
            pools[name] = list(ipaddress.summarize_address_range(ipaddress.ip_address(p1["ipv4-start-ip"]), ipaddress.ip_address(p1["ipv4-end-ip"])))
        except (KeyError, ValueError):
            pass
    if not pools:
        return na("No dial-up IPsec tunnel with an address pool.")
    ev = []
    for p in d.policies:
        if len(p["srcintf"]) != 1 or p["srcintf"][0] not in pools or d.is_all(p["srcaddr"]):
            continue
        nets = [n for a in p["srcaddr"] for n in (d.addr_networks(a) or [])]
        if nets and not any(n.overlaps(x) for n in nets for x in pools[p["srcintf"][0]]):
            other = [t for t, pl in pools.items() if any(n.overlaps(x) for n in nets for x in pl)]
            ev.append("%s: on %s, but source '%s' (%s)%s; this tunnel hands out %s-%s." %
                      (d.plabel(p), p["srcintf"][0], ", ".join(p["srcaddr"]), ", ".join(str(n) for n in nets[:2]),
                       " is the pool of %s" % other[0] if other else " is outside the tunnel pool",
                       d.table("vpn ipsec phase1-interface")[p["srcintf"][0]]["ipv4-start-ip"],
                       d.table("vpn ipsec phase1-interface")[p["srcintf"][0]]["ipv4-end-ip"]))
    if ev:
        return fail("%s the wrong source for its tunnel and can never match." % _pol(len(ev), ("uses", "use")), ev)
    return ok("Every dial-up policy uses its own tunnel's address pool.")


@check("PO-11", "WAN interface without a DoS policy", "low",
       "A DoS policy drops floods and scans before they reach the session table.",
       "Enabled 'firewall DoS-policy' entries per WAN interface that is up and has an address.", origin="added",
       fix="config firewall DoS-policy\n    edit 0\n        set interface <wan>\n        set srcaddr all\n        set dstaddr all\n        set service ALL\n"
           "        config anomaly ... (copy the thresholds of an existing policy)\n    next\nend")
def po11(d):
    covered = {p.get("interface") for p in d.table("firewall DoS-policy").values() if p.get("status", "enable") != "disable"}
    active = sorted(n for n in d.wan_ifaces if n in d.ifaces and d.ifaces[n]["up"] and d.ifaces[n]["ip"])
    missing = [n for n in active if n not in covered]
    ev = ["DoS policies on: %s." % (", ".join(sorted(x for x in covered if x)) or "none")]
    if missing:
        return fail("No DoS policy on %s." % ", ".join("%s%s" % (n, " (%s)" % d.ifaces[n]["alias"] if d.ifaces[n]["alias"] else "") for n in missing), ev)
    return ok("Every active WAN interface has a DoS policy.", ev)


# ----------------------------------------------------------------------------- Security profiles
def _internet_facing(d):
    return [p for p in d.allow_policies() if (d.kinds(p["srcintf"]) | d.kinds(p["dstintf"])) & {"wan", "any"}]


def _by_bytes(pols):
    return sorted(pols, key=lambda x: -(x["bytes"] or 0))


@check("SS-01", "AntiVirus and IPS profiles not applied to the policies in use", "high",
       "A licensed service that is not applied gives no protection.",
       "av-profile and ips-sensor on every enabled allow policy (profiles count only when utm-status is on, or through a profile group). Policies to or from the internet decide the result; byte counters show which ones matter most.",
       fix="config firewall policy\n    edit <id>\n        set utm-status enable\n        set av-profile \"default\"\n        set ips-sensor \"default\"\n    next\nend\n"
           "Start with the policies that carry the most traffic and anything published inbound.")
def ss01(d):
    pols = d.allow_policies()
    if not pols:
        return na("No enabled allow policy.")
    av = [p for p in pols if "av" in p["profiles"]]
    ips = [p for p in pols if "ips" in p["profiles"]]
    face = _internet_facing(d)
    bare = _by_bytes([p for p in face if "av" not in p["profiles"] or "ips" not in p["profiles"]])
    ev = ["AntiVirus on %d of %d enabled allow policies; IPS on %d of %d." % (len(av), len(pols), len(ips), len(pols)),
          "Profiles defined on the device - AntiVirus: %s; IPS: %s." % (short_list(d.table("antivirus profile"), 5) or "none",
                                                                      short_list(d.table("ips sensor"), 5) or "none"),
          bare and "Internet-facing policies without AntiVirus or IPS, busiest first: %s." % short_list([d.plabel(p, True) for p in bare], 10),
          d.val("system settings", "gui-antivirus") == "disable" and "AntiVirus is hidden in the GUI (system settings gui-antivirus disable)."]
    if bare:
        return fail("%d of %d internet-facing policies run without AntiVirus or IPS." % (len(bare), len(face)), ev)
    return ok("Every internet-facing policy has AntiVirus and IPS.", ev)


@check("SS-02", "FortiGuard updates not current", "high",
       "Protection is only as current as its last signature update.",
       "'system autoupdate schedule' status (default: enable). The age of the installed signatures is not in a config backup.",
       rating=("Automatic FortiGuard Update",),
       fix="config system autoupdate schedule\n    set status enable\n    set frequency automatic\nend\n"
           "Then confirm with 'diagnose autoupdate versions' that the databases are days old, not months.")
def ss02(d):
    s = d.sec("system autoupdate schedule")
    state = s.get("status", "enable")
    ev = ["Scheduled FortiGuard updates: %s (frequency %s)." % (state, s.get("frequency", "default")),
          "Signature versions and dates are not in these files. Add the output of 'diagnose autoupdate versions' to verify them."]
    if state != "enable":
        return fail("Scheduled FortiGuard updates are switched off.", ev)
    return review("Scheduled updates are on; signature age cannot be confirmed from these files.", ev, sev="low")


def _ssl_mode(d, name):
    prof = d.table("firewall ssl-ssh-profile").get(name, {})
    status = (prof.get("https") or {}).get("status")
    if status:
        return {"deep-inspection": "deep", "certificate-inspection": "cert", "disable": "none"}.get(status, "none")
    low = (name or "").lower()
    return "deep" if "deep" in low else ("cert" if "certificate" in low else "none")


@check("SS-03", "Certificate inspection only, with no deep inspection for general web traffic", "medium",
       "Most traffic is encrypted. Without deep inspection the other profiles see very little.",
       "ssl-ssh-profile of every outbound internet policy, classified as deep inspection, certificate inspection or none from the profile's HTTPS setting.",
       needs=("policies",),
       fix="Roll out the FortiGate CA certificate to managed devices, then use a deep-inspection profile with exemptions for banking, health and pinned apps.")
def ss03(d):
    out = _outbound(d)
    if not out:
        return na("No outbound internet policy.")
    modes = {"deep": [], "cert": [], "none": []}
    for p in out:
        modes[_ssl_mode(d, p["ssl"])].append(p)
    ev = ["Outbound internet policies - deep inspection: %d, certificate inspection: %d, no inspection: %d." %
          (len(modes["deep"]), len(modes["cert"]), len(modes["none"])),
          modes["none"] and "No inspection: %s." % ", ".join(d.plabel(p, True) for p in _by_bytes(modes["none"]))]
    if not modes["deep"]:
        return fail("No outbound policy uses deep inspection.", ev)
    if modes["cert"] or modes["none"]:
        return review("Deep inspection is used on %d of %d outbound policies." % (len(modes["deep"]), len(out)), ev)
    return ok("All outbound policies use deep inspection.", ev)


@check("SS-04", "Web filter not blocking malicious, phishing and newly registered domains", "medium",
       "These categories stop many attacks before a file is downloaded.",
       "webfilter-profile on outbound internet policies, and whether the profiles in use block the FortiGuard categories listed in the knowledge base.",
       fix="config firewall policy\n    edit <id>\n        set utm-status enable\n        set webfilter-profile <profile>\n    next\nend\n"
           "In the profile, block Malicious Websites, Phishing, Newly Observed Domain, Newly Registered Domain and Dynamic DNS.")
def ss04(d):
    out = _outbound(d)
    if not out:
        return na("No outbound internet policy.")
    with_wf = [p for p in out if "web" in p["profiles"]]
    ev = ["Web filter on %d of %d outbound internet policies." % (len(with_wf), len(out))]
    if not with_wf:
        return fail("No outbound policy has a web filter.", ev + ["Profiles defined but unused: %s." % (short_list(d.table("webfilter profile"), 6) or "none")])
    gaps = []
    for name in sorted({p["profiles"]["web"] for p in with_wf}):
        filters = ((d.table("webfilter profile").get(name, {}).get("ftgd-wf") or {}).get("filters") or {})
        blocked = {str(f.get("category")) for f in filters.values() if isinstance(f, dict) and f.get("action") == "block"}
        miss = [lbl for cid, lbl in d.kb["wf_must_block"].items() if cid not in blocked]
        if miss:
            gaps.append("Profile '%s' does not block: %s." % (name, ", ".join(miss)))
    if gaps or len(with_wf) < len(out):
        return fail("Web filtering is incomplete.", ev + gaps)
    return ok("Web filter applied and blocking the expected categories.", ev)


@check("SS-05", "DNS filter, botnet blocking and application control unused", "medium",
       "They block known attacker infrastructure and unapproved remote-access tools.",
       "dnsfilter-profile and application-list on outbound internet policies; botnet C&C blocking in the IPS sensors or DNS filters in use; whether the application lists in use block the Remote.Access category (7).",
       rating=("Detect Botnet Connections",),
       fix="Add a DNS filter profile with botnet C&C blocking, set 'scan-botnet-connections block' in the IPS sensor, "
           "and block or monitor the Remote.Access application category.")
def ss05(d):
    out = _outbound(d)
    if not out:
        return na("No outbound internet policy.")
    dns = [p for p in out if "dns" in p["profiles"]]
    app = [p for p in out if "app" in p["profiles"]]
    sensors = {p["profiles"]["ips"] for p in d.allow_policies() if "ips" in p["profiles"]}
    botnet = [s for s in sensors if d.table("ips sensor").get(s, {}).get("scan-botnet-connections") == "block"]
    botnet += [n for n in {p["profiles"]["dns"] for p in dns} if d.table("dnsfilter profile").get(n, {}).get("block-botnet", "enable") == "enable"]
    ra = []
    for name in sorted({p["profiles"]["app"] for p in app}):
        entries = (d.table("application list").get(name, {}).get("entries") or {}).values()
        blocked = {c for e in entries if isinstance(e, dict) and e.get("action", "block") == "block" for c in aslist(e.get("category"))}
        ra.append("'%s' blocks categories %s%s" % (name, ", ".join(sorted(blocked, key=int)) or "none",
                                                 "" if "7" in blocked else " - Remote.Access (7) is allowed"))
    ev = ["DNS filter on %d of %d outbound internet policies." % (len(dns), len(out)),
          "Botnet C&C blocking: %s." % ("on in " + ", ".join(sorted(set(botnet))) if botnet else "not active in any profile in use"),
          "Application control on %d of %d outbound internet policies%s." % (len(app), len(out), ": " + "; ".join(ra) if ra else "")]
    missing = [x for x, c in (("DNS filter", dns), ("botnet blocking", botnet), ("application control", app)) if not c]
    if missing:
        return fail("Not in use: %s." % ", ".join(missing), ev)
    if len(app) < len(out) or len(dns) < len(out):
        return review("All three are in use, but not on every outbound policy.", ev)
    return ok("DNS filter, botnet blocking and application control are applied.", ev)


@check("SS-06", "Outbreak prevention or sandbox inspection off where licensed", "low",
       "New malware passes through before it has a known signature.",
       "Outbreak-prevention and sandbox settings of the AntiVirus profiles that policies actually use. Licence state is not in a config backup.",
       fix="config antivirus profile\n    edit <profile>\n        config http\n            set av-scan block\n            set outbreak-prevention block\n"
           "            set fortisandbox block\n        end\n    next\nend")
def ss06(d):
    used = {p["profiles"]["av"] for p in d.allow_policies() if "av" in p["profiles"]}
    if not used:
        return fail("No policy applies an AntiVirus profile, so outbreak prevention and sandboxing have nothing to run on.",
                    ["Fix SS-01 first; this check then looks at the profiles in use."])
    ev, weak = [], []
    for name in sorted(used):
        prof = d.table("antivirus profile").get(name, {})
        protos = [v for v in prof.values() if isinstance(v, dict)]
        ob = any(v.get("outbreak-prevention") in ("block", "monitor") for v in protos) or \
            (prof.get("outbreak-prevention") or {}).get("ftgd-service") == "enable"
        sb = any(v.get("fortisandbox") in ("block", "monitor") for v in protos) or prof.get("ftgd-analytics") in ("suspicious", "everything") \
            or prof.get("analytics-db") == "enable"
        ev.append("Profile '%s': outbreak prevention %s, sandbox %s." % (name, "on" if ob else "off", "on" if sb else "off"))
        if not ob or not sb:
            weak.append(name)
    if weak:
        return fail("Outbreak prevention or sandboxing is off in %s." % ", ".join(weak), ev)
    return ok("Outbreak prevention and sandbox inspection are on in every AntiVirus profile in use.", ev)


# ----------------------------------------------------------------------------- Logging, backup, FortiManager
def _log_destinations(d):
    out = []
    for i in ("", "2", "3", "4"):
        s = d.sec("log syslogd%s setting" % i)
        if s.get("status") == "enable":
            enc = s.get("mode", "udp") == "reliable" and s.get("enc-algorithm", "disable") != "disable"
            out.append({"kind": "syslog", "server": s.get("server", "?"), "mode": s.get("mode", "udp"), "encrypted": enc,
                        "format": s.get("format", "default"), "filter": d.sec("log syslogd%s filter" % i)})
    for i in ("", "2", "3"):
        s = d.sec("log fortianalyzer%s setting" % i)
        if s.get("status") == "enable":
            out.append({"kind": "FortiAnalyzer", "server": s.get("server", "?"), "mode": "oftp",
                        "encrypted": s.get("enc-algorithm", "high") != "disable", "format": "", "filter": d.sec("log fortianalyzer%s filter" % i)})
    if d.sec("log fortianalyzer-cloud setting").get("status") == "enable":
        out.append({"kind": "FortiAnalyzer Cloud", "server": "cloud", "mode": "", "encrypted": True, "format": "", "filter": {}})
    if d.sec("log fortiguard setting").get("status") == "enable":
        out.append({"kind": "FortiGate Cloud", "server": "cloud", "mode": "", "encrypted": True, "format": "", "filter": {}})
    return out


@check("LG-01", "Logs not sent to FortiAnalyzer, FortiCloud or a SIEM", "high",
       "Logs kept only on the FortiGate are short-lived and lost if the device is compromised.",
       "Enabled remote log destinations (syslog 1-4, FortiAnalyzer 1-3, FortiAnalyzer Cloud, FortiGate Cloud) and the log filter of each; local disk and memory logging.",
       rating=("Centralized Logging & Reporting",),
       fix="config log syslogd setting\n    set status enable\n    set server <siem>\n    set mode reliable\n    set enc-algorithm high\nend\n"
           "config log syslogd filter\n    set forward-traffic enable\n    set local-traffic enable\nend")
def lg01(d):
    dest = _log_destinations(d)
    disk = d.sec("log disk setting").get("status")
    mem = d.sec("log memory setting").get("status")
    local = "disk" if disk == "enable" else ("memory only (lost at reboot)" if mem == "enable" else "not set in the backup")
    ev = ["%s to %s (%s%s)." % (x["kind"], x["server"], x["mode"], ", " + x["format"].upper() if x["format"] not in ("", "default") else "") for x in dest]
    ev.append("Local logging: %s." % local)
    if not dest:
        return fail("No remote log destination is configured.", ev)
    partial = []
    for x in dest:
        dropped = sorted(k for k in ("forward-traffic", "local-traffic", "sniffer-traffic", "anomaly") if x["filter"].get(k) == "disable")
        if "forward-traffic" in dropped:
            partial.append("%s to %s does not receive: %s. Only event and security logs leave the device." % (x["kind"], x["server"], ", ".join(dropped)))
    if partial and len(partial) == len(dest):
        return review("Logs are sent off the device, but traffic logs are filtered out.", ev + partial, sev="medium",
                      note="Lowered: events and security logs are forwarded; only session logs stay local.")
    return ok("Logs are sent to %s." % ", ".join(sorted({x["kind"] for x in dest})), ev + partial)


@check("LG-02", "FortiCloud or FortiCare accounts without MFA, or shared", "high",
       "These accounts control licenses, firmware and cloud management.",
       "Not in any of the three files. Checked by hand in the FortiCloud IAM portal.", needs=(),
       fix="In FortiCloud IAM: one user per person, MFA required for all, no shared mailbox as the master account.")
def lg02(d):
    return manual("Account settings live in FortiCloud, not on the FortiGate. Check that every user has MFA and that no login is shared.")


@check("LG-03", "No recent encrypted configuration backup stored securely off the FortiGate", "medium",
       "A known-good backup is what lets you rebuild after a failure or an attack.",
       "Whether the supplied backup is encrypted (an encrypted one cannot be parsed), its date, local revision settings and any automation that makes backups. Where copies are stored is outside the files.",
       fix="Schedule an encrypted backup to a server outside the FortiGate (FortiManager, or 'execute backup config sftp ...' "
           "from an automation stitch) and test a restore once a year.")
def lg03(d):
    acts = [n for n, a in d.table("system automation-action").items() if a.get("system-action") == "backup-config"]
    used = [n for n, s in d.table("system automation-stitch").items() if s.get("status", "enable") != "disable"
            and any(x.get("action") in acts for x in (s.get("actions") or {}).values() if isinstance(x, dict))]
    ev = ["The backup given to this script is plain text%s. If it was exported only for this audit, delete the copy afterwards; "
          "stored backups should be encrypted with a password." % (", taken %s by %s" % (d.backup_time.strftime("%Y-%m-%d %H:%M"), d.backup_user)
                                                                 if d.backup_time and d.backup_user else ""),
          "Config revisions on logout (kept on the device only): %s." % d.val("system global", "revision-backup-on-logout", "disable"),
          "Automation stitches that back up the config: %s." % (", ".join(used) or "none enabled"),
          "Where backups are stored, and whether a restore was tested, cannot be seen in the files."]
    return review("An unencrypted backup exists and no scheduled off-device backup is visible in the config.", ev)


ADMIN_LOGIN_IDS = {"32001", "32002", "32021"}        # admin login ok / failed / lockout
VPN_FAIL_IDS = {"39426", "37124", "37125"}           # SSL VPN login failed, IPsec phase 1 errors


@check("LG-04", "No alerts for admin sign-ins, configuration changes or VPN failures", "medium",
       "Without alerts, a change made by an attacker goes unnoticed.",
       "Enabled automation stitches and their triggers (config-change, event-log IDs for admin login and VPN failures, including any user filter), plus the legacy alert email settings.",
       rating=("Audit Log Settings",),
       fix="config system automation-trigger\n    edit \"Admin login\"\n        set event-type event-log\n        set logid 32001 32002\n    next\nend\n"
           "Attach it to an email or webhook action without a user filter, and add a trigger for VPN login failures (39426).")
def lg04(d):
    trig = d.table("system automation-trigger")
    have = {"config": [], "login": [], "vpn": []}
    for name, s in d.table("system automation-stitch").items():
        if s.get("status", "enable") == "disable":
            continue
        t = trig.get(s.get("trigger"), {})
        ids = set(aslist(t.get("logid")))
        filt = ["%s=%s" % (f.get("name"), f.get("value")) for f in (t.get("fields") or {}).values() if isinstance(f, dict)]
        tag = "'%s'%s" % (name, " (only when %s)" % ", ".join(filt) if filt else "")
        if t.get("event-type") == "config-change":
            have["config"].append(tag)
        if ids & ADMIN_LOGIN_IDS:
            have["login"].append(tag)
        if ids & VPN_FAIL_IDS:
            have["vpn"].append(tag)
    am = d.sec("alertemail setting")
    if am.get("admin-login-logs") == "enable":
        have["login"].append("alert email")
    if am.get("configuration-changes-logs") == "enable":
        have["config"].append("alert email")
    if am.get("sslvpn-authentication-errors-logs") == "enable" or am.get("IPsec-errors-logs") == "enable":
        have["vpn"].append("alert email")
    labels = {"config": "Configuration changes", "login": "Admin sign-ins", "vpn": "VPN failures"}
    ev = ["%s: %s." % (labels[k], ", ".join(v) if v else "no alert") for k, v in have.items()]
    low = {"config": "configuration changes", "login": "admin sign-ins", "vpn": "VPN failures"}
    missing = [low[k] for k, v in have.items() if not v]
    narrowed = [low[k] for k, v in have.items() if v and all("only when" in x for x in v)]
    if missing or narrowed:
        bits = []
        if missing:
            bits.append("no alert for %s" % (missing[0] if len(missing) == 1 else ", ".join(missing[:-1]) + " or " + missing[-1]))
        if narrowed:
            bits.append("the alert for %s fires for one account only" % " and ".join(narrowed))
        return fail(cap("; ".join(bits)) + ".", ev)
    return ok("Alerts exist for admin sign-ins, configuration changes and VPN failures.", ev)


@check("LG-05", "HA cluster out of sync, or failover never tested", "medium",
       "An untested failover tends to fail on the day it is needed.",
       "'system ha' mode. Sync state and test history are run-time facts that a config backup does not hold.",
       fix="Check 'get system ha status' and 'diagnose sys ha checksum cluster', and schedule a failover test.")
def lg05(d):
    mode = d.val("system ha", "mode", "standalone")
    if mode == "standalone":
        return na("Standalone unit - there is no cluster to keep in sync.",
                  ["This also means a single hardware failure takes the site offline."])
    h = d.sec("system ha")
    return review("HA mode %s is configured; sync state and failover tests cannot be read from a backup." % mode,
                  ["Group %s, priority %s, override %s, monitored interfaces: %s." %
                   (h.get("group-name", "?"), h.get("priority", "default"), h.get("override", "disable"), ", ".join(aslist(h.get("monitor"))) or "none")])


@check("LG-06", "FortiManager administrator access and device trust not reviewed", "medium",
       "FortiManager can change every FortiGate it manages.",
       "'system central-management' type and server, and interfaces that accept the FortiManager protocol (fgfm).",
       fix="Pin the FortiManager serial number, allow fgfm only on the management interface, and review FortiManager admin accounts.")
def lg06(d):
    cm = d.sec("system central-management")
    fg = sorted(n for n, i in d.ifaces.items() if "fgfm" in i["access"])
    if cm.get("type") != "fortimanager":
        return na("This FortiGate is not managed by FortiManager.", [fg and "fgfm is still allowed on %s - remove it if unused." % ", ".join(fg)])
    return review("Managed by FortiManager %s. Review who can sign in there and which serial numbers the FortiGate trusts." % cm.get("fmg", "?"),
                  ["Trusted serial numbers: %s." % (", ".join(aslist(cm.get("serial-number"))) or "not pinned"),
                   "fgfm allowed on: %s." % (", ".join(fg) or "no interface")])


@check("LG-07", "Time not synchronized with NTP", "low",
       "Wrong timestamps make logs useless in an investigation.",
       "'system ntp' ntpsync and server type.", rating=("NTP",),
       fix="config system ntp\n    set ntpsync enable\n    set type fortiguard\nend")
def lg07(d):
    n = d.sec("system ntp")
    if n.get("ntpsync") != "enable":
        return fail("NTP synchronization is off.")
    servers = [v.get("server") for v in (n.get("ntpserver") or {}).values() if isinstance(v, dict)]
    return ok("NTP synchronization is on.", ["Source: %s. Time zone: %s." % (", ".join(servers) if servers else "FortiGuard NTP servers",
                                                                           d.val("system global", "timezone", "default"))])


@check("LG-08", "Logs sent to the collector without encryption", "medium",
       "Syslog over UDP is readable and forgeable by anyone on the path - and the path here may be the internet.",
       "Transport of each remote log destination (syslog mode and enc-algorithm; FortiAnalyzer enc-algorithm) and whether the server address is public.",
       origin="added",
       fix="config log syslogd setting\n    set mode reliable\n    set enc-algorithm high\n    set port 6514\nend\n"
           "The collector must accept TLS syslog. Alternatively send the logs through an IPsec tunnel.")
def lg08(d):
    dest = _log_destinations(d)
    if not dest:
        return na("No remote log destination (see LG-01).")
    ev, clear, public = [], [], False
    for x in dest:
        is_pub = False
        try:
            is_pub = ipaddress.ip_address(x["server"]).is_global
        except ValueError:
            pass
        if not x["encrypted"]:
            clear.append(x)
            public = public or is_pub
        ev.append("%s to %s: %s%s." % (x["kind"], x["server"], "TLS" if x["encrypted"] else "clear text (%s)" % x["mode"],
                                      ", public address" if is_pub else ""))
    if clear:
        return fail("Logs leave the device unencrypted%s." % (" to a public address" if public else ""), ev,
                    sev=None if public else "low", note="" if public else "Lowered: the collector is on a private address.")
    return ok("Every remote log destination uses an encrypted transport.", ev)


# =============================================================================
# 5b. PROOF - which lines of the files back each check ("PoC" in the report).
#     One small function per check. It only chooses what to quote; d.cite() copies
#     the lines from the backup with their line numbers and masks every secret.
#     Added automatically for every check, without code here:
#       - the backup header line, for checks that depend on the FortiOS version
#       - the config entry and the policy-list row of every policy named in the evidence (#id)
#       - the Security Rating rows of the controls mapped to the check
# =============================================================================
PROOFS = {}


def proof(*ids):
    def register(fn):
        for i in ids:
            PROOFS[i] = fn
        return fn
    return register


def _ids(r):
    """Policy ids named in a result's evidence, in order of appearance."""
    seen = []
    for e in r["evidence"]:
        for pid in re.findall(r"#(\d+)\b", e):
            if int(pid) not in seen:
                seen.append(int(pid))
    return seen


ADMIN_KEYS = ["accprofile", "trusthost1", "trusthost2", "trusthost3", "two-factor", "fortitoken", "remote-auth", "password-expire"]
POLICY_PROFILE_KEYS = ["name", "srcintf", "dstintf", "status", "utm-status", "ssl-ssh-profile", "av-profile", "ips-sensor",
                       "webfilter-profile", "dnsfilter-profile", "application-list", "profile-group"]


@proof("FW-03", "VP-02")
def _p_sslvpn_on(d, r):
    d.cite("vpn ssl settings", keys=["status", "source-interface", "port"],
           note="No 'set status disable' line and a listening interface is set, so SSL VPN is on.")


@proof("FW-04")
def _p_fw04(d, r):
    d.cite("system federated-upgrade", deep=True, note="The last firmware upgrade the device recorded.")
    d.cite_rating(["PSIRT-" + n for n in d.rating_failed_psirt()], note="PSIRT advisories FortiOS itself reports as open on this build.")


@proof("FW-05")
def _p_fw05(d, r):
    d.cite_rating([x["Security Control"] for x in d.rating if re.search(r"Subscription|License|Firmware & General Updates", x.get("Security Control", ""))
                   and not x["Security Control"].startswith("PSIRT-")])


@proof("FW-06")
def _p_fw06(d, r):
    d.cite("system fortiguard")
    d.cite("system federated-upgrade", deep=True)


@proof("MG-01")
def _p_mg01(d, r):
    d.cite("system interface", entries=sorted(d.wan_ifaces), keys=["ip", "allowaccess", "role", "alias", "status"],
           note="allowaccess on every internet-facing interface.")
    own = [n for n, v in d.table("firewall vip").items() if aslist(v.get("mappedip"))[:1] and aslist(v.get("mappedip"))[0].split("-")[0] in d.own_ips]
    if own:
        d.cite("firewall vip", entries=own, note="Virtual IPs whose mapped address is one of the FortiGate's own interface addresses.")
        owners = sorted({d.own_ips[aslist(d.table("firewall vip")[n]["mappedip"])[0].split("-")[0]] for n in own})
        d.cite("system interface", entries=owners, keys=["ip", "allowaccess"], note="The interface that owns the mapped address, and what it answers.")
        d.cite("system global", keys=["admin-sport", "admin-port", "admin-ssh-port"], note="The admin ports. A port not listed is at its default (443, 80, 22).")


@proof("MG-02")
def _p_mg02(d, r):
    d.cite("system admin", keys=ADMIN_KEYS, max_entries=20, note="Every administrator entry. None contains a 'set trusthost' line where the finding lists it.")


@proof("MG-03")
def _p_mg03(d, r):
    d.cite("system admin", keys=ADMIN_KEYS, max_entries=20, note="An account with MFA would show 'set two-factor ...'.")
    d.cite("user fortitoken", note="Tokens registered on the device.")


@proof("MG-04")
def _p_mg04(d, r):
    d.cite("system global", note="The whole section. FortiCloud SSO login is on only if 'set admin-forticloud-sso-login enable' appears here.")


@proof("MG-05")
def _p_mg05(d, r):
    d.cite("system admin", keys=["accprofile"], max_entries=20)


@proof("MG-06")
def _p_mg06(d, r):
    d.cite("system global", keys=["admin-sport", "admin-ssh-port", "admin-lockout-threshold", "admin-lockout-duration", "admintimeout"],
           note="Settings that are not listed are at the FortiOS default: HTTPS 443, SSH 22, lockout after 3 failures for 60 seconds, idle timeout 5 minutes.")
    d.cite("system interface", entries=sorted(n for n, i in d.ifaces.items() if i["access"] & {"ssh", "https"}), keys=["ip", "allowaccess"])


@proof("MG-07")
def _p_mg07(d, r):
    d.cite("system snmp community", keys=["name", "status", "query-v1-status", "query-v2c-status"])
    d.cite("system snmp sysinfo")


@proof("MG-08")
def _p_mg08(d, r):
    d.cite("system admin", keys=["password", "old-password"], max_entries=20,
           note="Only the hash type is shown: SH2 = SHA-256 (legacy), PB2 = PBKDF2. The hashes themselves are masked.")
    d.cite("system password-policy", note="The purge switch would appear here as 'set login-lockout-upon-weaker-encryption enable'.")


@proof("MG-09")
def _p_mg09(d, r):
    d.cite("system password-policy")


@proof("MG-10")
def _p_mg10(d, r):
    d.cite("system interface", entries=sorted(n for n, i in d.ifaces.items() if i["access"] & {"http", "telnet"}), keys=["ip", "allowaccess"])
    d.cite("system global", keys=["admin-https-redirect"], note="No admin-https-redirect line means the default (enable) applies.")


@proof("MG-11")
def _p_mg11(d, r):
    d.cite("system admin", keys=["accprofile", "password-expire"], max_entries=20)
    d.cite("system password-policy", keys=["status", "expire-status", "expire-day"])


@proof("MG-12")
def _p_mg12(d, r):
    d.cite("system auto-install")


@proof("MG-13")
def _p_mg13(d, r):
    d.cite("system global", keys=["private-data-encryption"], note="No private-data-encryption line: the default (disable) applies.")
    d.cite("vpn ipsec phase1-interface", keys=["psksecret"], max_entries=2, note="Example of secrets stored in the backup (masked here).")


@proof("MG-14")
def _p_mg14(d, r):
    d.cite("system global", keys=["admin-server-cert"])
    d.cite("vpn ssl settings", keys=["servercert"])
    d.cite("user setting")
    d.cite("user saml", keys=["cert", "idp-cert"])
    names = sorted(set(re.findall(r"(?:^|, |: )([\w.\-]+)(?= expires|,|\.$)", " ".join(e for e in r["evidence"]))) & set(d.table("vpn certificate local")))
    dates = []
    for n in names:
        try:
            nb, na_ = cert_validity(d.table("vpn certificate local")[n]["certificate"])
            dates.append("%s valid %s to %s" % (n, nb.date(), na_.date()))
        except Exception:
            pass
    d.cite("vpn certificate local", entries=names, keys=["certificate"], max_entries=12,
           note="The dates are decoded from the certificate body: %s." % "; ".join(dates) if dates else None)


@proof("VP-01")
def _p_vp01(d, r):
    d.cite("vpn ipsec phase1-interface", entries=sorted(d.dialup_tunnels),
           keys=["type", "interface", "ike-version", "authmethod", "eap", "eap-identity", "xauthtype", "authusrgrp"],
           note="Dial-up tunnels and how they ask users to sign in.")
    groups = set().union(*[g for _, g in _vpn_entries(d).values()]) if _vpn_entries(d) else set()
    local_groups = sorted(g for g in groups if d.group_auth(g)["local_pw"])
    users = [u for g in local_groups for u in d.group_auth(g)["local_pw"]]
    if local_groups:
        d.cite("user group", entries=local_groups, note="Groups of local accounts that the VPN policies accept.")
        d.cite("user local", entries=users, max_entries=4,
               note="Local accounts in those groups. 'type password' with no 'set two-factor' line means a password is all that is asked.")
        d.cite_policies([p["id"] for p in d.allow_policies() if set(p["groups"]) & set(local_groups)], keys=["name", "srcintf", "dstintf", "groups"],
                        note="Policies that let those groups through.", max_entries=4)
    if d.sslvpn_enabled():
        d.cite(("vpn ssl settings", "authentication-rule"), note="Groups the SSL VPN accepts.")
    d.cite("user saml", keys=["entity-id", "idp-entity-id"], note="SAML identity providers: MFA is enforced there, not on the FortiGate.")


@proof("VP-03")
def _p_vp03(d, r):
    d.cite("vpn ssl settings", keys=["status", "source-interface", "default-portal", "authentication-rule"])
    d.cite("vpn ssl web portal", keys=["tunnel-mode"])
    d.cite_policy_rows([p["id"] for p in d.allow_policies() if "sslvpn" in d.kinds(p["srcintf"]) and p["bytes"]],
                       note="Traffic still passing through SSL VPN policies.")
    d.cite("vpn ipsec phase1-interface", entries=sorted(d.dialup_tunnels), keys=["type", "interface", "ike-version"])


@proof("VP-05")
def _p_vp05(d, r):
    entries = _vpn_entries(d)
    groups = set().union(*[g for _, g in entries.values()]) if entries else set()
    stale = sorted(g for g in groups if d.group_auth(g)["disabled"] or d.group_auth(g)["unmatched"])
    d.cite("user group", entries=stale)
    d.cite("user local", entries=sorted({u for g in stale for u in d.group_auth(g)["disabled"]}), keys=["status", "type", "passwd-time"])
    if d.sslvpn_enabled():
        d.cite(("vpn ssl settings", "authentication-rule"), note="The SSL VPN rules that still reference these groups.")


@proof("VP-06")
def _p_vp06(d, r):
    d.cite("vpn ssl settings", keys=["source-interface", "source-address", "source-address-negate"])
    d.cite("firewall local-in-policy")
    grp = set(aslist(d.val("vpn ssl settings", "source-address")))
    for p in d.table("firewall local-in-policy").values():
        grp |= set(aslist(p.get("srcaddr")))
    d.cite("firewall addrgrp", entries=sorted(g for g in grp if g in d.table("firewall addrgrp")), keys=["member"],
           note="The address groups named above (long member lists are cut).")


@proof("VP-07")
def _p_vp07(d, r):
    d.cite("vpn ipsec phase1-interface", keys=["type", "interface", "ike-version", "mode", "proposal", "dhgrp", "remote-gw", "psksecret"],
           note="A tunnel with no 'set dhgrp' or 'set ike-version' line uses the FortiOS default (IKEv1, DH groups 14 and 5).")
    d.cite("vpn ipsec phase2-interface", keys=["phase1name", "proposal", "dhgrp", "pfs"], max_entries=12)


@proof("VP-08")
def _p_vp08(d, r):
    d.cite("vpn ssl settings", keys=["ssl-min-proto-ver", "algorithm", "banned-cipher"])
    d.cite("user saml", keys=["digest-method"])


@proof("PO-01", "PO-02")
def _p_inbound(d, r):
    if not _ids(r):
        d.cite_policies([p["id"] for p in d.allow_policies() if d.kinds(p["srcintf"]) & {"wan", "any"} and not d.kinds(p["dstintf"]) <= {"wan"}],
                        note="Every enabled allow policy whose source interface faces the internet.")
        d.cite("firewall vip", keys=["extip", "mappedip", "extintf", "portforward", "extport", "mappedport", "src-filter"])


@proof("PO-03")
def _p_po03(d, r):
    if not _ids(r):
        d.cite_policies([p["id"] for p in d.allow_policies() if d.kinds(p["srcintf"]) <= {"internal"} and d.kinds(p["dstintf"]) <= {"internal"}],
                        keys=["name", "srcintf", "dstintf", "srcaddr", "dstaddr", "service", "action"],
                        note="Every enabled allow policy between two internal interfaces.")


@proof("PO-05")
def _p_po05(d, r):
    d.cite("system federated-upgrade", deep=True, note="Last recorded upgrade: the hit counters restarted at that reboot.")


@proof("PO-08")
def _p_po08(d, r):
    d.cite("log setting", note="Implicit-deny logging would appear here as 'set fwpolicy-implicit-log enable'.")
    d.cite_policy_rows([0], note="The implicit deny row of the export.")


@proof("PO-10")
def _p_po10(d, r):
    d.cite("vpn ipsec phase1-interface", entries=sorted(d.dialup_tunnels), keys=["interface", "ipv4-start-ip", "ipv4-end-ip"],
           note="The address pool each dial-up tunnel hands out.")
    names = sorted({a for p in d.policies if p["id"] in _ids(r) for a in p["srcaddr"]})
    d.cite("firewall address", entries=names, keys=["subnet", "start-ip", "end-ip", "type"], note="The source address object the policy uses.")


@proof("PO-11")
def _p_po11(d, r):
    d.cite("firewall DoS-policy", keys=["name", "interface", "status"])
    d.cite("system interface", entries=sorted(n for n in d.wan_ifaces if n in d.ifaces and d.ifaces[n]["up"] and d.ifaces[n]["ip"]),
           keys=["ip", "role", "alias", "status"], note="WAN interfaces that are up and have an address.")


@proof("SS-01", "SS-06")
def _p_ss01(d, r):
    ids = [p["id"] for p in _by_bytes(_internet_facing(d))]
    d.cite_policies(ids, keys=POLICY_PROFILE_KEYS, max_entries=10,
                    note="Internet-facing policies. A protected policy would show 'set av-profile' and 'set ips-sensor' lines.")
    d.cite_policy_rows(ids)
    d.cite("system settings", keys=["gui-antivirus", "gui-dnsfilter", "gui-ips"])


@proof("SS-02")
def _p_ss02(d, r):
    d.cite("system autoupdate schedule")


@proof("SS-03")
def _p_ss03(d, r):
    out = _by_bytes(_outbound(d))
    d.cite_policies([p["id"] for p in out], keys=["name", "srcintf", "dstintf", "ssl-ssh-profile"], max_entries=10,
                    note="A policy with no ssl-ssh-profile line uses 'no-inspection'.")
    d.cite("firewall ssl-ssh-profile", entries=sorted({p["ssl"] for p in out}), keys=["comment", "https"],
           note="The HTTPS setting of the profiles in use: certificate-inspection reads only the handshake.")


@proof("SS-04", "SS-05")
def _p_ss04(d, r):
    out = _by_bytes(_outbound(d))
    d.cite_policies([p["id"] for p in out], keys=POLICY_PROFILE_KEYS, max_entries=10,
                    note="Outbound internet policies. Web and DNS filtering would show as 'set webfilter-profile' and 'set dnsfilter-profile' lines.")
    if r["evidence"] and "Application control" in " ".join(r["evidence"]):
        d.cite("application list", entries=sorted({p["profiles"]["app"] for p in out if "app" in p["profiles"]}), deep=True,
               note="The application list in use: an entry with no 'set action' blocks its categories; 'action pass' allows the rest.")


@proof("LG-01", "LG-08")
def _p_lg01(d, r):
    for i in ("", "2", "3", "4"):
        if d.sec("log syslogd%s setting" % i):
            d.cite("log syslogd%s setting" % i, note="No 'set mode' or 'set enc-algorithm' line means syslog over UDP, unencrypted.")
            d.cite("log syslogd%s filter" % i)
    for i in ("", "2", "3"):
        if d.sec("log fortianalyzer%s setting" % i):
            d.cite("log fortianalyzer%s setting" % i)
    if r["status"] == "fail" and not _log_destinations(d):
        d.cite("log syslogd setting")
        d.cite("log fortianalyzer setting")
    d.cite("log memory setting")


@proof("LG-03")
def _p_lg03(d, r):
    d.cite_header()
    d.cite("system global", keys=["revision-backup-on-logout"])


@proof("LG-04")
def _p_lg04(d, r):
    trig = d.table("system automation-trigger")
    keep = [n for n, s in d.table("system automation-stitch").items() if s.get("status", "enable") != "disable"
            and (trig.get(s.get("trigger"), {}).get("event-type") == "config-change"
                 or set(aslist(trig.get(s.get("trigger"), {}).get("logid"))) & (ADMIN_LOGIN_IDS | VPN_FAIL_IDS))]
    d.cite("system automation-stitch", entries=keep, deep=True, note="Enabled stitches that alert on a config change, an admin login or a VPN failure.")
    d.cite("system automation-trigger", entries=[d.table("system automation-stitch")[n].get("trigger") for n in keep], deep=True,
           note="Their triggers. A 'fields' block limits the alert to matching events only.")


@proof("LG-05")
def _p_lg05(d, r):
    d.cite("system ha", note="No 'set mode' line means standalone.")


@proof("LG-06")
def _p_lg06(d, r):
    d.cite("system central-management")


@proof("LG-07")
def _p_lg07(d, r):
    d.cite("system ntp")


# =============================================================================
# 6. ENGINE
# =============================================================================
def run_checks(d):
    have = {"config": d.has_cfg, "policies": bool(d.policies), "export": d.has_export, "rating": d.has_rating,
            "version": d.version is not None}
    names = {"config": "the configuration backup", "policies": "the configuration backup or the policy list export",
             "export": "the policy list export", "rating": "the Security Rating export", "version": "the FortiOS version (config header or --fortios-version)"}
    cats = dict(CATEGORIES)
    results = []
    for c in CHECKS:
        missing = [n for n in c["needs"] if not have[n]]
        d._proof = []
        if "version" in c["needs"]:
            d.cite_header()
        if missing:
            r = manual("Not assessed: needs %s." % " and ".join(names[m] for m in missing))
        else:
            try:
                r = c["fn"](d)
            except Exception as exc:  # one broken check must not stop the audit
                r = manual("The check stopped with an error (%s: %s). Run with --debug for the traceback." % (type(exc).__name__, exc))
                if d.debug:
                    raise
        if "policies" in c["needs"] and not d.has_cfg and r["status"] in ("fail", "pass"):
            r["evidence"].append("No config supplied: interface roles are guessed from their names and disabled policies cannot be "
                                 "told apart, so confirm this result against the config.")
        # proof: what the check chose to quote, then the automatic parts
        if not missing and c["id"] in PROOFS:
            try:
                PROOFS[c["id"]](d, r)
            except Exception:
                if d.debug:
                    raise
        ids = _ids(r)
        if ids and not any(x["label"] == "config firewall policy" for x in d._proof):
            d.cite_policies(ids)
        if ids and not any(x["source"] == "policies" for x in d._proof):
            d.cite_policy_rows(ids)
        d.cite_rating(c["rating"])
        proof_items, seen = [], set()
        for x in d._proof:
            key = (x["label"], tuple(n for n, _ in x["lines"]))
            if key not in seen and (x["lines"] or x["note"]):
                seen.add(key)
                proof_items.append({"source": x["source"], "file": x["file"], "label": x["label"], "note": x["note"],
                                    "lines": [{"n": n, "text": t} for n, t in x["lines"]]})
        rating = [{"control": n, "result": d.rating_result(n)} for n in c["rating"] if d.rating_result(n)]
        differs = [x["control"] for x in rating if r["status"] == "pass" and x["result"] == "Failed"]
        used = [n for n in ("config", "policies", "export", "rating") if n in c["needs"]]
        if "version" in c["needs"] and d.has_cfg and "config" not in used:
            used.append("config")
        if "policies" in used:
            used = [("config" if d.has_cfg else "export") if n == "policies" else n for n in used]
            if d.has_export and "export" not in used:
                used.append("export")
        if rating and "rating" not in used:
            used.append("rating")
        results.append({
            "id": c["id"], "category": cats[c["id"][:2]], "title": c["title"], "origin": c["origin"],
            "status": r["status"], "severity": r["sev"] or c["sev"], "default_severity": c["sev"], "severity_note": r["sev_note"],
            "summary": r["summary"], "evidence": r["evidence"], "why": c["why"], "fix": c["fix"], "how": c["how"],
            "inputs_used": sorted(set(used)), "security_rating": rating, "differs_from_rating": differs, "proof": proof_items,
        })
    return results


def sort_key(f):
    return (STATUSES.index(f["status"]), SEVERITIES.index(f["severity"]), catalog_key(f))


def catalog_key(f):
    return ([c for c, _ in CATEGORIES].index(f["id"][:2]), f["id"])


def summarise(findings):
    s = {"total": len(findings), "by_status": {k: 0 for k in STATUSES}, "failed_by_severity": {k: 0 for k in SEVERITIES}}
    for f in findings:
        s["by_status"][f["status"]] += 1
        if f["status"] == "fail":
            s["failed_by_severity"][f["severity"]] += 1
    return s


def rating_summary(d):
    if not d.has_rating:
        return None
    covered = {}
    for c in CHECKS:
        for n in c["rating"]:
            covered.setdefault(n, []).append(c["id"])
    counts, rows = {}, []
    for r in d.rating:
        res = r.get("Result", "?")
        counts[res] = counts.get(res, 0) + 1
        if res != "Passed":
            name = r.get("Security Control", "")
            ids = covered.get(name, [])
            if name.startswith("PSIRT-") and not ids:
                ids = ["FW-04"]
            rows.append({"control": name, "result": res, "score": r.get("Score", ""), "compliance": r.get("Compliance", ""), "covered_by": ids})
    order = {"Failed": 0, "Unmet Dependencies": 1, "Unlicensed": 2, "Exempt": 3}
    rows.sort(key=lambda x: (order.get(x["result"], 9), x["control"]))
    return {"counts": counts, "not_passed": rows, "total": len(d.rating),
            "psirt_passed": sum(1 for r in d.rating if r.get("Result") == "Passed" and r.get("Security Control", "").startswith("PSIRT-"))}


def policy_rows(d, findings):
    flags = {}
    for f in findings:
        if f["status"] != "fail":
            continue
        for e in f["evidence"]:
            for pid in re.findall(r"#(\d+)\b", e):
                flags.setdefault(int(pid), set()).add(f["id"])
    rows = []
    for p in d.policies:
        prof = [PROFILE_NAMES.get(k, k) for k in p["profiles"] if k != "other"] + list(p["profiles"].get("other", []))
        rows.append({"id": p["id"], "name": p["name"], "enabled": p["enabled"], "action": p["action"],
                     "from": p["srcintf"], "to": p["dstintf"], "source": p["srcaddr"], "groups": p["groups"], "destination": p["dstaddr"],
                     "service": p["service"], "nat": p["nat"], "profiles": prof, "ssl_inspection": p["ssl"], "log": p["log"],
                     "bytes": p["bytes"], "flags": sorted(flags.get(p["id"], []))})
    return rows


def build_report(d, findings):
    return {
        "tool": "fgt_audit %s" % __version__,
        "generated": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "audit_date": str(d.as_of),
        "knowledge_base_date": d.kb["kb_date"],
        "device": {"hostname": d.hostname, "model": d.alias or d.model, "model_code": d.model,
                   "fortios": ver_str(d.version) if d.version else None, "build": d.build,
                   "backup_taken": d.backup_time.strftime("%Y-%m-%d %H:%M") if d.backup_time else None,
                   "backup_user": d.backup_user, "vdom": d.vdom, "vdoms": d.vdoms},
        "inputs": {k: os.path.basename(v) if v else None for k, v in d.files.items()},
        "summary": summarise(findings),
        "findings": sorted(findings, key=catalog_key),
        "policies": policy_rows(d, findings),
        "security_rating": rating_summary(d),
    }


# =============================================================================
# 7. REPORT WRITERS
# =============================================================================
def esc(s):
    return html.escape(str(s), quote=True)


CSS = r"""
:root{--bg:#f3f5f7;--surface:#fff;--ink:#17202b;--muted:#586473;--rule:#d5dae1;--accent:#24507e;
--critical:#a51d17;--high:#bd4f0a;--medium:#8f6c00;--low:#2c68a3;--pass:#27724f;--review:#67489f;--manual:#66707d;
--code:#eef1f4}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#11151a;--surface:#181e26;--ink:#e3e7ed;--muted:#9aa5b3;
--rule:#2c3541;--accent:#8fb6e0;--critical:#ff8d84;--high:#ffab72;--medium:#e3c15d;--low:#86b8ea;--pass:#70cfa0;
--review:#bca6ea;--manual:#909aa8;--code:#202833}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif}
.wrap{max-width:1120px;margin:0 auto;padding:32px 24px 64px}
h1,h2,h3,.fid,.cell{font-family:Bahnschrift,"DIN Alternate","Roboto Condensed","Arial Narrow","Segoe UI",system-ui,sans-serif}
h1{font-size:34px;line-height:1.1;margin:0 0 6px;font-weight:600;letter-spacing:.01em}
.verdict+h2{margin-top:26px}
h2{font-size:23px;margin:44px 0 12px;font-weight:600;padding-bottom:6px;border-bottom:2px solid var(--ink)}
h3{font-size:15px;margin:18px 0 6px;font-weight:600;color:var(--muted)}
a{color:var(--accent)}
code,pre{font-family:ui-monospace,"Cascadia Mono","SF Mono",Consolas,"Liberation Mono",monospace;font-size:13px}
pre{background:var(--code);padding:10px 12px;margin:6px 0 0;overflow-x:auto;white-space:pre;border-left:3px solid var(--rule)}
.sub{font-size:18px;margin:0 0 18px;color:var(--muted)}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:2px 28px;margin:0;padding:14px 0;border-top:1px solid var(--rule);border-bottom:1px solid var(--rule)}
.meta div{display:flex;gap:8px;padding:2px 0}.meta dt{color:var(--muted);min-width:112px;flex:none}.meta dd{margin:0;overflow-wrap:anywhere}
.verdict{font-size:17px;margin:22px 0 14px;max-width:75ch}
.map{background:var(--surface);border:1px solid var(--rule);padding:14px 16px 8px}
.maprow{display:grid;grid-template-columns:220px 1fr;gap:12px;align-items:start;padding:5px 0;border-bottom:1px solid var(--rule)}
.maprow:last-of-type{border-bottom:0}.maprow>span{color:var(--muted);font-size:14px;padding-top:3px}
.cells{display:flex;flex-wrap:wrap;gap:5px}
.cell{display:inline-block;min-width:54px;text-align:center;padding:3px 6px;font-size:13px;letter-spacing:.02em;text-decoration:none;border:2px solid transparent;color:var(--ink)}
.cell.fail{color:#fff;background:var(--c);border-color:var(--c)}
@media (prefers-color-scheme:dark){.cell.fail{color:#11151a}}
.cell.pass{border-color:var(--pass);color:var(--pass)}
.cell.review{border:2px dashed var(--review);color:var(--review)}
.cell.manual{border:2px dotted var(--manual);color:var(--manual)}
.cell.na{color:var(--manual);background:var(--code)}
.cell:focus-visible,summary:focus-visible,button:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.sev-critical{--c:var(--critical)}.sev-high{--c:var(--high)}.sev-medium{--c:var(--medium)}.sev-low{--c:var(--low)}
dl.cols.legend{margin:16px 0 8px;gap:6px 16px;align-items:baseline}dl.cols.legend dt{white-space:nowrap}
dl.legend .cell{min-width:108px;margin-right:6px}
.first{margin:8px 0 0;padding:0;list-style:none;counter-reset:n}
.first li{counter-increment:n;display:grid;grid-template-columns:22px 62px 70px 1fr;gap:8px;align-items:baseline;padding:5px 0;border-bottom:1px solid var(--rule)}
.first li::before{content:counter(n);color:var(--muted)}.first .tag{text-align:center}
.bar{display:flex;flex-wrap:wrap;gap:6px;margin:26px 0 0;align-items:center}
.bar span{color:var(--muted);font-size:14px;margin-right:4px}
button{font:inherit;font-size:14px;padding:4px 12px;border:1px solid var(--rule);background:var(--surface);color:var(--ink);cursor:pointer}
button[aria-pressed=true]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
details.f{background:var(--surface);border:1px solid var(--rule);border-left:5px solid var(--c,var(--rule));margin:0 0 6px}
details.f.pass{--c:var(--pass)}details.f.review{--c:var(--review)}details.f.manual,details.f.na{--c:var(--manual)}
details.f>summary{display:grid;grid-template-columns:64px 1fr auto;gap:10px;align-items:baseline;padding:9px 14px;cursor:pointer;list-style:none}
details.f>summary::-webkit-details-marker{display:none}
.fid{font-size:15px;font-weight:600;color:var(--c)}
.ftitle{font-weight:600}.ftitle small{display:block;font-weight:400;color:var(--muted);font-size:14px;margin-top:1px}
.tags{display:flex;gap:6px;white-space:nowrap;align-items:center}
.tag{font-size:12.5px;padding:1px 8px;border:1px solid var(--c);color:var(--c)}
.tag.solid{background:var(--c);color:#fff}
@media (prefers-color-scheme:dark){.tag.solid{color:#11151a}}
.tag.plain{--c:var(--muted)}
.fbody{padding:2px 14px 14px 88px}
.fbody ul{margin:6px 0 10px;padding-left:18px}.fbody li{margin:3px 0;overflow-wrap:anywhere}
.two{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.5fr);gap:6px 28px}
.two>div{min-width:0}.two p{margin:0 0 4px}.note{color:var(--muted);font-size:13.5px;margin:10px 0 0}
.note b{font-weight:600;color:var(--ink)}
.scroll{overflow-x:auto;background:var(--surface);border:1px solid var(--rule)}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--rule);vertical-align:top}
th{font-weight:600;color:var(--muted);white-space:nowrap;position:sticky;top:0;background:var(--surface)}
td.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
tr.off td{color:var(--muted)}
td:first-child{white-space:nowrap}td small{display:block;color:var(--muted)}
td:last-child{min-width:118px}
td .flag{display:inline-block;margin:0 3px 2px 0;font-size:12px;padding:0 5px;border:1px solid var(--rule);text-decoration:none}
.small{font-size:13.5px;color:var(--muted);max-width:95ch}
.intro{max-width:92ch;margin:0 0 14px}
.poc{margin:8px 0 12px;border:1px solid var(--rule);background:var(--bg)}
.poc>summary{padding:6px 10px;cursor:pointer;font-weight:600;font-size:14px}
.poc figure{margin:0;padding:8px 10px 10px;border-top:1px solid var(--rule)}
.poc figcaption{font-size:13px;color:var(--muted);overflow-wrap:anywhere}.poc figcaption b{color:var(--ink);font-weight:600}
.poc figcaption span{display:block}
pre.src{border-left:0;background:var(--surface);padding:8px 10px 8px 0;max-height:440px;overflow:auto;font-size:12.5px;line-height:1.45}
.ln{display:inline-block;width:6ch;margin-right:2ch;text-align:right;color:var(--muted);-webkit-user-select:none;user-select:none}
dl.cols{display:grid;grid-template-columns:max-content 1fr;gap:3px 16px;margin:0 0 14px;font-size:14px;max-width:100ch}
dl.cols dt{font-weight:600}dl.cols dd{margin:0;color:var(--muted)}
.rs{display:inline-block;font-size:12.5px;padding:1px 8px;white-space:nowrap;color:#fff;background:var(--c);border:1px solid var(--c)}
@media (prefers-color-scheme:dark){.rs{color:#11151a}}
.rs-failed{--c:var(--critical)}.rs-unmet{--c:var(--high)}.rs-unlic{--c:var(--review)}.rs-exempt{--c:var(--low)}.rs-passed{--c:var(--pass)}
.rs-other{--c:var(--manual)}
body[data-show=fail] details.f:not(.fail),body[data-show=review] details.f:not(.review),
body[data-show=manual] details.f:not(.manual),body[data-show=pass] details.f:not(.pass):not(.na){display:none}
@media (max-width:760px){dl.cols{grid-template-columns:1fr}dl.cols dd{margin-bottom:6px}.wrap{padding:20px 14px 48px}h1{font-size:27px}.maprow{grid-template-columns:1fr}
.first li{grid-template-columns:22px 62px 1fr}.first li span:last-child{grid-column:2/-1}
details.f>summary{grid-template-columns:58px 1fr}.tags{grid-column:2}.fbody{padding-left:14px}.two{grid-template-columns:1fr}}
@media print{body{background:#fff}.bar{display:none}pre.src{max-height:none;overflow:visible;white-space:pre-wrap}.wrap{max-width:none;padding:0}th{position:static}}
"""

JS = r"""
document.querySelectorAll('.bar button').forEach(function(b){b.addEventListener('click',function(){
  document.body.dataset.show=b.dataset.show;
  document.querySelectorAll('.bar button').forEach(function(x){x.setAttribute('aria-pressed',x===b)});});});
document.querySelectorAll('a.cell,a.flag,.first a').forEach(function(a){a.addEventListener('click',function(){
  var t=document.getElementById(a.getAttribute('href').slice(1));if(t){document.body.dataset.show='all';
  document.querySelectorAll('.bar button').forEach(function(x){x.setAttribute('aria-pressed',x.dataset.show==='all')});t.open=true;}});});
window.addEventListener('beforeprint',function(){document.querySelectorAll('details.f').forEach(function(x){x.open=true})});
"""


def _sev_tag(f):
    if f["status"] == "fail":
        return '<span class="tag solid">%s</span>' % f["severity"].capitalize()
    if f["status"] == "review":
        return '<span class="tag">Review</span>'
    return '<span class="tag plain">%s</span>' % STATUS_LABEL[f["status"]]


CLI_LINE = re.compile(r"^(\s{2,}\S|(config|edit|set|unset|next|end|delete|execute|diagnose|get)\b)")


def render_fix(text):
    out, code = [], []
    for line in text.split("\n") + [None]:
        if line is not None and CLI_LINE.match(line):
            code.append(line)
            continue
        if code:
            out.append("<pre>%s</pre>" % esc("\n".join(code)))
            code = []
        if line:
            out.append("<p>%s</p>" % esc(line))
    return "".join(out)


def render_proof(f):
    """The 'PoC' block: the exact lines of the source files a result rests on."""
    if not f.get("proof"):
        return ""
    o = ['<details class="poc"%s><summary>Proof from the files (PoC): %s</summary>' %
         (" open" if f["status"] in ("fail", "review") else "", plural(len(f["proof"]), "excerpt"))]
    for p in f["proof"]:
        nums = [x["n"] for x in p["lines"] if x["n"]]
        where = ""
        if nums:
            where = ", line %d" % nums[0] if min(nums) == max(nums) else ", lines %d to %d" % (min(nums), max(nums))
        cap = "<b>%s</b>%s%s" % (esc(p["file"]), where, " - " + esc(p["label"]) if p["label"] else "") if p["file"] else ""
        if p["note"]:
            cap += "<span>%s</span>" % esc(p["note"])
        o.append("<figure><figcaption>%s</figcaption>" % cap)
        if p["lines"]:
            o.append('<pre class="src">%s</pre>' % "\n".join('<span class="ln">%s</span>%s' % (x["n"] or "", esc(x["text"])) for x in p["lines"]))
        o.append("</figure>")
    o.append("</details>")
    return "".join(o)


def render_finding(f):
    cls = "f %s sev-%s" % (f["status"], f["severity"]) if f["status"] == "fail" else "f %s" % f["status"]
    o = ['<details class="%s" id="%s"%s>' % (cls, f["id"], " open" if f["status"] == "fail" and f["severity"] in ("critical", "high") else "")]
    o.append('<summary><span class="fid">%s</span><span class="ftitle">%s<small>%s</small></span><span class="tags">%s%s</span></summary>'
             % (f["id"], esc(f["title"]), esc(f["summary"]), '<span class="tag plain">added check</span>' if f["origin"] == "added" else "", _sev_tag(f)))
    o.append('<div class="fbody">')
    if f["evidence"]:
        o.append("<ul>%s</ul>" % "".join("<li>%s</li>" % esc(e) for e in f["evidence"]))
    o.append(render_proof(f))
    if f["status"] in ("fail", "review", "manual"):
        o.append('<div class="two"><div><h3>Why it matters</h3><p>%s</p></div><div><h3>Fix</h3>%s</div></div>' %
                 (esc(f["why"]), render_fix(f["fix"])))
    bits = ["<b>How it was checked.</b> %s" % esc(f["how"])]
    if f["status"] == "fail":
        sev = "<b>Severity.</b> %s" % f["severity"].capitalize()
        if f["severity"] != f["default_severity"]:
            sev += " (catalog default: %s). %s" % (f["default_severity"].capitalize(), esc(f["severity_note"]))
        bits.append(sev)
    elif f["severity_note"]:
        bits.append(esc(f["severity_note"]))
    if f["security_rating"]:
        bits.append("<b>Security Rating.</b> " + "; ".join("%s: %s" % (esc(x["control"].replace("PSIRT-", "")), esc(x["result"])) for x in f["security_rating"])
                    + ("." if not f["differs_from_rating"] else ". The rating failed a control this check passed - worth a second look."))
    o.append('<p class="note">%s</p>' % " ".join(b if b.endswith(".") or b.endswith("</b>") else b + "." for b in bits))
    o.append("</div></details>")
    return "".join(o)


def render_html(rep):
    dev, s, fs = rep["device"], rep["summary"], rep["findings"]
    by_id = {f["id"]: f for f in fs}
    fb = s["failed_by_severity"]
    o = ['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
         "<title>FortiGate audit - %s</title><style>%s</style></head><body data-show=\"all\"><div class=\"wrap\">" % (esc(dev["hostname"]), CSS)]
    o.append("<header><h1>FortiGate audit: %s</h1>" % esc(dev["hostname"]))
    o.append('<p class="sub">%s, FortiOS %s%s</p>' % (esc(dev["model"] or "model unknown"), esc(dev["fortios"] or "version unknown"),
                                                      " build %s" % esc(dev["build"]) if dev["build"] else ""))
    meta = [("Backup taken", "%s by %s" % (dev["backup_taken"], dev["backup_user"]) if dev["backup_taken"] else "no config supplied"),
            ("Audit date", rep["audit_date"]), ("Knowledge base", "dated %s" % rep["knowledge_base_date"]),
            ("Config", rep["inputs"].get("config") or "not supplied"), ("Policy list", rep["inputs"].get("policies") or "not supplied"),
            ("Security Rating", rep["inputs"].get("rating") or "not supplied")]
    o.append('<dl class="meta">%s</dl></header>' % "".join("<div><dt>%s</dt><dd>%s</dd></div>" % (esc(k), esc(v)) for k, v in meta))

    sev_txt = ", ".join("%d %s" % (fb[k], k) for k in SEVERITIES if fb[k])
    o.append('<p class="verdict">%d checks ran against the files. <strong>%d failed</strong>%s, %d need a person to decide, %d could not be '
             'assessed from these files, %d passed and %d do not apply.</p>' %
             (s["total"], s["by_status"]["fail"], " (%s)" % sev_txt if sev_txt else "", s["by_status"]["review"], s["by_status"]["manual"],
              s["by_status"]["pass"], s["by_status"]["na"]))

    # which of the three inputs this report rests on
    in_labels = [("config", "configuration backup"), ("policies", "policy list export"), ("rating", "Security Rating export")]
    scanned = ["%s (%s)" % (lbl, esc(rep["inputs"][k])) for k, lbl in in_labels if rep["inputs"].get(k)]
    missing = [lbl for k, lbl in in_labels if not rep["inputs"].get(k)]
    stmt = "Files scanned: %s %s of 3 possible inputs &mdash; %s." % (
        len(scanned), "input" if len(scanned) == 1 else "inputs", ", ".join(scanned))
    if missing:
        stmt += " Not provided: %s, so the checks that rely on %s are reported as &ldquo;not assessed&rdquo; rather than passed or failed." % (
            ", ".join(missing), "it" if len(missing) == 1 else "them")
    else:
        stmt += " All three inputs were provided."
    o.append('<p class="verdict">%s</p>' % stmt)

    # check map
    o.append('<h2 id="map">Check map</h2><p class="intro">Each box is one check, grouped by section in the same order as the report. The colour '
             'and outline of a box show its result, explained under the map. Select a box to jump to that finding.</p>')
    o.append('<section class="map" aria-label="Check map">')
    for code, name in CATEGORIES:
        cells = []
        for f in [x for x in fs if x["id"].startswith(code)]:
            cls = "cell %s%s" % (f["status"], " sev-" + f["severity"] if f["status"] == "fail" else "")
            cells.append('<a class="%s" href="#%s" title="%s - %s">%s</a>' % (cls, f["id"], esc(STATUS_LABEL[f["status"]] + (", " + f["severity"] if f["status"] == "fail" else "")),
                                                                              esc(f["title"]), f["id"]))
        o.append('<div class="maprow"><span>%s</span><div class="cells">%s</div></div>' % (esc(name), "".join(cells)))
    o.append("</section>")
    counts = dict(fb)
    counts.update(s["by_status"])
    o.append('<dl class="cols legend">%s</dl>' % "".join(
        '<dt><span class="cell %s">%s</span> %d</dt><dd>%s</dd>' % (css, esc(label), counts.get(key, 0), esc(text))
        for key, css, label, text in RESULT_LEGEND))
    o.append('<p class="small">Severity starts from the default in the check catalog and is raised or lowered to fit this device, for example when an '
             'exposure is limited to a few source addresses. When that happens the finding states the default and the reason.</p>')

    top = [f for f in sorted(fs, key=sort_key) if f["status"] == "fail" and f["severity"] in ("critical", "high")]
    if top:
        o.append("<h2>Fix first</h2><ol class=\"first\">%s</ol>" % "".join(
            '<li><a href="#%s">%s</a><span class="tag sev-%s">%s</span><span>%s</span></li>' %
            (f["id"], f["id"], f["severity"], f["severity"].capitalize(), esc(f["summary"])) for f in top))

    o.append('<div class="bar" role="group" aria-label="Filter findings"><span>Show</span>')
    for key, label in (("all", "All %d" % s["total"]), ("fail", "Failed %d" % s["by_status"]["fail"]), ("review", "Needs review %d" % s["by_status"]["review"]),
                       ("manual", "Not assessed %d" % s["by_status"]["manual"]), ("pass", "Passed or not applicable %d" % (s["by_status"]["pass"] + s["by_status"]["na"]))):
        o.append('<button type="button" data-show="%s" aria-pressed="%s">%s</button>' % (key, "true" if key == "all" else "false", label))
    o.append("</div>")

    for code, name in CATEGORIES:
        group = sorted([f for f in fs if f["id"].startswith(code)], key=sort_key)
        if group:
            failed = sum(1 for f in group if f["status"] == "fail")
            o.append('<h2 id="sec-%s">%s</h2><p class="intro">%s %s, %d failed.</p>%s' %
                     (code, esc(name), esc(CATEGORY_INTRO[code]), plural(len(group), "check"), failed, "".join(render_finding(f) for f in group)))

    # policy table
    if rep["policies"]:
        o.append("<h2>Policy table</h2><p class=\"intro\">This table lists every firewall policy on the device, in the order FortiOS evaluates them: "
                 "from top to bottom, and the first policy that matches a connection decides what happens to it. It is the reference for the "
                 "policy findings above. The rules themselves come from the configuration backup, and the traffic figures come from the policy "
                 "list export. Hover a shortened cell to see the full list.</p>"
                 "<dl class=\"cols\"><dt>ID</dt><dd>The policy number. &ldquo;disabled&rdquo; marks a policy that is switched off; its row is greyed.</dd>"
                 "<dt>Policy</dt><dd>The policy name. Underneath: the interface traffic enters on, the interface it leaves on, and NAT if the source address is translated.</dd>"
                 "<dt>Source, Destination, Service</dt><dd>What the rule matches: address objects (plus user groups, if the rule is tied to users) and the services or ports.</dd>"
                 "<dt>Inspection</dt><dd>The security profiles applied (AntiVirus, IPS, web filter, DNS filter, application control). &ldquo;no profiles&rdquo; means traffic is "
                 "allowed without content inspection. SSL shows how encrypted traffic is handled: deep (decrypted and inspected), certificate (only the handshake is read) or none.</dd>"
                 "<dt>Log</dt><dd>all = every session is logged, utm = only security events, disable = nothing.</dd>"
                 "<dt>Traffic</dt><dd>Bytes that matched the policy since its counter last restarted (counters restart at every reboot). n/a = the policy is not in the export.</dd>"
                 "<dt>Flagged by</dt><dd>The checks whose evidence names this policy. Select one to jump to the finding.</dd></dl>"
                 "<div class=\"scroll\"><table><thead><tr><th>ID</th><th>Policy</th>"
                 "<th>Source</th><th>Destination</th><th>Service</th><th>Inspection</th><th>Log</th><th>Traffic</th><th>Flagged by</th></tr></thead><tbody>")
        for p in rep["policies"]:
            src = short_list(p["source"], 2) + (" + %s" % plural(len(p["groups"]), "group") if p["groups"] else "")
            o.append('<tr%s><td>%s%s</td><td>%s<small>%s &rarr; %s%s</small></td><td title="%s">%s</td><td title="%s">%s</td><td title="%s">%s</td>'
                     '<td>%s<small>SSL: %s</small></td><td>%s</td><td class="num">%s</td><td>%s</td></tr>' %
                     ("" if p["enabled"] else ' class="off"', p["id"], "" if p["enabled"] else " <small>disabled</small>", esc(p["name"]),
                      esc(", ".join(p["from"])), esc(", ".join(p["to"])), ", NAT" if p["nat"] else "",
                      esc(", ".join(p["source"] + p["groups"])), esc(src), esc(", ".join(p["destination"])), esc(short_list(p["destination"], 2)),
                      esc(", ".join(p["service"])), esc(short_list(p["service"], 3)), esc(", ".join(p["profiles"]) or "no profiles"),
                      esc({"no-inspection": "none"}.get(p["ssl_inspection"], p["ssl_inspection"].replace("-inspection", ""))), esc(p["log"]),
                      esc(human_bytes(p["bytes"]) if p["bytes"] is not None else "n/a"),
                      "".join('<a class="flag" href="#%s">%s</a>' % (x, x) for x in p["flags"])))
        o.append("</tbody></table></div>")

    # security rating
    r = rep["security_rating"]
    if r:
        c = r["counts"]
        cls = {name: css for name, css, _ in RATING_STATUS}
        o.append("<h2>Security Rating export</h2><p class=\"intro\">The Security Rating is the audit FortiOS runs on itself (Security Fabric, Security Rating). "
                 "The export lists every control FortiOS knows with its own verdict. This section shows the %d controls in the export, explains each verdict, "
                 "and lists the controls that did not pass. The last column names the check in this report that looks at the same thing directly in the "
                 "configuration, which matters most for controls FortiOS did not run.</p>" % r["total"])
        o.append('<dl class="cols">%s</dl>' % "".join(
            '<dt><span class="rs rs-%s">%s</span> %d</dt><dd>%s%s</dd>' %
            (css, esc(name), c.get(name, 0), esc(text),
             " %d of them are PSIRT advisories already fixed in this build." % r["psirt_passed"] if name == "Passed" and r["psirt_passed"] else "")
            for name, css, text in RATING_STATUS if c.get(name) or name != "Passed"))
        other = sorted(k for k in c if k not in cls)
        if other:
            o.append('<p class="small">Other results in the export: %s.</p>' % esc(", ".join("%s (%d)" % (k, c[k]) for k in other)))
        o.append('<div class="scroll"><table><thead><tr><th>Result</th><th>Control</th><th>Reference</th><th>Score</th><th>Covered here by</th></tr></thead><tbody>')
        for x in r["not_passed"]:
            links = []
            for i in x["covered_by"]:
                st = by_id.get(i, {}).get("status")
                links.append('<a class="flag" href="#%s">%s %s</a>' % (i, i, esc(STATUS_LABEL.get(st, "").lower())))
            o.append("<tr><td><span class=\"rs rs-%s\">%s</span></td><td>%s</td><td>%s</td><td class=\"num\">%s</td><td>%s</td></tr>" %
                     (cls.get(x["result"], "other"), esc(x["result"]), esc(x["control"]), esc(x["compliance"]), esc(x["score"]),
                      "".join(links) or '<span class="small">not covered</span>'))
        o.append("</tbody></table></div>")

    # coverage
    o.append("<h2>What the script checks and where the answer comes from</h2><p class=\"small\">One row per check. &ldquo;Catalog&rdquo; checks come from the "
             "agreed check list; &ldquo;added&rdquo; checks come from the other reference material and from what this configuration made visible.</p>")
    o.append('<div class="scroll"><table><thead><tr><th>ID</th><th>Check</th><th>Origin</th><th>Default</th><th>Files used</th><th>How it is decided</th><th>Result</th></tr></thead><tbody>')
    names = {"config": "config", "export": "policy list", "rating": "Security Rating"}
    for f in fs:
        o.append('<tr><td><a href="#%s">%s</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' %
                 (f["id"], f["id"], esc(f["title"]), f["origin"], f["default_severity"], esc(", ".join(names[n] for n in f["inputs_used"]) or "none"),
                  esc(f["how"]), esc(STATUS_LABEL[f["status"]] + (" (%s)" % f["severity"] if f["status"] == "fail" else ""))))
    o.append("</tbody></table></div>")

    o.append('<p class="small">Generated %s by %s.</p>' % (esc(rep["generated"]), esc(rep["tool"])))
    o.append("</div><script>%s</script></body></html>" % JS)
    return "".join(o)


def print_console(rep, out=sys.stdout):
    dev, s = rep["device"], rep["summary"]
    w = out.write
    w("\nFortiGate audit: %s (%s, FortiOS %s)\n" % (dev["hostname"], dev["model"] or "?", dev["fortios"] or "?"))
    w("%d checks: %d failed, %d need review, %d not assessed, %d passed, %d not applicable\n" %
      (s["total"], s["by_status"]["fail"], s["by_status"]["review"], s["by_status"]["manual"], s["by_status"]["pass"], s["by_status"]["na"]))
    w("Failed by severity: %s\n\n" % ", ".join("%s %d" % (k, v) for k, v in s["failed_by_severity"].items()))
    for f in sorted(rep["findings"], key=sort_key):
        if f["status"] in ("fail", "review"):
            tag = f["severity"].upper() if f["status"] == "fail" else "REVIEW"
            w("  %-8s %-6s %s\n" % (tag, f["id"], f["summary"]))
    w("\n")


def list_checks(out=sys.stdout):
    for code, name in CATEGORIES:
        out.write("\n%s\n" % name)
        for c in CHECKS:
            if c["id"].startswith(code):
                out.write("  %-6s %-8s %-7s needs: %-18s %s\n" % (c["id"], c["sev"], c["origin"], ",".join(c["needs"]) or "-", c["title"]))


# =============================================================================
# 8. COMMAND LINE
# =============================================================================
def main(argv=None):
    sys.stdout.write(BANNER.format(name=TOOL_NAME, ver=__version__) + "\n")
    ap = argparse.ArgumentParser(description="Audit a FortiGate from its config backup, policy list export and Security Rating export.")
    ap.add_argument("--config", help="configuration backup (.conf, plain text)")
    ap.add_argument("--policies", help="policy list export (JSON)")
    ap.add_argument("--rating", help="Security Rating export (JSON)")
    ap.add_argument("--out", help="output path without extension (default: fgt_audit_<hostname>_<date>)")
    ap.add_argument("--format", default="html,json", help="comma-separated: html, json (default: both)")
    ap.add_argument("--as-of", help="audit date YYYY-MM-DD used for expiry and lifecycle checks (default: today)")
    ap.add_argument("--kb", help="JSON file whose keys replace entries of the built-in knowledge base")
    ap.add_argument("--vdom", help="VDOM to audit in a multi-VDOM backup (default: root)")
    ap.add_argument("--fortios-version", help="FortiOS version, when no config is supplied (e.g. 7.4.11)")
    ap.add_argument("--fail-on", choices=SEVERITIES, help="exit with code 2 if a check of this severity or worse failed (for pipelines)")
    ap.add_argument("--list-checks", action="store_true", help="print the check catalog and exit")
    ap.add_argument("--debug", action="store_true", help="show the traceback if a check crashes")
    a = ap.parse_args(argv)

    if a.list_checks:
        list_checks()
        return 0
    if not (a.config or a.policies or a.rating):
        ap.error("give at least one of --config, --policies, --rating")
    kb = dict(KB)
    if a.kb:
        kb.update(load_json(a.kb))
    cfg = header = index = raw = None
    vdom_info = None
    if a.config:
        try:
            with open(a.config, encoding="utf-8", errors="replace") as fh:
                header, tree, index, raw = parse_fortios_config(fh.read())
        except (ValueError, OSError) as exc:
            sys.stderr.write("Cannot read %s: %s\n" % (a.config, exc))
            return 1
        cfg, vdom, vdoms = flatten_vdoms(tree, a.vdom)
        vdom_info = (vdom, vdoms)
    d = Device(cfg=cfg, header=header,
               policy_rows=load_policy_export(a.policies) if a.policies else None,
               rating_rows=load_rating_export(a.rating) if a.rating else None,
               files={"config": a.config, "policies": a.policies, "rating": a.rating},
               as_of=parse_date(a.as_of) if a.as_of else None, kb=kb, version=a.fortios_version, vdom_info=vdom_info,
               index=index, raw_lines=raw)
    d.debug = a.debug
    findings = run_checks(d)
    rep = build_report(d, findings)
    base = a.out or "fgt_audit_%s_%s" % (re.sub(r"[^A-Za-z0-9_.-]", "_", d.hostname), d.as_of)
    written = []
    formats = {x.strip().lower() for x in a.format.split(",")}
    if "json" in formats:
        with open(base + ".json", "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2, ensure_ascii=False)
        written.append(base + ".json")
    if "html" in formats:
        with open(base + ".html", "w", encoding="utf-8") as fh:
            fh.write(render_html(rep))
        written.append(base + ".html")
    print_console(rep)
    for w in written:
        print("Wrote %s" % w)
    if a.fail_on:
        worst = SEVERITIES.index(a.fail_on)
        if any(f["status"] == "fail" and SEVERITIES.index(f["severity"]) <= worst for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:      # output piped into head/less and closed early
        sys.exit(0)
