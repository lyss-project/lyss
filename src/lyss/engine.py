# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Mouad Lyaazale. Additional terms (author attribution, names): see NOTICE.
"""Evaluate a parsed configuration against LYSS controls through a vendor adapter."""

import os
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

import yaml

from .config import Config, parse, printable

PACKAGE_DIR = Path(__file__).resolve().parent
_CHECKOUT = PACKAGE_DIR.parents[1]


def _home() -> Path:
    """Project home (spec/, adapters/, data/): LYSS_HOME if set; else the source checkout (git
    clone, editable install); else the copy bundled in the installed package (pip install lyss)."""
    if os.environ.get("LYSS_HOME"):
        return Path(os.environ["LYSS_HOME"])
    if (_CHECKOUT / "spec" / "lyss-spec.yaml").exists():
        return _CHECKOUT
    return PACKAGE_DIR / "_bundled"


ROOT = _home()
# a source checkout keeps its data in <checkout>/private; an installed package in the user's profile
INSTALLED = ROOT == PACKAGE_DIR / "_bundled"
SPEC_FILE = ROOT / "spec" / "lyss-spec.yaml"
ADAPTER_DIR = ROOT / "adapters"


@dataclass
class Finding:
    control_id: str
    level: int
    title: str
    verdict: str        # pass | fail | unknown | not_applicable
    evidence: list[str]  # config lines that drove the verdict
    note: str
    remediation: str
    mappings: dict
    # an advisory control (added within a MAJOR version, see the specification's versioning rules)
    # is assessed and reported but never counts for conformance or a CI gate
    advisory: bool = False


def load_spec(path: Path = SPEC_FILE) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def load_adapter(vendor: str) -> dict:
    path = ADAPTER_DIR / f"{vendor}.yaml"
    if not path.exists():
        known = ", ".join(p.stem for p in ADAPTER_DIR.glob("*.yaml"))
        raise ValueError(f"unknown vendor '{vendor}' (available: {known})")
    return yaml.safe_load(path.read_text(encoding="utf-8"))


# Secret values never leave the engine: evidence keeps the keyword and type, not the value.
# Every pattern is linear on long lines (configurations are untrusted input), and lines are
# capped before matching.
MAX_EVIDENCE_LINE = 2000
# a value: a quoted string (spaces and escaped quotes allowed) or one token
_QUOTED = r'"(?:[^"\\\n]|\\.)*"'
_VALUE = rf'({_QUOTED}|[^\s"]+)'
# type tokens before the value: "7", "level 15", "1 md5" (key id + algorithm), EOS "sha512" / "8a",
# "ascii 0", IKEv2 "local" / "remote", AOS-CX "plaintext" / "ciphertext", Huawei "simple" /
# "cipher" / "irreversible-cipher"
_TYPE = (r"(?:\d{1,2}|level \d+|sha512|sha\d*|md5|8a|ascii-text|ascii|hexadecimal|hex|local|remote|plaintext|ciphertext|simple"
         r"|irreversible-cipher|cipher|plain|manager|operator)")
SECRET_VALUE = re.compile(
    r'(?i)\b(secret|plain-text-password-value|password|key-string|key|sha1|sha256|plaintext|ciphertext|encrypted|passphrase|psk|pre-shared-key|wpa-psk'
    r'|auth-pass|priv-pass|cak|token|pass-phrase|set-key|community-name|securityname|trap-group|rocommunity|rwcommunity'
    r'|community-string|passwd)'
    # "Password: x", "Password : x", "password:x" in device output
    r'((?:[ \t]*:)?)'
    rf'((?:\s+{_TYPE}(?=\s)){{0,3}})(?:\s+|(?<=:))(?!<redacted>|<masked>)(?!(?:manager|operator|encrypted|level|auth|priv|secret|plain-text-password-value|set-key|pass-phrase|cak|ckn'
    r'|key-chain|type|user-name|string|text)\b)'
    rf'(?![^\s"]+\s+<masked>){_VALUE}')
# IOS commands whose secret is the rest of the line (IOS accepts spaces in it):
# "username bob privilege 15 password 0 correct horse battery", "radius-server key my shared key"
EOL_SECRET = re.compile(
    r"(?i)^([+\- ]?\s*(?:username\s+\S+\s.*?\b(?:password|secret)|enable\s+(?:password|secret)"
    r"|(?:radius|tacacs)-server\s(?:.*\s)?key|key|server-private\s+\S+\s(?:.*\s)?key)"
    r"(?:\s+(?:\d{1,2}|level\s+\d+|encrypted|sha512|sha256|md5|8a)){0,3}\s+)(?!<redacted>)(\S.*)$")
# SNMPv3 users: "auth sha <pw> priv aes 128 <pw>" (Cisco), 'auth sha "<hash>" priv aes "<hash>"' (HP),
# "auth-sha <pw>" / "priv-aes <pw>" / "priv aes256 <pw>" (Arista) variants
SNMP_SECRET = re.compile(
    rf'(?i)\b(auth[\s-]+(?:sha\d*|md5)|priv(?:[\s-]+(?:aes|des|3des)\d*(?:\s+\d{{3}})?)?)\s+(?!<redacted>){_VALUE}')
# SNMPv3 user lines, also as diff lines ("+snmp-server user ...") and Cisco SB "encrypted snmp-server user"
SNMP_USER_LINE = re.compile(r"(?i)^[+\- ]?\s*(?:encrypted\s+)?(?:snmp-server user|snmpv3 user)\b")
# "snmp-server host 192.0.2.1 [vrf X] [informs|traps] [version 1|2c|3 <level>] <community>"
SNMP_HOST = re.compile(r"(?i)^([+\- ]?\s*snmp-server host\s+\S+(?:\s+(?:vrf|use-vrf)\s+\S+)?(?:\s+(?:informs?|traps?))?"
                       r"(?:\s+version\s+(?:1|2c|3\s+\w+))?(?:\s+community)?\s+)(?!<redacted>)"
                       r"(?!(?:public|private|informs?|traps?|version|vrf|use-vrf|community)\b)(\S+)")
# first-hop redundancy keys: "standby 1 authentication [text] X", "vrrp 1 authentication text X"
FHRP_SECRET = re.compile(r"(?i)\b((?:standby|vrrp|glbp)\s+\d+\s+authentication(?:\s+text)?\s+)(?!<redacted>|md5\b)(\S+)")
# well-known defaults stay visible (they are the finding); the exception applies to that value only,
# never to another community on the same line
COMMUNITY_VALUE = re.compile(r'(?i)\b(community(?:\s+name)?)([ \t]*:[ \t]*|\s+)("?)(?!<redacted>)'
                             r'(?!(?:public|private)"?(?:\s|$))[^\s"]+("?)')
# Huawei VRP: "snmp-agent community read|write [cipher|simple] <community> [mib-view ..] [acl ..]":
# the word after "community" is the access right, the community comes after it
VRP_COMMUNITY_LINE = re.compile(r"(?i)^[+\- ]?\s*snmp-agent community\b")
VRP_COMMUNITY = re.compile(r"(?i)(\bsnmp-agent community (?:read|write)(?:\s+(?:cipher|simple))?\s+)(?!<redacted>)"
                           r"(?!(?:public|private)(?:\s|$))(\S+)")
# Huawei: "authentication-mode sha [cipher] X", "privacy-mode aes128 [cipher] X" (SNMPv3 users),
# "authentication-mode md5 1 cipher X" (OSPF, IS-IS, VRRP, NTP keys)
VRP_MODE_SECRET = re.compile(r"(?i)(\b(?:authentication-mode|privacy-mode)\s+(?:hmac-)?(?:sha\d*|md5|aes\d*|3des|des\d*|simple|plain)"
                             r"(?:-\d+)?(?:\s+(?:usual|nonstandard))?(?:\s+\d+)?(?:\s+(?:cipher|plain|simple))?\s+)(?!<redacted>|cipher\b|plain\b|simple\b)(\S+)")
# credentials inside a URL: "ftp://user:password@host/..."
URL_SECRET = re.compile(r"(://[^\s:/@]{1,64}:)(?!<redacted>)[^\s@/]{1,256}@")
# Huawei "md5-password cipher|plain [<peer address>] X" (LDP, BGP)
VRP_MD5 = re.compile(r"(?i)(\bmd5-password\s+(?:cipher|plain)\s+(?:\d+\.\d+\.\d+\.\d+\s+)?)(?!<redacted>)(\S+)")
# Junos "authentication-key 1 type md5 value X"; "authentication string|text X" (RIP, VRRP)
TYPE_VALUE = re.compile(rf'(?i)(\btype\s+\S+\s+value\s+)(?!<redacted>){_VALUE}')
AUTH_TEXT = re.compile(r"(?i)(\bauthentication\s+(?:string|text)\s+)(?!<redacted>)(\S+)")
# Arista TerminAttr "-cvauth=token,X" / "-cvauth=key,X"
CVAUTH = re.compile(r"(?i)(-cvauth=(?:token|key),)(?!<redacted>)\S+")
# "value=" is a secret only in these tables (SONiC NTP keys, RouterOS container environment)
VALUE_FIELD_LINE = re.compile(r"(?i)\bNTP_KEY\b|/container envs\b")
VALUE_FIELD = re.compile(rf'(?i)(\bvalue=)(?!<redacted>)({_QUOTED}|\S+)')


# "name=value" fields: JSON configurations flattened by config.flatten_json (SONiC: "passkey=",
# "auth_password=", also in block evidence "TACPLUS|global / passkey=...") and RouterOS
# ("secret=", "wpa2-pre-shared-key="). "key_encrypt=true" is a flag, not a secret.
# a field name starts the line or follows a space, "/" or "|" (never inside a quoted base64 value
# such as encrypted-key "QUJD==")
FIELD = re.compile(rf'(?i)(?<![^\s/|])([\w-]{{1,64}}=)({_QUOTED}|\S*)')
SECRET_FIELD_NAME = re.compile(r"(?i)passkey|password|secret|key|psk|passphrase|token|pre-shared"
                               r"|community|passwd|pwd=|shadow|bindpw|credential|(?:^|[_-])(?:cak|hash)=|^pass="
                               r"|^(?:source|on-event)=")     # RouterOS scripts: free text that may hold a password
# SNMP community names used as table keys ("SNMP_COMMUNITY|<name>")
JSON_COMMUNITY = re.compile(r"(?i)(SNMP(?:_SERVER)?_COMMUNITY\|)(?!(?:public|private)(?:[\s/]|$))(?!<redacted>)[^\s/]+")
# RouterOS SNMP communities ("/snmp community add name=..." and "print terse" with "security="):
# the community name is the v1/v2c secret
ROS_COMMUNITY_LINE = re.compile(r"(?i)/snmp community\b|\bsecurity=")
ROS_COMMUNITY = re.compile(rf'(?i)(\bname=)(?!"?(?:public|private)"?(?:\s|$))(?!<redacted>)({_QUOTED}|\S+)')


def _field(m: re.Match) -> str:
    name, value = m.group(1), m.group(2)
    if (not SECRET_FIELD_NAME.search(name) or name.lower() == "key_encrypt=" or not value
            or value.startswith("<redacted>")):
        return m.group(0)
    return name + "<redacted>"


def _secret(m: re.Match) -> str:
    quote = '"' if m.group(4).startswith('"') else ""
    return f"{m.group(1)}{m.group(2)}{m.group(3)} {quote}<redacted>{quote}"


def redact(line: str) -> str:
    if len(line) > MAX_EVIDENCE_LINE:
        line = line[:MAX_EVIDENCE_LINE] + " …(truncated)"
    line = printable(line)   # evidence is printed in terminals and CI logs: no escape sequence survives
    line = FIELD.sub(_field, line)
    line = JSON_COMMUNITY.sub(r"\1<redacted>", line)
    if ROS_COMMUNITY_LINE.search(line):
        line = ROS_COMMUNITY.sub(r"\1<redacted>", line)
    if SNMP_USER_LINE.search(line):   # before the generic rule, which would take "encrypted" as a keyword
        line = SNMP_SECRET.sub(lambda m: f"{m.group(1)} " + ('"<redacted>"' if m.group(2).startswith('"') else "<redacted>"), line)
    line = SNMP_HOST.sub(r"\1<redacted>", line)
    line = FHRP_SECRET.sub(r"\1<redacted>", line)
    line = EOL_SECRET.sub(r"\1<redacted>", line)
    line = VRP_MODE_SECRET.sub(r"\1<redacted>", line)
    line = VRP_MD5.sub(r"\1<redacted>", line)
    line = TYPE_VALUE.sub(r"\1<redacted>", line)
    line = AUTH_TEXT.sub(r"\1<redacted>", line)
    line = CVAUTH.sub(r"\1<redacted>", line)
    if VALUE_FIELD_LINE.search(line):
        line = VALUE_FIELD.sub(r"\1<redacted>", line)
    line = URL_SECRET.sub(r"\1<redacted>@", line)
    line = SECRET_VALUE.sub(_secret, line)
    if VRP_COMMUNITY_LINE.search(line):
        line = VRP_COMMUNITY.sub(r"\1<redacted>", line)
    else:
        line = COMMUNITY_VALUE.sub(r"\1\2\3<redacted>\4", line)
    return line


PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")


def redact_lines(lines: list[str]) -> list[str]:
    """redact() for consecutive lines (configuration differences): also hides the body of PEM
    private key blocks, whose lines carry no keyword."""
    out, inside = [], False
    for line in lines:
        if inside and not PEM_END.search(line):
            out.append((line[:1] if line[:1] in "+- " else "") + "<redacted>")
            continue
        out.append(redact(line))
        if PEM_BEGIN.search(line):
            inside = not PEM_END.search(line)
        elif PEM_END.search(line):
            inside = False
    return out


def _line_hits(lines: list[str], rule: dict) -> list[str]:
    pattern = re.compile(rule["line"])
    hits = []
    for line in lines:
        m = pattern.search(line)
        if not m:
            continue
        if "gt" in rule and not (m.groups() and int(m.group(1)) > rule["gt"]):
            continue
        hits.append(line)
    return hits


def _state_lines(cfg: Config, section: str | None) -> list[str] | None:
    """Lines of one state section (None if it was not collected), or of all sections."""
    if section is None:
        return [line for lines in cfg.state.values() for line in lines] if cfg.state else None
    return cfg.state.get(section)


PORT_PREFIXES = (("tengigabitethernet", "te"), ("gigabitethernet", "gi"), ("fastethernet", "fa"))


def normalize_port(name: str) -> str:
    """"GigabitEthernet1/0/5", "gigabitethernet5", "Gig 1/0/5" and "gi5" style names -> "gi1/0/5"."""
    n = name.strip().lower().replace(" ", "")
    for long, short in PORT_PREFIXES:
        if n.startswith(long):
            return short + n[len(long):]
    return "gi" + n[3:] if n.startswith("gig") else n


def _port_sort(port: str) -> list:
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", port)]


def _ports(cfg: Config, spec: dict) -> set[str]:
    lines = _state_lines(cfg, spec.get("section")) or []
    pattern = re.compile(spec["line"])
    return {normalize_port(m.group(1)) for line in lines if (m := pattern.search(line))}


PORT_TOKEN = re.compile(r"^((?:\d{1,2}/)?[A-Za-z]*)(\d{1,6})$")   # "24", "A1", stack / VSF "1/24", "2/A1"
MAX_PORT_RANGE = 1024


def expand_ports(text: str) -> set[str]:
    """HP-style port lists -> normalized names: "1-4,A1-A2,Trk1" -> {"1".."4", "a1", "a2", "trk1"};
    stack and VSF members: "1/1-1/3,2/A1" -> {"1/1", "1/2", "1/3", "2/a1"}."""
    ports = set()
    for item in text.replace('"', "").split(","):
        item = item.strip()
        if not item:
            continue
        first, _, last = item.partition("-")
        a, b = PORT_TOKEN.match(first), PORT_TOKEN.match(last) if last else None
        # no switch has more than a few hundred ports: a larger range is not expanded (untrusted input)
        if (a and b and a.group(1).lower() == b.group(1).lower()
                and int(a.group(2)) <= int(b.group(2)) <= int(a.group(2)) + MAX_PORT_RANGE):
            ports |= {f"{a.group(1).lower()}{n}" for n in range(int(a.group(2)), int(b.group(2)) + 1)}
        else:
            ports.add(normalize_port(item))
    return ports


def _listed_ports(cfg: Config, patterns) -> set[str]:
    """Ports named by port-list config lines; each regex's group 1 is a list ("1-24,Trk1")."""
    ports = set()
    for pattern in patterns if isinstance(patterns, list) else [patterns]:
        regex = re.compile(pattern)
        for line in cfg.lines:
            if m := regex.search(line):
                ports |= expand_ports(m.group(1))
    return ports


def _edge_ports_missing(cfg: Config, spec: dict) -> tuple[bool, list[str]]:
    """Edge ports (all ports minus uplinks seen in config or in neighbour tables) lacking a setting.
    Per-interface platforms (Cisco) use uplink_config / require on "interface" blocks; port-list
    platforms (HP) use uplink_lists / require_lists on global lines such as "trunk 25-26 trk1"."""
    ports = _ports(cfg, spec["ports"])
    if not ports:
        return False, []
    blocks = {normalize_port(b.header.split(None, 1)[1]): b.children
              for b in cfg.blocks if b.header.lower().startswith("interface ") and " " in b.header}
    uplink_config = re.compile(spec["uplink_config"]) if spec.get("uplink_config") else None
    require = re.compile(spec["require"]) if spec.get("require") else None
    uplinks = set()
    for source in spec.get("uplink_state", []):
        uplinks |= _ports(cfg, source)
    if uplink_config:
        uplinks |= {p for p, children in blocks.items() if any(uplink_config.search(c) for c in children)}
    if spec.get("uplink_lists"):
        uplinks |= _listed_ports(cfg, spec["uplink_lists"])
    if spec.get("disabled_config"):
        # administratively disabled ports are not access ports: nothing is required on them
        disabled = re.compile(spec["disabled_config"])
        ports -= {p for p, children in blocks.items() if any(disabled.search(c) for c in children)}
    covered = _listed_ports(cfg, spec["require_lists"]) if spec.get("require_lists") else set()
    missing = [p for p in sorted(ports - uplinks, key=_port_sort)
               if p not in covered and not (require and any(require.search(c) for c in blocks.get(p, [])))]
    edge = len(ports - uplinks)
    if missing:
        return True, [f"{len(missing)} of {edge} edge ports lack it: {', '.join(missing)}",
                      f"uplinks excluded: {', '.join(sorted(uplinks & ports, key=_port_sort)) or 'none'}"]
    return False, [f"all {edge} edge ports have it; uplinks excluded: "
                   f"{', '.join(sorted(uplinks & ports, key=_port_sort)) or 'none'}"]


def _where_list(spec) -> list[re.Pattern]:
    """A block filter "where": one pattern, or a list of patterns that must all match."""
    if not spec:
        return []
    return [re.compile(p) for p in ([spec] if isinstance(spec, str) else spec)]


def _block_has_all(block, patterns: list[re.Pattern]) -> bool:
    return all(any(p.search(c) for c in block.children) for p in patterns)


def _captures(cfg: Config, source) -> dict[str, list[str]]:
    """Values (regex group 1) captured by a source, with the evidence lines of each value.
    Sources: {line: R} any config line; {block: H, where: W} the block header itself;
    {block: H, where: W, line: R} a line inside the block; {untagged_access_vlans: true} VLANs
    with untagged ports that are neither tagged elsewhere nor trunk groups (HP port lists).
    A list of sources is their union."""
    found: dict[str, list[str]] = {}
    if isinstance(source, list):
        for s in source:
            for value, evidence in _captures(cfg, s).items():
                found.setdefault(value, []).extend(evidence)
        return found
    if source.get("untagged_access_vlans"):
        vlan_blocks = [(m.group(1), b) for b in cfg.blocks if (m := re.match(r"^vlan (\d+)$", b.header))]
        tagged = set()
        for _, b in vlan_blocks:
            for c in b.children:
                if m := re.match(r"^tagged (\S+)", c):
                    tagged |= expand_ports(m.group(1))
        for vlan, b in vlan_blocks:
            for c in b.children:
                if m := re.match(r"^untagged (\S+)", c):
                    access = {p for p in expand_ports(m.group(1)) - tagged if not p.startswith("trk")}
                    if access:
                        found.setdefault(vlan, []).append(
                            f"vlan {vlan} / untagged access ports: {', '.join(sorted(access, key=_port_sort))}")
        return found
    if "block" not in source:
        regex = re.compile(source["line"])
        # "value_in": {group: N, source: S} keeps a line only if its group N is a value of source S,
        # e.g. Junos DHCP security group memberships of ACCESS ports only
        keep = source.get("value_in")
        allowed = set(_captures(cfg, keep["source"])) if keep else None
        for line in cfg.lines:
            if m := regex.search(line):
                if keep and m.group(keep["group"]) not in allowed:
                    continue
                found.setdefault(m.group(1), []).append(line)
        return found
    header = re.compile(source["block"])
    where = _where_list(source.get("where"))
    where_not = re.compile(source["where_not"]) if source.get("where_not") else None
    line = re.compile(source["line"]) if source.get("line") else None
    for b in cfg.blocks:
        hm = header.search(b.header)
        if not hm or not _block_has_all(b, where):
            continue
        if where_not and any(where_not.search(c) for c in b.children):
            continue
        if line is None:
            found.setdefault(hm.group(1), []).append(b.header)
            continue
        hits = [(m, c) for c in b.children if (m := line.search(c))]
        for m, c in hits:
            found.setdefault(m.group(1), []).append(f"{b.header} / {c}")
        if not hits and source.get("default") is not None:
            # e.g. a Cisco access port without "switchport access vlan" is in VLAN 1
            found.setdefault(str(source["default"]), []).append(f"{b.header} (default {source['default']})")
    return found


def expand_numbers(text: str) -> set[str]:
    """VLAN lists: "10,20-22" / "10 20" / "10-12,30" -> {"10", "20", "21", "22"}."""
    values = set()
    for item in re.split(r"[,\s]+", text.strip().strip('"')):
        first, _, last = item.partition("-")
        if first.isdigit() and last.isdigit() and int(first) <= int(last) <= int(first) + 4094:
            values |= {str(n) for n in range(int(first), int(last) + 1)}
        elif first.isdigit() and not last:
            values.add(str(int(first)))
    return values


def _uncovered(cfg: Config, spec: dict) -> tuple[set[str], set[str], dict[str, list[str]]]:
    """(used values, uncovered values, evidence per used value): e.g. VLANs of access ports that a
    "ip dhcp snooping vlan 10,20-30" list does not cover. "lists: true" expands covered number
    lists; "lists: ports" expands HP-style port lists ("1-24,Trk1") and compares port names
    case-insensitively."""
    used = _captures(cfg, spec["used"])
    if spec.get("lists") == "ports":
        expanded: dict[str, list[str]] = {}
        for value, evidence in used.items():
            for port in expand_ports(value):
                expanded.setdefault(port, []).extend(evidence)
        used = expanded
    covered: set[str] = set()
    for value in _captures(cfg, spec["covered"]):
        if spec.get("lists") == "ports":
            covered |= expand_ports(value)
        else:
            covered |= expand_numbers(value) if spec.get("lists") else {value}
    if spec.get("all_covered") and _captures(cfg, spec["all_covered"]):
        covered |= set(used)   # e.g. a setting that applies to every VLAN / port
    return set(used), set(used) - covered, used


STATE_ERROR = re.compile(r"(?i)^\s*%|invalid input|unrecognized command|incomplete command|wrong number of parameters"
                         r"|bad parameter|bad command name|syntax error|expected end of command|command not found"
                         r"|permission denied|not authorized")


def evaluate_rule(cfg: Config, rule: dict) -> tuple[bool, list[str]]:
    """Return (matched, evidence lines). A rule's "say" replaces the evidence with a sentence."""
    matched, evidence = _evaluate_rule(cfg, rule)
    if matched and rule.get("say"):
        evidence = [rule["say"]]
    return matched, evidence


def _evaluate_rule(cfg: Config, rule: dict) -> tuple[bool, list[str]]:
    if "any" in rule:
        # at least one sub-rule matches, e.g. CDP off globally OR on every access port
        for r in rule["any"]:
            matched, evidence = evaluate_rule(cfg, r)
            if matched:
                return True, evidence
        return False, []

    if "captured" in rule:
        # a capture source (see _captures) finds at least one value
        found = _captures(cfg, rule["captured"])
        return bool(found), [ev[0] for ev in found.values()][:3]

    if "not" in rule:
        # configuration rules only: true when the sub-rule finds nothing in a non-empty configuration
        matched, _ = evaluate_rule(cfg, rule["not"])
        return (bool(cfg.lines) and not matched), []

    if "uncovered" in rule:
        spec = rule["uncovered"]
        used, missing, evidence = _uncovered(cfg, spec)
        what = spec.get("what", "values")
        if rule.get("absent"):
            # pass form: something is in use and all of it is covered
            ok = bool(used) and not missing
            # "what" names the problem ("access ports without BPDU guard"): none of them, out of these
            return ok, [f"no {what} (checked: {', '.join(sorted(used, key=_port_sort))})"] if ok else []
        if not missing:
            return False, []
        listed = sorted(missing, key=_port_sort)
        return True, [f"{what}: {', '.join(listed)}"] + [evidence[v][0] for v in listed[:3]]

    if "all" in rule:
        # every sub-rule must match, e.g. SNMP enabled AND a default community present
        results = [evaluate_rule(cfg, r) for r in rule["all"]]
        if all(matched for matched, _ in results):
            return True, list(dict.fromkeys(e for _, ev in results for e in ev))   # same line once
        return False, []

    if "first" in rule:
        # an ordered list written one item per line (Junos "set system authentication-order radius"
        # then "... password"): the FIRST line matching "first" decides, by its group 1 matching "is"
        regex = re.compile(rule["first"])
        for line in cfg.lines:
            if m := regex.search(line):
                return bool(re.search(rule["is"], m.group(1))), [line]
        return False, []

    if "comment" in rule:
        # comment lines of the configuration, e.g. RouterOS "# ... by RouterOS 7.25.1" header
        pattern = re.compile(rule["comment"])
        hits = [c for c in cfg.comments if pattern.search(c)]
        return bool(hits), hits

    if "edge_ports_missing" in rule:
        matched, evidence = _edge_ports_missing(cfg, rule["edge_ports_missing"])
        if rule.get("absent"):
            # pass form: ports were collected and none is missing the setting
            return (not matched and bool(evidence)), evidence
        return matched, evidence

    if "captures_in_both" in rule:
        # a value captured in two places, e.g. the management VLAN also used by access ports
        a_source, b_source = rule["captures_in_both"]
        a, b = _captures(cfg, a_source), _captures(cfg, b_source)
        common = sorted(set(a) & set(b), key=_port_sort)
        evidence = []
        for value in common:
            more = f" (+{len(b[value]) - 1} more)" if len(b[value]) > 1 else ""
            evidence.append(f"{a[value][0]}  <->  {b[value][0]}{more}")
        return bool(common), evidence

    if "ports_in_both" in rule:
        # ports present in two state tables, e.g. operationally down AND administratively up
        a, b = rule["ports_in_both"]
        ports = sorted(_ports(cfg, a) & _ports(cfg, b), key=_port_sort)
        if len(ports) > rule.get("gt", 0):
            return True, [f"{len(ports)} ports: {', '.join(ports)}"]
        return False, []

    if "state" in rule:
        lines = _state_lines(cfg, rule.get("section"))
        if lines is None:
            return False, []  # not collected: the rule can neither pass nor fail
        hits = _line_hits(lines, {**rule, "line": rule["state"]})
        if rule.get("absent"):
            # "nothing matches" proves something only if the command actually answered: an error
            # message (unknown command, missing privilege) decides nothing
            if any(STATE_ERROR.search(l) for l in lines):
                return False, []
            return not hits, [f"{rule.get('section', 'state')}: no line matches {rule['state']}"] if not hits else []
        return bool(hits), hits

    if "block" not in rule:
        hits = _line_hits(cfg.lines, rule)
        if rule.get("absent"):
            # e.g. RouterOS: an export lists every non-default setting, so a missing line means
            # the factory default; never decisive on an empty configuration
            return (bool(cfg.lines) and not hits), [f"configuration: no line matches {rule['line']}"] if not hits else []
        return bool(hits), hits

    header = re.compile(rule["block"])
    blocks = [b for b in cfg.blocks if header.search(b.header)]
    if "where" in rule:
        # only blocks that contain a given line, e.g. access ports ("switchport mode access");
        # a list means every pattern must match a line of the block
        where = _where_list(rule["where"])
        blocks = [b for b in blocks if _block_has_all(b, where)]
    if "where_not" in rule:
        # only blocks WITHOUT a given line, e.g. a key in a block that does not mark it encrypted
        where_not = re.compile(rule["where_not"])
        blocks = [b for b in blocks if not any(where_not.search(c) for c in b.children)]

    if "every_contains" in rule:
        pattern = re.compile(rule["every_contains"])
        if not blocks:
            return False, []
        ok = all(any(pattern.search(c) for c in b.children) for b in blocks)
        evidence = [f"{b.header} / {c}" for b in blocks for c in b.children if pattern.search(c)]
        return ok, evidence

    if "line" not in rule:
        # {block: H, where: W}: such a block exists
        return bool(blocks), [b.header for b in blocks]
    evidence = [f"{b.header} / {hit}" for b in blocks for hit in _line_hits(b.children, rule)]
    return bool(evidence), evidence


def backup_verdict(backup: dict | None, max_age_days: int) -> tuple[str | None, list[str]]:
    """LYSS-BKP-001 from the configuration archive / attestation (None verdict = no evidence)."""
    if not backup:
        return None, []
    now = datetime.now()
    att = backup.get("attestation")
    if att and not att.get("expired"):
        return "pass", [f"external backup attested on {att['date'][:10]}: {att['reference']} "
                        f"(valid until {att['expires'][:10]})"]
    auto = backup.get("last_automatic")
    if auto:
        age = (now - datetime.fromisoformat(auto)).days
        previous = backup.get("previous_automatic")
        if previous:
            # a backup taken yesterday by a monthly schedule is fresh today but not most of the month
            gap = datetime.fromisoformat(auto) - datetime.fromisoformat(previous)
            if gap > timedelta(days=max_age_days):
                return "fail", [f"automatic backups run too rarely: the last two were {gap.days} days apart "
                                f"({previous.replace('T', ' ')} and {auto.replace('T', ' ')}; max {max_age_days})"]
        if age <= max_age_days:
            return "pass", [f"automatic configuration backup by scheduled scan on {auto.replace('T', ' ')} "
                            f"({backup.get('versions', 0)} versions kept)"]
        return "fail", [f"last automatic backup {auto.replace('T', ' ')} is {age} days old (max {max_age_days})"]
    evidence = [f"only manual collections (last {backup['last'].replace('T', ' ')})"] if backup.get("last") else []
    if att and att.get("expired"):
        evidence.append(f"external backup attestation expired on {att['expires'][:10]}")
    return "fail", evidence or ["no configuration backup recorded"]


def observed_failures(control_id: str, context: dict | None) -> list[str]:
    """Evidence from reachability probes (context "reachability"): a management port that answers
    from a network that must not reach it, Telnet or plain HTTP answering at all. A probe can only
    make a control fail, never pass."""
    seen = [o for o in (context or {}).get("reachability") or [] if o.get("state") == "open"]
    if control_id == "LYSS-MGMT-010":
        hits = [o for o in seen if not o.get("authorized")]
    elif control_id == "LYSS-MGMT-001":
        hits = [o for o in seen if o.get("port") == 23]
    elif control_id == "LYSS-MGMT-003":
        # a port that only redirects to HTTPS is not a plain-HTTP management service
        hits = [o for o in seen if o.get("port") in (80, 8080) and o.get("http") != "redirect-https"]
    else:
        hits = []
    return [f"probe: {o['service']} (TCP {o['port']}) answers from {o.get('source_ip') or 'the tested network'} "
            f"({o['label']}{', not authorised for management' if not o.get('authorized') else ''}), "
            f"tested {o['date'][:10]}" for o in hits]


def down_ports(cfg: Config, check: dict | None) -> set[str] | None:
    """Ports that are enabled and have no link in this reading (adapter "unused_ports": "down" is
    one state source whose group 1 is the port, "down_both" two sources a port must be in). None
    when the adapter has no such check or the device state it needs was not collected."""
    spec = (check or {}).get("unused_ports")
    if not spec:
        return None
    sources = spec["down_both"] if "down_both" in spec else [spec["down"]]
    if any(_state_lines(cfg, s.get("section")) is None for s in sources):
        return None
    found = [_ports(cfg, s) for s in sources]
    return set.intersection(*found) if found else set()


def unused_ports_verdict(down: set[str], watch: dict | None, days: int, today: date | None = None) -> tuple[str, list[str]]:
    """LYSS-ACC-010. A port without a link in one reading is not an unused port (a PC switched off, a
    laptop gone home, a standby uplink): what counts is how long it has had no link. watch (kept by
    the tool between scans, history.watch_ports) gives the day each port was first seen without a
    link ("since") and the day LYSS started watching the switch ("watched_since")."""
    today = today or date.today()
    names = sorted(down, key=_port_sort)
    shown = ", ".join(names[:40]) + (" ..." if len(names) > 40 else "")
    if not watch or not watch.get("watched_since"):
        return "unknown", [f"{len(names)} enabled port(s) without a link in this reading: {shown}",
                           f"one reading cannot tell for how long; successive scans decide after {days} days"]
    started = date.fromisoformat(str(watch["watched_since"])[:10])
    since = {p: date.fromisoformat(str(d)[:10]) for p, d in (watch.get("since") or {}).items()}
    long_down, undecided = [], []
    for p in names:
        first = since.get(p, today)
        age = (today - first).days
        if age >= days:
            long_down.append(f"{p}: no link since {first.isoformat()} ({age} days)")
        elif first <= started:
            undecided.append(p)      # without a link since LYSS started watching: could be older
    if long_down:
        return "fail", [f"{len(long_down)} enabled port(s) without a link for {days} days or more"] + long_down[:60]
    if undecided:
        watched = (today - started).days
        return "unknown", [f"{len(undecided)} enabled port(s) without a link since LYSS started watching this switch "
                           f"({started.isoformat()}, {watched} of {days} days): "
                           + ", ".join(undecided[:40]) + (" ..." if len(undecided) > 40 else "")]
    return "pass", [f"{len(names)} enabled port(s) without a link in this reading, none for {days} days or more"]


def evaluate_control(cfg: Config, control: dict, check: dict | None, facts: dict | None = None,
                     context: dict | None = None) -> Finding:
    def finding(verdict: str, evidence: list[str], from_default: bool = False) -> Finding:
        # The adapter note explains verdicts reached without evidence (vendor defaults, missing data)
        show_note = from_default and verdict != "pass"
        return Finding(
            control_id=control["id"],
            level=control["level"],
            title=control["title"],
            verdict=verdict,
            evidence=[redact(e) for e in evidence],
            note=(check or {}).get("note", "") if show_note else "",
            remediation=(check or {}).get("remediation", "").strip() if verdict == "fail" else "",
            mappings=control.get("mappings", {}),
            advisory=control.get("status") == "advisory",
        )

    if check is None:
        return finding("unknown", ["this platform's adapter has no check for this control yet"])

    # e.g. an access-layer control on a switch without any access port (core, aggregation)
    for rule in check.get("not_applicable_if_any", []):
        matched, evidence = evaluate_rule(cfg, rule)
        if matched:
            return finding("not_applicable", evidence)

    # every failing rule contributes evidence, so the report shows all the reasons at once;
    # what a probe saw from a real network counts as well (reachability.py)
    failed = [ev for matched, ev in (evaluate_rule(cfg, r) for r in check.get("fail_if_any", [])) if matched]
    observed = observed_failures(control["id"], context)
    if failed or observed:
        return finding("fail", [e for ev in failed for e in ev] + observed)

    # something the configuration cannot decide, e.g. a link aggregation that may go to a server or
    # to another switch: unknown with that evidence (and the adapter's note), never a pass
    for rule in check.get("unknown_if_any", []):
        matched, evidence = evaluate_rule(cfg, rule)
        if matched:
            return finding("unknown", evidence, from_default=True)

    if check.get("unused_ports"):
        down = down_ports(cfg, check)
        if down:
            days = int((control.get("parameters") or {}).get("unused_days", 30))
            verdict, evidence = unused_ports_verdict(down, (context or {}).get("ports"), days)
            return finding(verdict, evidence, from_default=verdict == "unknown")

    if check.get("backup") and (context or {}).get("backup") is not None:
        max_age = (control.get("parameters") or {}).get("max_age_days", 7)
        verdict, evidence = backup_verdict(context["backup"], max_age)
        if verdict:
            return finding(verdict, evidence)

    if check.get("firmware"):
        verdict, evidence = firmware_verdict(facts or {})
        if verdict:
            return finding(verdict, evidence)
        if (facts or {}).get("model"):
            seen = f"model {facts['model']}, firmware {facts.get('version', '?')}: platform not in data/firmware.yaml yet"
            return finding("unknown", [seen])

    pass_rules = check.get("pass_if_all", [])
    if pass_rules:
        results = [evaluate_rule(cfg, r) for r in pass_rules]
        if all(matched for matched, _ in results):
            return finding("pass", [e for _, ev in results for e in ev])

    for rule in check.get("pass_if_any", []):
        matched, evidence = evaluate_rule(cfg, rule)
        if matched:
            return finding("pass", evidence)

    return finding(check.get("otherwise", "unknown"), [], from_default=True)


def extract_facts(cfg: Config, adapter: dict) -> dict:
    """Model, firmware version... from device state, as declared by the adapter."""
    facts = {"vendor": adapter["adapter"]}
    for name, specs in adapter.get("facts", {}).items():
        # a fact may list several sources; the first one that matches wins
        for spec in specs if isinstance(specs, list) else [specs]:
            pattern = re.compile(spec["line"])
            # "config comments": header comments of the configuration itself (HP release line);
            # "config": lines of the pasted text itself (e.g. a pasted "show version")
            section = spec.get("section")
            source = (cfg.comments if section == "config comments" else
                      cfg.lines if section == "config" else _state_lines(cfg, section))
            for line in source or []:
                if m := pattern.search(line):
                    facts[name] = spec.get("format", "{0}").format(*m.groups()).strip()
                    break
            if name in facts:
                break
    return facts


def _version_tuple(version: str) -> tuple[int, ...]:
    # "2.5.9.16" -> (2, 5, 9, 16); "15.2(7)E8" -> (15, 2, 7, 8): compare within one release train only
    return tuple(int(n) for n in re.findall(r"\d+", version))


def _is_vulnerable(version: str, fixed, affected_from: str | None = None) -> bool:
    """fixed: None (never fixed), one version, or a list with the first fixed version of each
    release line (e.g. RouterOS 6.49.21 / 7.23.4 long-term / 7.24.2 stable). A version is fixed
    when it reaches the fix of its own line (same major.minor); a line not listed is vulnerable
    if older than the next listed line, fixed if newer than all of them."""
    v = _version_tuple(str(version))
    if affected_from and v < _version_tuple(str(affected_from)):
        return False
    if fixed is None:
        return True
    fixes = sorted(_version_tuple(str(f)) for f in (fixed if isinstance(fixed, list) else [fixed]))
    if len(fixes) == 1:
        return v < fixes[0]
    same_line = [f for f in fixes if f[:2] == v[:2]]
    if same_line:
        return v < same_line[0]
    newer_lines = [f for f in fixes if f[:2] > v[:2]]
    return bool(newer_lines)


def firmware_verdict(facts: dict) -> tuple[str | None, list[str]]:
    """Compare model/version facts with data/firmware.yaml. None verdict = no data, fall through."""
    model, version = facts.get("model"), facts.get("version")
    if not model or not version:
        return None, []
    for entry in load_firmware_data():
        if entry["vendor"] != facts.get("vendor") or not re.search(entry["models"], model):
            continue
        evidence = [f"model {model}, firmware {version}"]
        problems = []
        eos = entry.get("end_of_support")
        if eos and str(eos) <= date.today().isoformat():
            problems.append(f"vendor support ended {eos}")
        for adv in entry.get("advisories", []):
            fixed = adv.get("fixed_in")
            if _is_vulnerable(version, fixed, adv.get("affected_from")):
                exploited = ", exploited in the wild (CISA KEV)" if adv.get("kev") else ""
                shown = ", ".join(str(f) for f in fixed) if isinstance(fixed, list) else fixed
                problems.append(f"{adv['id']} (CVSS {adv['cvss']}{exploited}): "
                                + (f"fixed in {shown}" if fixed else "no fix for this model"))
        if problems:
            return "fail", evidence + problems
        return "pass", evidence + [f"no critical advisory in LYSS data ({entry['source']})"]
    return None, []


def load_firmware_data() -> list[dict]:
    path = ROOT / "data" / "firmware.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))["platforms"] if path.exists() else []


# Recognise a saved configuration by its own format, most specific first. Only headers and syntax
# that one platform writes: a guess that is not sure returns None ("pick the platform").
VENDOR_SIGNATURES = (
    # Zyxel GS1900 "show version" / System Information: model name or firmware code V2.90(AAHK.1)C0
    ("zyxel_gs1900", re.compile(r"(?im)^[ \t]*Model Name[ \t]*(?::[ \t]*)?GS1900-|^[ \t]*Firmware Version[ \t]*(?::[ \t]*)?V?\d+\.\d+\([A-Z]{4}\.\d+\)")),
    ("sonic", re.compile(r'\A\s*\{[\s\S]*"(?:DEVICE_METADATA|PORT|AAA|MGMT_INTERFACE)"\s*:')),
    ("mikrotik", re.compile(r"(?m)^#.*\bby RouterOS\b|^/(?:interface|ip|ipv6|system|user|snmp|tool|routing)\b")),
    ("cisco_sb", re.compile(r"(?m)^config-file-header\s*$|^v\d+\.\d+\.\d+\.\d+ / R\S+\s*$")),
    ("hp_procurve", re.compile(r'(?m)^; \S+ Configuration Editor; Created on release|^hostname "[^"]*"\s*$')),
    ("arista_eos", re.compile(r"(?m)^! device: \S+ \(.*\bEOS-\d|^management (?:api http-commands|telnet|ssh|console)\s*$")),
    # Huawei VRP: header "!Software Version V200R021C10SPC600"; "stelnet" is Huawei's own keyword
    # (H3C Comware, with a similar syntax, uses "ssh server enable")
    # ([ \t]*, never \s*: \s crosses line breaks and makes a file of empty lines quadratic)
    ("huawei_vrp", re.compile(r"(?m)^!Software Version V\d{3}R\d{3}|^[ \t]*stelnet server enable\b")),
    ("aruba_aoscx", re.compile(r"(?m)^!Version (?:ArubaOS-CX|AOS-CX) \S+|^!export-password:")),
    # Junos: "| display set" lines or the curly-brace format ("version 23.4R2-S2.1;", "system {")
    ("juniper_junos", re.compile(r"(?m)^set (?:version \S+|system host-name \S+)\s*$|^## Last commit: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d "
                                 r"|^version \d+\.\d+[A-Z][\w.-]*;\s*$")),
    ("cisco_ios", re.compile(r"(?m)^version \d+\.\d+\s*$|^(?:no )?service (?:password-encryption|timestamps)\b"
                             r"|^line vty \d+")),
)


def vendor_candidates(text: str) -> list[str]:
    """Every adapter whose signature the text carries (none: not a switch configuration)."""
    text = text.lstrip("﻿")
    return [vendor for vendor, signature in VENDOR_SIGNATURES if signature.search(text)]


def detect_vendor(text: str) -> str | None:
    """Adapter name for a saved configuration, from its format alone; None when not recognised.
    Ambiguous text (signatures of two platforms, e.g. an IOS banner that quotes a Zyxel "Model
    Name" line) is not guessed either: a wrong platform could turn failures into "unknown"."""
    text = text.lstrip("﻿")
    found = [vendor for vendor, signature in VENDOR_SIGNATURES if signature.search(text)]
    return found[0] if len(found) == 1 else None


def audit(text: str, vendor: str, max_level: int = 1, state_text: str = "",
          context: dict | None = None) -> list[Finding]:
    """Assess one device. context carries evidence from outside the device (e.g. "backup")."""
    spec = load_spec()
    adapter = load_adapter(vendor)
    cfg = parse(text, state_text, vendor)
    facts = extract_facts(cfg, adapter)
    checks = adapter.get("checks", {})
    return [
        evaluate_control(cfg, control, checks.get(control["id"]), facts, context)
        for control in spec["controls"]
        if control["level"] <= max_level
    ]


def conformance(findings: list[Finding]) -> dict:
    """Highest level for which every applicable control passes (0 if Level 1 is not met).
    Advisory controls are counted in the totals but never decide the level."""
    achieved = 0
    normative = [f for f in findings if not getattr(f, "advisory", False)]
    for level in sorted({f.level for f in normative}):
        # every control pass or not applicable: a switch without access ports can reach Level 3
        if all(f.verdict in ("pass", "not_applicable") for f in normative if f.level == level):
            achieved = level
        else:
            break
    return {
        "achieved_level": achieved,
        "pass": sum(f.verdict == "pass" for f in findings),
        "fail": sum(f.verdict == "fail" for f in findings),
        "unknown": sum(f.verdict == "unknown" for f in findings),
    }
