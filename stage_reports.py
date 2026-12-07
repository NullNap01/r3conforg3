"""Build consolidated reports from a saved R3conForg3 run."""

import argparse
import base64
import csv
import html
import io
import json
import os
import re
import sqlite3
import stat
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from typing import NamedTuple
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
INVENTORY_VIEWS = {
    "windows-infrastructure": "Windows identity and management",
    "mail-transport": "Mail transport",
    "vpn-remote-access": "VPN and remote access",
}
WINDOWS_SERVICES = {
    "smb": "SMB", "microsoft-ds": "SMB", "netbios-ssn": "SMB",
    "ldap": "LDAP", "ldapssl": "LDAPS", "ldaps": "LDAPS",
    "globalcatldap": "LDAP global catalog", "globalcatldapssl": "LDAPS global catalog",
    "kerberos": "Kerberos", "kerberos-sec": "Kerberos", "kpasswd": "Kerberos password service",
    "kpasswd5": "Kerberos password service", "msrpc": "Windows RPC", "epmap": "RPC endpoint mapper",
    "ncacn_http": "RPC over HTTP", "winrm": "WinRM", "wsman": "WinRM", "wsmans": "WinRM",
    "ms-wbt-server": "RDP", "ms-wbt-server-ssl": "RDP", "rdp": "RDP",
}
MAIL_SERVICES = {
    "smtp": "SMTP", "smtps": "SMTP over TLS", "submission": "Mail submission",
    "submissions": "Mail submission over TLS", "imap": "IMAP", "imaps": "IMAP over TLS",
    "pop3": "POP3", "pop3s": "POP3 over TLS",
}
REMOTE_SERVICES = {
    "ssh": "SSH", "ms-wbt-server": "RDP", "ms-wbt-server-ssl": "RDP", "rdp": "RDP", "vnc": "VNC",
    "isakmp": "IKE/IPsec", "ike": "IKE/IPsec", "ipsec-nat-t": "IPsec NAT traversal",
    "openvpn": "OpenVPN", "wireguard": "WireGuard", "pptp": "PPTP", "l2tp": "L2TP",
}
VPN_PORTALS = re.compile(
    r"\b(?:GlobalProtect|Cisco AnyConnect|FortiGate SSL VPN|Fortinet SSL VPN|"
    r"Pulse Secure|Ivanti Connect Secure|OpenVPN Access Server|SSL[ -]VPN)\b", re.I)
INVENTORY_HEADERS = (
    "Inventory", "Endpoint", "Protocol", "Service", "Observed state", "Identification",
    "Evidence source", "Product or fingerprint", "Transport evidence", "Recorded posture",
)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_INTERVAL = 6.1
NVD_REQUEST_LIMIT = 20
NVD_TIME_LIMIT = 135
NVD_PAGE_SIZE = 100
NVD_RESPONSE_LIMIT = 12 * 1024 * 1024
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
CVE_HEADERS = ("Endpoint", "Protocol", "Versioned CPE", "Lookup outcome", "CVE", "Status detail")
PLAYBOOK_HEADERS = ("Queue", "Service family", "Typical profiles", "Endpoint", "State", "Observed service",
                    "Identification", "Evidence", "Analyst follow-up")
REPORT_FOR_STOPPED_STAGE = {
    "Stage 0 — host discovery": "host-discovery", "Stage 0 — TCP port discovery": "tcp-ports",
    "Stage 0 — deep service scan": "tcp-services", "1": "parsed-inventory", "2": "httpx",
    "3": "screenshots", "4": "nuclei", "S": "subdomains", "SW": "subdomain-web",
    "JS": "js-secrets", "CN": "crawl-nuclei", "UDP": "udp", "NET": "network-checks",
    "SVC": "service-checks", "DNS": "dns-checks", "BUCKET": "cloud-storage", "DL": "default-login",
    "TLS & security headers": "tls-headers",
}


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(content if isinstance(content, bytes) else content.encode("utf-8"))
            output.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def lines(path):
    if path.is_file():
        with path.open(encoding="utf-8", errors="replace") as source:
            yield from (line.rstrip("\r\n") for line in source if line.strip())


def json_rows(path):
    for line in lines(path):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            yield record


def cell(value):
    if isinstance(value, list):
        value = ", ".join(map(str, value))
    return re.sub(r"([\\|`*_\[\]~])", r"\\\1", str(value if value is not None else "")
                  .replace("<", "&lt;").replace(">", "&gt;").replace("\r", " ").replace("\n", " "))


def csv_safe(value):
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def table(headers, rows):
    rows = list(dict.fromkeys(tuple(row) for row in rows))
    if not rows:
        return "No rows recorded.\n"
    return ("| " + " | ".join(headers) + " |\n| " + " | ".join("---" for _ in headers) + " |\n"
            + "".join("| " + " | ".join(row) + " |\n" for row in rows))


def section(title, headers, rows):
    return "\n## " + title + "\n\n" + table(headers, rows)


def discovery_rows(families):
    for family, services in families.items():
        yield (cell(family), str(sum(services.values())),
               ", ".join(f"{cell(name)} ({count})" for name, count in services.items()))


def read_network_path(summary):
    record = next(fields(summary / "scanner-source.tsv", 2), None)
    if record is not None:
        interface, source = record
    else:
        legacy_record = next(fields(summary / "network-path.tsv", 4), None)
        if legacy_record is None:
            return {}
        _, interface, source, _ = legacy_record
    return {"Scanner interface": interface, "Local source address": source}


def write_early_report(summary, outcome, discovery=None):
    headers = ("Service family", "Open endpoints", "Services (endpoint counts)")
    title = "Security reconnaissance report"
    details = (f"{outcome['status']} · {outcome['stage']} (exit {outcome['exit_code']})", outcome["reason"])
    markdown = [f"# {title}\n", "## Run outcome\n", *(cell(detail) + "\n" for detail in details)]
    page = [f'<!doctype html><html lang="en"><meta charset="utf-8"><title>{title}</title>',
            '<style>body{font:16px system-ui,sans-serif;max-width:60rem;margin:3rem auto;padding:0 1rem}'
            'table{border-collapse:collapse}th,td{text-align:left;padding:.5rem;border:1px solid #bbb}</style>',
            f"<h1>{title}</h1><h2>Run outcome</h2>",
            *(f"<p>{html.escape(detail)}</p>" for detail in details)]
    if os.environ.get("REPORT_HAS_LOGO") == "1":
        try:
            encoded_logo = base64.b64encode((summary / "report-logo.png").read_bytes()).decode("ascii")
        except OSError as error:
            print(f"stage reports: could not read the report logo: {error}", file=sys.stderr)
        else:
            markdown.insert(0, '<img src="report-logo.png" alt="R3conForg3 logo" width="192">\n')
            page.insert(2, f'<img src="data:image/png;base64,{encoded_logo}" alt="R3conForg3 logo" width="192">')
    network_path = read_network_path(summary)
    if network_path:
        markdown.append("## Scanner source\n")
        page.append("<h2>Scanner source</h2><dl>")
        for label, value in network_path.items():
            markdown.append(f"- **{label}** {cell(value)}")
            page.append(f"<dt>{label}</dt><dd>{html.escape(value)}</dd>")
        markdown.append("")
        page.append("</dl>")
    if discovery is not None:
        markdown.extend(("## Host and service discovery\n", discovery["sentence"] + "\n"))
        page.extend(("<h2>Host and service discovery</h2>", f"<p>{html.escape(discovery['sentence'])}</p>"))
        families = discovery["families"]
        if families:
            markdown.append(table(headers, discovery_rows(families)))
            page.append("<table><thead><tr>" + "".join(f"<th>{label}</th>" for label in headers) + "</tr></thead><tbody>")
            for family, services in families.items():
                service_list = ", ".join(f"{name} ({count})" for name, count in services.items())
                page.append(f"<tr><td>{html.escape(family)}</td><td>{sum(services.values())}</td>"
                            f"<td>{html.escape(service_list)}</td></tr>")
            page.append("</tbody></table>")
        markdown.append("[Consolidated stage reports](stages/index.md)\n")
        page.append('<p><a href="stages/index.md">Consolidated stage reports</a></p>')
    markdown.append("[Run log](run.log)\n")
    page.append('<p><a href="run.log">Run log</a></p></html>')
    write(summary / "report.md", "\n".join(markdown))
    write(summary / "report.html", "\n".join(page) + "\n")


def target_label(value):
    value = str(value or "")
    try:
        parts = urlsplit(value)
        if parts.netloc:
            return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path,
                               "[redacted]" if parts.query else "", ""))
    except ValueError:
        return "[unparseable endpoint]"
    return value.split("?", 1)[0]


def reason_label(value):
    return re.sub(r"https?://[^\s\"'<>]+", lambda match: target_label(match.group()), str(value or ""))


def endpoint_key(value):
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        host = parsed.hostname
        port = parsed.port or {"http": 80, "https": 443}.get(parsed.scheme)
        return (host.lower(), port) if host and port else None
    except ValueError:
        return None


def host_port(host, port):
    address = str(host or "").strip("[]").lower().rstrip(".")
    number = str(port or "").lstrip("0")
    if address and re.fullmatch(r"[0-9]{1,5}", number):
        value = int(number)
        if 0 < value < 65536:
            return address, value
    return None


def display_endpoint(endpoint):
    host, port = endpoint
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def inventory_service(name, product, state, method, protocol):
    name = name.lower()
    if name in ("http", "https") and re.search(r"\b(?:winrm|windows remote management)\b", product, re.I):
        label = "WinRM"
    elif name in ("wsman", "wsmans") and not re.search(r"\bwinrm\b|microsoft", product, re.I):
        label = "WS-Management"
    else:
        label = WINDOWS_SERVICES.get(name, "")
    confidence = ("Unconfirmed" if state == "open|filtered" else
                  "Protocol fingerprint" if method == "probed" else
                  "Port inferred" if method == "table" else "Service label")
    if protocol != "udp" and name in ("isakmp", "ike", "ipsec-nat-t"):
        confidence = "Unconfirmed"
    return (label, MAIL_SERVICES.get(name, ""), REMOTE_SERVICES.get(name, "")), confidence


def read_service_playbook():
    path = Path(__file__).resolve().parent / "playbooks" / "services.json"
    catalog = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(catalog, dict) or catalog.get("schema") != 1 or not isinstance(catalog.get("services"), list):
        raise ValueError("unsupported service playbook schema")
    names, ports, identifiers = {}, {}, set()
    for rule in catalog["services"]:
        if not isinstance(rule, dict) or any(not isinstance(rule.get(key), str) or not rule[key].strip()
                                             for key in ("id", "title", "review")):
            raise ValueError("invalid service playbook rule")
        if rule["id"] in identifiers:
            raise ValueError("duplicate service playbook ID")
        identifiers.add(rule["id"])
        profiles = rule.get("profiles")
        if not isinstance(profiles, list) or not profiles or any(
                value not in ("internal", "external") for value in profiles):
            raise ValueError("invalid service playbook profiles")
        aliases = rule.get("names")
        if not isinstance(aliases, list) or not aliases:
            raise ValueError("service playbook aliases must be a nonempty list")
        for alias in aliases:
            if not isinstance(alias, str) or not alias or alias.lower() in names:
                raise ValueError("invalid or duplicate service playbook alias")
            names[alias.lower()] = rule
        for protocol in ("tcp", "udp"):
            values = rule.get(protocol, [])
            if not isinstance(values, list):
                raise ValueError("service playbook ports must be a list")
            for number in values:
                if type(number) is not int or not 1 <= number <= 65535 or (protocol, number) in ports:
                    raise ValueError("invalid or duplicate service playbook port")
                ports[protocol, number] = rule
    return names, ports


class ServiceObservation(NamedTuple):
    state: str
    name: str
    method: str
    tunnel: str
    evidence: Path


def versioned_cpe(value):
    if len(value) > 256:
        return ""
    if value.startswith("cpe:/"):
        parts = value[5:].split(":")
        if not 4 <= len(parts) <= 7:
            return ""
    elif value.startswith("cpe:2.3:"):
        parts = value[8:].split(":")
        if len(parts) != 11:
            return ""
    else:
        return ""
    if parts[0] != "a" or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", item)
                              for item in parts[1:4]):
        return ""
    extras = parts[4:]
    if any(item not in ("", "*", "-") and not re.fullmatch(r"[a-zA-Z0-9_.-]+", item)
           for item in extras):
        return ""
    return "cpe:2.3:" + ":".join(parts[:4] + [item or "*" for item in extras] + ["*"] * (11 - len(parts)))


class NoNVDRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def nvd_api_key():
    fallback = os.environ.get("NVD_API_KEY", "").strip()
    fallback_source = "Environment" if fallback else "None (public API)"
    override = os.environ.get("R3CONFORG3_KEY_CONFIG")
    try:
        path = Path(override).expanduser() if override else Path(__file__).resolve().with_name("key.config")
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, encoding="utf-8") as config:
            mode = os.fstat(config.fileno()).st_mode
            if not stat.S_ISREG(mode) or mode & 0o077:
                print("stage reports: ignoring key.config; use a private file with permissions 600",
                      file=sys.stderr)
                return fallback, fallback_source
            content = config.read(16385)
            if len(content) > 16384:
                print("stage reports: ignoring oversized key.config; using environment fallback", file=sys.stderr)
                return fallback, fallback_source
            for line in content.splitlines():
                name, separator, value = line.partition("=")
                if separator and name.strip() == "NVD_API_KEY":
                    value = value.strip()
                    if re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
                        return value, "Private config file"
    except FileNotFoundError:
        pass
    except (OSError, ValueError, RuntimeError):
        print("stage reports: could not read key.config; using environment fallback", file=sys.stderr)
    return fallback, fallback_source


class NVDLookup:
    def __init__(self):
        self.opener = build_opener(NoNVDRedirect())
        self.key, self.key_source = nvd_api_key()
        self.deadline = time.monotonic() + NVD_TIME_LIMIT
        self.next_request = 0
        self.requests = 0
        self.stop_reason = ""

    def page(self, cpe, offset):
        now = time.monotonic()
        delay = max(0, self.next_request - now)
        remaining = self.deadline - now - delay
        if self.requests >= NVD_REQUEST_LIMIT or remaining <= 0:
            self.stop_reason = "Lookup budget reached"
            raise ValueError(self.stop_reason)
        if delay:
            time.sleep(delay)
        query = urlencode({"cpeName": cpe, "isVulnerable": "", "noRejected": "",
                           "startIndex": offset, "resultsPerPage": NVD_PAGE_SIZE})
        request = Request(NVD_URL + "?" + query, headers={"Accept": "application/json"})
        if self.key:
            request.add_header("apiKey", self.key)
        self.next_request = time.monotonic() + NVD_INTERVAL
        self.requests += 1
        with self.opener.open(request, timeout=min(10, remaining)) as response:
            payload = response.read(NVD_RESPONSE_LIMIT + 1)
        if len(payload) > NVD_RESPONSE_LIMIT:
            raise ValueError("NVD response exceeded size limit")
        data = json.loads(payload)
        if not isinstance(data, dict):
            raise ValueError("Invalid NVD page")
        return data

    def match(self, cpe):
        ids = set()
        offset = 0
        expected_total = None
        if self.stop_reason:
            return ids, self.stop_reason
        try:
            while True:
                data = self.page(cpe, offset)
                total, results = data.get("totalResults"), data.get("vulnerabilities")
                if (type(total) is not int or total < offset or data.get("startIndex") != offset or
                        (expected_total is not None and total != expected_total) or
                        not isinstance(results, list) or offset + len(results) > total or
                        (not results and offset < total)):
                    return ids, "Invalid or incomplete NVD page"
                expected_total = total
                for result in results:
                    cve = result.get("cve") if isinstance(result, dict) else None
                    identifier = cve.get("id") if isinstance(cve, dict) else None
                    if not isinstance(identifier, str) or not CVE_ID.fullmatch(identifier):
                        return ids, "Invalid CVE entry in NVD response"
                    if cve.get("vulnStatus") != "Rejected":
                        ids.add(identifier)
                offset += len(results)
                if offset == total:
                    return ids, ""
        except HTTPError as error:
            with closing(error):
                reason = f"NVD HTTP {error.code}"
                if error.code in (401, 403, 429) or 500 <= error.code <= 599:
                    self.stop_reason = reason
                return ids, reason
        except (OSError, HTTPException):
            self.stop_reason = "NVD connection failed or timed out"
            return ids, self.stop_reason
        except ValueError:
            return ids, self.stop_reason or "Invalid NVD response or request"


def http_status(record):
    return record.get("status_code") or record.get("status-code") or ""


def link(label, path, origin):
    return "[" + label + "](" + quote(os.path.relpath(path, origin)) + ")"


def fields(path, size):
    for row in csv.reader(lines(path), delimiter="\t", quoting=csv.QUOTE_NONE):
        yield tuple(row[:size] + [""] * max(0, size - len(row)))


def read_nmap(path):
    if path.is_file():
        try:
            root = ET.parse(path).getroot()
            if root.tag == "nmaprun":
                return root
        except (OSError, ET.ParseError):
            pass
    return None


def hosts(root):
    if root is None:
        return
    for entry in root.findall("host"):
        addr = next((item.get("addr", "") for item in entry.findall("address")
                     if item.get("addrtype") in ("ipv4", "ipv6")), "")
        if addr:
            yield addr, entry


def service_rows(root, open_only=False):
    for addr, entry in hosts(root):
        for port in entry.findall("ports/port"):
            state_node = port.find("state")
            state = state_node.get("state", "") if state_node is not None else ""
            if open_only and state != "open":
                continue
            service = port.find("service")
            metadata = service.attrib if service is not None else {}
            yield (addr, port.get("portid", ""), port.get("protocol", ""), state,
                   metadata.get("name", ""), " ".join(filter(None, (metadata.get("product"),
                   metadata.get("version"), metadata.get("extrainfo")))))


def naabu_text(root):
    output = ["# TCP port discovery by Naabu (Nmap text layout)\n"]
    by_host = defaultdict(list)
    for addr, port, proto, state, service, _ in service_rows(root):
        by_host[addr].append((port, proto, state, service))
    for addr, _ in hosts(root):
        output.append("\nNmap scan report for " + addr + "\nHost is up.\n")
        if by_host[addr]:
            output.append("PORT       STATE  SERVICE\n")
            for port, proto, state, service in by_host[addr]:
                output.append(f"{port + '/' + proto:<10} {state:<6} {service or 'unknown'}\n")
    return "".join(output)


def deep_text(source, root, complete):
    text = source.read_text(encoding="utf-8", errors="replace")
    body = "\n".join(line for line in text.splitlines() if not line.startswith("# Nmap done"))
    totals = root.find("runstats/hosts") if root is not None else None
    if totals is not None and all(str(totals.get(key, "")).isdigit() for key in ("total", "up")):
        count = f'{totals.get("total")} IP addresses ({totals.get("up")} hosts up)'
    elif root is not None:
        count = f"{sum(1 for _ in hosts(root))} host records in the merged XML"
    else:
        count = "aggregate host totals unavailable"
    status = "Nmap done" if complete else "Partial deep scan"
    return f"{body.rstrip()}\n\n# {status} -- consolidated deep scan: {count}\n"


class Capture(NamedTuple):
    status: str
    image: str = ""
    reason: str = ""
    response_code: str = ""


def screenshot_results(directory, origin):
    database = directory / "gowitness.sqlite3"
    captures = {}
    if database.is_file():
        try:
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
                columns = {row[1] for row in connection.execute("pragma table_info(results)")}
                if {"url", "filename"} <= columns:
                    optional = [column if column in columns else "null"
                                for column in ("failed", "failed_reason", "response_code")]
                    query = "select url, filename, " + ", ".join(optional) + " from results"
                    for url, filename, failed, reason, response_code in connection.execute(query):
                        if not url:
                            continue
                        code = str(response_code) if response_code else ""
                        if failed:
                            if url not in captures or captures[url].status != "Captured":
                                captures[url] = Capture("Failed", reason=reason_label(reason) or "Reason not recorded",
                                                        response_code=code)
                            continue
                        if not filename:
                            captures.setdefault(url, Capture("Outcome unavailable", response_code=code))
                            continue
                        candidates = (directory / filename, directory / "screenshots" / Path(filename).name)
                        shot = next((path for path in candidates if directory in path.resolve().parents
                                     and path.is_file()), None)
                        if shot is not None:
                            captures[url] = Capture("Captured", link("Capture", shot, origin), response_code=code)
                        else:
                            captures.setdefault(url, Capture("Capture file unavailable", response_code=code))
        except sqlite3.Error as error:
            print(f"stage reports: {database.name}: {error}", file=sys.stderr)
    return captures


class Reports:
    def __init__(self, summary):
        self.summary = summary.resolve()
        match = re.fullmatch(r"(.+)_summary_(\d{8}_\d{6})", summary.name)
        if not match or not self.summary.is_dir():
            raise ValueError("expected an existing <client>_summary_<timestamp> directory")
        self.client, self.timestamp = match.groups()
        self.output = self.summary / "stages"
        self.run_outcome = None
        self.deep_without_targets = False
        self.index = []
        self.coverage = {}
        self.nuclei_skips = []
        self.stage_labels = {}
        for line in lines(self.summary / "debug.log"):
            header = re.search(r"\[DBG\] STAGE: Stage ([234]) — (.+)$", line)
            if header:
                phase, title = header.groups()
                label = re.search(r"\(([^)]+)\)\s*$", title)
                self.stage_labels[{"2": "httpx", "3": "gowitness", "4": "nuclei"}[phase]] = label[1] if label else ""
        self.ended_commands = {}
        for line in lines(self.summary / "run.log"):
            command = re.fullmatch(r"=== END +\[[^\]]+\] (.+) exit=(\S+)", line)
            if command:
                label, result = command.groups()
                normalized = re.sub(r" \(\d+ targets\)$", "", label)
                self.ended_commands[normalized] = result
        self.evidence = {}
        self.canonical = []
        findings_file = self.summary / "findings.json"
        if findings_file.is_file():
            try:
                self.canonical = json.loads(findings_file.read_text(encoding="utf-8")).get("findings", [])
                for record in self.canonical:
                    evidence = self.summary / record.get("evidence_file", "")
                    if self.summary / "evidence" in evidence.resolve().parents and evidence.is_file():
                        key = (record.get("template"), record.get("matched"), record.get("matcher") or "")
                        self.evidence.setdefault(key, set()).add(evidence)
            except (ValueError, AttributeError, TypeError):
                print("stage reports: saved evidence index could not be read", file=sys.stderr)

    def artifact(self, stage, filename):
        return self.summary.parent / f"{self.client}_{stage}_{self.timestamp}" / filename

    def service_xml_paths(self, input_xml):
        if input_xml is not None:
            yield input_xml
        if not self.deep_without_targets:
            yield self.artifact("nmap", "deep.xml")
        yield self.artifact("nmap", "ports.xml")

    def subdomains(self):
        identified = self.artifact("subs", "all_subdomains.txt")
        in_scope = self.artifact("subs", "in_scope.txt")
        out_of_scope = self.artifact("subs", "out_of_scope.txt")
        unresolved = self.artifact("subs", "unresolved.txt")
        match_file = self.artifact("subs", "scope_matches.tsv")
        matches = dict(fields(match_file, 2))
        accepted = list(fields(in_scope, 2))
        rejected = list(fields(out_of_scope, 3))
        unknown = list(fields(unresolved, 2))
        present = any(path.is_file() for path in (identified, in_scope, out_of_scope, unresolved))
        body = ""
        if identified.is_file():
            body += f"\n**Subdomains identified:** {len(set(lines(identified)))}\n"
        if match_file.is_file():
            matched_count = len({name for name, _ in accepted if matches.get(name)})
            body += f"\n**Subdomains with recorded IPv4 scope matches:** {matched_count}\n"
        body += section("In scope", ("Subdomain", "DNS IPv4 answers after wildcard filtering",
                                     "IPv4 answers matching target scope"),
                        ((cell(name), cell(ips), cell(matches.get(name) or "Unavailable in saved run"))
                         for name, ips in accepted))
        body += section("Out of scope", ("Subdomain", "DNS IPv4 answers", "Reason"),
                        (tuple(map(cell, row)) for row in rejected))
        body += section("Unresolved", ("Subdomain", "Reason"), (tuple(map(cell, row)) for row in unknown))
        count = len(accepted) + len(rejected) + len(unknown)
        self.report("subdomains.md", "Subdomain discovery", self.status(None, present, count), count, body)

    def status(self, marker, present, count):
        label = self.stage_labels.get(marker, "").lower()
        if label in ("unavailable", "wrong binary"):
            return "Unavailable"
        if label == "skipped":
            return "Skipped"
        if label == "nothing to do":
            return "Completed · no targets"
        if marker and (self.summary / ".done" / marker).is_file():
            return "Completed" if count else "Completed · zero rows recorded"
        return "Saved output · completion unverified" if present else "No saved output"

    def report(self, filename, title, status, count, body):
        key = "nuclei" if filename.startswith("nuclei/") else Path(filename).stem
        coverage = self.coverage.get(key, {})
        detail = coverage.get("detail", "")
        if coverage.get("status"):
            status = coverage["status"]
        elif coverage.get("gap") and status.startswith("Completed"):
            status = "Completed with coverage gaps"
        if self.run_outcome:
            stage = self.run_outcome["stage"]
            number = re.match(r"Stage (\w+) ", stage)
            affected_report = REPORT_FOR_STOPPED_STAGE.get(stage) or (
                REPORT_FOR_STOPPED_STAGE.get(number[1]) if number is not None else None)
            if affected_report == key:
                status = self.run_outcome["status"]
                detail = cell(self.run_outcome["reason"])
        detail_body = f"\n**Coverage:** {detail}\n" if detail else ""
        write(self.output / filename, f"# {title}\n\n**Status:** {status}\n{detail_body}{body}")
        self.index.append((f"[{title}]({filename})", status, str(count), detail))

    def record_coverage(self):
        target_pattern = re.compile(r"\bSkipped (\S+) from target list as found unresponsive\b(.*)", re.I)
        ansi = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
        no_templates = re.compile(r"\[FTL\].*\bno templates provided for scan\b", re.I)
        skipped = set()
        main_logs = 0
        template_failures = 0
        nuc_dir = self.artifact("nuclei", "")
        for path in sorted(nuc_dir.glob("nuclei_*.err")):
            if not re.fullmatch(r"nuclei_(?:web(?:-g\d+)?|net|all)\.err", path.name):
                continue
            main_logs += 1
            missing_templates = False
            with path.open(encoding="utf-8", errors="replace") as log:
                for line_number, line in enumerate(log, 1):
                    message = ansi.sub("", line)
                    missing_templates |= bool(no_templates.search(message))
                    match = target_pattern.search(message)
                    if not match:
                        continue
                    endpoint, suffix = match.groups()
                    cause = re.search(r'\bcause="([^"]+)"', suffix)
                    threshold = re.match(r"\s+(\d+ times)\b", suffix)
                    reason = (reason_label(cause.group(1)) if cause else
                              f"unresponsive {threshold.group(1)}" if threshold else
                              "Unresponsive · no specific reason recorded")
                    skipped.add(endpoint)
                    self.nuclei_skips.append((endpoint, reason, path, line_number))
            template_failures += int(missing_templates)
        notices = len(self.nuclei_skips)
        details = []
        if notices:
            details.append(f"{len(skipped)} distinct unresponsive targets ({notices} skip notices across passes).")
        failures = sum(bool(re.match(r"nuclei (?:web(?:-g\d+)?|net|all|verify)\b", label))
                       and result != "0" for label, result in self.ended_commands.items())
        if failures:
            details.append(f"{failures} main scan or verification commands reported errors.")
        if template_failures:
            details.append(f"{template_failures} of {main_logs} recorded main passes failed because Nuclei loaded no templates. "
                           "Those passes provided zero coverage.")
        if details:
            self.coverage["nuclei"] = {"gap": True, "detail": " ".join(details)}
            if template_failures and template_failures == main_logs:
                self.coverage["nuclei"]["status"] = "Failed · zero coverage in recorded passes"

        net_results = [result for label, result in self.ended_commands.items() if label.startswith("net-check ")]
        timeouts = net_results.count("124")
        other_errors = sum(result not in ("0", "124") for result in net_results)
        if timeouts or other_errors:
            self.coverage["network-checks"] = {"gap": True, "detail":
                f"{timeouts} timed-out and {other_errors} other nonzero check results in the latest command records."}

        panels = self.artifact("nuclei", "dl_panels.tsv")
        if (self.summary / ".done/default-login").is_file() and panels.is_file() and not any(lines(panels)):
            self.coverage["default-login"] = {"gap": False, "detail":
                "No panels identified. No panel checks recorded."}

        udp = self.artifact("udp", "udp_services.tsv")
        udp_results = {label: result for label, result in self.ended_commands.items()
                       if label in ("udp-scan nmap -sU", "udp-scan nmap -sU extra")}
        if udp.is_file() or udp_results:
            services = set(fields(udp, 4))
            hosts_count = len(set(lines(self.artifact("udp", "hosts.txt"))))
            open_count = sum(row[2] == "open" for row in services)
            filtered_count = sum(row[2] == "open|filtered" for row in services)
            udp_errors = sum(result != "0" for result in udp_results.values())
            detail = f"{hosts_count} listed targets, {open_count} open and {filtered_count} open-or-filtered observations."
            if udp_errors:
                detail += f" UDP scan commands with errors: {udp_errors}. Coverage is incomplete."
            self.coverage["udp"] = {"gap": bool(udp_errors), "detail": detail}

    def nmap(self, skipped):
        phases = (
            ("discovery", "livehost", "host-discovery", "Host discovery", "nmap.discovery", "livehost.txt"),
            ("ports", "portscan", "tcp-ports", "TCP port discovery", "nmap.ports", "portlist.txt"),
            ("deep", "deepscan", "tcp-services", "Deep service scan", "nmap", None),
        )
        imports = self.output / "imports"
        formats = ("gnmap", "nmap", "xml")
        for prefix, published, filename, title, marker, list_name in phases:
            for extension in formats:
                (imports / f"{prefix}.{extension}").unlink(missing_ok=True)
            inventory = imports / list_name if list_name else None
            no_deep_targets = prefix == "deep" and self.deep_without_targets
            if prefix in skipped or no_deep_targets:
                for extension in formats:
                    (imports / f"{published}.{extension}").unlink(missing_ok=True)
                if inventory is not None:
                    inventory.unlink(missing_ok=True)
                self.report(filename + ".md", title, "Skipped · no open TCP ports" if no_deep_targets else "Skipped", 0, "")
                continue
            xml_file = self.artifact("nmap", prefix + ".xml")
            root = read_nmap(xml_file)
            scan_error = root is None or root.find("runstats/finished[@exit='error']") is not None
            deep_complete = prefix == "deep" and not scan_error and any(
                line.startswith("# Nmap done") for line in lines(xml_file.with_suffix(".gnmap")))
            downloads = []
            for extension in formats:
                source = xml_file.with_suffix("." + extension)
                dest = imports / f"{published}.{extension}"
                if extension == "nmap" and root is not None and root.get("scanner") == "naabu":
                    write(dest, naabu_text(root))
                elif source.is_file() and source.stat().st_size and (extension != "xml" or root is not None):
                    if prefix == "deep" and extension in ("nmap", "gnmap"):
                        write(dest, deep_text(source, root, deep_complete))
                    else:
                        write(dest, source.read_bytes())
                else:
                    dest.unlink(missing_ok=True)
                    continue
                downloads.append(link(dest.name, dest, self.output))
            status = self.status(marker, bool(downloads), sum(1 for _ in hosts(root)))
            if root is None and (xml_file.is_file() or downloads):
                status = "Partial · XML missing, incomplete or unreadable"
            elif root is not None and scan_error:
                status = "Partial · scan reported an error"
            elif root is not None and root.find("runstats/finished") is None:
                status = "Partial · scan completion marker missing"
            elif downloads and prefix == "deep" and not deep_complete:
                status = "Partial · deep scan completion footer missing"
            if inventory is not None:
                if root is None:
                    inventory.unlink(missing_ok=True)
                else:
                    if prefix == "discovery":
                        values = dict.fromkeys(addr for addr, entry in hosts(root)
                                               if entry.find("status[@state='up']") is not None)
                    else:
                        tcp_open = [(addr, port) for addr, port, protocol, _, _, _ in
                                    service_rows(root, open_only=True) if protocol == "tcp"]
                        values = sorted({endpoint[1] for addr, port in tcp_open
                                         for endpoint in (host_port(addr, port),) if endpoint is not None})
                        self.deep_without_targets = (
                            not tcp_open and root.find("runstats/finished[@exit='success']") is not None)
                    write(inventory, "".join(f"{value}\n" for value in values))
                    downloads.append(link(inventory.name, inventory, self.output))
            body = "\n" + " · ".join(downloads) + "\n" if downloads else ""
            if prefix == "ports":
                engine = next(lines(self.artifact("nmap", "phase2_engine.txt")), "")
                if engine:
                    body += "\nEngine: " + cell(engine) + "\n"
            if prefix == "discovery":
                rows = [(addr, entry.find("./status").get("state", "") if entry.find("./status") is not None else "",
                         ", ".join(node.get("name", "") for node in entry.findall("hostnames/hostname")))
                        for addr, entry in hosts(root)]
                body += section("Hosts", ("Address", "State", "Names"),
                                (tuple(map(cell, row)) for row in rows))
            else:
                rows = list(service_rows(root, open_only=prefix == "ports"))
                body += section("Ports", ("Host", "Port", "Protocol", "State", "Service", "Version"),
                                (tuple(map(cell, row)) for row in rows))
            self.report(filename + ".md", title, status, len(rows), body)

    def findings(self, path, origin):
        records = {}
        for record in json_rows(path):
            info = record.get("info") or {}
            if not isinstance(info, dict):
                info = {}
            severity = str(info.get("severity") or "unknown").lower()
            if severity not in SEVERITIES:
                severity = "unknown"
            template = str(record.get("template-id") or record.get("templateID") or "unknown")
            matched = str(record.get("matched-at") or record.get("host") or "")
            matcher = str(record.get("matcher-name") or "")
            verdict = str(record.get("esm_verdict") or "")
            evidence_paths = self.evidence.get((template, matched, matcher), ())
            evidence = next(iter(evidence_paths)) if len(evidence_paths) == 1 else None
            affected = record.get("esm_hosts")
            for target in affected if isinstance(affected, list) and affected else [matched]:
                key = (severity, template, str(target), matcher)
                records[key] = (cell(severity), cell(template), cell(info.get("name")),
                                cell(target_label(target)), cell(matcher), cell(verdict),
                                link("Evidence", evidence, origin) if evidence else "")
        return [records[key] for key in sorted(records, key=lambda item: (SEVERITIES.index(item[0]), item[1:]))]

    def nuclei(self):
        reviewed = self.artifact("nuclei", "nuclei_review.jsonl")
        raw = self.artifact("nuclei", "nuclei.jsonl")
        review_current = reviewed.is_file() and reviewed.stat().st_size and (
            not raw.is_file() or reviewed.stat().st_mtime_ns >= raw.stat().st_mtime_ns)
        path = reviewed if review_current else raw
        rows = self.findings(path, self.output / "nuclei")
        stage_status = self.status("nuclei", path.is_file(), len(rows))
        coverage_link = ""
        if self.nuclei_skips:
            http = {str(row["url"]): http_status(row) for row in
                    json_rows(self.artifact("httpx", "httpx.jsonl")) if row.get("url")}
            by_endpoint = defaultdict(list)
            for url, status in sorted(http.items()):
                key = endpoint_key(url)
                if key is not None:
                    by_endpoint[key].append((url, status))
            coverage_rows = []
            for endpoint, reason, log, line_number in sorted(self.nuclei_skips):
                if endpoint in http:
                    matches = [(endpoint, http[endpoint])]
                    qualifier = ""
                elif "://" not in endpoint:
                    matches = by_endpoint.get(endpoint_key(endpoint), [])
                    qualifier = " (same host/port)"
                else:
                    matches, qualifier = [], ""
                earlier = "; ".join(f"{target_label(url)} · {status or 'status unavailable'}" + qualifier
                                    for url, status in matches) or "No matching HTTP probe recorded"
                coverage_rows.append((cell(target_label(endpoint)), cell(reason), cell(earlier),
                                      link(f"{log.name}:{line_number}", log, self.output / "nuclei")))
            self.report("nuclei/coverage.md", "Nuclei · Coverage gaps", stage_status, len(coverage_rows),
                        section("Unresponsive skip notices", ("Target", "Logged reason", "Earlier HTTP probe", "Log"),
                                coverage_rows))
            coverage_link = "\n[Unresponsive targets and logged reasons](coverage.md)\n"
        else:
            (self.output / "nuclei" / "coverage.md").unlink(missing_ok=True)
        for severity in SEVERITIES:
            selected = [row for row in rows if row[0] == severity]
            self.report(f"nuclei/{severity}.md", f"Nuclei · {severity.title()}", stage_status, len(selected),
                        coverage_link + section("Findings by template", FINDING_HEADERS[1:], (row[1:] for row in selected)))

    def tls_remediation(self):
        family = {
            "self-signed-ssl": "tls-self-signed",
            "expired-ssl": "tls-expired",
            "untrusted-root-certificate": "tls-untrusted",
        }
        headers = ("Check", "Endpoint", "Severity", "Sources", "Evidence")
        observations = {}

        def add(check, record, source):
            host = str(record.get("host") or "").strip("[]").lower()
            port = str(record.get("port") or "")
            if not host or not port.isdigit():
                return
            severity = str(record.get("severity") or "").lower()
            severity = severity if severity in SEVERITIES else "unknown"
            key = (check, host, int(port))
            item = observations.setdefault(key, {"severity": severity, "sources": set(), "evidence": set()})
            if SEVERITIES.index(severity) < SEVERITIES.index(item["severity"]):
                item["severity"] = severity
            item["sources"].add(source)
            evidence = self.evidence.get((record.get("template"), record.get("matched")))
            if evidence:
                item["evidence"].add(link("Finding evidence", evidence, self.output))

        for record in json_rows(self.artifact("tls", "checks.jsonl")):
            check = record.get("check-id")
            if check and check.startswith("tls-"):
                add(check, record, "TLS checks")
        for record in self.canonical:
            check = family.get(record.get("template"))
            if check:
                add(check, record, "Nuclei")

        rows = []
        overlaps = 0
        for (check, host, port), item in sorted(observations.items(), key=lambda pair: (
                SEVERITIES.index(pair[1]["severity"]), pair[0])):
            overlaps += len(item["sources"]) > 1
            endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            rows.append((cell(check), cell(endpoint), cell(item["severity"]),
                         ", ".join(sorted(item["sources"])), " · ".join(sorted(item["evidence"]))))
        return overlaps, section("Consolidated TLS remediation", headers, rows) if rows else ""

    def service_inventory(self, profile, input_xml):
        selected = (("windows-infrastructure",) if profile == "internal" else
                    ("mail-transport", "vpn-remote-access") if profile == "external" else tuple(INVENTORY_VIEWS))
        findings = defaultdict(set)
        for stage, filename in (("net-checks", "nuclei_netcheck.jsonl"), ("svc-checks", "nuclei_svc.jsonl")):
            for record in json_rows(self.artifact("nuclei", filename)):
                endpoint = host_port(record.get("host"), record.get("port"))
                rule = str(record.get("template-id") or "")
                if endpoint and rule.startswith(("smb", "ldap-", "rdp-", "ssh-", "vnc-")):
                    info = record.get("info")
                    name = str(info.get("name") or rule) if isinstance(info, dict) else rule
                    if rule == "ldap-anonymous-bind":
                        name = "Anonymous LDAP RootDSE response"
                    verdict = reason_label(record.get("esm_verdict")) or "verdict unavailable"
                    findings[endpoint].add((rule, f"{name} ({stage}: {verdict})"))
        tls = defaultdict(set)
        for record in json_rows(self.artifact("tls", "tlsx.jsonl")):
            endpoint = host_port(record.get("host") or record.get("ip"), record.get("port"))
            if endpoint and record.get("probe_status") is True:
                tls[endpoint].add(str(record.get("tls_version") or "version unrecorded"))

        rows = defaultdict(set)

        def add_service(endpoint, protocol, name, product, state, method, tunnel, source):
            if not endpoint or state not in ("open", "open|filtered"):
                return
            labels, confidence = inventory_service(name, product, state, method, protocol)
            for view, label in zip(INVENTORY_VIEWS, labels):
                if view not in selected or not label:
                    continue
                service_rule = ("smb" if label == "SMB" else "ldap-" if label.startswith("LDAP") else
                                "rdp-" if label == "RDP" else "ssh-" if label == "SSH" else
                                "vnc-" if label == "VNC" else "")
                posture = sorted(detail for rule, detail in findings[endpoint]
                                 if service_rule and rule.startswith(service_rule)) if protocol == "tcp" else []
                transport = []
                if tunnel == "ssl" and confidence == "Protocol fingerprint":
                    transport.append("Nmap TLS tunnel fingerprint")
                if protocol == "tcp" and endpoint in tls:
                    transport.append("tlsx probe succeeded: " + ", ".join(sorted(tls[endpoint])))
                if view == "mail-transport" and name.lower() in ("smtp", "submission", "imap", "pop3"):
                    transport.append("STARTTLS/STLS not verified")
                rows[view].add((display_endpoint(endpoint), protocol or "Unspecified", label, state,
                                confidence, source, reason_label(product), "; ".join(transport),
                                "; ".join(posture) or "No matching posture finding recorded"))

        allowed_file = self.artifact("parse", "targets_all.txt")
        allowed = {endpoint_key(value) for value in lines(allowed_file)} if allowed_file.is_file() else None
        root = next((tree for xml in self.service_xml_paths(input_xml)
                     for tree in (read_nmap(xml),) if tree is not None), None)
        for addr, host in hosts(root):
            if host.find("status[@state='down']") is not None:
                continue
            for port in host.findall("ports/port"):
                endpoint = host_port(addr, port.get("portid"))
                if allowed is not None and endpoint not in allowed:
                    continue
                service, state = port.find("service"), port.find("state")
                if service is None or state is None:
                    continue
                product = " ".join(filter(None, (service.get("product"), service.get("version"))))
                add_service(endpoint, port.get("protocol", ""), service.get("name", ""), product,
                            state.get("state", ""), service.get("method", ""), service.get("tunnel", ""), "Nmap XML")
        if root is None:
            for address, name, product, tunnel in fields(self.artifact("parse", "services.tsv"), 4):
                endpoint = endpoint_key(address)
                if allowed is None or endpoint in allowed:
                    add_service(endpoint, "", name, product, "open", "", tunnel, "Parsed service inventory")
        for host, port, state, name in fields(self.artifact("udp", "udp_services.tsv"), 4):
            add_service(host_port(host, port), "udp", name, "", state, "table", "", "UDP service inventory")

        if "vpn-remote-access" in selected:
            for filename in ("httpx.jsonl", "httpx_subs.jsonl"):
                for record in json_rows(self.artifact("httpx", filename)):
                    url = str(record.get("url") or "")
                    tech = record.get("tech")
                    text = " ".join([str(record.get("title") or "")] +
                                    ([str(value) for value in tech] if isinstance(tech, list) else []))
                    fingerprint = VPN_PORTALS.search(text)
                    if url and http_status(record) and fingerprint:
                        rows["vpn-remote-access"].add((target_label(url), "HTTP(S)", "VPN portal candidate",
                            f"HTTP {http_status(record)}", "Web fingerprint only", filename, fingerprint.group(),
                            "", "VPN protocol unverified"))

        csv_output = io.StringIO(newline="")
        writer = csv.writer(csv_output)
        writer.writerow(INVENTORY_HEADERS)
        for view, title in INVENTORY_VIEWS.items():
            if view not in selected:
                (self.output / (view + ".md")).unlink(missing_ok=True)
                continue
            observations = sorted(rows[view])
            for observation in observations:
                writer.writerow(map(csv_safe, (title, *observation)))
            intro = "\nBuilt from saved observations. An absent posture finding does not establish that a check ran or passed.\n"
            if profile not in ("internal", "external"):
                intro += "\nThe run profile was unavailable. This view includes matching saved evidence.\n"
            if view == "windows-infrastructure":
                intro += "\nSee [network posture](network-checks.md) and [service checks](service-checks.md) for stage outcomes and timeouts.\n"
            body = intro + section("Saved service observations", INVENTORY_HEADERS[1:],
                                   (tuple(map(cell, row)) for row in observations))
            if view == "mail-transport":
                dns = []
                for record in json_rows(self.artifact("nuclei", "nuclei_dns.jsonl")):
                    rule = str(record.get("template-id") or "")
                    if rule.startswith(("spf-", "dmarc-", "dkim-")):
                        dns.append((cell(target_label(record.get("host"))), cell(rule)))
                body += ("\nDNS policy findings apply to the named domain. They do not establish "
                         "a relationship to any transport endpoint listed here.\n")
                body += section("Saved DNS mail policy findings", ("Domain", "Recorded finding"), sorted(dns))
            self.report(view + ".md", title, "Saved observations", len(observations), body)
        write(self.output / "service-inventory.csv", csv_output.getvalue())
        self.index.append(("[Service inventory CSV](service-inventory.csv)", "Saved observations", "", ""))

    def service_observations(self, input_xml):
        observations = {}

        def add(endpoint, protocol, observation):
            if endpoint is None or observation.state not in ("open", "open|filtered"):
                return
            key = (endpoint, protocol)
            previous = observations.get(key)
            quality = (observation.state == "open", observation.method == "probed", bool(observation.name))
            if previous is None or quality > (
                    previous.state == "open", previous.method == "probed", bool(previous.name)):
                observations[key] = observation

        inventory = self.artifact("parse", "targets_all.txt")
        allowed = {endpoint_key(value) for value in lines(inventory)} if inventory.is_file() else None

        def xml_observations(path, root, udp_only=False):
            for addr, host in hosts(root):
                if host.find("status[@state='down']") is not None:
                    continue
                for port in host.findall("ports/port"):
                    endpoint = host_port(addr, port.get("portid"))
                    protocol = port.get("protocol")
                    if protocol not in ("tcp", "udp") or (udp_only and protocol != "udp"):
                        continue
                    if not udp_only and allowed is not None and endpoint not in allowed:
                        continue
                    state, service = port.find("state"), port.find("service")
                    if state is None:
                        continue
                    info = service.attrib if service is not None else {}
                    add(endpoint, protocol, ServiceObservation(state.get("state", ""),
                        info.get("name", ""), info.get("method", ""), info.get("tunnel", ""), path))

        for path in self.service_xml_paths(input_xml):
            root = read_nmap(path)
            if root is not None:
                xml_observations(path, root)
                break
        else:
            path = self.artifact("parse", "services.tsv")
            for address, name, _, tunnel in fields(path, 4):
                endpoint = endpoint_key(address)
                if allowed is None or endpoint in allowed:
                    add(endpoint, "unspecified", ServiceObservation("open", name, "", tunnel, path))

        for filename in ("udp.xml", "udp_extra.xml"):
            path = self.artifact("udp", filename)
            xml_observations(path, read_nmap(path), udp_only=True)
        path = self.artifact("udp", "udp_services.tsv")
        for host, port, state, name in fields(path, 4):
            add(host_port(host, port), "udp", ServiceObservation(state, name, "table", "", path))
        return observations

    def discovery_summary(self, skipped, observations, names, ports):
        discovery = self.artifact("nmap", "discovery.xml")
        live_file = self.artifact("nmap", "live_hosts.txt")
        root = read_nmap(discovery) if "discovery" not in skipped else None
        if root is not None:
            live = len({addr for addr, host in hosts(root)
                        if host.find("status[@state='up']") is not None})
        else:
            saved_addresses = set(lines(live_file)) if "discovery" not in skipped else set()
            live = len(saved_addresses) or None

        service_hosts = set()
        families = defaultdict(lambda: defaultdict(int))
        for (endpoint, protocol), item in observations.items():
            if item.state != "open":
                continue
            service_hosts.add(endpoint[0])
            name = item.name.strip().lower()
            rule = names.get(name)
            if rule is None and item.method != "probed":
                rule = ports.get((protocol, endpoint[1]))
            if name == "http" and item.tunnel == "ssl":
                name = "https"
            if name in ("", "unknown", "tcpwrapped"):
                name = "Unidentified service"
                family = "Unidentified services"
            else:
                family = rule["title"] if rule else "Other services"
            families[family][name] += 1

        service_count = sum(sum(counts.values()) for counts in families.values())
        if live is not None:
            unit = "host" if live == 1 else "hosts"
            sentence = f"Network reconnaissance across the provided scope identified {live:,} live {unit} during host discovery."
        elif "discovery" in skipped:
            sentence = "Dedicated host discovery was skipped for this run."
        else:
            sentence = "Saved host-discovery results were unavailable."
        unit = "host" if len(service_hosts) == 1 else "hosts"
        endpoint_unit = "endpoint" if service_count == 1 else "endpoints"
        service_counts = f"recorded {service_count:,} open service {endpoint_unit} across {len(service_hosts):,} {unit}."
        if live is None:
            sentence = f"Network reconnaissance across the provided scope {service_counts} {sentence}"
        else:
            sentence += f" Service discovery {service_counts}"
        return {"live_hosts": live, "service_hosts": len(service_hosts), "open_services": service_count,
                "sentence": sentence, "families": {
                    family: dict(sorted(counts.items())) for family, counts in sorted(families.items())}}

    def analyst_queue(self, observations, names, ports):

        groups = defaultdict(list)
        unmapped = []
        csv_output = io.StringIO(newline="")
        writer = csv.writer(csv_output)
        writer.writerow(PLAYBOOK_HEADERS)
        for (endpoint, protocol), item in sorted(observations.items()):
            name = item.name.lower()
            rule = names.get(name)
            if rule is None and item.method != "probed":
                rule = ports.get((protocol, endpoint[1]))
            if item.state == "open|filtered":
                queue, confidence = "Validate", "Unconfirmed UDP state"
            elif rule is None and name in ("", "unknown", "tcpwrapped"):
                queue, confidence = "Validate", "Service unidentified"
            elif item.method == "probed":
                queue = "Remediate" if rule and rule.get("remediate") is True and not item.tunnel else "Review"
                confidence = "Service probe fingerprint"
            else:
                queue = "Validate"
                confidence = "Port inferred" if item.method == "table" or not item.name else "Service label only"
            address = display_endpoint(endpoint)
            evidence = item.evidence
            row = (cell(address), cell(protocol), cell(item.state), cell(item.name),
                   cell(confidence), link(evidence.name, evidence, self.output))
            if rule is None:
                unmapped.append((queue, *row))
                family, profiles = "Unmapped services", ""
                follow_up = ("Confirm the service identity and intended exposure with the asset owner."
                             if queue == "Validate" else
                             "Review the service role and expected access with the asset owner.")
            else:
                groups[queue, rule["id"]].append((rule, row))
                family, profiles, follow_up = rule["title"], ", ".join(rule["profiles"]), rule["review"]
            writer.writerow(map(csv_safe, (queue, family, profiles,
                address + "/" + protocol, item.state,
                item.name, confidence, os.path.relpath(evidence, self.output), follow_up)))
        write(self.output / "analyst-queue.csv", csv_output.getvalue())
        body = ("\nGenerated from saved service observations. Port or protocol fingerprints do not verify login, "
                "file access, or patch status. This queue is separate from the run's canonical findings.\n\n"
                "[Download analyst queue CSV](analyst-queue.csv)\n")
        headers = ("Endpoint", "Protocol", "State", "Observed name", "Identification", "Evidence")
        for queue in ("Remediate", "Validate", "Review"):
            matched = sorted((key, entries) for key, entries in groups.items() if key[0] == queue)
            if not matched:
                continue
            body += f"\n## {queue}\n"
            for _, entries in matched:
                rule = entries[0][0]
                body += (f"\n### {cell(rule['title'])} · {len(entries)} endpoint(s)\n\n"
                         f"**Typical profiles:** {', '.join(rule['profiles'])}\n\n{cell(rule['review'])}\n\n")
                body += table(headers, (entry for _, entry in entries))
        if unmapped:
            body += ("\n## Unmapped services\n\n"
                     "Review fingerprinted services with the asset owner. "
                     "Validate inferred, unidentified, or ambiguous services before reporting exposure.\n\n")
            body += table(("Queue", *headers), unmapped)
        if not observations:
            body += "\nNo eligible saved service observations.\n"
        self.report("analyst-queue.md", "Service playbook · Analyst queue", "Saved observations",
                    len(observations), body)

    def potential_cves(self, input_xml):
        allowed_file = self.artifact("parse", "targets_all.txt")
        allowed = {endpoint_key(value) for value in lines(allowed_file)}
        paths = (input_xml,) if self.deep_without_targets else (
            input_xml, self.artifact("nmap", "deep.xml"), self.output / "imports" / "deepscan.xml")
        root = next((tree for xml in paths if xml is not None
                     for tree in (read_nmap(xml),) if tree is not None), None)
        observations = defaultdict(set)
        unversioned = set()
        for addr, host in hosts(root):
            if host.find("status[@state='down']") is not None:
                continue
            for port in host.findall("ports/port"):
                endpoint = host_port(addr, port.get("portid"))
                protocol = port.get("protocol")
                if endpoint not in allowed or protocol not in ("tcp", "udp") or port.find("state[@state='open']") is None:
                    continue
                service = port.find("service[@method='probed']")
                cpes = {versioned_cpe((node.text or "").strip())
                        for node in service.findall("cpe")} if service is not None else set()
                cpes.discard("")
                if cpes:
                    for cpe in cpes:
                        observations[cpe].add((endpoint, protocol))
                else:
                    unversioned.add((endpoint, protocol))

        recorded = set()
        for record in self.canonical:
            endpoint = host_port(record.get("host"), record.get("port"))
            for identifier in CVE_ID.findall(str(record.get("cve") or "")):
                recorded.add((endpoint, identifier))
        lookup = NVDLookup()
        rows = [(display_endpoint(endpoint), protocol, "", "Insufficient version evidence", "", "")
                for endpoint, protocol in sorted(unversioned)]
        matches = no_matches = incomplete = 0
        for cpe in sorted(observations):
            identifiers, reason = lookup.match(cpe)
            if reason:
                incomplete += 1
            elif identifiers:
                matches += 1
            else:
                no_matches += 1
            for endpoint, protocol in sorted(observations[cpe]):
                for identifier in sorted(identifiers):
                    detail = "Same address and port has an existing finding for this CVE" if (
                        endpoint, identifier) in recorded else ""
                    rows.append((display_endpoint(endpoint), protocol, cpe,
                                 "Potential CVE — patch status unverified", identifier, detail))
                if reason:
                    rows.append((display_endpoint(endpoint), protocol, cpe, "Lookup incomplete", "", reason))
                elif not identifiers:
                    rows.append((display_endpoint(endpoint), protocol, cpe, "No catalog match", "", ""))

        if not allowed_file.is_file() or root is None:
            status = "Lookup unavailable · missing service XML or filtered inventory"
        elif incomplete:
            status = "Lookup incomplete"
        elif not observations:
            status = "No eligible versioned CPEs"
        else:
            status = "Lookup completed"
        csv_output = io.StringIO(newline="")
        writer = csv.writer(csv_output)
        writer.writerow(CVE_HEADERS)
        writer.writerows(tuple(map(csv_safe, row)) for row in sorted(rows))
        write(self.output / "potential-cves.csv", csv_output.getvalue())
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        body = (f"\n**Lookup time:** {timestamp}\n\n"
                f"**Credential source:** {lookup.key_source}\n\n"
                f"**Distinct CPEs:** {matches} matched, {no_matches} unmatched, {incomplete} incomplete. "
                f"**Endpoints without usable version evidence:** {len(unversioned)}.\n\n"
                "[Download CSV](potential-cves.csv)\n\n"
                "This product-version correlation does not verify installed patch levels or applicability "
                "conditions. Candidates are separate from the run findings. No catalog match does not show "
                "that the service is unaffected.\n\n"
                "This product uses data from the NVD API but is not endorsed or certified by the NVD.\n")
        display = []
        for row in sorted(rows):
            values = list(map(cell, row))
            if row[4]:
                values[4] = f"[{row[4]}](https://nvd.nist.gov/vuln/detail/{row[4]})"
            display.append(values)
        self.report("potential-cves.md", "Potential CVEs", status, sum(bool(row[4]) for row in rows),
                    body + section("Endpoint results", CVE_HEADERS, display))

    def stage(self, name, title, marker=None, datasets=(), findings=None, web=None, intro=""):
        body = intro
        present = False
        count = 0
        for folder, filename, heading, headers, mode in datasets:
            source = self.artifact(folder, filename)
            present |= source.is_file()
            if mode == "tsv":
                rows = fields(source, len(headers))
            else:
                rows = ((target_label(value) if mode == "url" else value,) for value in lines(source))
            rows = sorted(set(tuple(map(cell, row)) for row in rows))
            count += len(rows)
            body += section(heading, headers, rows)
        if web:
            source = self.artifact("httpx", web[0])
            urls = self.artifact("httpx", web[1])
            captures = screenshot_results(self.artifact("gowitness", web[2]).resolve(), self.output) if web[2] is not None else {}
            observed = {str(row["url"]): row for row in json_rows(source) if row.get("url")}
            endpoints = sorted(set(observed) | set(lines(urls)) | set(captures))
            capture_disabled = name == "screenshots" and self.stage_labels.get(marker, "").lower() in (
                "skipped", "unavailable", "wrong binary", "nothing to do")
            if web[2] is not None and endpoints and not capture_disabled:
                success = sum(capture.status == "Captured" for capture in captures.values())
                failed = sum(capture.status == "Failed" for capture in captures.values())
                unknown = len(captures) - success - failed
                unrecorded = len(endpoints) - len(captures)
                detail = f"{len(captures)} URLs with capture records, {success} captured, {failed} failed."
                if unknown:
                    detail += f" {unknown} outcomes or capture files unavailable."
                if unrecorded:
                    detail += f" URLs without a capture record: {unrecorded}."
                self.coverage[name] = {"gap": bool(failed or unknown or unrecorded), "detail": detail,
                                       "attempted": len(captures), "captured": success, "failed": failed,
                                       "unknown": unknown, "unrecorded": unrecorded}
            if web[2] is None or name == "subdomain-web":
                present |= source.is_file() or urls.is_file()
            present |= bool(captures)
            count += len(endpoints)
            rows = []
            for endpoint in endpoints:
                row = observed.get(endpoint, {})
                capture = captures.get(endpoint, Capture("No outcome recorded"))
                values = (cell(target_label(endpoint)), cell(http_status(row)), cell(row.get("title")),
                          cell(row.get("tech")))
                rows.append(values + (capture.status, cell(capture.response_code), cell(capture.reason),
                                      capture.image) if web[2] is not None else values)
            headers = ("URL", "Earlier HTTP status", "Title", "Technology") if web[2] is not None else (
                "URL", "HTTP status", "Title", "Technology")
            capture_headers = ("Capture status", "Browser HTTP status", "Logged failure reason", "Screenshot")
            if web[2] is not None:
                failed_rows = [row for row in rows if row[len(headers)] == "Failed"]
                if failed_rows:
                    body += section("Failed captures", headers + capture_headers, failed_rows)
                body += section("Other web endpoints" if failed_rows else "Web endpoints", headers + capture_headers,
                                (row for row in rows if row[len(headers)] != "Failed"))
            else:
                body += section("Web endpoints", headers, rows)
        if findings:
            for filename in findings:
                source = self.artifact("js" if name == "js-secrets" else "nuclei", filename)
                present |= source.is_file()
                rows = self.findings(source, self.output)
                count += len(rows)
                body += section("Default pages" if filename == "parked.jsonl" else "Findings", FINDING_HEADERS, rows)
        self.report(name + ".md", title, self.status(marker, present, count), count, body)


FINDING_HEADERS = ("Severity", "Template", "Name", "Endpoint", "Matcher", "Verdict", "Evidence")


def build(summary, skipped=(), link_final=False, profile=None, input_xml=None, nvd_cves=False):
    reports = Reports(summary)
    outcome_file = reports.summary / "run-outcome.json"
    outcome = json.loads(outcome_file.read_text(encoding="utf-8")) if outcome_file.is_file() else None
    reports.run_outcome = outcome
    network_path = read_network_path(reports.summary)
    if profile is None:
        profile = next((match.group(1) for line in lines(summary / "run.log")
                        for match in (re.fullmatch(r"profile:\s*(internal|external)\s*", line),) if match), None)
    reports.record_coverage()
    reports.subdomains()
    reports.nmap(skipped)
    reports.stage("parsed-inventory", "Parsed inventory", datasets=(
        ("parse", "services.tsv", "Services", ("Endpoint", "Service", "Product/version", "Tunnel"), "tsv"),
        ("parse", "hostmap.tsv", "Aliases", ("IP", "Name"), "tsv"),
        ("parse", "targets_web.txt", "Web candidates", ("Endpoint",), "text"),
        ("parse", "targets_all.txt", "All targets", ("Endpoint",), "text"),
    ))
    reports.stage("httpx", "HTTP probing", "httpx", web=("httpx.jsonl", "httpx_urls.txt", None))
    reports.stage("screenshots", "Screenshots", "gowitness", web=("httpx.jsonl", "httpx_urls.txt", ""))
    reports.stage("js-secrets", "JavaScript and secrets", "js-secrets", datasets=(
        ("js", "hostclass.tsv", "Site classifications", ("URL", "Classification", "Reason"), "tsv"),
        ("js", "endpoints.txt", "Crawl coverage", ("Endpoint",), "url"),
    ), findings=("js_secrets.jsonl", "parked.jsonl"))
    reports.stage("default-login", "Default-login", "default-login", findings=("nuclei_dl.jsonl",), datasets=(
        ("nuclei", "dl_panels.tsv", "Panel inventory", ("Panel", "Technology"), "tsv"),
    ))
    reports.nuclei()
    reports.stage("subdomain-web", "Subdomain web scan", findings=("nuclei_subs.jsonl",),
                  web=("httpx_subs.jsonl", "httpx_subs_urls.txt", "subs"))
    reports.stage("crawl-nuclei", "Crawl-to-Nuclei", "crawl-nuclei", findings=("nuclei_crawl.jsonl",))
    reports.stage("udp", "UDP scan", "udp", findings=("nuclei_udp.jsonl",), datasets=(
        ("udp", "udp_services.tsv", "UDP services", ("Host", "Port", "State", "Service"), "tsv"),
    ))
    net_filename = "nuclei_netcheck.jsonl"
    if not reports.artifact("nuclei", net_filename).is_file() and (reports.summary / ".done/net-checks").is_file():
        if not (reports.summary / ".done/nuclei.net").is_file():
            net_filename = "nuclei_net.jsonl"
    reports.stage("network-checks", "Network posture", "net-checks", findings=(net_filename,), datasets=(
        ("net", "smb_hosts.txt", "SMB inventory", ("Host",), "text"),
        ("net", "ldap_hosts.txt", "LDAP inventory", ("Host",), "text"),
    ))
    reports.stage("service-checks", "Service checks", "svc-checks", findings=("nuclei_svc.jsonl",), datasets=(
        ("svc", "targets.tsv", "Service inventory", ("Endpoint", "Service"), "tsv"),
    ))
    reports.stage("dns-checks", "DNS and email hygiene", "dns-checks", findings=("nuclei_dns.jsonl",))
    reports.stage("cloud-storage", "Cloud storage", "bucket-checks", findings=("nuclei_bucket.jsonl",))
    tls_overlaps, tls_remediation = reports.tls_remediation()
    reports.stage("tls-headers", "TLS and headers", "tls", datasets=(
        ("tls", "checks.tsv", "Issues", ("Severity", "Check", "Endpoint", "Detail", "Name"), "tsv"),
    ), intro=tls_remediation)
    reports.service_inventory(profile, input_xml)
    observations = reports.service_observations(input_xml)
    try:
        names, ports = read_service_playbook()
    except (OSError, ValueError):
        print("stage reports: service playbook missing or invalid; analyst queue skipped", file=sys.stderr)
        names, ports = {}, {}
    else:
        reports.analyst_queue(observations, names, ports)
    discovery = reports.discovery_summary(skipped, {} if outcome and outcome["exit_code"] == 0 else observations,
                                          names, ports)
    if nvd_cves:
        reports.potential_cves(input_xml)
    elif (reports.output / "potential-cves.md").is_file():
        reports.index.append(("[Potential CVEs](potential-cves.md)", "Saved lookup", "", ""))
    deliverables = [link(path.name, path, reports.output) for path in (
        reports.summary / "report.html", reports.summary / "report.md") if link_final or path.is_file()]
    if deliverables:
        reports.index.append((" / ".join(deliverables), "Final report", "", ""))
    outcome_note = ""
    if outcome:
        outcome_note = (f"## Run outcome\n\n**{cell(outcome['status'])} · {cell(outcome['stage'])}**\n\n"
                        f"{cell(outcome['reason'])}\n\n"
                        "The stage files show saved evidence, including any retained from earlier attempts.\n\n")
    if network_path:
        outcome_note += "## Scanner source\n\n" + "".join(f"- **{label}** {cell(value)}\n"
                                                           for label, value in network_path.items()) + "\n"
    write(reports.output / "index.md", "# Consolidated stage reports\n\n" + outcome_note +
          "Counts are recorded rows, including inventory and coverage rows where present. "
          "Completion reflects the available artifacts and run markers.\n\n"
          "## Host and service discovery\n\n" + discovery["sentence"] + "\n\n"
          + (table(("Service family", "Open endpoints", "Services (endpoint counts)"),
                   discovery_rows(discovery["families"])) + "\n" if discovery["families"] else "")
          + "## Stage reports\n\n" + table(("Report", "Status", "Rows", "Coverage"), reports.index))
    write(reports.output / "coverage.json", json.dumps({
        "stages": reports.coverage, "tls_overlap_endpoints": tls_overlaps, "discovery": discovery,
        **({"run_outcome": outcome} if outcome else {}),
        **({"network_path": network_path} if network_path else {}),
    }, indent=2) + "\n")
    return discovery


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Optional NVD credentials: uncomment NVD_API_KEY in a private key.config beside "
        "this script (permissions 600). R3CONFORG3_KEY_CONFIG selects another path. "
        "The NVD_API_KEY environment variable is the fallback. Lookup requires --nvd-cves."))
    parser.add_argument("summary", type=Path, help="existing <client>_summary_<timestamp> directory")
    parser.add_argument("--skip-discovery", action="store_true", help="mark host discovery skipped")
    parser.add_argument("--skip-nmap", action="store_true", help="mark all three scan phases skipped")
    parser.add_argument("--link-final-report", action="store_true", help="link reports being generated by the engine")
    parser.add_argument("--profile", choices=("internal", "external"), help="override the profile recorded in the saved run")
    parser.add_argument("--input-xml", type=Path, help="service XML used by the run, including a file imported with -i")
    parser.add_argument("--early-exit", nargs=4, metavar=("STATUS", "STAGE", "CODE", "REASON"),
                        help="publish a client report from saved evidence after an early pipeline exit")
    parser.add_argument("--nvd-cves", action="store_true", help="query NVD online with saved versioned CPEs")
    args = parser.parse_args()
    outcome = None
    try:
        skipped = ("discovery", "ports", "deep") if args.skip_nmap else ("discovery",) if args.skip_discovery else ()
        if args.early_exit:
            status, stage, code, reason = args.early_exit
            outcome = {"status": status, "stage": stage, "exit_code": int(code), "reason": reason}
            if not args.summary.is_dir():
                raise ValueError("expected an existing summary directory for the early run report")
            write(args.summary / "run-outcome.json", json.dumps(outcome, indent=2) + "\n")
        discovery = build(args.summary, skipped, args.link_final_report, args.profile, args.input_xml,
                          args.nvd_cves and outcome is None)
        if outcome:
            write_early_report(args.summary, outcome, discovery)
    except (OSError, ValueError) as error:
        if outcome and args.summary.is_dir():
            try:
                write_early_report(args.summary, outcome)
            except OSError as report_error:
                print(f"stage reports: {report_error}", file=sys.stderr)
        parser.exit(1, f"stage reports: {error}\n")


if __name__ == "__main__":
    main()
