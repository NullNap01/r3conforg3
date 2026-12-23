import os, sys, json, html, glob, re
import xml.etree.ElementTree as ET

md_path, html_path = sys.argv[1], sys.argv[2]
E = os.environ.get
if E("REPORT_EXPORTS_RC", "0") != "0":
    sys.exit("report: canonical findings or exports failed to build")
summary_dir = E("REPORT_SUMMARY_DIR", ".")
try:
    with open(os.path.join(summary_dir, "stages", "coverage.json"), encoding="utf-8") as coverage_file:
        coverage = json.load(coverage_file)
except (OSError, ValueError):
    coverage = {}
discovery = coverage.get("discovery", {}) if E("REPORT_STAGES_RC", "0") == "0" else {}
service_families = discovery.get("families", {})
network_path = coverage.get("network_path", {}) if E("REPORT_STAGES_RC", "0") == "0" else {}
coverage_labels = {"nuclei": "Main Nuclei", "network-checks": "SMB / LDAP",
                   "screenshots": "Screenshots", "default-login": "Default-login", "udp": "UDP"}
coverage_notes = [(label, coverage["stages"][key]["detail"]) for key, label in coverage_labels.items()
                  if key in coverage.get("stages", {})]
has_coverage_gaps = any(stage.get("gap") for stage in coverage.get("stages", {}).values())
tls_overlaps = coverage.get("tls_overlap_endpoints", 0)
tls_note = ("%d TLS check/endpoint pairs are also represented in Nuclei findings. "
            "Use the consolidated TLS stage view for remediation tracking." % tls_overlaps)

meta = {
    "client":   E("REPORT_CLIENT", "client"),
    "run":      E("REPORT_RUN", ""),
    "when":     E("REPORT_WHEN", ""),
    "command":  E("REPORT_CMD", ""),
    "operator": E("REPORT_OPERATOR", ""),
    "scope":    E("REPORT_SCOPE", ""),
    "version":  E("REPORT_VER", ""),
    "profile":  E("REPORT_PROFILE", ""),
    "nuc_dl":   E("REPORT_NUC_DL", ""),
    "nuc_rates":E("REPORT_NUC_RATES", ""),
    "nmap_set": E("REPORT_NMAP_SET", ""),
    # v4.10 branding / templating
    "engagement":   E("REPORT_ENGAGEMENT", "") or E("REPORT_CLIENT", "client"),
    "client_name":  E("REPORT_CLIENT_DISPLAY", "") or E("REPORT_CLIENT", "client"),
    "assessor":     E("REPORT_ASSESSOR", ""),
    "scope_summary":E("REPORT_SCOPE_SUMMARY", ""),
    "method_note":  E("REPORT_METHODOLOGY_NOTE", ""),
    "feat":         E("REPORT_FEAT", ""),
}

# Embed the bundled PNG so the HTML stays fully self-contained.
import base64
logo_data_uri = ""
if E("REPORT_HAS_LOGO") == "1":
    try:
        with open(os.path.join(summary_dir, "report-logo.png"), "rb") as _lf:
            logo_data_uri = "data:image/png;base64," + base64.b64encode(_lf.read()).decode("ascii")
    except OSError as _e:
        sys.stderr.write("report: logo embed failed: %s\n" % _e)

# Scan-time coverage snapshot (summary/coverage.json), written while the scan
# ran. When present it is the faithful record of the ORIGINAL scan's nmap
# privilege/scan type, nuclei template freshness and stage map; a report-only
# rebuild (--force summary) left it untouched, so prefer it over this run's
# live environment/flags for the coverage panel. Absent (e.g. older runs, or an
# -i import with --skip-nuclei) -> fall back to the live REPORT_* values below.
coverage = {}
try:
    with open(os.path.join(summary_dir, "coverage.json")) as _cf:
        _c = json.load(_cf)
        if isinstance(_c, dict):
            coverage = _c
except Exception:
    coverage = {}

# Parse the feature string "k=v;k=v" into a dict for the methodology appendix.
# A persisted scan-time map wins over the regenerating run's flags.
feat = {}
for _kv in ((coverage.get("feat") or meta["feat"]) or "").split(";"):
    if "=" in _kv:
        _k, _v = _kv.split("=", 1); feat[_k.strip()] = _v.strip()
tools = {
    "nmap":      E("REPORT_VNMAP", "n/a"),
    "httpx":     E("REPORT_VHTTPX", "n/a"),
    "nuclei":    E("REPORT_VNUCLEI", "n/a"),
    "nuclei-templates": E("REPORT_VNTPL", "n/a"),
    "gowitness": E("REPORT_VGOW", "n/a"),
    "tlsx":      E("REPORT_VTLSX", "n/a"),
}

# Ports worth calling out when exposed on an internal network.
NOTABLE = {
    "3389": "RDP (Remote Desktop)",
    "445":  "SMB (file sharing)",
    "139":  "NetBIOS/SMB",
    "3306": "MySQL/MariaDB",
    "5432": "PostgreSQL",
    "1433": "MSSQL",
    "27017":"MongoDB",
    "6379": "Redis",
    "23":   "Telnet (cleartext)",
    "5900": "VNC",
    "21":   "FTP (often cleartext)",
    "512":  "rexec", "513":"rlogin", "514":"rsh",
    "11211":"Memcached",
    "9200": "Elasticsearch",
    "2375": "Common Docker API port",
}

# ---- parse the nmap XML -> hosts[] --------------------------------------
hosts = []
allowed_hosts = None
allowed_targets = E("REPORT_ALLOWED_TARGETS", "")
if allowed_targets:
    with open(allowed_targets, encoding="utf-8") as targets_file:
        allowed_hosts = {line.strip().rsplit(":", 1)[0].strip("[]") for line in targets_file if line.strip()}
nmap_xml = E("REPORT_NMAP_XML", "")
if nmap_xml and os.path.isfile(nmap_xml):
    try:
        root = ET.parse(nmap_xml).getroot()
    except Exception as e:
        root = None
        sys.stderr.write("report: nmap XML parse error: %s\n" % e)
    if root is not None:
        for h in root.findall("host"):
            st = h.find("status")
            if st is not None and st.get("state") != "up":
                continue
            addr = ""
            for a in h.findall("address"):
                if a.get("addrtype") in ("ipv4", "ipv6"):
                    addr = a.get("addr"); break
            if not addr or (allowed_hosts is not None and addr not in allowed_hosts):
                continue
            names = [hn.get("name") for hn in h.findall("hostnames/hostname") if hn.get("name")]
            osname = ""
            osm = h.find("os/osmatch")
            if osm is not None:
                osname = osm.get("name", "")
            ports = []
            pe = h.find("ports")
            if pe is not None:
                for p in pe.findall("port"):
                    stt = p.find("state")
                    if stt is None or stt.get("state") != "open":
                        continue
                    svc = p.find("service")
                    s = {
                        "port": p.get("portid", ""),
                        "proto": p.get("protocol", "tcp"),
                        "name": (svc.get("name") if svc is not None else "") or "",
                        "product": (svc.get("product") if svc is not None else "") or "",
                        "version": (svc.get("version") if svc is not None else "") or "",
                        "extrainfo": (svc.get("extrainfo") if svc is not None else "") or "",
                    }
                    scripts = []
                    for sc in p.findall("script"):
                        scripts.append((sc.get("id", ""), (sc.get("output", "") or "").strip()))
                    s["scripts"] = scripts
                    ports.append(s)
            hostscripts = []
            he = h.find("hostscript")
            if he is not None:
                for sc in he.findall("script"):
                    hostscripts.append((sc.get("id", ""), (sc.get("output", "") or "").strip()))
            ports.sort(key=lambda x: int(x["port"]) if x["port"].isdigit() else 0)
            hosts.append({"addr": addr, "names": names, "os": osname,
                          "ports": ports, "hostscripts": hostscripts})
# v4.16: IPv4 first (numeric), then IPv6/other (text) — mixing int and str
# tuples used to crash the report as soon as one IPv6 host was present.
hosts.sort(key=lambda x: (0, tuple(int(o) if o.isdigit() else 0 for o in x["addr"].split(".")), "") if x["addr"].count(".") == 3 else (1, (), x["addr"]))

# ---- notable exposure (internal or internet, by profile) ----------------
notable = []  # (addr, port, label, svc-desc)
for h in hosts:
    for p in h["ports"]:
        if p["port"] in NOTABLE:
            desc = " ".join(x for x in (p["product"], p["version"]) if x).strip()
            notable.append((h["addr"], p["port"], NOTABLE[p["port"]], desc or p["name"]))

# ---- parse httpx.txt -> live web ----------------------------------------
web = []  # (url, status, title, tech)
hx = E("REPORT_HTTPX", "")
if hx and os.path.isfile(hx):
    with open(hx, "r", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            # strip ANSI if any
            line = re.sub(r"\x1b\[[0-9;]*m", "", line)
            if not line.strip():
                continue
            url = line.split()[0]
            groups = re.findall(r"\[([^\]]*)\]", line)
            status = groups[0] if len(groups) > 0 else ""
            title  = groups[1] if len(groups) > 1 else ""
            tech   = groups[2] if len(groups) > 2 else ""
            web.append((url, status, title, tech))

# ---- WAF / CDN block-page detection -------------------------------------
# A host that answers an unauthenticated probe with an edge block/challenge
# page (Cloudflare "Attention Required", Akamai/Incapsula deny, etc.) is a
# COVERAGE GAP, not a plain 403: the real application was never reached. We
# flag it heuristically from the status code plus a WAF signature in the title
# or detected technology, so the report does not silently treat it as "seen".
_WAF_TITLE = re.compile(
    r"attention required|just a moment|access denied|request rejected|"
    r"request unsuccessful|you have been blocked|bot (?:detection|management)|"
    r"are you (?:a )?(?:human|robot)|security check|ddos protection|incapsula|imperva", re.I)
_WAF_TECH = re.compile(
    r"cloudflare|akamai|incapsula|imperva|sucuri|f5 big-?ip|aws waf|barracuda|fortiweb|wallarm", re.I)
_WAF_CODES = ("403", "406", "429", "503")

def waf_blocked(status, title, tech):
    s = (status or "").strip()
    m = re.match(r"\d{3}", s)
    if not m or m.group(0) not in _WAF_CODES:
        return False
    return bool(_WAF_TITLE.search(title or "") or _WAF_TECH.search(tech or ""))

waf_count = sum(1 for _u, _s, _t, _te in web if waf_blocked(_s, _t, _te))

# ---- parse nuclei.jsonl -> findings grouped by severity -----------------
def iter_json(path):
    """Findings from a JSONL file, or from a JSON array (pre-4.4 -je output)."""
    with open(path, "r", errors="replace") as f:
        data = f.read()
    if data.lstrip().startswith("["):
        try:
            arr = json.loads(data)
        except Exception:
            arr = []
        for o in arr:
            if isinstance(o, dict):
                yield o
        return
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        if isinstance(o, dict):
            yield o

SEV_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
VERDICTS = ["confirmed (default login)", "confirmed (secret)", "confirmed (takeover)", "confirmed (enumerated)", "secret (unverified)", "confirmed", "needs manual check", "verify", "version-match (verify)", "unverified (content)", "not reproduced", "detected", "default page (exposed)", "observed (resolves)"]

def ordered_verdicts(vc):
    # Preferred order first, then any verdict present but not pre-listed, so a
    # new verdict string is never silently dropped from the rollups.
    return [v for v in VERDICTS if vc.get(v)] + sorted(k for k in vc if vc.get(k) and k not in VERDICTS)
# v4.17.1: verdicts that mean "the issue itself is not established yet". These
# findings stay in every list and count, but they do not set the overall
# rating — one flaky critical must not make the whole report read "Critical".
UNCONFIRMED = {"not reproduced", "needs manual check", "verify", "version-match (verify)", "unverified (content)"}
_rated = {s: 0 for s in SEV_ORDER}          # findings that set the rating
_unconf = {s: 0 for s in SEV_ORDER}         # findings listed but not rated
findings = {s: [] for s in SEV_ORDER}       # main-scope findings
subs_can = {s: [] for s in SEV_ORDER}       # subdomain-scope findings (canonical)
vcounts = {}
# v4.10: read the single canonical findings model (findings.json, written by the
# facts step just before this). It already carries stable fingerprint IDs, the
# de-duped instances, and evidence refs (screenshot + evidence/<id>.txt). The
# report no longer re-parses raw nuclei/js/parked output — one model, one truth.
canonical = []
_fj = E("REPORT_FINDINGS_JSON", "")
if _fj and os.path.isfile(_fj):
    try: canonical = json.load(open(_fj)).get("findings", [])
    except Exception as _e:
        sys.stderr.write("report: findings.json: %s\n" % _e); canonical = []
source_counts = {}
for rec in canonical:
    source = ("Subdomain Nuclei" if rec.get("scope") == "subs" else {
        "main": "Main Nuclei", "net-check": "SMB / LDAP", "udp-service": "UDP service checks",
        "svc-check": "Service checks", "parked": "Default web pages", "exposure": "Port exposure",
        "default-login": "Default-login", "crawl-nuclei": "Crawl-to-Nuclei", "js-secret": "JS secrets",
        "dns-check": "DNS checks", "cloud-bucket": "Cloud storage",
        "content-discovery": "Content discovery", "cms-scan": "CMS deep scan",
    }.get(rec.get("source"), rec.get("source") or "Unattributed"))
    source_counts[source] = source_counts.get(source, 0) + 1
    sev = (rec.get("severity") or "unknown").lower()
    if sev not in findings: sev = "unknown"
    is_subs = rec.get("scope") == "subs"
    item = {"name": rec.get("name") or rec.get("template") or "(unnamed)",
            "matched": (rec.get("matched") or rec.get("hostport") or "") + ((" (also as: %s)" % ", ".join(rec.get("aliases")[:5])) if rec.get("aliases") else ""),
            "tid": rec.get("template", ""), "verdict": rec.get("verdict", ""),
            "cvss": rec.get("cvss", "") if rec.get("cvss", "") not in (None,) else "",
            "vector": rec.get("cvss_vector", ""), "cve": rec.get("cve", ""), "cwe": rec.get("cwe", ""),
            "desc": rec.get("description", ""), "fix": rec.get("remediation", ""),
            "refs": (rec.get("references") or [])[:5], "src": rec.get("source", ""),
            "fid": rec.get("id", ""), "screenshot": rec.get("screenshot", ""),
            "evidence_file": rec.get("evidence_file", ""), "extracted": rec.get("extracted") or [],
            "dupes": rec.get("dupes", 1), "cmd": rec.get("command", ""),
            "target": rec.get("matched") or rec.get("hostport") or "", "host": rec.get("host", ""),
            "port": str(rec.get("port") or ""), "sev": sev}
    if not is_subs and rec.get("verdict"):
        vcounts[rec["verdict"]] = vcounts.get(rec["verdict"], 0) + 1
    if (rec.get("verdict") or "") in UNCONFIRMED: _unconf[sev] += 1
    else: _rated[sev] += 1
    (subs_can if is_subs else findings)[sev].append(item)
fcounts = {s: len(findings[s]) for s in SEV_ORDER}
ftotal = sum(fcounts.values())

# report-ready view — one entry per template, with its affected instances (each
# instance keeps its own target, verdict and evidence refs).
def group_findings(fd):
    groups = {s: [] for s in SEV_ORDER}
    for s in SEV_ORDER:
        idx = {}
        for it in fd[s]:
            g = idx.get(it["tid"] or it["name"])
            if g is None:
                g = dict(it); g["affected"] = []; idx[it["tid"] or it["name"]] = g; groups[s].append(g)
            g["affected"].append({"m": it["matched"], "v": it.get("verdict", ""),
                                  "shot": it.get("screenshot", ""), "ev": it.get("evidence_file", ""),
                                  "extracted": it.get("extracted", []), "fid": it.get("fid", ""),
                                  "cmd": it.get("cmd", ""), "target": it.get("target", ""),
                                  "host": it.get("host", ""), "port": it.get("port", ""), "sev": s})
        def cv(g):
            try: return -float(g["cvss"])
            except Exception: return 0.0
        groups[s].sort(key=lambda g: (cv(g), -len(g["affected"]), g["name"]))
    return groups
fgroups = group_findings(findings)

# ---- v4.20: confidence, rating rationale and closure ask per finding -------
# Built only from what the run recorded (verdicts, sources, the reproducing
# command); nothing here re-tests or exploits anything.
import shlex
_EXTP = E("REPORT_PROFILE", "") == "external"
# verdict -> (confidence level, what it means, what to do before reporting it)
VERDICT_INFO = {
    "confirmed (default login)": ("Confirmed", "a login with default credentials succeeded", ""),
    "confirmed (secret)": ("Confirmed", "the secret was checked live with its provider and is valid", ""),
    "confirmed (takeover)": ("Confirmed", "the DNS name points at a third-party service that answers as unclaimed", ""),
    "confirmed (enumerated)": ("Confirmed", "the data was actually retrieved (for example, user names listed)", ""),
    "confirmed": ("Confirmed", "a second, independent run of the same check reproduced it", ""),
    "secret (unverified)": ("Unverified", "a string in a secret's format was found but not tested against its provider",
                            "Check with the client whether the key is real and active before reporting it as live."),
    "needs manual check": ("Unverified", "matched on a version number only; vendors often back-port fixes without changing it",
                           "Confirm the installed patch level (with the client or an authenticated check)."),
    "version-match (verify)": ("Unverified", "matched on a version number only; vendors often back-port fixes without changing it",
                               "Confirm the installed version and that the vulnerable component is in use."),
    "verify": ("Unverified", "the check could not decide automatically",
               "Confirm by hand or with the client."),
    "unverified (content)": ("Unverified", "the path answered, but its content was not inspected",
                             "Open the URL and check it really exposes something sensitive."),
    "not reproduced": ("Not reproduced", "seen once, but a second run of the same check did not hit again (flaky or a false positive)",
                       "Re-run the check by hand; drop the finding if it does not reproduce."),
    "detected": ("Observed", "found in a single pass; only critical and high findings are re-run automatically", ""),
    "default page (exposed)": ("Observed", "a default or parked web page is being served", ""),
}
def verdict_info(v):
    if v in VERDICT_INFO: return VERDICT_INFO[v]
    if v.startswith("observed"): return ("Observed", "the response showed it directly; no exploit was attempted", "")
    if v.startswith("confirmed"): return ("Confirmed", "the check established it directly", "")
    if not v: return ("Observed", "found in a single pass", "")
    return ("Unverified", v, "Confirm by hand before reporting.")

SOURCE_LABEL = {"main": "nuclei", "subs": "nuclei", "crawl-nuclei": "nuclei (crawl)", "default-login": "default-login",
                "js-secret": "JS secret", "parked": "default-page", "exposure": "port-exposure", "net-check": "SMB / LDAP",
                "udp-service": "UDP service", "svc-check": "service", "dns-check": "DNS", "cloud-bucket": "cloud-storage",
                "content-discovery": "content-discovery", "cms-scan": "CMS (WPScan / droopescan)"}
NUCLEI_SOURCES = {"main", "subs", "crawl-nuclei", "default-login"}

def confidence_line(g):
    vc = {}
    for inst in g["affected"]:
        vc[inst["v"]] = vc.get(inst["v"], 0) + 1
    n = len(g["affected"]); bits = []; todo = []
    for v in ordered_verdicts({k: c for k, c in vc.items() if k}) + ([""] if vc.get("") else []):
        lvl, meaning, step = verdict_info(v)
        bits.append("%s%s: %s" % (lvl, (" on %d of %d" % (vc[v], n)) if len(vc) > 1 or n > 1 else "", meaning))
        if step and step not in todo: todo.append(step)
    return "; ".join(bits) + ".", " ".join(todo)

def rating_line(g, sev):
    src = g.get("src", "")
    rated = sum(1 for i in g["affected"] if i["v"] not in UNCONFIRMED); n = len(g["affected"])
    if g.get("cvss", "") != "":
        basis = "CVSS %s from the %s" % (g["cvss"], "nuclei template" if src in NUCLEI_SOURCES else "advisory")
    elif src in NUCLEI_SOURCES:
        basis = "severity set by the nuclei template author"
    else:
        basis = "severity set by r3conforg3's %s check" % SOURCE_LABEL.get(src, src or "")
    reach = "reachable from the internet" if _EXTP else "reachable from the internal test position"
    if sev in ("info", "unknown"):
        counted = "Informational: it does not affect the overall rating."
    elif rated == n:
        counted = "Counts toward the overall rating."
    elif rated == 0:
        counted = "Not counted in the overall rating until it is confirmed."
    else:
        counted = "%d of %d instance(s) count toward the overall rating; the rest wait for confirmation." % (rated, n)
    return "%s — %s; %s. %s" % (sev.capitalize(), basis, reach, counted)

def _q(x): return shlex.quote(str(x))
def _url_or(t, host, port):
    if re.match(r"^[a-z][a-z0-9+.-]*://", t or "", re.I): return t
    return t or ("%s:%s" % (host, port) if port else host)
def runnable(cmd, src, host, port):
    """Stages record what they ran, sometimes as a description ("nmap --script X
    against host:port"). Return a runnable command, or '' when it is not one."""
    c = (cmd or "").strip()
    m = re.match(r"^nmap --script (\S+) against (\S+)$", c)
    if m:
        h_, _, p_ = m.group(2).rpartition(":")
        if not h_ or not p_.isdigit(): h_, p_ = m.group(2), port
        return "nmap -Pn %s%s--script %s %s" % ("-sU " if src == "udp-service" else "", ("-p %s " % _q(p_)) if p_ else "",
                                               _q(m.group(1)), _q(h_))
    m = re.match(r"^showmount -e\b.* against (\S+)$", c)
    if m: return "showmount -e %s" % _q(m.group(1))
    if host: c = c.replace("<host>", host)
    c = re.sub(r"\s+\([^()]*\)$", "", c)
    if not c or re.search(r" against | detected |<[a-z]+>|\u2014|\(port scan\)", c): return ""
    return c

def retest(g, inst):
    """(command, closed-when) for one affected instance. Command may be ''."""
    src = g.get("src", ""); tid = g.get("tid", ""); t = inst.get("target") or inst.get("m", "")
    host, port = inst.get("host", ""), inst.get("port", "")
    if src == "exposure" and host and port:
        return ("nmap -Pn -sT -p %s %s" % (_q(port), _q(host)),
                "the port shows closed or filtered from %s" % ("the internet" if _EXTP else "the test position"))
    if src in ("cloud-bucket", "content-discovery"):
        return ("curl -sk -o /dev/null -w '%%{http_code}\\n' %s" % _q(_url_or(t, host, port)),
                "anonymous requests get 401, 403 or 404" + (" (or the path no longer exposes sensitive content)" if src == "content-discovery" else ""))
    if src == "parked":
        return ("curl -sk %s | head -c 1500" % _q(_url_or(t, host, port)),
                "the default page is gone (removed, redirected, or serving the real site)")
    if src == "js-secret":
        return ("curl -sk %s" % _q(_url_or(t, host, port)),
                "the key is revoked or rotated at its provider (removing it from the file alone does not revoke it) and no longer appears in the file")
    if src == "dns-check":
        name = host or re.sub(r"^[a-z]+://|[:/].*$", "", t)
        if "takeover" in tid or tid == "dns-dangling-cname":
            return ("dig +short CNAME %s" % _q(name), "the dangling record is removed, or the resource it points at is reclaimed by the client")
        if tid == "dns-third-party-cname":
            return ("dig +short CNAME %s" % _q(name), "the client confirms the CNAME target is theirs, or the record is removed")
        if tid == "dns-zone-transfer":
            return ("dig AXFR %s @<nameserver named in the finding>" % _q(name), "every authoritative nameserver refuses the transfer")
        if tid.startswith("dmarc-"):
            return ("dig +short TXT %s" % _q("_dmarc." + name), "a DMARC record with p=quarantine or p=reject is published")
        if tid.startswith("spf-"):
            return ("dig +short TXT %s" % _q(name), "exactly one SPF record is published, ending in -all or ~all")
        if tid.startswith("dkim-"):
            return ("dig +short TXT %s" % _q("<selector>._domainkey." + name),
                    "the client confirms the DKIM selector in use and its record is published")
        _c = runnable(inst.get("cmd"), src, host, port)
        return (_c or "dig +short TXT %s" % _q(name), "the record is published as the remediation describes")
    if src in NUCLEI_SOURCES and tid:
        return ("nuclei -id %s -u %s" % (_q(tid), _q(_url_or(t, host, port))),
                "the default credentials are rejected" if src == "default-login" else "the check no longer matches")
    if src == "cms-scan":
        return (runnable(inst.get("cmd"), src, host, port), "the component is updated past the fixed version or removed"
                if "user-enum" not in tid else "user names can no longer be listed anonymously")
    _c = runnable(inst.get("cmd"), src, host, port)
    if _c:
        return (_c, "the command no longer returns what the evidence file shows (access refused or service not reachable)")
    if src in ("net-check", "svc-check", "udp-service") and host and port:
        return ("nmap -Pn %s-sV -p %s %s" % ("-sU " if src == "udp-service" else "", _q(port), _q(host)),
                "the service is no longer reachable, or a re-run of the %s check no longer reports it" % SOURCE_LABEL.get(src, src))
    return ("", "a re-run of the %s check no longer reports it" % SOURCE_LABEL.get(src, src or "same"))

# Findings still to confirm before the report goes out, and the closure tracker.
verify_queue = []
for _s in SEV_ORDER:
    for _g in fgroups[_s]:
        for _i in _g["affected"]:
            if _i["v"] in UNCONFIRMED or verdict_info(_i["v"])[2]:
                verify_queue.append((_s, _g, _i, verdict_info(_i["v"])[2]))
_conf_counts = {}
for _s in SEV_ORDER:
    for _g in fgroups[_s]:
        for _i in _g["affected"]:
            _lv = verdict_info(_i["v"])[0]
            _conf_counts[_lv] = _conf_counts.get(_lv, 0) + 1
if _conf_counts:
    _co = ["%d %s" % (_conf_counts[k], k.lower()) for k in ("Confirmed", "Observed", "Unverified", "Not reproduced") if _conf_counts.get(k)]
    coverage_notes.append(("Finding confidence", ", ".join(_co) + "." + (
        " %d instance(s) await confirmation (listed under \"Findings awaiting confirmation\")."
        % len(verify_queue) if verify_queue else " Nothing is waiting for manual confirmation.")))

def write_tracker():
    exd = os.path.join(summary_dir, "exports")
    rows = []
    for s_ in SEV_ORDER:
        for g in fgroups[s_]:
            for inst in g["affected"]:
                lvl, meaning, step = verdict_info(inst["v"])
                cmd, closed = retest(g, inst)
                rows.append([inst.get("fid", ""), s_, g["name"], g["tid"], inst.get("target") or inst["m"], inst["v"], lvl,
                             "no" if inst["v"] in UNCONFIRMED or s_ in ("info", "unknown") else "yes",
                             step, (g.get("fix") or "").replace("\n", " "), cmd, closed, "Open", "", "", ""])
    if not rows: return ""
    try:
        import csv
        os.makedirs(exd, exist_ok=True)
        with open(os.path.join(exd, "closure-tracker.csv"), "w", newline="") as fh:
            cw = csv.writer(fh)
            cw.writerow(["finding_id", "severity", "finding", "template", "target", "verdict", "confidence", "counts_in_rating",
                         "to_confirm", "remediation", "retest_command", "closed_when", "status", "owner", "due", "notes"])
            for r in rows:
                cw.writerow([("'" + c) if isinstance(c, str) and c[:1] in ("=", "+", "-", "@") else c for c in r])
        return "closure-tracker.csv"
    except Exception as ex:
        sys.stderr.write("report: closure tracker: %s\n" % ex); return ""

# ---- per-host findings rollup -------------------------------------------
# Index main-scope findings by their host so the Hosts section can show, at a
# glance, what was found on each IP without scrolling the full Findings list.
# Host-less findings (e.g. domain-level DNS/email checks) are skipped here.
host_findings = {}
for rec in canonical:
    if rec.get("scope") == "subs":
        continue
    hk = (rec.get("host") or "").strip()
    if not hk:
        continue
    host_findings.setdefault(hk, []).append({
        "sev": (rec.get("severity") or "unknown").lower(),
        "name": rec.get("name") or rec.get("template") or "(unnamed)",
        "port": str(rec.get("port") or ""),
        "verdict": rec.get("verdict") or "",
    })
_sev_rank = {s: i for i, s in enumerate(SEV_ORDER)}
for _hk in host_findings:
    host_findings[_hk].sort(key=lambda x: (_sev_rank.get(x["sev"], 99), x["name"], x["port"]))

# ---- executive summary / posture (v4.10) --------------------------------
# All derived from the structured findings — nothing hand-written. Posture is
# the worst severity actually present, softened only when everything is info.
def posture(counts):
    if counts.get("critical"):          return ("Critical", "#b4232a", "Critical-severity issues are exposed; treat as an active risk and remediate immediately.")
    if counts.get("high"):              return ("High", "#d9534f", "High-severity issues are exposed and should be remediated promptly.")
    if counts.get("medium"):            return ("Elevated", "#e0a800", "Medium-severity issues are present; plan remediation in the normal cycle.")
    if counts.get("low"):               return ("Low", "#5bc0de", "Only low-severity issues were found; address as hygiene.")
    if counts.get("info") or counts.get("unknown"): return ("Informational", "#7a8aa0", "Only informational observations were recorded.")
    if has_coverage_gaps:
        return ("Incomplete coverage", "#6b7280", "No findings were observed in the completed checks.")
    return ("No findings observed", "#6b7280", "This result applies to the checks and targets covered by the run.")
_all_counts = {s: fcounts[s] + len(subs_can[s]) for s in SEV_ORDER}
# (the rating itself is computed after the TLS/header checks are loaded below)
# Top risks: worst severity first, then CVSS, then more instances — in plain English.
def _plain(it, sev, instn):
    bits = []
    d = (it.get("desc") or "").strip().replace("\n", " ")
    if d:
        first = re.split(r"(?<=[.!?])\s", d)[0]
        bits.append(first if len(first) <= 240 else first[:237] + "…")
    where = "%d location(s)" % instn if instn > 1 else (it.get("matched") or it.get("hostport") or "")
    tail = "%s severity" % sev.capitalize()
    if str(it.get("cvss", "")) not in ("", "None"): tail += ", CVSS %s" % it["cvss"]
    lead = "%s — affects %s (%s)." % (it.get("name") or it.get("tid") or "(unnamed)", where, tail)
    return (lead + (" " + bits[0] if bits else "")).strip()
top_risks = []
for s in SEV_ORDER:
    if s in ("info", "unknown"): continue
    for g in fgroups[s] + group_findings(subs_can)[s]:
        top_risks.append((s, _plain(g, s, len(g["affected"]))))
top_risks = top_risks[:5]

# ---- methodology appendix (what ran + how; shared by md and html) -------
def build_method():
    on = lambda k: feat.get(k, "") == "on"
    steps = []
    steps.append(("Host & port discovery",
        "nmap service/version detection over the in-scope targets" + (" (host discovery skipped; -Pn enforced)" if "-Pn=yes" in (meta["nmap_set"] or "") else "") + "."))
    steps.append(("Live web service identification",
        "The HTTP probe uses the prepared target list and records status, title, and technology when available. "
        "Hosts answering with a WAF/CDN block or challenge page (a block status code together with an edge "
        "signature in the title or technology) are flagged as a coverage gap rather than counted as reached."))
    if on("gowitness"):
        steps.append(("Screenshots", "The screenshot stage uses a headless browser. See the stage report for saved captures and coverage."))
    steps.append(("Host classification",
        "each web host was classified (app / appliance / parked / unknown) from its title, technology, server banner, favicon and a cheap root-page fetch, to decide which deep web stages are worth running. The JavaScript stage uses these labels to select crawl candidates."))
    if on("js-sweep"):
        steps.append(("JavaScript & secret sweep", "katana crawled first-party JavaScript on app/unknown hosts and trufflehog scanned it (and any source maps) for exposed credentials. Passive — no exploitation."))
    if on("nuclei"):
        steps.append(("Vulnerability templates (nuclei)",
            "technology-aware nuclei templates were run with intrusive/DoS/brute-force/OAST/destructive tags excluded (-ni, DAST off). When enabled and completed, the verification pass reruns eligible critical and high template matches."))
    if on("default-login"):
        steps.append(("Default-login check", "admin panels fingerprinted by httpx were tested for default credentials, one host at a time, stopping at the first match."))
    if on("crawl-nuclei"):
        steps.append(("Crawl-to-nuclei (DAST)", "nuclei fuzzing templates were run over crawled endpoints on app-classified hosts only, with all hard-unsafe tags excluded."))
    if on("udp-scan"):
        steps.append(("UDP services", "a UDP top-ports sweep (nmap -sU) on hosts with open TCP ports (external engagements: the same top 50 UDP ports plus IPMI 623, rate-capped at 100 packets/s, SNMP tried with the community 'public' only), followed by read-only follow-ups on open services: SNMP default/guessable community strings, IPMI Cipher-0 authentication bypass, NTP monlist, and TFTP exposure. Read-only enumeration — no writes, no file transfer."))
    if on("net-checks"):
        steps.append(("SMB & LDAP posture (internal)", "read-only checks for SMB message-signing not required (NTLM-relay candidates), SMBv1 enabled, SMB null/guest sessions, and LDAP anonymous bind. No writes, no password spraying or brute force."))
    if on("svc-checks"):
        steps.append(("Unauthenticated service checks", "The service-check stage uses read-only probes for selected services (MySQL/MSSQL empty password, Redis/MongoDB/Elasticsearch no-auth, NFS exports, anonymous FTP, VNC no-auth, RDP without NLA, Docker/Kubernetes/kubelet/etcd APIs, SSH weak algorithms). One attempt each, no brute force, no writes."))
    if on("dns-checks"):
        steps.append(("DNS & email hygiene + takeover", "read-only DNS lookups for SPF/DMARC/DKIM posture, zone-transfer (AXFR) against each authoritative nameserver, and dangling CNAMEs to claimable third-party services (subdomain takeover), confirmed with nuclei takeover templates where available."))
    if on("bucket-checks"):
        steps.append(("Cloud storage exposure", "unauthenticated read/list-only checks of candidate S3/Azure Blob/GCS bucket names derived from the client and domains, classified public-listable / exists-private / not-found. No downloads or writes; every bucket finding is marked for ownership verification, since a matching name may belong to a third party."))
    if on("content-scan"):
        steps.append(("Content discovery", "feroxbuster brute-forced unlinked paths on live in-scope web hosts (appliance and parked hosts skipped, one representative per identical-fingerprint cluster) with a wordlist and a short extension list, plus a built-in set of API-documentation endpoints (swagger / openapi / api-docs / graphql), rate-limited per profile with a per-host time limit, recursion cap and automatic wildcard/soft-404 filtering. Notable paths are reported as unverified findings (sensitive files only when served with HTTP 200; admin interfaces and API documentation/consoles also when login-protected, as info); page-like hits on app hosts were passed to crawl-to-nuclei."))
    if on("cms-scan"):
        steps.append(("CMS deep scan", "sites httpx fingerprinted as WordPress or Drupal were enumerated with a dedicated scanner (WPScan, droopescan) for core version, plugins/modules, themes and users; WPScan vulnerability data was used when an API token was configured. Known vulnerabilities are version-based matches to verify. No password attacks. Other CMS and app frameworks httpx fingerprints (Joomla, Craft, Magento, and the like) have no dedicated deep scanner here and are instead covered by the technology-aware nuclei template pass."))
    if on("tls"):
        steps.append(("TLS & security headers", "tlsx and the already-fetched response headers were checked for weak TLS, certificate and header hygiene issues. Passive."))
    _own_f = E("REPORT_OWNERSHIP", "")
    if _own_f and os.path.isfile(_own_f) and os.path.getsize(_own_f) > 0 and sum(1 for _ in open(_own_f, encoding="utf-8", errors="replace")) > 1:
        steps.append(("Target ownership", "before any packet was sent, each public target address was looked up in the regional internet registries (RDAP via the IANA bootstrap, whois as fallback) and classified as the client's, CDN/cloud/hosting space, or another organisation's. Registry queries only; the targets were not contacted."))
    _hl_f = E("REPORT_HOST_LEADS", "")
    if _hl_f and os.path.isfile(_hl_f) and sum(1 for _ in open(_hl_f, encoding="utf-8", errors="replace")) > 1:
        steps.append(("Referenced hosts", "host names found in the scanned sites' JavaScript, root HTML, Content-Security-Policy, redirect and CORS headers and crawl URLs were compared with the scope; names not in scope were classified as client-related, cloud resource, internal-name leak or third-party (common vendors dropped). Built offline from saved responses; none of these hosts was contacted."))
    if on("subdomains"):
        steps.append(("Subdomain discovery", "passive enumeration of the seed domain(s); only subdomains resolving into scope were web-scanned. Out-of-scope names were never contacted beyond DNS."))
    steps.append(("Reporting", "findings were de-duplicated to a stable fingerprint (rule + host + path/params), bundled with their evidence (request/response, matcher output, screenshot), and compared against the previous run for this client (New / Still observed / No longer observed). Each finding states its confidence (from the recorded verdict), why it has its rating, the fix, a retest command and what counts as closed; unconfirmed findings are listed under Findings awaiting confirmation, and every instance is in exports/closure-tracker.csv for remediation tracking. The Scan coverage section gives every stage a status and reason (off and by which setting, skipped because a tool was missing or there was nothing to test, partial, failed, or completed), and lists targets that could not be fully tested; only a completed stage is reported as having no findings."))
    return steps
METHOD = build_method()

# v4.5: TLS & security-header checks, grouped by check.
checks = {s: [] for s in SEV_ORDER}
_cidx = {}
cj = E("REPORT_CHECKS", "")
if cj and os.path.isfile(cj):
    for o in iter_json(cj):
        s_ = (o.get("severity") or "info").lower()
        if s_ not in checks: s_ = "unknown"
        g = _cidx.get(o.get("check-id"))
        if g is None:
            g = {"id": o.get("check-id", ""), "name": o.get("name", ""), "cwe": o.get("cwe", ""), "desc": o.get("description", ""),
                 "fix": o.get("remediation", ""), "sev": s_, "affected": []}
            _cidx[o.get("check-id")] = g; checks[s_].append(g)
        g["affected"].append((o.get("target", ""), o.get("detail", "")))
ctotal = sum(len(g["affected"]) for s in SEV_ORDER for g in checks[s])
cgroups_n = sum(len(checks[s]) for s in SEV_ORDER)

# ---- overall rating (v4.17.1) ---------------------------------------------
# Rated = findings whose verdict does not mark them unconfirmed, PLUS the TLS
# and header check issues (an SSLv3 or expired-certificate issue is a real,
# directly observed problem and used to be left out of the rating entirely).
check_counts = {s: sum(len(g["affected"]) for g in checks[s]) for s in SEV_ORDER}
_rating_counts = {s: _rated[s] + check_counts[s] for s in SEV_ORDER}
# ---- v4.21: why each stage ran, partly ran, or did not run ----------------
# Sources, all recorded by the engine: the stage on/off map (feat), which
# setting turned a stage off (stage_origin: mode / config file / command line),
# run-time notes from the stage itself (<summary>/stage_notes.tsv: tool missing,
# nothing to test, time budget, errors), completion markers (.done/) and the
# per-stage gaps the stage reports recorded. "No findings" is only ever said of
# a stage that completed.
_mode = coverage.get("mode") or E("REPORT_MODE", "")
_prof = meta["profile"] or "internal"
stage_origin = {}
for _kv in ((coverage.get("stage_origin") if "stage_origin" in coverage else E("REPORT_STAGE_ORIGIN", "")) or "").split(";"):
    if "=" in _kv:
        _k, _v = _kv.split("=", 1); stage_origin[_k.strip()] = _v.strip()   # last setting wins
stage_notes = {}
_sn = os.path.join(summary_dir, "stage_notes.tsv")
if os.path.isfile(_sn):
    _rows = []
    for _ln in open(_sn, errors="replace"):
        _c = _ln.rstrip("\n").split("\t")
        if len(_c) >= 3 and _c[0]: _rows.append((_c[0], _c[1], _c[2], _c[3] if len(_c) > 3 else ""))
    _latest = {}
    for _k, _st, _r, _inv in _rows: _latest[_k] = max(_latest.get(_k, ""), _inv)
    for _k, _st, _r, _inv in _rows:
        if _inv == _latest[_k] and (_st, _r) not in stage_notes.setdefault(_k, []):
            stage_notes[_k].append((_st, _r))
try:
    _stage_gaps = json.load(open(os.path.join(summary_dir, "stages", "coverage.json"))).get("stages", {})
except Exception:
    _stage_gaps = {}
_done_dir = os.path.join(summary_dir, ".done")
_have_done = os.path.isdir(_done_dir)

# feat key, completion marker(s), label, findings source(s), stage-report gap key
COV_STAGES = [
    ("owner-check", ["owner-check"], "Target ownership check", [], ""),
    ("subdomains", ["subs-web", "subs"], "Subdomain enumeration and web scan", ["@subs"], ""),
    ("httpx", ["httpx"], "Web service discovery (httpx)", [], ""),
    ("gowitness", ["gowitness"], "Screenshots (gowitness)", [], "screenshots"),
    ("tls", ["tls"], "TLS & security headers", [], ""),
    ("nuclei", ["nuclei"], "Nuclei vulnerability templates", ["main"], "nuclei"),
    ("default-login", ["default-login"], "Default-login against admin panels", ["default-login"], "default-login"),
    ("js-sweep", ["js-secrets"], "JavaScript sweep (endpoints & secrets)", ["js-secret", "parked"], ""),
    ("crawl-nuclei", ["crawl-nuclei"], "Crawl-to-Nuclei (DAST on crawled endpoints)", ["crawl-nuclei"], ""),
    ("udp-scan", ["udp"], "UDP service scan", ["udp-service"], "udp"),
    ("net-checks", ["net-checks"], "SMB / LDAP network checks", ["net-check"], "network-checks"),
    ("svc-checks", ["svc-checks"], "Unauthenticated service checks", ["svc-check"], ""),
    ("dns-checks", ["dns-checks"], "DNS & email hygiene + takeover", ["dns-check"], ""),
    ("bucket-checks", ["bucket-checks"], "Cloud storage bucket probing", ["cloud-bucket"], ""),
    ("content-scan", ["content-scan"], "Content discovery (feroxbuster)", ["content-discovery"], ""),
    ("cms-scan", ["cms-scan"], "CMS deep scan (WPScan / droopescan)", ["cms-scan"], ""),
]
_src_n = {}
for _rec in canonical:
    _key = "@subs" if _rec.get("scope") == "subs" else (_rec.get("source") or "")
    _src_n[_key] = _src_n.get(_key, 0) + 1
STATE_ORDER = ["Failed", "Did not finish", "Skipped — tool missing", "Partial", "Skipped — nothing to test",
               "Not applicable", "Off", "Completed"]
_NOTE_STATE = {"failed": "Failed", "missing-tool": "Skipped — tool missing", "partial": "Partial",
               "no-input": "Skipped — nothing to test", "n/a": "Not applicable"}

def _off_reason(key):
    o = stage_origin.get(key, "")
    if o:
        if o.startswith("thorough mode"): return "content discovery asks first in thorough mode: " + o.split(":", 1)[1].strip()
        return "turned off by the %s (%s)" % (o.split(":", 1)[0], o.split(":", 1)[1].strip() if ":" in o else o)
    if key in ("dns-checks", "bucket-checks", "subdomains"):
        return "external profile only" if _prof != "external" else "needs --domains (no seed domain given)"
    if key == "net-checks" and _prof == "external": return "internal profile only (SMB/LDAP are LAN checks; exposed 445/389 is still reported as a finding)"
    if key == "crawl-nuclei": return "off by default: active testing of crawled endpoints only runs when you turn it on (--crawl-to-nuclei on)"
    if key == "content-scan": return "off by default (--content-scan on to include it)"
    if key == "js-sweep" and _prof == "external": return "off by default on the external profile (--js-scan on)"
    if key == "default-login": return "off by default on the %s profile (--default-login to include it)" % _prof
    if key == "owner-check": return "off by default on the %s profile (--owner-check on)" % _prof
    return "off by default for the %s profile%s" % (_prof, (" / %s mode" % _mode) if _mode else "")

stage_status = []   # (label, state, reason)
for key, markers, label, srcs, gapkey in COV_STAGES:
    st = feat.get(key, "")
    if not st:
        continue
    if st == "off":
        stage_status.append((label, "Off", _off_reason(key))); continue
    notes = [n for m in markers for n in stage_notes.get(m, [])]
    gap = (_stage_gaps.get(gapkey) or {}) if gapkey else {}
    if notes:
        states = [_NOTE_STATE.get(n[0], "Partial") for n in notes]
        state = min(states, key=STATE_ORDER.index)
        if state in ("Skipped — nothing to test", "Not applicable") and len(set(states)) == 1 and \
                any(srcs) and sum(_src_n.get(x, 0) for x in srcs):
            state = "Partial"
        stage_status.append((label, state, "; ".join(dict.fromkeys(n[1] for n in notes)) + "."))
    elif gap.get("gap"):
        stage_status.append((label, "Partial", gap.get("detail") or "the stage recorded errors or gaps"))
    elif _have_done and not any(os.path.isfile(os.path.join(_done_dir, m)) for m in markers):
        stage_status.append((label, "Did not finish", "no completion record: the stage was interrupted, failed, or stopped without saying why (see run.log)"))
    else:
        n = sum(_src_n.get(x, 0) for x in srcs)
        stage_status.append((label, "Completed", ("%d finding(s)" % n) if n else ("no findings" if srcs else "")))
_gap_states = [x for x in stage_status if x[1] not in ("Completed", "Off", "Not applicable")]
_real_gaps = [x for x in _gap_states if x[1] != "Skipped — nothing to test"]
if stage_status:
    _cnt = {}
    for _l, _st, _r in stage_status: _cnt[_st] = _cnt.get(_st, 0) + 1
    _bits = ["%d %s" % (_cnt[k], k.lower()) for k in STATE_ORDER if _cnt.get(k)]
    coverage_notes.append(("Stage coverage", ", ".join(_bits) + "." + (
        " Stages that did not fully complete are listed with the reason under Scan coverage; checks they did not run are absent, not passed."
        if _gap_states else "")))
    if _real_gaps: has_coverage_gaps = True

# Targets that were not (fully) tested, and why.
target_gaps = []   # (target, reason)
for _x in hosts:
    if not _x["ports"]:
        target_gaps.append((_x["addr"], "no open ports found (host down, or every port filtered or closed): no service checks were possible"))
for _u, _st, _ti, _te in web:
    if waf_blocked(_st, _ti, _te):
        target_gaps.append((_u, "a WAF / edge block page answered (HTTP %s): checks against it test the WAF, not the application" % _st))
if E("REPORT_EXCL", ""):
    target_gaps.append(("do-not-touch list", "excluded from every stage: %s" % E("REPORT_EXCL", "")))
write_tracker()
exports = sorted(os.path.basename(x) for x in glob.glob(os.path.join(summary_dir, "exports", "*")))
POSTURE, POSTURE_COLOR, POSTURE_LINE = posture(_rating_counts)
_n_rated, _n_unconf, _n_chk = sum(_rated.values()), sum(_unconf.values()), sum(check_counts.values())
_rn = []
if _n_rated: _rn.append("%d finding(s)" % _n_rated)
if _n_chk: _rn.append("%d TLS/header issue(s)" % _n_chk)
RATING_NOTE = ("The rating is set by %s." % " and ".join(_rn)) if _rn else ""
if _n_unconf:
    _uw = ", ".join("%s %d" % (s_, _unconf[s_]) for s_ in SEV_ORDER if _unconf[s_])
    RATING_NOTE += (" " if RATING_NOTE else "") + ("%d unconfirmed finding(s) (%s) are listed below but do not set the rating: "
                    "not reproduced on re-check, matched on a version number only, or pending verification." % (_n_unconf, _uw))

# v4.5: run diff (diff.json written just before this report).
diff = None
dj = E("REPORT_DIFF", "")
if dj and os.path.isfile(dj):
    try: diff = json.load(open(dj))
    except Exception: diff = None
DIFF_TITLE = {"hosts": "Hosts", "services": "Open services", "web": "Web services", "findings": "nuclei findings", "checks": "TLS & header checks"}
excl_note = E("REPORT_EXCL", "")


# ---- gowitness screenshots ----------------------------------------------
gw_dir = E("REPORT_GW_DIR", "")
gw_db = E("REPORT_GW_DB", "")
shots = []
if gw_dir and os.path.isdir(gw_dir):
    for ext in ("*.jpeg", "*.jpg", "*.png"):
        shots += glob.glob(os.path.join(gw_dir, "**", ext), recursive=True)
    shots = sorted(set(shots))

def rel(p):
    try:
        return os.path.relpath(p, summary_dir)
    except Exception:
        return p

# ---- attack-surface leads (folder artifacts not already in findings) ----
# These complement "Findings by severity": they surface what was probed or
# discovered (login panels, crawled endpoints, bucket names) so the operator
# does not have to open each stage folder. Confirmed issues (default-login
# success, exposed buckets, dangling-CNAME takeovers, JS secrets) are already
# rendered as findings, so they are intentionally NOT duplicated here.
def _read_lines(path, limit=0):
    out = []
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    ln = ln.rstrip("\r\n")
                    if ln.strip():
                        out.append(ln)
        except OSError:
            return []
    if limit and len(out) > limit:
        return out[:limit]
    return out

def _read_tsv(path, cols, limit=0):
    rows = []
    for ln in _read_lines(path, limit):
        parts_ = ln.split("\t")
        parts_ += [""] * (cols - len(parts_))
        rows.append(parts_[:cols])
    return rows

leads = {
    "panels":   _read_tsv(E("REPORT_DL_PANELS", ""), 2),
    "endpoints": sorted(set(
        _read_lines(E("REPORT_JS_ENDPOINTS", "")) +
        _read_lines(E("REPORT_JS_APP_ENDPOINTS", "")))),
    "buckets":  _read_lines(E("REPORT_BUCKET_CANDIDATES", "")),
    "bucket_bases": _read_lines(E("REPORT_BUCKET_BASES", "")),
    # content discovery: url, status, length, words, category (notable first)
    "content":  _read_tsv(E("REPORT_CONTENT_HITS", ""), 5),
    # CMS deep scan: url, cms, version, components, users, notes
    "cms":      _read_tsv(E("REPORT_CMS_INVENTORY", ""), 6),
}
leads_have = bool(leads["panels"] or leads["endpoints"] or leads["buckets"]
                  or leads["content"] or leads["cms"])

# ---- target ownership (v4.18) -------------------------------------------
# ownership.tsv: target, ip, class, provider, netname, org, range, country,
# source, note (header row first). Registry lookups made before the scan.
OWN_CLASS = {"client": "Client", "provider": "CDN / cloud / hosting", "other": "Other organisation",
             "unchecked": "Not compared", "failed": "Lookup failed", "private": "Private",
             "skipped": "Not checked"}
OWN_ORDER = ["other", "provider", "failed", "skipped", "unchecked", "client", "private"]
own_rows = [r for r in _read_tsv(E("REPORT_OWNERSHIP", ""), 10) if r[0] != "target" and r[2] in OWN_CLASS]
own_rows.sort(key=lambda r: (OWN_ORDER.index(r[2]), r[0], r[1]))
own_n = {c: sum(1 for r in own_rows if r[2] == c) for c in OWN_CLASS}
own_names = E("REPORT_OWNER_NAMES", "")
own_flagged = own_n["other"] + own_n["provider"] + own_n["failed"] + own_n["skipped"]
OWN_INTRO = ("Before scanning, each public target address was looked up in the regional internet registries "
             "(RDAP, whois fallback) to see who it is registered to. The targets themselves were not contacted. "
             + ("Registrations were compared with the client name(s) given: %s. " % own_names if own_names else
                "No client organisation name was given, so owners are listed but not compared. ")
             + "An address in CDN, cloud or hosting space can still be the client's (for example a cloud server they rent), "
               "but other customers may share it, so it should be confirmed before testing goes further. "
               "An address registered to another organisation usually means a scope mistake or a stale DNS record.")
def _own_who(r):
    return r[5] or r[4] or ""
# ---- referenced hosts not in scope (v4.19) ------------------------------
# host_leads.tsv: host, category, client_named, sources, count, first_seen, note
HL_CAT = {"internal": "Internal name leaked", "client": "Client-related", "cloud": "Cloud resource",
          "third-party": "Third-party"}
HL_SRC = {"js": "JavaScript", "html": "page HTML", "csp": "CSP header", "redirect": "redirect",
          "cors": "CORS header", "header": "response header", "crawl": "crawl"}
hl_rows = [r for r in _read_tsv(E("REPORT_HOST_LEADS", ""), 7) if r[0] != "host" and r[1] in HL_CAT]
hl_n = {c: sum(1 for r in hl_rows if r[1] == c) for c in HL_CAT}
hl_main = [r for r in hl_rows if r[1] in ("internal", "client", "cloud")]
hl_third = sorted([r for r in hl_rows if r[1] == "third-party"], key=lambda r: (-int(r[4] or 0), r[0]))
HL_INTRO = ("Host names the scanned sites refer to, found in their JavaScript, page HTML, Content-Security-Policy, "
            "redirect and CORS headers, that are NOT part of this scan's scope. They were collected from responses "
            "the scan had already received; none of these hosts was contacted or scanned. Client-related names and "
            "cloud resources named after the client are often unlisted assets (staging, legacy or partner systems): "
            "confirm with the client whether they are theirs and whether they should be added to scope. "
            "Common vendors (analytics, fonts, CDNs, payment, social media) are left out.")
def _hl_src(r):
    return ", ".join(HL_SRC.get(k, k) for k in r[3].split(",") if k)
if hl_main or hl_third:
    coverage_notes.append(("Referenced hosts not in scope",
        "%d client-related, %d cloud resource(s), %d internal name(s) leaked, %d third-party%s." % (
        hl_n["client"], hl_n["cloud"], hl_n["internal"], hl_n["third-party"],
        " — see Referenced hosts" if hl_main else "")))

if own_rows:
    _parts = ["%d %s" % (own_n[c], OWN_CLASS[c].lower()) for c in OWN_ORDER if own_n[c]]
    coverage_notes.append(("Target ownership",
        "%s%s." % (", ".join(_parts),
                   " — see Target ownership" if own_flagged else "")))

# ---- subdomain discovery (external profile + --domains) -----------------
subs_on = E("REPORT_SUBS_ENABLED", "0") == "1"
subs = {"domains": E("REPORT_SUBS_DOMAINS", "").split(),
        "inscope": [], "outscope": [], "unresolved": [],
        "identified": 0, "web": [], "findings": {s: [] for s in SEV_ORDER}, "ftotal": 0}

def _read_pairs(path):
    rows = []
    if path and os.path.isfile(path):
        with open(path, "r", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                parts = line.split("\t", 1)
                rows.append((parts[0], parts[1].replace("\t", " — ") if len(parts) > 1 else ""))
    return rows

if subs_on:
    subs["inscope"]    = _read_pairs(E("REPORT_SUBS_INSCOPE", ""))
    scope_matches_path = E("REPORT_SUBS_SCOPE_MATCHES", "")
    scope_matches = dict(_read_pairs(scope_matches_path))
    subs["matches_recorded"] = os.path.isfile(scope_matches_path)
    subs["matched_count"] = sum(bool(scope_matches.get(name)) for name, _ in subs["inscope"])
    subs["outscope"]   = _read_pairs(E("REPORT_SUBS_OUTSCOPE", ""))
    subs["unresolved"] = _read_pairs(E("REPORT_SUBS_UNRESOLVED", ""))
    sa = E("REPORT_SUBS_ALL", "")
    if sa and os.path.isfile(sa):
        with open(sa, "r", errors="replace") as f:
            subs["identified"] = sum(1 for ln in f if ln.strip())
    # in-scope subdomain live web services (httpx_subs.txt)
    import re as _re
    hs = E("REPORT_SUBS_HTTPX", "")
    if hs and os.path.isfile(hs):
        with open(hs, "r", errors="replace") as f:
            for line in f:
                line = _re.sub(r"\x1b\[[0-9;]*m", "", line.rstrip("\n"))
                if not line.strip():
                    continue
                url = line.split()[0]
                g = _re.findall(r"\[([^\]]*)\]", line)
                subs["web"].append((url, g[0] if len(g) > 0 else "",
                                    g[1] if len(g) > 1 else "", g[2] if len(g) > 2 else ""))
    # in-scope subdomain nuclei findings (nuclei_subs.jsonl)
    sj = E("REPORT_SUBS_NUCLEI", "")
    if sj and os.path.isfile(sj):
        if True:
            for o in iter_json(sj):
                inf = o.get("info", {}) or {}
                sev = (inf.get("severity") or "unknown").lower()
                if sev not in subs["findings"]:
                    sev = "unknown"
                nm = inf.get("name") or o.get("template-id") or o.get("templateID") or "(unnamed)"
                mt = o.get("matched-at") or o.get("matched_at") or o.get("host") or ""
                tid = o.get("template-id") or o.get("templateID") or ""
                cl = inf.get("classification") or {}
                subs["findings"][sev].append({"name": nm, "matched": mt, "tid": tid, "verdict": "",
                                              "cvss": cl.get("cvss-score") if cl.get("cvss-score") not in (None, "") else "",
                                              "vector": cl.get("cvss-metrics") or "",
                                              "cve": (", ".join(cl.get("cve-id")) if isinstance(cl.get("cve-id"), list) else str(cl.get("cve-id") or "")).upper(),
                                              "cwe": (", ".join(cl.get("cwe-id")) if isinstance(cl.get("cwe-id"), list) else str(cl.get("cwe-id") or "")).upper(),
                                              "desc": (inf.get("description") or "").strip(), "fix": (inf.get("remediation") or "").strip(),
                                              "refs": [str(r) for r in ([inf.get("reference")] if isinstance(inf.get("reference"), str) else (inf.get("reference") or [])) if r][:5]})
    subs["ftotal"] = sum(len(subs["findings"][s]) for s in SEV_ORDER)
    # v4.10: prefer the canonical subs findings (fingerprints + evidence refs).
    if any(subs_can[s] for s in SEV_ORDER):
        subs["findings"] = subs_can
        subs["ftotal"] = sum(len(subs_can[s]) for s in SEV_ORDER)

# =========================================================================
#  Markdown
# =========================================================================
def md_escape(s):
    return (s or "").replace("|", "\\|")

ml = []
w = ml.append
def md_groups(groups, counts, show_verdict, hlevel="###"):
    w("Counts by severity: " + ", ".join("**%s** %d" % (s, counts[s]) for s in SEV_ORDER if counts[s]))
    w("")
    w("| Severity | Finding | CVSS | CVE | Instances |" + (" Verdicts |" if show_verdict else ""))
    w("|---|---|---:|---|---:|" + ("---|" if show_verdict else ""))
    for s in SEV_ORDER:
        for g in groups[s]:
            vs = ""
            if show_verdict:
                vc = {}
                for inst in g["affected"]:
                    v = inst["v"]
                    if v: vc[v] = vc.get(v, 0) + 1
                vs = " %s |" % md_escape(", ".join("%s %d" % (v, vc[v]) for v in ordered_verdicts(vc)))
            w("| %s | %s (`%s`) | %s | %s | %d |%s" % (s, md_escape(g["name"]), md_escape(g["tid"]), g["cvss"] if g["cvss"] != "" else "–",
                                                     md_escape(g["cve"]) or "–", len(g["affected"]), vs))
    w("")
    for s in SEV_ORDER:
        for g in groups[s]:
            w("%s [%s] %s" % (hlevel, s.capitalize(), g["name"]))
            w("")
            meta_ = ["**Template:** `%s`" % md_escape(g["tid"])]
            if g["cvss"] != "": meta_.append("**CVSS:** %s%s" % (g["cvss"], (" (`%s`)" % g["vector"]) if g["vector"] else ""))
            if g["cve"]: meta_.append("**CVE:** %s" % md_escape(g["cve"]))
            if g["cwe"]: meta_.append("**CWE:** %s" % md_escape(g["cwe"]))
            w(" · ".join(meta_))
            w("")
            if g["desc"]: w("**Description.** " + g["desc"].replace("\n", " ")); w("")
            if g.get("affected") and "src" in g:
                _cl, _todo = confidence_line(g)
                w("**Confidence.** " + md_escape(_cl) + ((" **To confirm:** " + md_escape(_todo)) if _todo else "")); w("")
                w("**Why this rating.** " + md_escape(rating_line(g, s))); w("")
            w("**Remediation.** " + (g["fix"].replace("\n", " ") if g["fix"] else "_No remediation text in the template; see the references, and patch, reconfigure or remove the affected component._"))
            w("")
            if g.get("affected") and "src" in g:
                _rt = [retest(g, i) for i in g["affected"]]
                _cmds = [c for c, _ in _rt if c]
                w("**To close.** Closed when %s." % md_escape(_rt[0][1]) + (" Retest:" if _cmds else " Re-run the same check after the fix."))
                w("")
                if _cmds:
                    w("```bash"); [w(c) for c in _cmds[:5]]; w("```")
                    if len(_cmds) > 5: w("_%d more retest command(s) in `exports/closure-tracker.csv`._" % (len(_cmds) - 5))
                    w("")
            if g["refs"]:
                w("**References:** " + " · ".join(g["refs"])); w("")
            w("**Affected (%d):**" % len(g["affected"]))
            w("")
            for inst in g["affected"][:200]:
                extra = []
                if inst["v"]: extra.append("_%s_" % inst["v"])
                if inst.get("ev"): extra.append("evidence: `%s`" % md_escape(inst["ev"]))
                if inst.get("shot"): extra.append("screenshot: `%s`" % md_escape(inst["shot"]))
                w("- %s%s" % (md_escape(inst["m"]), (" — " + " · ".join(extra)) if extra else ""))
            if len(g["affected"]) > 200: w("- … %d more (see exports/findings.csv)" % (len(g["affected"]) - 200))
            w("")

if logo_data_uri:
    w('<img src="report-logo.png" alt="R3conForg3 logo" width="192">')
    w("")
w("# %s" % meta["engagement"])
w("")
w("Security reconnaissance report")
if meta["client_name"]:  w("")
if meta["client_name"]:  w("**Client:** %s  " % meta["client_name"])
if meta["assessor"]:     w("**Assessor:** %s  " % meta["assessor"])
w("**Date:** %s  " % meta["when"])
w("**Run ID:** %s" % meta["run"])
w("")
w("- **Profile:** %s" % (meta["profile"] or "internal"))
if meta["scope_summary"]: w("- **Scope (summary):** %s" % meta["scope_summary"])
w("- **Scope (targets):** `%s`" % meta["scope"])
w("- **Operator:** %s" % meta["operator"])
for label, value in network_path.items():
    w("- **%s** %s" % (label, md_escape(html.escape(value, quote=False))))
w("- **Command:** `%s`" % meta["command"])
w("- **Pipeline:** r3conforg3.sh %s" % meta["version"])
if meta["nmap_set"] or meta["nuc_rates"]:
    w("- **Tuning:** nmap %s · nuclei %s, default-login %s" % (meta["nmap_set"], meta["nuc_rates"], meta["nuc_dl"]))
if excl_note:
    w("- **Excluded (do-not-touch):** %s" % excl_note)
w("")
w("> For AUTHORIZED security testing only (%s engagement profile)." % (meta["profile"] or "internal"))
w("")

# ---- Executive summary (one page, derived from the findings) ------------
w("## Executive summary")
w("")
w("**Overall posture: %s.** %s" % (POSTURE, POSTURE_LINE))
w("")
if RATING_NOTE:
    w("_%s_" % md_escape(RATING_NOTE))
    w("")
_rollup = ", ".join("**%s** %d" % (s, _all_counts[s]) for s in SEV_ORDER if _all_counts[s]) or "no findings"
w("Findings by severity: %s." % _rollup)
if source_counts:
    w("")
    w("Findings by source: " + ", ".join("%s %d" % (md_escape(source), count)
                                      for source, count in sorted(source_counts.items())) + ".")
if coverage_notes:
    w("")
    w("**Recorded coverage**")
    w("")
    for label, detail in coverage_notes:
        w("- **%s:** %s" % (label, md_escape(detail)))
if diff and (diff.get("categories", {}).get("findings") or {}).get("compared"):
    _fd = diff["categories"]["findings"]
    w("")
    w("Since the previous run (`%s`): **%d new**, **%d no longer observed**, **%d still observed**."
      % (diff.get("previous", ""), len(_fd["new"]), len(_fd["gone"]), len(_fd["still"]) if isinstance(_fd["still"], list) else _fd["still"]))
w("")
w("**Top risks:**")
w("")
if top_risks:
    for i, (s, line) in enumerate(top_risks, 1):
        w("%d. %s" % (i, md_escape(line)))
else:
    w("_No ranked risks — no critical/high/medium/low findings were reported._")
w("")

if stage_status:
    w("## Scan coverage")
    w("")
    w("What ran, what did not, and why. A stage that is off, skipped or partial did not clear its checks: they are absent from the findings.")
    w("")
    w("| Stage | Status | Reason |")
    w("|---|---|---|")
    for _label, _state, _reason in stage_status:
        w("| %s | %s | %s |" % (md_escape(_label), _state, md_escape(_reason) or "–"))
    w("")
    if target_gaps:
        w("**Targets not fully tested**")
        w("")
        w("| Target | Why |")
        w("|---|---|")
        for _t, _r in target_gaps[:300]:
            w("| %s | %s |" % (md_escape(_t), md_escape(_r)))
        if len(target_gaps) > 300: w(""); w("_… %d more._" % (len(target_gaps) - 300))
        w("")

if discovery:
    w("## Host and service discovery")
    w("")
    w(discovery["sentence"])
    w("")
    if service_families:
        def service_cell(value):
            value = html.escape(value, quote=False).replace("\r", " ").replace("\n", " ")
            return re.sub(r"([\\|`*_\[\]~])", r"\\\1", value)

        w("| Service family | Open endpoints | Services (endpoint counts) |")
        w("|---|---:|---|")
        for family, services in service_families.items():
            service_list = ", ".join("%s (%d)" % (service_cell(name), count) for name, count in services.items())
            w("| %s | %d | %s |" % (service_cell(family), sum(services.values()), service_list))
        w("")

w("## At a glance")
w("")
if os.path.isfile(os.path.join(summary_dir, "stages", "index.md")):
    w("[Consolidated stage reports](stages/index.md)")
    w("")
inventory_links = [(name, path) for name, path in (
    ("Windows identity and management", "windows-infrastructure.md"),
    ("Mail transport", "mail-transport.md"),
    ("VPN and remote access", "vpn-remote-access.md"),
    ("Service inventory CSV", "service-inventory.csv"),
    ("Service playbook analyst queue", "analyst-queue.md"),
) if os.path.isfile(os.path.join(summary_dir, "stages", path))]
if inventory_links:
    w("Service inventories from saved observations: " + " · ".join(
        "[%s](stages/%s)" % (name, path) for name, path in inventory_links))
    w("")
potential_cves_path = os.path.join(summary_dir, "stages", "potential-cves.md")
potential_cves_available = os.path.isfile(potential_cves_path)
potential_cves_status = "See saved lookup"
if potential_cves_available:
    try:
        with open(potential_cves_path, encoding="utf-8") as lookup_report:
            for _ in range(5):
                line = lookup_report.readline(512)
                if line.startswith("**Status:** "):
                    potential_cves_status = line.split("**Status:** ", 1)[1].strip()
                    break
                if not line:
                    break
    except (OSError, ValueError):
        pass
    w("[Potential CVEs from NVD](stages/potential-cves.md) · %s · patch status unverified" %
      md_escape(potential_cves_status))
    w("")
w("| Metric | Count |")
w("|---|---:|")
if not discovery:
    w("| Hosts with open ports | %d |" % sum(bool(x["ports"]) for x in hosts))
    w("| Open services | %d |" % sum(len(x["ports"]) for x in hosts))
w("| Live web services (httpx) | %d |" % len(web))
if waf_count:
    w("| &nbsp;&nbsp;↳ behind a WAF/CDN block (coverage gap) | %d |" % waf_count)
w("| Screenshots (gowitness) | %d |" % len(shots))
w("| Findings across all stages | %d |" % sum(_all_counts.values()))
w("| Main Nuclei findings | %d |" % source_counts.get("Main Nuclei", 0))
w("| TLS & header observations | %d |" % ctotal)
w("| Notable exposures | %d |" % len(notable))
if subs_on:
    w("| Subdomains identified | %d |" % subs["identified"])
    w("| Subdomains in scope | %d |" % len(subs["inscope"]))
    w("| Subdomains out of scope | %d |" % len(subs["outscope"]))
    w("| Subdomain web findings | %d |" % subs["ftotal"])
w("")
w("### Tool versions")
w("")
for k in ("nmap", "httpx", "nuclei", "nuclei-templates", "gowitness", "tlsx"):
    w("- **%s:** %s" % (k, tools[k]))
w("")
if exports:
    w("Spreadsheet exports in `exports/`: " + ", ".join("`%s`" % x for x in exports))
    w("")

if diff:
    w("## Changes since previous run")
    w("")
    w("Compared with run `%s`.%s Full lists: `diff.md`, `diff.json`, `exports/changes.csv`." % (diff.get("previous", ""),
      (" **Scope changed** (was `%s`) — hosts outside either scope show as new or gone." % md_escape(diff.get("previous_scope", ""))) if diff.get("previous_scope") != diff.get("current_scope") else ""))
    w("")
    w("| Category | New | Gone | Unchanged |")
    w("|---|---:|---:|---:|")
    for cat, c in diff.get("categories", {}).items():
        if not c.get("compared"): w("| %s | – | – | not compared (%s) |" % (DIFF_TITLE.get(cat, cat), c.get("reason", "")))
        else: w("| %s | %d | %d | %d |" % (DIFF_TITLE.get(cat, cat), len(c["new"]), len(c["gone"]), len(c["still"]) if isinstance(c["still"], list) else c["still"]))
    w("")
    for cat in ("findings", "checks"):
        c = diff.get("categories", {}).get(cat) or {}
        if not c.get("compared"): continue
        for kind, head in (("new", "New"), ("gone", "No longer observed")):
            if c.get(kind):
                w("**%s — %s (%d)**" % (DIFF_TITLE[cat], head, len(c[kind])))
                w("")
                for x in c[kind][:50]: w("- " + md_escape(x["label"]))
                if len(c[kind]) > 50: w("- … %d more in diff.md" % (len(c[kind]) - 50))
                w("")
    for cat in ("hosts", "services", "web"):
        c = diff.get("categories", {}).get(cat) or {}
        if c.get("compared") and (c.get("new") or c.get("gone")):
            w("**%s:** new %s · gone %s" % (DIFF_TITLE[cat], ", ".join(md_escape(x["key"]) for x in c["new"][:30]) or "none",
                                            ", ".join(md_escape(x["key"]) for x in c["gone"][:30]) or "none"))
            w("")

_ext = E("REPORT_PROFILE", "") == "external"
NOTABLE_H = "Notable internet exposure" if _ext else "Notable internal exposure"
NOTABLE_T = ("Sensitive services reachable from the internet. Each is also recorded as a finding (v4.16)." if _ext
             else "Services that typically warrant a closer look on an internal network. Cleartext remote-access protocols are also recorded as findings (v4.16).")
if notable:
    w("## " + NOTABLE_H)
    w("")
    w(NOTABLE_T)
    w("")
    w("| Host | Port | Service | Details |")
    w("|---|---|---|---|")
    for addr, port, label, desc in notable:
        w("| %s | %s | %s | %s |" % (addr, port, md_escape(label), md_escape(desc)))
    w("")

if own_rows:
    w("## Target ownership")
    w("")
    w(md_escape(OWN_INTRO))
    w("")
    w("Summary: " + ", ".join("**%s** %d" % (OWN_CLASS[c], own_n[c]) for c in OWN_ORDER if own_n[c]) + ".")
    w("")
    w("| Target | Address | Result | Registered to | Network | Country | Note |")
    w("|---|---|---|---|---|---|---|")
    for r in own_rows[:300]:
        w("| %s | %s | %s | %s | %s | %s | %s |" % (md_escape(r[0]), md_escape(r[1]),
          md_escape(OWN_CLASS[r[2]] + (" (%s)" % r[3] if r[3] else "")), md_escape(_own_who(r)),
          md_escape(r[6] or r[4]), md_escape(r[7]), md_escape(r[9])))
    if len(own_rows) > 300:
        w("")
        w("_%d more row(s) in `ownership.tsv`._" % (len(own_rows) - 300))
    w("")

if hl_main or hl_third:
    w("## Referenced hosts not in scope")
    w("")
    w(md_escape(HL_INTRO))
    w("")
    w("Summary: " + ", ".join("**%s** %d" % (HL_CAT[c], hl_n[c]) for c in HL_CAT if hl_n[c]) + ".")
    w("")
    if hl_main:
        w("| Host | Type | Found in | Seen | First seen at | Note |")
        w("|---|---|---|---|---|---|")
        for r in hl_main[:200]:
            w("| %s | %s | %s | %s | %s | %s |" % (md_escape(r[0]), md_escape(HL_CAT[r[1]]), md_escape(_hl_src(r)),
              md_escape(r[4]), md_escape(r[5]), md_escape(r[6])))
        if len(hl_main) > 200:
            w("")
            w("_%d more row(s) in `host_leads.tsv`._" % (len(hl_main) - 200))
        w("")
    if hl_third:
        w("Third-party hosts referenced (most frequent first, not individually reviewed): " +
          ", ".join("`%s`" % md_escape(r[0]) for r in hl_third[:25]) +
          (" and %d more in `host_leads.tsv`." % (len(hl_third) - 25) if len(hl_third) > 25 else "."))
        w("")

if subs_on:
    w("## Subdomain discovery (external)")
    w("")
    w("Passive enumeration of seed domain(s) `%s`. Scope matches are based on IPv4 DNS answers at enumeration time. "
      "See the web results below for observed coverage."
      % md_escape(" ".join(subs["domains"])))
    w("")
    w("| Metric | Count |")
    w("|---|---:|")
    w("| Identified | %d |" % subs["identified"])
    w("| In scope | %d |" % len(subs["inscope"]))
    if subs["matches_recorded"]:
        w("| Subdomains with recorded IPv4 scope matches | %d |" % subs["matched_count"])
    w("| Out of scope (reported only) | %d |" % len(subs["outscope"]))
    w("| Unresolved / wildcard | %d |" % len(subs["unresolved"]))
    w("")
    w("### In-scope subdomains")
    w("")
    if subs["inscope"]:
        w("| Subdomain | DNS IPv4 answers after wildcard filtering | IPv4 answers matching target scope |")
        w("|---|---|---|")
        for name, ips in subs["inscope"]:
            w("| %s | %s | %s |" % (md_escape(name), md_escape(ips),
                                     md_escape(scope_matches.get(name) or "Unavailable in saved run")))
    else:
        w("_None in scope._")
    w("")
    w("### Out-of-scope subdomains (NOT scanned)")
    w("")
    if subs["outscope"]:
        w("| Subdomain | A record(s) |")
        w("|---|---|")
        for name, ips in subs["outscope"]:
            w("| %s | %s |" % (md_escape(name), md_escape(ips)))
    else:
        w("_None._")
    w("")
    if subs["unresolved"]:
        w("### Unresolved / wildcard subdomains (NOT scanned)")
        w("")
        for name, note in subs["unresolved"]:
            w("- %s%s" % (md_escape(name), (" _(%s)_" % md_escape(note)) if note else ""))
        w("")
    w("### In-scope subdomain live web services (httpx)")
    w("")
    if subs["web"]:
        w("| URL | Status | Title | Tech |")
        w("|---|---|---|---|")
        for url, status, title, tech in subs["web"]:
            st = status + (" · ⚠ WAF/edge block" if waf_blocked(status, title, tech) else "")
            w("| %s | %s | %s | %s |" % (md_escape(url), md_escape(st), md_escape(title), md_escape(tech)))
    else:
        w("_None._")
    w("")
    w("### In-scope subdomain nuclei findings")
    w("")
    if subs["ftotal"] == 0:
        w("_No findings reported._")
        w("")
    else:
        md_groups(group_findings(subs["findings"]), {x: len(subs["findings"][x]) for x in SEV_ORDER}, False, "####")
    w("")

w("## Findings by severity")
w("")
if ftotal == 0:
    w("_No findings reported._")
    w("")
else:
    if vcounts:
        w("Verification: " + ", ".join("**%s** %d" % (v, vcounts[v]) for v in ordered_verdicts(vcounts)))
        w("")
        w("_confirmed_ = critical/high reproduced by a second nuclei run · "
          "_needs manual check_ = the template matched on a version number only (no exploit evidence) · "
          "_not reproduced_ = critical/high that did not hit again (possible false positive) · "
          "_detected_ = single pass, not re-checked.")
        w("")
    md_groups(fgroups, fcounts, bool(vcounts))

if verify_queue:
    w("## Findings awaiting confirmation")
    w("")
    w("These findings are not established yet: the check matched on a version only, could not decide, did not reproduce, or found a secret that was not tested live. They remain in the findings above. Except for unverified secrets (a leaked key is treated as a risk until shown otherwise), they do not set the overall rating. Each needs the step shown before it is treated as established or dropped.")
    w("")
    w("| Severity | Finding | Target | Verdict | What to do |")
    w("|---|---|---|---|---|")
    for _s, _g, _i, _step in verify_queue[:300]:
        w("| %s | %s | %s | %s | %s |" % (_s, md_escape(_g["name"]), md_escape(_i.get("target") or _i["m"]), md_escape(_i["v"]), md_escape(_step)))
    if len(verify_queue) > 300: w("")
    if len(verify_queue) > 300: w("_… %d more in `exports/closure-tracker.csv` (confidence column)._" % (len(verify_queue) - 300))
    w("")

w("## TLS & security headers")
w("")
if tls_overlaps:
    w(tls_note + " [Consolidated TLS stage report](stages/tls-headers.md).")
    w("")
if not cj or not os.path.isfile(cj):
    w("_Not run._")
    w("")
elif ctotal == 0:
    w("_No TLS or header issues found._")
    w("")
else:
    w("Passive checks: TLS versions, cipher and certificate (tlsx), and the response headers httpx already fetched. %d issue(s) across %d check(s)." % (ctotal, cgroups_n))
    w("")
    w("| Severity | Check | CWE | Affected |")
    w("|---|---|---|---:|")
    for s in SEV_ORDER:
        for g in checks[s]:
            w("| %s | %s | %s | %d |" % (s, md_escape(g["name"]), md_escape(g["cwe"]), len(g["affected"])))
    w("")
    for s in SEV_ORDER:
        for g in checks[s]:
            w("### [%s] %s" % (s.capitalize(), g["name"]))
            w("")
            w("**Check:** `%s`%s" % (g["id"], (" · **CWE:** %s" % g["cwe"]) if g["cwe"] else ""))
            w("")
            w("**Description.** " + g["desc"]); w("")
            w("**Remediation.** " + g["fix"]); w("")
            w("**Affected (%d):**" % len(g["affected"]))
            w("")
            for t, d in g["affected"][:200]: w("- %s — %s" % (md_escape(t), md_escape(d)))
            if len(g["affected"]) > 200: w("- … %d more (see exports/checks.csv)" % (len(g["affected"]) - 200))
            w("")

w("## Live web services (httpx)")
w("")
if not web:
    w("_None._")
    w("")
else:
    w("| URL | Status | Title | Tech |")
    w("|---|---|---|---|")
    for url, status, title, tech in web:
        st = status + (" · ⚠ WAF/edge block" if waf_blocked(status, title, tech) else "")
        w("| %s | %s | %s | %s |" % (md_escape(url), md_escape(st), md_escape(title), md_escape(tech)))
    w("")
    if waf_count:
        w("> ⚠ **%d host(s) returned a WAF/CDN block or challenge page** (block status code + an edge "
          "signature in the title or technology). The application behind the WAF was not reached by the "
          "unauthenticated probe — treat these as a coverage gap, not as \"no service\"." % waf_count)
        w("")

w("## Hosts and open services")
w("")
if not hosts:
    w("_No hosts with open ports were found._")
    w("")
else:
    for h in hosts:
        label = h["addr"]
        if h["names"]:
            label += " (%s)" % ", ".join(h["names"])
        w("### %s" % label)
        if h["os"]:
            w("")
            w("- OS guess: %s" % h["os"])
        w("")
        w("| Port | Proto | Service | Product | Version |")
        w("|---|---|---|---|---|")
        for p in h["ports"]:
            w("| %s | %s | %s | %s | %s |" % (p["port"], p["proto"],
              md_escape(p["name"]), md_escape(p["product"]), md_escape(p["version"])))
        w("")
        scripts = list(h["hostscripts"]) + [(sid, out) for p in h["ports"] for (sid, out) in p.get("scripts", [])]
        if scripts:
            w("NSE script output:")
            w("")
            w("```")
            for sid, out in scripts:
                w("[%s]" % sid)
                for ln in out.splitlines():
                    w("  " + ln)
            w("```")
            w("")

w("## Screenshots (gowitness)")
w("")
if gw_db and os.path.isfile(gw_db):
    w("- SQLite DB: `%s`" % rel(gw_db))
if not shots:
    w("_No screenshots captured._")
    w("")
else:
    w("%d screenshot(s) under `%s`:" % (len(shots), rel(gw_dir)))
    w("")
    for s in shots:
        w("- `%s`" % rel(s))
    w("")

w("## Appendix — methodology")
w("")
w("Configured methods for the %s profile. See the stage reports for recorded coverage, skips, and errors." % (meta["profile"] or "internal"))
if meta["method_note"]:
    w("")
    w(meta["method_note"])
w("")
for title, text in METHOD:
    w("- **%s.** %s" % (title, text))
w("")
w("### Severity & verification")
w("")
w("Severities are taken from the matched templates/checks. For critical/high nuclei matches, _confirmed_ means a second pass reproduced the result; _needs manual check_ means the template matched on a version number only; _not reproduced_ means the re-check did not hit again (possible false positive). Exposed secrets are marked _confirmed (secret)_ when the detector verified them live, otherwise _secret (unverified)_.")
w("")
w("### Evidence")
w("")
w("Each finding carries a stable fingerprint ID and, where the tools captured it, an evidence file (`evidence/<id>.txt`: request/response, matcher and extracted output) and a screenshot. The full structured model is in `findings.json`; spreadsheet exports are in `exports/`.")
w("")
w("### Audit trail")
w("")
w("`activity.log` records tool commands with timing, the configured local source address, stage, targets, command and exit code. The log appends across resumes.")
w("")

w("---")
w("")
w("_Generated by R3conForg3 %s. Raw per-tool outputs remain in the run folders alongside this report._" % meta["version"])

with open(md_path, "w") as f:
    f.write("\n".join(ml) + "\n")

# =========================================================================
#  HTML (self-contained: inline CSS, no external/CDN assets)
# =========================================================================
def h(s):
    return html.escape(s or "")

SEV_COLOR = {
    "critical": "#b4232a", "high": "#d14b47", "medium": "#d9a441",
    "low": "#5a8fd6", "info": "#7a8aa0", "unknown": "#8894a6",
}
VCOL = {"confirmed (default login)": "#7f1d1d", "confirmed (secret)": "#7f1d1d", "confirmed (takeover)": "#7f1d1d", "confirmed (enumerated)": "#b91c1c", "secret (unverified)": "#a16207", "confirmed": "#b91c1c", "needs manual check": "#b45309", "verify": "#b45309", "version-match (verify)": "#b45309", "unverified (content)": "#a16207", "not reproduced": "#6b7280", "detected": "#2563eb", "default page (exposed)": "#64748b"}
def pill(sev): return "<span class='pill' style='background:%s'>%s</span>" % (SEV_COLOR.get(sev, "#999"), h(sev))
def h_groups(groups, counts, show_verdict):
    a("<p>")
    for s in SEV_ORDER:
        if counts[s]:
            a("<span class='pill' style='background:%s'>%s %d</span> " % (SEV_COLOR[s], h(s), counts[s]))
    a("</p>")
    a("<table class='sevrow'><tr><th>Severity</th><th>Finding</th><th>CVSS</th><th>CVE</th><th>Instances</th>%s</tr>" % ("<th>Verdicts</th>" if show_verdict else ""))
    for s in SEV_ORDER:
        for g in groups[s]:
            vtd = ""
            if show_verdict:
                vc = {}
                for inst in g["affected"]:
                    v = inst["v"]
                    if v: vc[v] = vc.get(v, 0) + 1
                vtd = "<td>%s</td>" % " ".join("<span class='pill' style='background:%s'>%s %d</span>" % (VCOL.get(v, "#6b7280"), h(v), vc[v]) for v in ordered_verdicts(vc))
            a("<tr><td>%s</td><td>%s<br><code class='muted'>%s</code></td><td>%s</td><td>%s</td><td>%d</td>%s</tr>"
              % (pill(s), h(g["name"]), h(g["tid"]), h(str(g["cvss"])) if g["cvss"] != "" else "–", h(g["cve"]) or "–", len(g["affected"]), vtd))
    a("</table>")
    for s in SEV_ORDER:
        for g in groups[s]:
            a("<details class='fd'><summary>%s <b>%s</b> <span class='muted'>· %d instance(s)%s</span></summary>"
              % (pill(s), h(g["name"]), len(g["affected"]), (" · CVSS %s" % h(str(g["cvss"]))) if g["cvss"] != "" else ""))
            kv = [("Template", "<code>%s</code>" % h(g["tid"]))]
            if g["cvss"] != "": kv.append(("CVSS", h(str(g["cvss"])) + ((" <code>%s</code>" % h(g["vector"])) if g["vector"] else "")))
            if g["cve"]: kv.append(("CVE", h(g["cve"])))
            if g["cwe"]: kv.append(("CWE", h(g["cwe"])))
            a("<p class='muted'>%s</p>" % " · ".join("%s: %s" % (k, v) for k, v in kv))
            if g["desc"]: a("<p><b>Description.</b> %s</p>" % h(g["desc"]))
            if g.get("affected") and "src" in g:
                _cl, _todo = confidence_line(g)
                a("<p><b>Confidence.</b> %s%s</p>" % (h(_cl), (" <b>To confirm:</b> " + h(_todo)) if _todo else ""))
                a("<p><b>Why this rating.</b> %s</p>" % h(rating_line(g, s)))
            a("<p><b>Remediation.</b> %s</p>" % (h(g["fix"]) if g["fix"] else "<span class='muted'>No remediation text in the template; see the references, and patch, reconfigure or remove the affected component.</span>"))
            if g.get("affected") and "src" in g:
                _rt = [retest(g, i) for i in g["affected"]]
                _cmds = [c for c, _ in _rt if c]
                a("<p><b>To close.</b> Closed when %s.%s</p>" % (h(_rt[0][1]), " Retest:" if _cmds else " Re-run the same check after the fix."))
                if _cmds:
                    a("<pre>%s</pre>" % h("\n".join(_cmds[:5])))
                    if len(_cmds) > 5: a("<p class='muted'>%d more retest command(s) in exports/closure-tracker.csv.</p>" % (len(_cmds) - 5))
            if g["refs"]:
                a("<p><b>References.</b> %s</p>" % " · ".join("<a href='%s'>%s</a>" % (h(r), h(r)) for r in g["refs"]))
            # evidence gallery for this group's instances (screenshots, if any)
            _shots = [inst["shot"] for inst in g["affected"] if inst.get("shot")]
            if _shots:
                a("<div class='gallery'>")
                for sp in _shots[:12]:
                    a("<figure><a href='%s'><img src='%s' alt='evidence screenshot' loading='lazy'></a><figcaption>%s</figcaption></figure>" % (h(sp), h(sp), h(os.path.basename(sp))))
                a("</div>")
            a("<table><tr><th>Affected</th>%s<th>Evidence</th></tr>" % ("<th>Verdict</th>" if show_verdict else ""))
            for inst in g["affected"][:500]:
                vcell = ("<td>%s</td>" % (("<span class='pill' style='background:%s'>%s</span>" % (VCOL.get(inst["v"], "#6b7280"), h(inst["v"]))) if inst["v"] else "")) if show_verdict else ""
                ecell = []
                if inst.get("ev"): ecell.append("<a href='%s'>request/response</a>" % h(inst["ev"]))
                if inst.get("shot"): ecell.append("<a href='%s'>screenshot</a>" % h(inst["shot"]))
                if inst.get("extracted"): ecell.append("<span class='muted'>extracted: %s</span>" % h(", ".join(str(x) for x in inst["extracted"][:5])))
                a("<tr><td>%s</td>%s<td>%s</td></tr>" % (h(inst["m"]), vcell, " · ".join(ecell) or "<span class='muted'>—</span>"))
            a("</table></details>")

parts = []
a = parts.append
a("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
a("<meta name='viewport' content='width=device-width, initial-scale=1'>")
a("<title>%s — recon report</title>" % h(meta["engagement"]))
a("""<style>
/* Dark teal-on-navy theme. Screen is always dark; @media print flips to a clean
   ink-on-white layout so the PDF/printed deliverable stays legible and cheap to ink. */
:root{
  --bg:#0b1322;--bg2:#0d172a;--panel:#14203a;--panel2:#1a2a49;
  --ink:#e9eff8;--mut:#93a6c2;--line:#27354f;
  --acc:#5fe3cf;--acc-ink:#062b27;
  --sev-critical:#b4232a;--sev-high:#d14b47;--sev-medium:#d9a441;--sev-low:#5a8fd6;--sev-info:#7a8aa0;--sev-unknown:#8894a6;
}
*{box-sizing:border-box}
body{margin:0;background:linear-gradient(180deg,var(--bg) 0%,var(--bg2) 100%);background-attachment:fixed;color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;}
.wrap{max-width:1040px;margin:0 auto;padding:28px 16px 80px;}
h1{font-size:30px;line-height:1.15;margin:0 0 4px;color:var(--acc);letter-spacing:.2px;font-weight:800;}
h2{font-size:20px;margin:34px 0 12px;padding-bottom:6px;border-bottom:2px solid var(--line);color:var(--acc);font-weight:700;}
h3{font-size:16px;margin:22px 0 8px;color:var(--acc);font-weight:700;}
.meta{color:var(--mut);font-size:13px;margin:0 0 6px;}
.meta code{color:var(--ink);}
.banner{background:rgba(209,75,71,.14);border:1px solid rgba(209,75,71,.45);color:var(--ink);padding:10px 14px;border-radius:8px;margin:14px 0;font-size:14px;}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0;}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 14px;text-align:center;}
.card .n{font-size:30px;font-weight:800;color:var(--acc);line-height:1;}
.card .l{margin-top:6px;color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.05em;}
table{width:100%;border-collapse:collapse;margin:8px 0 4px;font-size:14px;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden;}
th,td{text-align:left;padding:8px 11px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word;}
th{background:rgba(95,227,207,.07);color:var(--mut);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em;}
tr:last-child td{border-bottom:none;}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
pre{background:var(--bg2);border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;font-size:12.5px;}
.pill{display:inline-block;padding:2px 9px;border-radius:6px;color:#fff;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;vertical-align:middle;}
.sevrow td:first-child{white-space:nowrap;}
a{color:var(--acc);text-underline-offset:2px;}
a:hover{text-decoration:underline;}
.tools{color:var(--mut);font-size:13px;}
.gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px;margin:12px 0;}
.gallery figure{margin:0;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:6px;}
.gallery img{width:100%;height:150px;object-fit:cover;border-radius:5px;background:#000;}
.gallery figcaption{font-size:11px;color:var(--mut);word-break:break-all;margin-top:4px;}
.muted{color:var(--mut);}
/* Collapsibles with an explicit +/- toggle instead of the default disclosure triangle. */
details.fd{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px 12px;margin:8px 0;}
details.fd>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:8px;padding-left:2px;}
details.fd>summary::-webkit-details-marker{display:none;}
details.fd>summary::before{content:"+";flex:0 0 auto;width:18px;height:18px;line-height:16px;text-align:center;border:1px solid var(--acc);border-radius:5px;color:var(--acc);font-weight:700;font-size:14px;}
details.fd[open]>summary::before{content:"\\2212";}
details.fd>summary:hover::before{background:rgba(95,227,207,.14);}
details.fd p{margin:8px 0;font-size:14px;}
.cover{display:flex;align-items:center;gap:16px;margin:0 0 6px;}
.cover img{max-height:64px;max-width:220px;object-fit:contain;border-radius:6px;background:#fff;padding:4px;}
.posture{display:inline-block;padding:3px 12px;border-radius:6px;color:#fff;font-weight:700;font-size:14px;text-transform:uppercase;letter-spacing:.03em;}
.exec{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--acc);border-radius:12px;padding:16px 20px;margin:14px 0;}
.exec h2{border:none;margin:0 0 8px;}
.exec ol{margin:8px 0 0;padding-left:20px;}
.exec ol li{margin:6px 0;}
/* Severity breakdown bar chart (exec summary). */
.sevbars{margin:12px 0 4px;max-width:560px;}
.sevbar{display:grid;grid-template-columns:72px 1fr 28px;align-items:center;gap:10px;margin:7px 0;}
.sevbar .lab{font-size:13px;font-weight:600;color:var(--ink);}
.sevbar .track{background:var(--bg2);border:1px solid var(--line);border-radius:999px;height:14px;overflow:hidden;}
.sevbar .fill{height:100%;border-radius:999px;min-width:3px;}
.sevbar .ct{font-size:13px;font-weight:700;text-align:right;color:var(--ink);}
/* Priority findings cards. */
.prio{display:flex;flex-direction:column;gap:8px;margin:8px 0 0;}
.prio-item{display:flex;gap:12px;align-items:flex-start;background:var(--bg2);border:1px solid var(--line);border-radius:10px;padding:11px 13px;}
.prio-item .pill{margin-top:1px;flex:0 0 auto;}
.prio-item .pt{font-weight:700;color:var(--ink);}
.prio-item .pd{color:var(--mut);font-size:13.5px;margin-top:2px;}
@media print{
  :root{--bg:#fff;--bg2:#fff;--panel:#fff;--panel2:#f3f5f9;--ink:#141a22;--mut:#55606f;--line:#cbd3df;--acc:#0f766e;}
  body{background:#fff;}
  a{color:#0f5a54;}
  details.fd[open]>summary::before,details.fd>summary::before{border-color:#0f766e;color:#0f766e;}
  .toc{display:none !important;}
  details.fd{page-break-inside:avoid;}
}
</style></head><body><div class='wrap'>""")

_prof = meta["profile"] or "internal"
a("<div class='cover'>")
if logo_data_uri: a("<img src='%s' alt='R3conForg3 logo'>" % logo_data_uri)
a("<div><h1>%s</h1><p class='meta' style='margin:0'>Security reconnaissance report</p></div>" % h(meta["engagement"]))
a("</div>")
a("<p class='meta'>%s%s<b>Date</b> %s · <b>Run</b> <code>%s</code></p>" % (
    ("<b>Client</b> %s · " % h(meta["client_name"])) if meta["client_name"] else "",
    ("<b>Assessor</b> %s · " % h(meta["assessor"])) if meta["assessor"] else "",
    h(meta["when"]), h(meta["run"])))
a("<p class='meta'>Profile <b>%s</b> · operator %s</p>" % (h(_prof), h(meta["operator"])))
for label, value in network_path.items():
    a("<p class='meta'><b>%s</b> %s</p>" % (h(label), h(value)))
if meta["scope_summary"]:
    a("<p class='meta'>Scope: %s</p>" % h(meta["scope_summary"]))
a("<p class='meta'>Scope (targets): <code>%s</code></p>" % h(meta["scope"]))
a("<p class='meta'>Command: <code>%s</code></p>" % h(meta["command"]))
if meta["nmap_set"] or meta["nuc_rates"]:
    a("<p class='meta'>Tuning: nmap <code>%s</code> · nuclei <code>%s</code>, default-login <code>%s</code></p>"
      % (h(meta["nmap_set"]), h(meta["nuc_rates"]), h(meta["nuc_dl"])))
_dlnote = ("default-login templates perform real login attempts and can lock out accounts under a lockout policy."
           if meta["nuc_dl"] == "on" else "default-login is disabled for this run.")
if excl_note:
    a("<p class='meta'>Excluded (do-not-touch): %s</p>" % h(excl_note))
a("<div class='banner'>For <b>authorized security testing only</b> — <b>%s</b> engagement profile. %s</div>" % (h(_prof), h(_dlnote)))

# ---- Executive summary --------------------------------------------------
a("<div class='exec'>")
a("<h2>Executive summary</h2>")
a("<p>Overall posture: <span class='posture' style='background:%s'>%s</span> &nbsp;%s</p>" % (POSTURE_COLOR, h(POSTURE), h(POSTURE_LINE)))
if RATING_NOTE:
    a("<p class='muted'>%s</p>" % h(RATING_NOTE))
a("<p>")
_rollup = " ".join("<span class='pill' style='background:%s'>%s %d</span>" % (SEV_COLOR[s], h(s), _all_counts[s]) for s in SEV_ORDER if _all_counts[s])
a("Findings by severity: %s" % (_rollup or "<span class='muted'>no findings</span>"))
a("</p>")
# Severity breakdown bar chart (proportional bars, like the stat overview).
_sev_rows = [(s, _all_counts[s]) for s in SEV_ORDER if _all_counts[s]]
if _sev_rows:
    _sev_max = max(n for _, n in _sev_rows)
    a("<div class='sevbars'>")
    for s, n in _sev_rows:
        _sc = SEV_COLOR[s]
        a("<div class='sevbar'><span class='lab' style='color:%s'>%s</span>"
          "<span class='track'><span class='fill' style='width:%.1f%%;background:%s'></span></span>"
          "<span class='ct' style='color:%s'>%d</span></div>" % (_sc, h(s.capitalize()), (n / _sev_max) * 100.0, _sc, _sc, n))
    a("</div>")
if source_counts:
    a("<p>Findings by source: %s.</p>" % h(", ".join("%s %d" % pair for pair in sorted(source_counts.items()))))
if coverage_notes:
    a("<p><b>Recorded coverage</b></p><ul>")
    for label, detail in coverage_notes:
        a("<li><b>%s:</b> %s</li>" % (h(label), h(detail)))
    a("</ul>")
if diff and (diff.get("categories", {}).get("findings") or {}).get("compared"):
    _fd = diff["categories"]["findings"]
    a("<p class='muted'>Since the previous run (<code>%s</code>): <b>%d new</b>, <b>%d no longer observed</b>, <b>%d still observed</b>.</p>"
      % (h(diff.get("previous", "")), len(_fd["new"]), len(_fd["gone"]), len(_fd["still"]) if isinstance(_fd["still"], list) else _fd["still"]))
a("<h3>Priority findings</h3>")
if top_risks:
    a("<div class='prio'>")
    for s, line in top_risks:
        # _plain() builds "<name> — affects <where> (severity). <desc>"; split the
        # leading name off as a bold title, keep the rest as the detail line.
        _title, _sep, _detail = line.partition(" — ")
        if not _sep:
            _title, _detail = line, ""
        a("<div class='prio-item'>%s<div><div class='pt'>%s</div>%s</div></div>"
          % (pill(s), h(_title), ("<div class='pd'>%s</div>" % h(_detail)) if _detail else ""))
    a("</div>")
else:
    a("<p class='muted'>No ranked risks — no critical/high/medium/low findings were reported.</p>")
a("</div>")

# ---- scan coverage & limitations ----------------------------------------
# What the run was configured to do, nmap's privilege (scan type), template
# freshness, and an auto-derived list of what limited completeness. Lets the
# reader judge how much of the attack surface this result actually covers.
STAGE_ROWS = [
    ("subdomains",    "Subdomain enumeration"),
    ("tls",           "TLS & security headers"),
    ("nuclei",        "Nuclei vulnerability templates"),
    ("default-login", "Default-login against admin panels"),
    ("crawl-nuclei",  "Crawl-to-Nuclei (DAST on crawled endpoints)"),
    ("js-sweep",      "JavaScript sweep (endpoints & secrets)"),
    ("gowitness",     "Screenshots (gowitness)"),
    ("udp-scan",      "UDP service scan"),
    ("net-checks",    "SMB / LDAP network checks"),
    ("svc-checks",    "Service checks"),
    ("dns-checks",    "DNS & email hygiene + takeover"),
    ("bucket-checks", "Cloud storage bucket probing"),
    ("content-scan",  "Content discovery (feroxbuster)"),
    ("cms-scan",      "CMS deep scan (wpscan / droopescan)"),
]
# Prefer the scan-time snapshot (coverage.json) over this run's live values, so
# a regenerated report describes the original scan, not the rebuild invocation.
_npriv  = coverage.get("nmap_priv",        E("REPORT_NMAP_PRIV", ""))
_nsrc   = coverage.get("nmap_priv_src",    E("REPORT_NMAP_PRIV_SRC", ""))
_nscan  = coverage.get("nmap_scantype",    E("REPORT_NMAP_SCANTYPE", ""))
_tstate = coverage.get("template_age_state", E("REPORT_TEMPLATE_AGE_STATE", ""))
_tage   = coverage.get("template_age_days",  E("REPORT_TEMPLATE_AGE_DAYS", ""))
_tmax   = coverage.get("template_max_age",   E("REPORT_TEMPLATE_MAX_AGE", ""))
a("<h2>Scan coverage &amp; limitations</h2>")
a("<p class='muted'>What this run was configured to do, and what limited it — so the completeness of the result can be judged. "
  "A stage shown <b>off</b> was not run and its checks are absent from the findings, not cleared.</p>")
STATE_COL = {"Completed": "#2e7d32", "Partial": "#b45309", "Failed": "#b91c1c", "Did not finish": "#b91c1c",
             "Skipped — tool missing": "#b45309", "Skipped — nothing to test": "#64748b", "Not applicable": "#64748b", "Off": "#475569"}
if stage_status:
    a("<table><tr><th>Stage</th><th>Status</th><th>Reason</th></tr>")
    for _label, _state, _reason in stage_status:
        a("<tr><td>%s</td><td><span class='pill' style='background:%s'>%s</span></td><td>%s</td></tr>"
          % (h(_label), STATE_COL.get(_state, "#6b7280"), h(_state), h(_reason) or "<span class='muted'>—</span>"))
    a("</table>")
else:
    a("<table><tr><th>Stage</th><th>Status</th></tr>")
    for _key, _label in STAGE_ROWS:
        _st = feat.get(_key, "")
        _cell = ("<span class='pill' style='background:#2e7d32'>on</span>" if _st == "on" else
                 "<span class='muted'>off</span>" if _st == "off" else "<span class='muted'>n/a</span>")
        a("<tr><td>%s</td><td>%s</td></tr>" % (h(_label), _cell))
    a("</table>")
if target_gaps:
    a("<p><b>Targets not fully tested</b></p>")
    a("<table><tr><th>Target</th><th>Why</th></tr>")
    for _t, _r in target_gaps[:300]:
        a("<tr><td>%s</td><td>%s</td></tr>" % (h(_t), h(_r)))
    a("</table>")
    if len(target_gaps) > 300: a("<p class='muted'>… %d more.</p>" % (len(target_gaps) - 300))
if _nscan:
    if _npriv == "1":
        a("<p><b>nmap privilege.</b> SYN scan (<code>%s</code>), privileged via <b>%s</b> — OS detection (<code>-O</code>) and a full UDP sweep were available.</p>"
          % (h(_nscan), h("root" if _nsrc == "root" else "nmap capabilities")))
    else:
        a("<p><b>nmap privilege.</b> TCP connect scan (<code>%s</code>) — no raw-socket privilege (not root, and nmap lacks <code>cap_net_raw</code>). "
          "SYN scan, OS detection (<code>-O</code>) and a full UDP sweep were <b>unavailable</b>. "
          "Re-run with <code>sudo</code>, or grant the capability once with <code>--install-deps --setcap-nmap</code>, for complete coverage.</p>" % h(_nscan))
_tnote = ""
if _tstate == "missing":
    _tnote = "No templates were installed for this run — template findings may be empty. Run <code>nuclei -ut</code>."
elif _tstate == "stale":
    _tnote = "Last updated <b>%sd</b> ago (older than the %sd freshness threshold) — recent CVE/detection templates may be missing. Run <code>nuclei -ut</code>." % (h(_tage), h(_tmax))
elif _tstate == "ok":
    _tnote = "Updated %sd ago — within the %sd freshness window." % (h(_tage), h(_tmax))
a("<p><b>nuclei templates.</b> %s%s</p>" % (h(tools.get("nuclei-templates", "n/a")), (" " + _tnote) if _tnote else ""))
_lims = []
if _nscan and _npriv != "1":
    _lims.append("No raw-socket privilege: SYN scan, OS detection and a full UDP sweep were not available (TCP connect scan only).")
if _tstate == "stale":
    _lims.append("nuclei templates were %sd old — newer detections may be missing." % h(_tage))
elif _tstate == "missing":
    _lims.append("No nuclei templates were installed for this run.")
_off = [lab for k, lab in STAGE_ROWS if feat.get(k) == "off"]
if _off:
    _lims.append("Stages not run: %s." % h(", ".join(_off)))
for _label, _state, _reason in _real_gaps:
    _lims.append("%s: %s — %s" % (h(_label), h(_state.lower()), h(_reason)))
if has_coverage_gaps:
    _lims.append("Some completed stages recorded coverage gaps (see <b>Recorded coverage</b> in the executive summary).")
if _lims:
    a("<p><b>Limitations</b></p><ul>")
    for _l in _lims:
        a("<li>%s</li>" % _l)
    a("</ul>")
else:
    a("<p class='muted'>No coverage limitations were recorded: all stages ran and privilege/templates were sufficient.</p>")

if discovery:
    a("<h2>Host and service discovery</h2>")
    a("<p>%s</p>" % h(discovery["sentence"]))
    if service_families:
        a("<table><tr><th>Service family</th><th>Open endpoints</th><th>Services (endpoint counts)</th></tr>")
        for family, services in service_families.items():
            service_list = ", ".join("%s (%d)" % (name, count) for name, count in services.items())
            a("<tr><td>%s</td><td>%d</td><td>%s</td></tr>" % (h(family), sum(services.values()), h(service_list)))
        a("</table>")

if os.path.isfile(os.path.join(summary_dir, "stages", "index.md")):
    a("<p><a href='stages/index.md'>Consolidated stage reports</a></p>")
if inventory_links:
    a("<p>Service inventories from saved observations: %s</p>" % " · ".join(
        "<a href='stages/%s'>%s</a>" % (h(path), h(name)) for name, path in inventory_links))
if potential_cves_available:
    a("<p><a href='stages/potential-cves.md'>Potential CVEs from NVD</a> · %s · patch status unverified</p>" %
      h(potential_cves_status))
a("<div class='cards'>")
_cards = [("Live web", len(web)),
          ("Screenshots", len(shots)),
          ("Findings across all stages", sum(_all_counts.values())),
          ("Main Nuclei findings", source_counts.get("Main Nuclei", 0)),
          ("TLS & header observations", ctotal),
          ("Notable", len(notable))]
if not discovery:
    _cards[:0] = [("Hosts with open ports", sum(bool(x["ports"]) for x in hosts)),
                  ("Open services", sum(len(x["ports"]) for x in hosts))]
if diff and (diff.get("categories", {}).get("findings") or {}).get("compared"):
    _cards += [("New findings", len(diff["categories"]["findings"]["new"])), ("Findings no longer observed", len(diff["categories"]["findings"]["gone"]))]
if subs_on:
    _cards += [("Subdomains", subs["identified"]),
               ("Subs in scope", len(subs["inscope"])),
               ("Subs out of scope", len(subs["outscope"])),
               ("Sub web findings", subs["ftotal"])]
for lab, n in _cards:
    a("<div class='card'><div class='n'>%d</div><div class='l'>%s</div></div>" % (n, h(lab)))
a("</div>")
a("<p class='tools'>nmap: %s &nbsp;·&nbsp; httpx: %s &nbsp;·&nbsp; nuclei: %s &nbsp;·&nbsp; templates: %s &nbsp;·&nbsp; gowitness: %s &nbsp;·&nbsp; tlsx: %s</p>"
  % (h(tools["nmap"]), h(tools["httpx"]), h(tools["nuclei"]), h(tools.get("nuclei-templates", "n/a")), h(tools["gowitness"]), h(tools["tlsx"])))
if exports:
    a("<p class='tools'>Spreadsheet exports: %s</p>" % " · ".join("<a href='exports/%s'>%s</a>" % (h(x), h(x)) for x in exports))
if diff:
    a("<h2>Changes since previous run</h2>")
    a("<p class='muted'>Compared with run <code>%s</code>.%s Full lists: <code>diff.md</code>, <code>diff.json</code>, <code>exports/changes.csv</code>.</p>"
      % (h(diff.get("previous", "")), (" <b>Scope changed</b> (was <code>%s</code>): hosts outside either scope show as new or gone." % h(diff.get("previous_scope", ""))) if diff.get("previous_scope") != diff.get("current_scope") else ""))
    a("<table><tr><th>Category</th><th>New</th><th>Gone</th><th>Unchanged</th></tr>")
    for cat, c in diff.get("categories", {}).items():
        if not c.get("compared"):
            a("<tr><td>%s</td><td>–</td><td>–</td><td class='muted'>not compared (%s)</td></tr>" % (h(DIFF_TITLE.get(cat, cat)), h(c.get("reason", ""))))
        else:
            a("<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td></tr>" % (h(DIFF_TITLE.get(cat, cat)), len(c["new"]), len(c["gone"]), len(c["still"]) if isinstance(c["still"], list) else c["still"]))
    a("</table>")
    for cat in ("findings", "checks"):
        c = diff.get("categories", {}).get(cat) or {}
        if not c.get("compared"): continue
        for kind, head in (("new", "New"), ("gone", "No longer observed")):
            if c.get(kind):
                a("<h3>%s — %s (%d)</h3><ul>" % (h(DIFF_TITLE[cat]), h(head), len(c[kind])))
                for x in c[kind][:100]: a("<li>%s</li>" % h(x["label"]))
                a("</ul>")
    for cat in ("hosts", "services", "web"):
        c = diff.get("categories", {}).get(cat) or {}
        if c.get("compared") and (c.get("new") or c.get("gone")):
            a("<p><b>%s:</b> new %s · gone %s</p>" % (h(DIFF_TITLE[cat]), h(", ".join(x["key"] for x in c["new"][:30])) or "none", h(", ".join(x["key"] for x in c["gone"][:30])) or "none"))


if notable:
    a("<h2>%s</h2>" % h(NOTABLE_H))
    a("<p>%s</p>" % h(NOTABLE_T))
    a("<table><tr><th>Host</th><th>Port</th><th>Service</th><th>Details</th></tr>")
    for addr, port, label, desc in notable:
        a("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (h(addr), h(port), h(label), h(desc)))
    a("</table>")

if own_rows:
    a("<h2>Target ownership</h2>")
    a("<p class='muted'>%s</p>" % h(OWN_INTRO))
    a("<p>Summary: %s.</p>" % ", ".join("<b>%s</b> %d" % (h(OWN_CLASS[c]), own_n[c]) for c in OWN_ORDER if own_n[c]))
    a("<table><tr><th>Target</th><th>Address</th><th>Result</th><th>Registered to</th><th>Network</th><th>Country</th><th>Note</th></tr>")
    for r in own_rows[:300]:
        _style = " style='color:#b42318;font-weight:600'" if r[2] in ("other", "failed") else (
                 " style='color:#b54708;font-weight:600'" if r[2] in ("provider", "skipped") else "")
        a("<tr><td>%s</td><td>%s</td><td%s>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
          h(r[0]), h(r[1]), _style, h(OWN_CLASS[r[2]] + (" (%s)" % r[3] if r[3] else "")), h(_own_who(r)),
          h(r[6] or r[4]), h(r[7]), h(r[9])))
    a("</table>")
    if len(own_rows) > 300:
        a("<p class='muted'>%d more row(s) in <code>ownership.tsv</code>.</p>" % (len(own_rows) - 300))

if hl_main or hl_third:
    a("<h2>Referenced hosts not in scope</h2>")
    a("<p class='muted'>%s</p>" % h(HL_INTRO))
    a("<p>Summary: %s.</p>" % ", ".join("<b>%s</b> %d" % (h(HL_CAT[c]), hl_n[c]) for c in HL_CAT if hl_n[c]))
    if hl_main:
        a("<table><tr><th>Host</th><th>Type</th><th>Found in</th><th>Seen</th><th>First seen at</th><th>Note</th></tr>")
        for r in hl_main[:200]:
            a("<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
              h(r[0]), h(HL_CAT[r[1]]), h(_hl_src(r)), h(r[4]), h(r[5]), h(r[6])))
        a("</table>")
        if len(hl_main) > 200:
            a("<p class='muted'>%d more row(s) in <code>host_leads.tsv</code>.</p>" % (len(hl_main) - 200))
    if hl_third:
        a("<p>Third-party hosts referenced (most frequent first, not individually reviewed): %s%s</p>" % (
          ", ".join("<code>%s</code>" % h(r[0]) for r in hl_third[:25]),
          (" and %d more in <code>host_leads.tsv</code>." % (len(hl_third) - 25)) if len(hl_third) > 25 else "."))

if subs_on:
    a("<h2>Subdomain discovery (external)</h2>")
    a("<p class='muted'>Passive enumeration of seed domain(s) <code>%s</code>. "
      "Scope matches are based on IPv4 DNS answers at enumeration time. See the web results below for observed coverage.</p>"
      % h(" ".join(subs["domains"])))
    a("<table><tr><th>Identified</th><th>In scope</th><th>Out of scope</th><th>Unresolved/wildcard</th></tr>")
    a("<tr><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr></table>"
      % (subs["identified"], len(subs["inscope"]), len(subs["outscope"]), len(subs["unresolved"])))
    if subs["matches_recorded"]:
        a("<p>Subdomains with recorded IPv4 scope matches: %d.</p>" % subs["matched_count"])
    # In-scope subdomains — the key list, expanded by default.
    if subs["inscope"]:
        a("<details class='fd' open><summary><b>In-scope subdomains</b> <span class='muted'>· %d</span></summary>" % len(subs["inscope"]))
        a("<table><tr><th>Subdomain</th><th>DNS IPv4 answers after wildcard filtering</th>"
          "<th>IPv4 answers matching target scope</th></tr>")
        for name, ips in subs["inscope"]:
            a("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" %
              (h(name), h(ips), h(scope_matches.get(name) or "Unavailable in saved run")))
        a("</table></details>")
    else:
        a("<h3>In-scope subdomains</h3><p class='muted'>None in scope.</p>")
    # Out-of-scope — collapsed (not scanned, usually long).
    if subs["outscope"]:
        a("<details class='fd'><summary><b>Out-of-scope subdomains</b> <span class='muted'>· %d · not scanned</span></summary>" % len(subs["outscope"]))
        a("<table><tr><th>Subdomain</th><th>A record(s)</th></tr>")
        for name, ips in subs["outscope"]:
            a("<tr><td>%s</td><td>%s</td></tr>" % (h(name), h(ips)))
        a("</table></details>")
    else:
        a("<h3>Out-of-scope subdomains <span class='muted'>(not scanned)</span></h3><p class='muted'>None.</p>")
    # Unresolved / wildcard — collapsed.
    if subs["unresolved"]:
        a("<details class='fd'><summary><b>Unresolved / wildcard subdomains</b> <span class='muted'>· %d · not scanned</span></summary>" % len(subs["unresolved"]))
        a("<table><tr><th>Subdomain</th><th>Note</th></tr>")
        for name, note in subs["unresolved"]:
            a("<tr><td>%s</td><td class='muted'>%s</td></tr>" % (h(name), h(note)))
        a("</table></details>")
    # In-scope subdomain live web services — collapsed.
    if subs["web"]:
        a("<details class='fd'><summary><b>In-scope subdomain live web services (httpx)</b> <span class='muted'>· %d</span></summary>" % len(subs["web"]))
        a("<table><tr><th>URL</th><th>Status</th><th>Title</th><th>Tech</th></tr>")
        for url, status, title, tech in subs["web"]:
            st = h(status) + (" <span class='muted'>&#9888; WAF/edge block</span>"
                              if waf_blocked(status, title, tech) else "")
            a("<tr><td><a href='%s'>%s</a></td><td>%s</td><td>%s</td><td>%s</td></tr>"
              % (h(url), h(url), st, h(title), h(tech)))
        a("</table></details>")
    else:
        a("<h3>In-scope subdomain live web services (httpx)</h3><p class='muted'>None.</p>")
    a("<h3>In-scope subdomain nuclei findings</h3>")
    if subs["ftotal"] == 0:
        a("<p class='muted'>No findings reported.</p>")
    else:
        h_groups(group_findings(subs["findings"]), {x: len(subs["findings"][x]) for x in SEV_ORDER}, False)

a("<h2>Findings by severity</h2>")
if ftotal == 0:
    a("<p class='muted'>No findings reported.</p>")
else:
    if vcounts:
        a("<p>Verification: ")
        for v in ordered_verdicts(vcounts):
            a("<span class='pill' style='background:%s'>%s %d</span> " % (VCOL.get(v, "#6b7280"), h(v), vcounts[v]))
        a("</p><p class='muted'>confirmed = critical/high reproduced by a second nuclei run · needs manual check = matched on a version number only · "
          "not reproduced = critical/high that did not hit again (possible false positive) · detected = single pass, not re-checked.</p>")
    h_groups(fgroups, fcounts, bool(vcounts))

if verify_queue:
    a("<h2>Findings awaiting confirmation</h2>")
    a("<p class='muted'>These findings are not established yet: the check matched on a version only, could not decide, did not reproduce, or found a secret that was not tested live. They remain in the findings above. Except for unverified secrets (a leaked key is treated as a risk until shown otherwise), they do not set the overall rating. Each needs the step shown before it is treated as established or dropped.</p>")
    a("<table><tr><th>Severity</th><th>Finding</th><th>Target</th><th>Verdict</th><th>What to do</th></tr>")
    for _s, _g, _i, _step in verify_queue[:300]:
        a("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (pill(_s), h(_g["name"]), h(_i.get("target") or _i["m"]), h(_i["v"]), h(_step)))
    a("</table>")
    if len(verify_queue) > 300: a("<p class='muted'>… %d more in exports/closure-tracker.csv.</p>" % (len(verify_queue) - 300))

a("<h2>TLS &amp; security headers</h2>")
if tls_overlaps:
    a("<p>%s <a href='stages/tls-headers.md'>Consolidated TLS stage report</a>.</p>" % h(tls_note))
if not cj or not os.path.isfile(cj):
    a("<p class='muted'>Not run.</p>")
elif ctotal == 0:
    a("<p class='muted'>No TLS or header issues found.</p>")
else:
    a("<p class='muted'>Passive checks: TLS versions, cipher and certificate (tlsx), and the response headers httpx already fetched. %d issue(s) across %d check(s).</p>" % (ctotal, cgroups_n))
    a("<table class='sevrow'><tr><th>Severity</th><th>Check</th><th>CWE</th><th>Affected</th></tr>")
    for s in SEV_ORDER:
        for g in checks[s]:
            a("<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td></tr>" % (pill(s), h(g["name"]), h(g["cwe"]), len(g["affected"])))
    a("</table>")
    for s in SEV_ORDER:
        for g in checks[s]:
            a("<details class='fd'><summary>%s <b>%s</b> <span class='muted'>· %d affected</span></summary>" % (pill(s), h(g["name"]), len(g["affected"])))
            a("<p class='muted'>Check: <code>%s</code>%s</p>" % (h(g["id"]), (" · CWE: %s" % h(g["cwe"])) if g["cwe"] else ""))
            a("<p><b>Description.</b> %s</p><p><b>Remediation.</b> %s</p>" % (h(g["desc"]), h(g["fix"])))
            a("<table><tr><th>Target</th><th>Detail</th></tr>")
            for t, d in g["affected"][:500]: a("<tr><td>%s</td><td>%s</td></tr>" % (h(t), h(d)))
            a("</table></details>")

a("<h2>Live web services (httpx)</h2>")
if not web:
    a("<p class='muted'>None.</p>")
else:
    a("<details class='fd'%s><summary><b>Live web services</b> <span class='muted'>· %d URL(s)</span></summary>"
      % (" open" if len(web) <= 25 else "", len(web)))
    a("<table><tr><th>URL</th><th>Status</th><th>Title</th><th>Tech</th></tr>")
    for url, status, title, tech in web:
        st = h(status) + (" <span class='muted'>&#9888; WAF/edge block</span>"
                          if waf_blocked(status, title, tech) else "")
        a("<tr><td><a href='%s'>%s</a></td><td>%s</td><td>%s</td><td>%s</td></tr>"
          % (h(url), h(url), st, h(title), h(tech)))
    a("</table></details>")
    if waf_count:
        a("<p class='muted'>&#9888; <b>%d host(s) returned a WAF/CDN block or challenge page</b> "
          "(block status code + an edge signature in the title or technology). The application behind "
          "the WAF was not reached by the unauthenticated probe &mdash; treat these as a coverage gap, "
          "not as &ldquo;no service&rdquo;.</p>" % waf_count)

if leads_have:
    a("<h2>Attack surface leads</h2>")
    a("<p class='muted'>Discovered during recon and worth manual follow-up. "
      "Confirmed issues (default-login success, exposed buckets, dangling-CNAME "
      "takeovers, secrets in JavaScript) appear under <b>Findings by severity</b> — "
      "these are leads, not findings.</p>")
    if leads["panels"]:
        a("<h3>Login / admin panels detected <span class='muted'>(%d)</span></h3>" % len(leads["panels"]))
        a("<p class='muted'>Live web endpoints whose fingerprints match known admin/login panels. "
          "These were targeted by the default-login stage; successful logins, if any, are under Findings.</p>")
        a("<details class='fd'%s><summary>Show %d panel(s)</summary>" % (" open" if len(leads["panels"]) <= 25 else "", len(leads["panels"])))
        a("<table><tr><th>URL</th><th>Matched panel tech</th></tr>")
        for url, tech in leads["panels"][:500]:
            a("<tr><td><a href='%s'>%s</a></td><td>%s</td></tr>" % (h(url), h(url), h(tech) or "<span class='muted'>—</span>"))
        a("</table></details>")
    if leads["endpoints"]:
        a("<h3>Discovered endpoints <span class='muted'>(%d)</span></h3>" % len(leads["endpoints"]))
        a("<p class='muted'>URLs and paths found by crawling and parsing JavaScript. "
          "Useful for targeted testing of app routes, APIs and parameters.</p>")
        _ep_shown = leads["endpoints"][:300]
        a("<details class='fd'%s><summary>Show %d endpoint(s)%s</summary>"
          % (" open" if len(_ep_shown) <= 40 else "", len(_ep_shown),
             (" (of %d; see <code>endpoints.txt</code> for the full list)" % len(leads["endpoints"])) if len(leads["endpoints"]) > len(_ep_shown) else ""))
        a("<table><tr><th>Endpoint</th></tr>")
        for ep in _ep_shown:
            _lnk = ("<a href='%s'>%s</a>" % (h(ep), h(ep))) if ep.startswith(("http://", "https://")) else h(ep)
            a("<tr><td>%s</td></tr>" % _lnk)
        a("</table></details>")
    if leads["buckets"]:
        _bb = (" from base name(s) <code>%s</code>" % h(", ".join(leads["bucket_bases"]))) if leads["bucket_bases"] else ""
        a("<h3>Cloud storage buckets probed <span class='muted'>(%d names)</span></h3>" % len(leads["buckets"]))
        a("<p class='muted'>Candidate S3/Azure/GCS bucket names generated%s and checked (read/list only). "
          "Any that were actually exposed appear under Findings; this is the full candidate list that was tested.</p>" % _bb)
        a("<details class='fd'><summary>Show %d candidate name(s)</summary><pre>%s</pre></details>"
          % (len(leads["buckets"]), h("\n".join(leads["buckets"][:1000]))))
    if leads["cms"]:
        a("<h3>CMS inventory <span class='muted'>(%d site%s)</span></h3>" % (len(leads["cms"]), "" if len(leads["cms"]) == 1 else "s"))
        a("<p class='muted'>Sites httpx fingerprinted as a CMS, enumerated by a dedicated scanner "
          "(WPScan for WordPress, droopescan for Drupal). Known vulnerabilities, exposed files and "
          "enumerable users appear under Findings; outdated components here are leads to verify.</p>")
        a("<details class='fd'%s><summary>Show %d site(s)</summary>" % (" open" if len(leads["cms"]) <= 25 else "", len(leads["cms"])))
        a("<table><tr><th>Site</th><th>CMS</th><th>Version</th><th>Components</th><th>Users</th><th>Notes</th></tr>")
        for _u, _cms, _ver, _comp, _usr, _note in leads["cms"][:200]:
            a("<tr><td><a href='%s'>%s</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td class='muted'>%s</td></tr>"
              % (h(_u), h(_u), h(_cms), h(_ver), h(_comp) or "<span class='muted'>—</span>",
                 h(_usr) or "<span class='muted'>—</span>", h(_note)))
        a("</table></details>")
    if leads["content"]:
        _ccats = {}
        for _r in leads["content"]:
            _ccats[_r[4] or "other"] = _ccats.get(_r[4] or "other", 0) + 1
        _corder = ["vcs", "config", "backup", "debug", "admin", "api", "other"]
        _clabel = {"vcs": "version control", "config": "config", "backup": "backup/archive",
                   "debug": "debug", "admin": "admin", "api": "API docs", "other": "other"}
        a("<h3>Content discovery <span class='muted'>(%d path%s)</span></h3>"
          % (len(leads["content"]), "" if len(leads["content"]) == 1 else "s"))
        a("<p class='muted'>Unlinked paths found by wordlist brute force (wildcard / soft-404 responses "
          "filtered). Notable ones (sensitive files served with HTTP 200; admin/API paths also when login-protected) are listed under Findings as "
          "<i>unverified</i> — open them to confirm the content. By category: %s.</p>"
          % h(", ".join("%s %d" % (_clabel.get(c, c), _ccats[c]) for c in _corder if c in _ccats)))
        _cshown = leads["content"][:400]
        a("<details class='fd'%s><summary>Show %d path(s)%s</summary>"
          % (" open" if len(_cshown) <= 40 else "", len(_cshown),
             (" (of %d; see <code>content_hits.tsv</code>)" % len(leads["content"])) if len(leads["content"]) > len(_cshown) else ""))
        a("<table><tr><th>URL</th><th>Status</th><th>Size</th><th>Category</th></tr>")
        for _u, _st, _ln, _wc, _cat in _cshown:
            a("<tr><td><a href='%s'>%s</a></td><td>%s</td><td>%s</td><td>%s</td></tr>"
              % (h(_u), h(_u), h(_st), h(_ln), h(_clabel.get(_cat, _cat or "other"))))
        a("</table></details>")

a("<h2>Hosts and open services</h2>")
if not hosts:
    a("<p class='muted'>No hosts with open ports were found.</p>")
else:
    for host in hosts:
        label = h(host["addr"])
        if host["names"]:
            label += " <span class='muted'>(%s)</span>" % h(", ".join(host["names"]))
        _hf = host_findings.get(host["addr"]) or []
        _hc = {}
        for _x in _hf:
            _hc[_x["sev"]] = _hc.get(_x["sev"], 0) + 1
        _hpills = " ".join("<span class='pill' style='background:%s'>%s %d</span>" % (SEV_COLOR[s], h(s), _hc[s]) for s in SEV_ORDER if _hc.get(s))
        # One collapsible per host so the host list stays scannable; expand for ports/findings.
        a("<details class='fd'><summary>%s <span class='muted'>· %d open port(s)</span> %s</summary>"
          % (label, len(host["ports"]), _hpills))
        if host["os"]:
            a("<p class='muted'>OS guess: %s</p>" % h(host["os"]))
        a("<table><tr><th>Port</th><th>Proto</th><th>Service</th><th>Product</th><th>Version</th></tr>")
        for p in host["ports"]:
            a("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
              % (h(p["port"]), h(p["proto"]), h(p["name"]), h(p["product"]), h(p["version"])))
        a("</table>")
        if _hf:
            a("<p class='muted' style='margin-top:6px'><b>Findings on this host:</b> %s · <a href='#findings-by-severity'>full details below</a></p>" % _hpills)
            _show_v = any(_x["verdict"] for _x in _hf)
            a("<table><tr><th>Severity</th><th>Finding</th><th>Port</th>%s</tr>" % ("<th>Verdict</th>" if _show_v else ""))
            for _x in _hf[:200]:
                _vtd = ("<td>%s</td>" % (h(_x["verdict"]) or "")) if _show_v else ""
                a("<tr><td>%s</td><td>%s</td><td>%s</td>%s</tr>"
                  % (pill(_x["sev"]), h(_x["name"]), h(_x["port"]) or "<span class='muted'>—</span>", _vtd))
            a("</table>")
            if len(_hf) > 200:
                a("<p class='muted'>… %d more; see Findings by severity.</p>" % (len(_hf) - 200))
        scripts = list(host["hostscripts"]) + [(sid, out) for p in host["ports"] for (sid, out) in p.get("scripts", [])]
        if scripts:
            buf = []
            for sid, out in scripts:
                buf.append("[%s]" % sid)
                for ln in out.splitlines():
                    buf.append("  " + ln)
            a("<pre>%s</pre>" % h("\n".join(buf)))
        a("</details>")

a("<h2>Screenshots (gowitness)</h2>")
if gw_db and os.path.isfile(gw_db):
    a("<p class='muted'>SQLite DB: <code>%s</code></p>" % h(rel(gw_db)))
if not shots:
    a("<p class='muted'>No screenshots captured.</p>")
else:
    a("<div class='gallery'>")
    for s in shots:
        r = rel(s)
        a("<figure><a href='%s'><img src='%s' alt='screenshot' loading='lazy'></a><figcaption>%s</figcaption></figure>"
          % (h(r), h(r), h(os.path.basename(s))))
    a("</div>")

a("<h2>Appendix — methodology</h2>")
a("<p class='muted'>Configured methods for the %s profile. See the stage reports for recorded coverage, skips, and errors.</p>" % h(_prof))
if meta["method_note"]:
    a("<p>%s</p>" % h(meta["method_note"]))
a("<ul>")
for title, text in METHOD:
    a("<li><b>%s.</b> %s</li>" % (h(title), h(text)))
a("</ul>")
a("<h3>Severity &amp; verification</h3>")
a("<p class='muted'>Severities come from the matched templates/checks. For critical/high nuclei matches, <i>confirmed</i> = reproduced by a second pass, <i>needs manual check</i> = matched on a version number only, <i>not reproduced</i> = the re-check did not hit again (possible false positive). Secrets are <i>confirmed (secret)</i> when verified live, else <i>secret (unverified)</i>.</p>")
a("<h3>Evidence &amp; data</h3>")
a("<p class='muted'>Each finding has a stable fingerprint ID and, where captured, an evidence file (<code>evidence/&lt;id&gt;.txt</code>) and screenshot. The structured model is in <code>findings.json</code>; spreadsheets are in <code>exports/</code>.</p>")
a("<h3>Audit trail</h3>")
a("<p class='muted'><code>activity.log</code> records tool commands with timing, the configured local source address, stage, targets, command and exit code. The log appends across resumes.</p>")
a("<p class='muted' style='margin-top:40px'>Generated by R3conForg3 %s. Raw per-tool outputs remain in the run folders alongside this report.</p>" % h(meta["version"]))
# Expand every collapsible before printing / saving to PDF, then restore — so a
# collapsed section is never missing from the deliverable. Self-contained, no deps.
a("<script>"
  "(function(){var E=document.querySelectorAll.bind(document);"
  "function set(v){E('details.fd').forEach(function(d){if(v){d.dataset._o=d.open?'1':'0';d.open=true;}else{d.open=d.dataset._o==='1';}});}"
  "addEventListener('beforeprint',function(){set(true);});"
  "addEventListener('afterprint',function(){set(false);});"
  "})();</script>")
a("</div></body></html>")

# ---- table-of-contents navigation ---------------------------------------
# Assign a stable id to every top-level <h2> and build a jump nav so the
# reader can reach any section without scrolling the whole report.
doc = "".join(parts)
_toc = []
_seen_slugs = {}
def _slugify(text):
    import re as _re
    s = _re.sub(r"<[^>]+>", "", text)          # strip inline tags
    s = _re.sub(r"&[a-z]+;", " ", s)           # &amp; etc.
    s = _re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "section"
    n = _seen_slugs.get(s, 0); _seen_slugs[s] = n + 1
    return s if n == 0 else "%s-%d" % (s, n)
def _add_id(m):
    inner = m.group(2)
    slug = _slugify(inner)
    _toc.append((slug, re.sub(r"<[^>]+>", "", inner).replace("&amp;", "&").strip()))
    return "<h2 id='%s'%s>%s</h2>" % (slug, m.group(1), inner)
doc = re.sub(r"<h2([^>]*)>(.*?)</h2>", _add_id, doc, flags=re.S)
if _toc:
    nav = ["<nav class='toc' aria-label='Report sections'><b>On this page</b> "]
    nav.append(" ".join("<a href='#%s'>%s</a>" % (slug, h(label)) for slug, label in _toc))
    nav.append("</nav>")
    _toc_css = ("<style>.toc{position:sticky;top:0;z-index:20;margin:0 0 10px;padding:10px 12px;"
                "background:var(--panel);border:1px solid var(--line);border-radius:10px;"
                "font-size:12.5px;line-height:2;}"
                ".toc b{color:var(--mut);text-transform:uppercase;letter-spacing:.04em;font-size:11px;margin-right:6px;}"
                ".toc a{display:inline-block;margin:0 10px 0 0;white-space:nowrap;text-decoration:none;}"
                ".toc a:hover{text-decoration:underline;}"
                "h2{scroll-margin-top:64px;}</style>")
    doc = doc.replace("</head>", _toc_css + "</head>", 1)
    # place the nav just before the Executive summary card
    marker = "<div class='exec'>"
    doc = doc.replace(marker, "".join(nav) + marker, 1)

with open(html_path, "w") as f:
    f.write(doc)

sys.stderr.write("report: wrote %s and %s\n" % (md_path, html_path))
