#!/usr/bin/env python3
# R3conForg3 JS & secrets sweep helper (engine v4.8).
# Subcommands (kept dependency-free, stdlib only):
#   plan    httpx.jsonl httpx_urls.txt out_clusters.tsv
#           -> cluster live sites by app fingerprint, prioritise auth/admin/API,
#              print the ordered list of representative URLs (one per line) on
#              stdout; write <rep-url>\t<member-url,csv> to out_clusters.tsv.
#   classify httpx.jsonl bodymap.tsv clusters.tsv out_classify.tsv
#           -> pre-crawl host class per representative: app|appliance|parked|
#              unknown with a reason, from httpx title/tech/server/favicon + a
#              cheap root-page body. Prints the app/appliance/parked/unknown
#              counts. (appliance+parked are skipped for the crawl; no override.)
#   hostclass classify.tsv crawl_dir jsurls.tsv out_hostclass.tsv
#           -> refine the pre-crawl classes with crawl evidence: unknown -> app
#              when the host served API/JSON endpoints, >=2 first-party JS
#              bundles, or many endpoints. appliance/parked/app unchanged.
#   appendpoints hostclass.tsv clusters.tsv endpoints_in endpoints_out
#           -> keep only endpoints whose host is classed app (for crawl-to-
#              nuclei DAST); unknown/appliance/parked endpoints are dropped.
#   parkedfindings classify.tsv clusters.tsv out.jsonl out.txt
#           -> low-severity "default web server page exposed" finding per parked
#              host (basis=parked), attributed through clusters.
#   collect crawl_dir out_endpoints.txt out_jsurls.tsv [--vendor-skip 1]
#           -> from every crawl/<host>.jsonl, write a deduped endpoint list
#              (with query params) and a unique JS-URL list each mapped to the
#              hosts that served it (vendor/CDN bundles dropped unless disabled).
#   mapparse map.json out_dir prefix filemap.tsv js_url
#           -> parse a source map's sourcesContent into files out_dir/<prefix>__*
#              (so trufflehog scans the ORIGINAL source, not the minified bundle)
#              and append each to filemap.tsv mapped back to the bundle's js_url.
#   post    th.json filemap.tsv jsurls.tsv clusters.tsv out.jsonl out.txt
#           -> turn trufflehog JSON into nuclei-shaped findings: score, drop
#              placeholders, dedupe by (detector, redacted) and attribute each
#              to every host that served the file (expanded through clusters).
import sys, os, json, re, hashlib

# ---- shared helpers --------------------------------------------------------
def host_of(u):
    m = re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://([^/]+)', u or "")
    return m.group(1).lower() if m else ""

def iterjson(path):
    if not path or not os.path.isfile(path):
        return
    for line in open(path, errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        if isinstance(o, dict):
            yield o

AUTH_KW = ("login", "signin", "sign-in", "admin", "auth", "sso", "oauth", "saml",
           "account", "portal", "dashboard", "console", "manager", "management",
           "api", "graphql", "/v1", "/v2", "rest", "token", "session", "user",
           "config", "setting", "upload", "internal", "staging", "dev", "test-")
LOW_KW = ("about", "contact", "blog", "news", "press", "careers", "marketing",
          "privacy", "terms", "cookie", "legal", "/static/", "/assets/",
          "favicon", "sitemap", "robots")

def priority(urls, titles, techs):
    """Higher = crawl earlier. Auth/admin/API first, marketing/static last."""
    blob = " ".join(urls + titles + techs).lower()
    score = 0
    for k in AUTH_KW:
        if k in blob:
            score += 3
    for k in LOW_KW:
        if k in blob:
            score -= 1
    return score

# ---- plan ------------------------------------------------------------------
def cmd_plan(hx_json, urls_file, out_clusters):
    live = []
    if os.path.isfile(urls_file):
        for l in open(urls_file, errors="replace"):
            u = l.strip()
            if u:
                live.append(u)
    # fingerprint inputs from httpx.jsonl (title/tech/webserver/favicon/body hash)
    meta = {}
    for o in iterjson(hx_json):
        u = o.get("url") or o.get("input") or ""
        if not u:
            continue
        tech = o.get("tech") or o.get("technologies") or []
        if isinstance(tech, str):
            tech = [tech]
        meta[u] = {
            "title": (o.get("title") or "").strip(),
            "tech": sorted(str(t).lower() for t in tech),
            "ws": (o.get("webserver") or "").strip().lower(),
            "fav": str(o.get("favicon") or o.get("favicon_mmh3") or ""),
            "hash": str((o.get("hash") or {}).get("body_mmh3") if isinstance(o.get("hash"), dict) else (o.get("hash") or "")),
            "status": str(o.get("status_code") or o.get("status-code") or ""),
        }
    # cluster by fingerprint; unknown (no meta) each stands alone
    clusters = {}
    for u in live:
        m = meta.get(u)
        if m and (m["fav"] or m["hash"] or m["title"] or m["tech"]):
            fp = hashlib.sha1(("|".join([m["title"], ",".join(m["tech"]), m["ws"],
                                         m["fav"], m["hash"], m["status"]])).encode()).hexdigest()
        else:
            fp = "solo:" + u  # no fingerprint data -> never merge
        clusters.setdefault(fp, []).append(u)
    # choose representative (shortest URL = usually the root) + priority sort
    rows = []
    for fp, members in clusters.items():
        members = sorted(set(members), key=lambda x: (len(x), x))
        rep = members[0]
        titles = [meta.get(x, {}).get("title", "") for x in members]
        techs = []
        for x in members:
            techs += meta.get(x, {}).get("tech", [])
        rows.append((priority(members, titles, techs), rep, members))
    rows.sort(key=lambda r: (-r[0], r[1]))
    with open(out_clusters, "w") as f:
        for _, rep, members in rows:
            f.write(rep + "\t" + ",".join(members) + "\n")
    for _, rep, _ in rows:
        print(rep)

# ---- collect ---------------------------------------------------------------
VENDOR_RE = re.compile(
    r'(jquery|bootstrap|angular|react|react-dom|vue|svelte|ember|backbone|'
    r'lodash|underscore|moment|dayjs|d3|chart\.?js|three|polyfill|core-js|'
    r'modernizr|requirejs|zepto|handlebars|mustache|popper|tailwind|'
    r'fontawesome|gtag|gtm|googletagmanager|analytics|ga\.js|hotjar|'
    r'fbevents|pixel|recaptcha|stripe\.js|cloudflare|cdn)', re.I)
VENDOR_HOST_RE = re.compile(
    r'(cdnjs\.|jsdelivr\.|unpkg\.|googleapis\.|gstatic\.|cloudflare\.|'
    r'jquery\.com|bootstrapcdn|fontawesome|google-analytics|googletagmanager|'
    r'facebook\.|fbcdn|akamai|fastly|amazonaws\.com/.*\.js)', re.I)

def endpoint_of(o):
    rq = o.get("request") or {}
    return (rq.get("endpoint") or o.get("endpoint") or rq.get("url") or "").strip()

def cmd_collect(crawl_dir, out_endpoints, out_jsurls, vendor_skip=True, max_per_host=0):
    endpoints = set()
    jsmap = {}  # js-url -> set(hosts that served it)
    if os.path.isdir(crawl_dir):
        for fn in sorted(os.listdir(crawl_dir)):
            if not fn.endswith(".jsonl"):
                continue
            src_host = fn[:-6]  # <host>.jsonl ; host written with ':' -> '_'
            for o in iterjson(os.path.join(crawl_dir, fn)):
                ep = endpoint_of(o)
                if not ep or not ep.startswith(("http://", "https://")):
                    continue
                endpoints.add(ep)
                base = ep.split("?", 1)[0]
                if base.lower().endswith(".js") or ".js?" in ep.lower():
                    if vendor_skip and (VENDOR_RE.search(base) or VENDOR_HOST_RE.search(ep)):
                        continue
                    jsmap.setdefault(base, set()).add(host_of(ep) or src_host)
    with open(out_endpoints, "w") as f:
        for e in sorted(endpoints):
            f.write(e + "\n")
    # Per-host cap on the JS files we fetch/scan: a crawler trap can mint endless
    # distinct script URLs, so keep at most max_per_host per host (0=unlimited).
    percount = {}
    capped = 0
    with open(out_jsurls, "w") as f:
        for u in sorted(jsmap):
            if max_per_host > 0:
                h = host_of(u)
                percount[h] = percount.get(h, 0) + 1
                if percount[h] > max_per_host:
                    capped += 1
                    continue
            f.write(u + "\t" + ",".join(sorted(h for h in jsmap[u] if h)) + "\n")
    kept = len(jsmap) - capped
    print("endpoints=%d jsurls=%d capped_jsurls=%d" % (len(endpoints), kept, capped))

# ---- mapparse --------------------------------------------------------------
def cmd_mapparse(map_json, out_dir, prefix, filemap_tsv, js_url):
    try:
        m = json.load(open(map_json, errors="replace"))
    except Exception:
        print("mapparse: unreadable map", file=sys.stderr); return
    srcs = m.get("sources") or []
    contents = m.get("sourcesContent") or []
    n = 0
    with open(filemap_tsv, "a") as fm:
        for i, content in enumerate(contents):
            if not content:
                continue
            src = srcs[i] if i < len(srcs) else ("src%d" % i)
            safe = re.sub(r'[^A-Za-z0-9._-]+', '_', str(src)).strip("_") or ("src%d" % i)
            fn = "%s__%s" % (prefix, safe)
            try:
                open(os.path.join(out_dir, fn), "w").write(content)
            except Exception:
                continue
            fm.write(fn + "\t" + js_url + "\n")  # attribute source back to the bundle
            n += 1
    print("mapsources=%d" % n)

# ---- post ------------------------------------------------------------------
PLACEHOLDER_RE = re.compile(
    r'^(?:x+|0+|1+|a+|changeme|change_me|example|sample|test|testing|dummy|'
    r'placeholder|your[_-].*|my[_-].*|xxx+|none|null|true|false|undefined|'
    r'todo|fixme|lorem.*|foo|bar|baz|secret|password|<.*>|\{\{.*\}\}|\$\{.*\})$',
    re.I)
# detector weight: higher = more serious by default (verified beats all).
DET_WEIGHT = {
    "aws": 9, "gcp": 9, "azure": 9, "privatekey": 9, "github": 8, "gitlab": 8,
    "slack": 7, "stripe": 8, "twilio": 7, "sendgrid": 7, "mailgun": 6,
    "jwt": 5, "generichtpasswd": 6, "basicauth": 6, "postgres": 7, "mysql": 7,
    "mongodb": 7, "redis": 6,
}
CTX_KW = ("secret", "token", "apikey", "api_key", "password", "passwd", "pwd",
          "auth", "access_key", "private", "credential", "bearer", "client_secret")

def looks_placeholder(raw):
    if not raw:
        return True
    r = raw.strip().strip('"').strip("'")
    if len(r) < 6:
        return True
    if PLACEHOLDER_RE.match(r):
        return True
    # one repeated char, or only a couple of distinct chars
    if len(set(r)) <= 2:
        return True
    return False

def th_file(o):
    try:
        return o["SourceMetadata"]["Data"]["Filesystem"]["file"]
    except Exception:
        return ""

def th_line(o):
    try:
        return o["SourceMetadata"]["Data"]["Filesystem"].get("line", "")
    except Exception:
        return ""

def severity_for(weight, verified):
    if verified:
        return "critical" if weight >= 8 else "high"
    if weight >= 9:
        return "high"
    if weight >= 6:
        return "medium"
    return "low"

def cmd_post(th_json, filemap_tsv, jsurls_tsv, clusters_tsv, out_jsonl, out_txt):
    # file (basename) -> js url
    f2url = {}
    if os.path.isfile(filemap_tsv):
        for l in open(filemap_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if len(p) >= 2:
                f2url[p[0]] = p[1]
    # js url -> hosts that served it
    url2hosts = {}
    if os.path.isfile(jsurls_tsv):
        for l in open(jsurls_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if p and p[0]:
                url2hosts[p[0]] = set(h for h in (p[1].split(",") if len(p) > 1 else []) if h)
    # representative host -> all member hosts (cluster expansion)
    host_members = {}
    if os.path.isfile(clusters_tsv):
        for l in open(clusters_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if not p or not p[0]:
                continue
            rep_host = host_of(p[0])
            members = [host_of(x) for x in (p[1].split(",") if len(p) > 1 else []) if x]
            host_members.setdefault(rep_host, set()).update(h for h in members if h)

    def expand(hosts):
        out = set()
        for h in hosts:
            out.add(h)
            out |= host_members.get(h, set())
        return out

    # dedupe findings by (detector, redacted-secret)
    agg = {}
    for o in iterjson(th_json):
        if "DetectorName" not in o:
            continue
        det = str(o.get("DetectorName") or "")
        verified = bool(o.get("Verified"))
        raw = o.get("Raw") or ""
        redacted = o.get("Redacted") or (raw[:4] + "…" + raw[-4:] if len(raw) > 12 else raw)
        if not verified and looks_placeholder(raw):
            continue  # drop obvious placeholder/test values (keep verified always)
        fpath = th_file(o)
        base = os.path.basename(fpath)
        jsurl = f2url.get(base, "")
        # map__<...> files are parsed source-map sources; strip the prefix back
        if not jsurl and base.startswith("map__"):
            jsurl = f2url.get(base, "")
        hosts = set(url2hosts.get(jsurl, set()))
        hosts = expand(hosts)
        weight = 0
        for k, w in DET_WEIGHT.items():
            if k in det.lower():
                weight = max(weight, w)
        if weight == 0:
            weight = 5
        # context scoring: variable-name / nearby keyword bumps confidence
        ctx = (str(o.get("Raw") or "") + " " + base + " " + jsurl).lower()
        ctx_hit = any(k in ctx for k in CTX_KW)
        key = (det, redacted)
        rec = agg.get(key)
        if rec is None:
            agg[key] = {"detector": det, "verified": verified, "redacted": redacted,
                        "weight": weight, "hosts": set(hosts), "files": set([jsurl or base]),
                        "ctx": ctx_hit, "line": th_line(o)}
        else:
            rec["verified"] = rec["verified"] or verified
            rec["hosts"] |= hosts
            rec["files"].add(jsurl or base)
            rec["ctx"] = rec["ctx"] or ctx_hit
            rec["weight"] = max(rec["weight"], weight)

    findings = list(agg.values())
    # rank: verified first, then context hit, then weight, then host count
    findings.sort(key=lambda r: (r["verified"], r["ctx"], r["weight"], len(r["hosts"])),
                  reverse=True)

    n = 0
    with open(out_jsonl, "w") as jf, open(out_txt, "w") as tf:
        for r in findings:
            n += 1
            score = r["weight"] + (4 if r["verified"] else 0) + (2 if r["ctx"] else 0)
            sev = severity_for(r["weight"], r["verified"])
            hosts = sorted(h for h in r["hosts"] if h)
            nhosts = len(hosts) if hosts else len(r["files"])
            vlabel = "verified" if r["verified"] else "unverified"
            name = "%s secret (%s)" % (r["detector"], vlabel)
            desc = ("A %s credential was found exposed in client-side JavaScript/source "
                    "served by %d host(s). It is %s%s." % (
                        r["detector"], nhosts, vlabel,
                        " and was confirmed live by the detector's verifier" if r["verified"] else
                        " (not live-verified; confirm by hand)"))
            fix = ("Treat the credential as compromised: revoke/rotate it immediately, remove it "
                   "from the client-side bundle, move it server-side or into a secrets manager, "
                   "and scope the replacement to least privilege.")
            matched = (hosts[0] if hosts else "")
            rec = {
                "template-id": "js-secret-" + re.sub(r'[^a-z0-9]+', '-', r["detector"].lower()).strip("-"),
                "matched-at": matched,
                "host": matched,
                "info": {"name": name, "severity": sev,
                         "description": desc, "remediation": fix,
                         "tags": ["js-secret", vlabel]},
                "esm_verdict": "confirmed (secret)" if r["verified"] else "secret (unverified)",
                "esm_recheck": "n/a",
                "esm_basis": "js-secret",
                "esm_hosts": hosts,
                "esm_score": score,
                "esm_files": sorted(r["files"]),
            }
            jf.write(json.dumps(rec) + "\n")
            tf.write("[%s] %s | %s | %d host(s)%s\n" % (
                sev, name, r["redacted"], nhosts,
                ("  " + ", ".join(hosts[:4]) + ("…" if len(hosts) > 4 else "")) if hosts else ""))
    print("secrets=%d" % n)

# ---- host classifier (v4.9) ------------------------------------------------
# Four buckets, decided from signals ALREADY collected (httpx title/tech/
# webserver/favicon/body-hash + a cheap root-page fetch) — no new scanning:
#   app       -> JS/secrets sweep AND crawl-to-nuclei DAST
#   unknown   -> JS/secrets sweep only (no DAST)
#   appliance -> SKIP sweep + DAST (normal nuclei/default-login/TLS still run)
#   parked    -> SKIP sweep + DAST, but emit a low-severity "default page" note
# Precedence when signals collide: appliance > parked > app > unknown.
# There is NO override flag by design: appliances/parked are always skipped.

# vendor/device token -> friendly label. Matched case-insensitively against the
# httpx title, tech list and webserver/Server header.
APPLIANCE_KW = [
    ("hpe integrated lights-out", "HPE iLO"), ("integrated lights-out", "HPE iLO"),
    ("ilo", "HPE iLO"), ("idrac", "Dell iDRAC"), ("drac", "Dell DRAC"),
    ("ipmi", "IPMI BMC"), ("bmc", "BMC"), ("supermicro", "Supermicro IPMI"),
    ("lantronix", "Lantronix"), ("raritan", "Raritan"), ("avocent", "Avocent"),
    ("pfsense", "pfSense"), ("opnsense", "OPNsense"),
    ("fortigate", "FortiGate"), ("fortios", "FortiGate"), ("fortinet", "Fortinet"),
    ("pan-os", "Palo Alto PAN-OS"), ("panos", "Palo Alto PAN-OS"), ("paloalto", "Palo Alto"),
    ("sonicwall", "SonicWall"), ("sophos", "Sophos"), ("watchguard", "WatchGuard"),
    ("big-ip", "F5 BIG-IP"), ("bigip", "F5 BIG-IP"), ("f5 networks", "F5"),
    ("netscaler", "Citrix NetScaler"), ("citrix gateway", "Citrix Gateway"),
    ("citrix", "Citrix"), ("pulse secure", "Pulse Secure"), ("ivanti", "Ivanti"),
    ("mikrotik", "MikroTik"), ("routeros", "MikroTik RouterOS"),
    ("cisco", "Cisco"), ("asa", "Cisco ASA"), ("meraki", "Cisco Meraki"),
    ("juniper", "Juniper"), ("zyxel", "Zyxel"), ("draytek", "DrayTek"),
    ("tp-link", "TP-Link"), ("tplink", "TP-Link"), ("d-link", "D-Link"),
    ("dlink", "D-Link"), ("netgear", "Netgear"), ("ubiquiti", "Ubiquiti"),
    ("unifi", "Ubiquiti UniFi"), ("edgeos", "Ubiquiti EdgeOS"), ("edgemax", "Ubiquiti"),
    ("synology", "Synology"), ("diskstation", "Synology"), ("qnap", "QNAP"),
    ("truenas", "TrueNAS"), ("freenas", "FreeNAS"),
    ("vcenter", "VMware vCenter"), ("esxi", "VMware ESXi"), ("vsphere", "VMware vSphere"),
    ("vmware", "VMware"), ("proxmox", "Proxmox"), ("xcp-ng", "XCP-ng"),
    ("webmin", "Webmin"), ("cockpit", "Cockpit"), ("idrac", "Dell iDRAC"),
    ("printer", "printer"), ("jetdirect", "HP JetDirect"), ("laserjet", "HP LaserJet"),
    ("officejet", "HP OfficeJet"), ("cups", "CUPS print server"),
    ("hikvision", "Hikvision"), ("dahua", "Dahua"), ("axis", "Axis camera"),
    ("hp color laserjet", "HP LaserJet"),
]
# favicon mmh3 -> device label (best-effort; vendors reuse these). Values are the
# signed mmh3 httpx reports. Small, curated, meant to catch the common ones.
FAVICON_APPLIANCE = {
    "-1699128822": "pfSense", "-1588080585": "FortiGate",
    "1278323681": "Palo Alto", "-388301645": "Cisco",
    "81586312": "HPE iLO", "708578229": "VMware vCenter",
    "-305179312": "Ubiquiti UniFi", "1485257654": "Synology",
}
# default web-server / app-container landing pages (parked). Each phrase is
# matched against title + body text; the body is also required to be small with
# no first-party JS and no real links for the weaker heuristic.
PARKED_PHRASES = [
    ("welcome to nginx!", "nginx default page"),
    ("it works!", "Apache default page ('It works!')"),
    ("apache2 debian default page", "Apache2 Debian default page"),
    ("apache2 ubuntu default page", "Apache2 Ubuntu default page"),
    ("apache http server test page", "Apache test page"),
    ("red hat enterprise linux test page", "Apache/RHEL test page"),
    ("iis windows server", "IIS default page"),
    ("iisstart", "IIS default page"),
    ("internet information services", "IIS default page"),
    ("welcome to windows", "IIS default page"),
    ("if you're seeing this, you've successfully installed tomcat",
     "Tomcat default page"),
    ("apache tomcat/", "Tomcat default page"),
    ("welcome to xampp", "XAMPP default page"),
    ("wampserver homepage", "WAMP default page"),
    ("welcome to your new web server", "default web server page"),
    ("test page for the", "default web server test page"),
    ("default web site page", "IIS default web site page"),
]
# first-party framework / dev-tool tokens -> app.
APP_TECH = (
    "react", "angular", "vue", "next.js", "nextjs", "nuxt", "svelte", "ember",
    "backbone", "django", "flask", "rails", "ruby on rails", "laravel", "symfony",
    "express", "spring", "asp.net", "aspnet", "wordpress", "drupal", "joomla",
    "magento", "shopify", "jenkins", "gitlab", "gitea", "grafana", "kibana",
    "jira", "confluence", "keycloak", "graphql", "node.js", "nodejs",
)
APP_HOST_PREFIX = ("portal.", "app.", "apps.", "api.", "admin.", "dashboard.",
                   "console.", "auth.", "sso.", "my.", "account.", "secure.")
APP_TITLE_KW = ("login", "sign in", "signin", "log in", "dashboard", "admin",
                "console", "portal", "account", "welcome back")

TAG_RE = re.compile(r"<[^>]+>")
SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
HREF_RE = re.compile(r'<a\s[^>]*href=["\']([^"\'#][^"\']*)["\']', re.I)

def _read_meta(hx_json):
    meta = {}
    for o in iterjson(hx_json):
        u = o.get("url") or o.get("input") or ""
        if not u:
            continue
        tech = o.get("tech") or o.get("technologies") or []
        if isinstance(tech, str):
            tech = [tech]
        meta[u] = {
            "title": (o.get("title") or "").strip().lower(),
            "tech": [str(t).lower() for t in tech],
            "ws": (o.get("webserver") or "").strip().lower(),
            "server": (o.get("webserver") or "").strip().lower(),
            "fav": str(o.get("favicon") or o.get("favicon_mmh3") or "").strip(),
        }
    return meta

def _load_bodymap(bodymap_tsv):
    bm = {}
    if bodymap_tsv and os.path.isfile(bodymap_tsv):
        for l in open(bodymap_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if len(p) >= 2 and p[0] and os.path.isfile(p[1]):
                try:
                    bm[p[0]] = open(p[1], errors="replace").read()
                except Exception:
                    pass
    return bm

def _body_shape(html, rep_url):
    """Return (text_len, firstparty_js_count, link_count) for parked heuristics."""
    if not html:
        return (0, 0, 0)
    rephost = host_of(rep_url)
    text = TAG_RE.sub(" ", html)
    text = re.sub(r"\s+", " ", text).strip()
    fp_js = 0
    for src in SCRIPT_SRC_RE.findall(html):
        s = src.strip()
        if VENDOR_RE.search(s) or VENDOR_HOST_RE.search(s):
            continue
        sh = host_of(s)
        if s.startswith("/") or (sh and sh == rephost) or (not sh and not s.startswith("http")):
            fp_js += 1
    links = 0
    for href in HREF_RE.findall(html):
        h = href.strip()
        if h.startswith("mailto:") or h.startswith("tel:") or h.startswith("javascript:"):
            continue
        links += 1
    return (len(text), fp_js, links)

def _match_appliance(m):
    blob = " ".join([m["title"], " ".join(m["tech"]), m["ws"]])
    for tok, label in APPLIANCE_KW:
        if tok in blob:
            return "appliance: %s (matched '%s')" % (label, tok)
    if m["fav"] and m["fav"] in FAVICON_APPLIANCE:
        return "appliance: %s (favicon match)" % FAVICON_APPLIANCE[m["fav"]]
    return None

def _match_parked(m, html, rep_url):
    hay = (m["title"] + " " + (TAG_RE.sub(" ", html).lower() if html else "")).strip()
    hay = re.sub(r"\s+", " ", hay)
    for phrase, label in PARKED_PHRASES:
        if phrase in hay:
            return "parked: %s (phrase match)" % label
    # weaker heuristic: a bare web server, tiny body, no first-party JS, no links
    tlen, fp_js, links = _body_shape(html, rep_url)
    if html and tlen > 0 and tlen < 1200 and fp_js == 0 and links <= 1:
        bare = any(s in m["ws"] for s in ("nginx", "apache", "iis", "microsoft-iis",
                                          "tomcat", "lighttpd", "openresty"))
        titleless = m["title"] in ("", "document", "home", "index", "welcome")
        if bare and titleless and not m["tech"]:
            return "parked: default %s landing (tiny body, no first-party JS/links)" % (m["ws"] or "web-server")
    return None

def _match_app(m, html, rep_url):
    blob = " ".join([m["title"], " ".join(m["tech"]), m["ws"]])
    for t in APP_TECH:
        if t in blob:
            return "app: framework/dev-tool tech '%s'" % t
    rephost = host_of(rep_url)
    for p in APP_HOST_PREFIX:
        if rephost.startswith(p):
            return "app: service host prefix '%s'" % p
    for k in APP_TITLE_KW:
        if k in m["title"]:
            return "app: auth/app title ('%s')" % k
    _, fp_js, links = _body_shape(html, rep_url)
    if fp_js >= 1 and links >= 2:
        return "app: first-party JS (%d) with real navigation (%d link(s))" % (fp_js, links)
    return None

def classify_one(m, html, rep_url):
    r = _match_appliance(m)
    if r:
        return "appliance", r
    r = _match_parked(m, html, rep_url)
    if r:
        return "parked", r
    r = _match_app(m, html, rep_url)
    if r:
        return "app", r
    return "unknown", "unknown: no strong appliance/parked/app signal"

def cmd_classify(hx_json, bodymap_tsv, clusters_tsv, out_tsv):
    meta = _read_meta(hx_json)
    bodies = _load_bodymap(bodymap_tsv)
    reps = []
    if clusters_tsv and os.path.isfile(clusters_tsv):
        for l in open(clusters_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if p and p[0]:
                reps.append(p[0])
    if not reps:  # no cluster file -> classify whatever we have metadata/body for
        reps = sorted(set(list(meta.keys()) + list(bodies.keys())))
    counts = {"app": 0, "appliance": 0, "parked": 0, "unknown": 0}
    with open(out_tsv, "w") as f:
        for u in reps:
            m = meta.get(u, {"title": "", "tech": [], "ws": "", "server": "", "fav": ""})
            cls, reason = classify_one(m, bodies.get(u, ""), u)
            counts[cls] = counts.get(cls, 0) + 1
            f.write("%s\t%s\t%s\n" % (u, cls, reason))
    print("app=%d appliance=%d parked=%d unknown=%d" % (
        counts["app"], counts["appliance"], counts["parked"], counts["unknown"]))

# ---- hostclass: post-crawl refinement (unknown -> app on JS footprint) ------
def cmd_hostclass(classify_tsv, crawl_dir, jsurls_tsv, out_tsv):
    rows = []
    if os.path.isfile(classify_tsv):
        for l in open(classify_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if p and p[0]:
                rows.append([p[0], p[1] if len(p) > 1 else "unknown",
                             p[2] if len(p) > 2 else ""])
    # per-host crawl evidence
    api_hosts = set()
    ep_count = {}
    if os.path.isdir(crawl_dir):
        for fn in sorted(os.listdir(crawl_dir)):
            if not fn.endswith(".jsonl"):
                continue
            for o in iterjson(os.path.join(crawl_dir, fn)):
                ep = endpoint_of(o)
                if not ep.startswith(("http://", "https://")):
                    continue
                h = host_of(ep)
                ep_count[h] = ep_count.get(h, 0) + 1
                low = ep.lower()
                if any(k in low for k in ("/api", "/graphql", "/v1/", "/v2/",
                                          "/rest/", ".json", "/oauth", "/token")):
                    api_hosts.add(h)
    fp_js_hosts = {}
    if os.path.isfile(jsurls_tsv):
        for l in open(jsurls_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if not p or not p[0]:
                continue
            for h in (p[1].split(",") if len(p) > 1 else []):
                h = h.strip()
                if h:
                    fp_js_hosts[h] = fp_js_hosts.get(h, 0) + 1
    counts = {"app": 0, "appliance": 0, "parked": 0, "unknown": 0}
    with open(out_tsv, "w") as f:
        for url, cls, reason in rows:
            if cls == "unknown":
                h = host_of(url)
                njs = fp_js_hosts.get(h, 0)
                nep = ep_count.get(h, 0)
                if h in api_hosts:
                    cls, reason = "app", reason + " | promoted->app (API/JSON endpoints crawled)"
                elif njs >= 2:
                    cls, reason = "app", reason + " | promoted->app (%d first-party JS bundles)" % njs
                elif nep >= 8:
                    cls, reason = "app", reason + " | promoted->app (%d endpoints crawled)" % nep
            counts[cls] = counts.get(cls, 0) + 1
            f.write("%s\t%s\t%s\n" % (url, cls, reason))
    print("app=%d appliance=%d parked=%d unknown=%d" % (
        counts["app"], counts["appliance"], counts["parked"], counts["unknown"]))

# ---- appendpoints: keep only endpoints on app-classed hosts (for DAST) ------
def _app_hosts(hostclass_tsv, clusters_tsv):
    app_reps = set()
    if os.path.isfile(hostclass_tsv):
        for l in open(hostclass_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if len(p) >= 2 and p[1] == "app" and p[0]:
                app_reps.add(p[0])
    hosts = set(host_of(u) for u in app_reps if u)
    # expand through clusters: an app representative covers its member hosts
    if os.path.isfile(clusters_tsv):
        for l in open(clusters_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if p and p[0] in app_reps:
                for x in (p[1].split(",") if len(p) > 1 else []):
                    hh = host_of(x)
                    if hh:
                        hosts.add(hh)
    return hosts

def cmd_appendpoints(hostclass_tsv, clusters_tsv, endpoints_in, endpoints_out):
    hosts = _app_hosts(hostclass_tsv, clusters_tsv)
    n = kept = 0
    with open(endpoints_out, "w") as out:
        if os.path.isfile(endpoints_in):
            for l in open(endpoints_in, errors="replace"):
                e = l.strip()
                if not e:
                    continue
                n += 1
                if host_of(e) in hosts:
                    out.write(e + "\n"); kept += 1
    print("app_hosts=%d endpoints_in=%d kept=%d" % (len(hosts), n, kept))

# ---- parkedfindings: low-sev "default web server page exposed" --------------
def cmd_parkedfindings(classify_tsv, clusters_tsv, out_jsonl, out_txt):
    # rep -> member hosts
    members = {}
    if os.path.isfile(clusters_tsv):
        for l in open(clusters_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if p and p[0]:
                members[p[0]] = [x for x in (p[1].split(",") if len(p) > 1 else []) if x]
    seen = set()
    rows = []
    if os.path.isfile(classify_tsv):
        for l in open(classify_tsv, errors="replace"):
            p = l.rstrip("\n").split("\t")
            if len(p) >= 2 and p[1] == "parked":
                rep = p[0]; reason = p[2] if len(p) > 2 else "default web server page"
                label = reason.split(":", 1)[1].strip() if ":" in reason else reason
                label = label.split("(")[0].strip() or "default web server page"
                for u in ([rep] + members.get(rep, [])):
                    hh = host_of(u)
                    key = hh or u
                    if key in seen:
                        continue
                    seen.add(key)
                    rows.append((u, hh, label))
    n = 0
    with open(out_jsonl, "w") as jf, open(out_txt, "w") as tf:
        for u, hh, label in rows:
            n += 1
            name = "Default web server page exposed"
            desc = ("%s is serving a stock default landing page (%s). This usually "
                    "means a forgotten, newly provisioned or misconfigured host: the "
                    "web server is reachable but no real application is deployed, which "
                    "leaks the server software/version and widens the attack surface." %
                    (hh or u, label))
            fix = ("Confirm the host is meant to be exposed. If not, take it offline or "
                   "firewall it; otherwise replace the default page, remove the default "
                   "site/vhost, and suppress server version banners.")
            rec = {
                "template-id": "default-web-page",
                "matched-at": u, "host": hh or u,
                "info": {"name": name, "severity": "low",
                         "description": desc, "remediation": fix,
                         "tags": ["parked", "default-page", "misconfig"]},
                "esm_verdict": "default page (exposed)",
                "esm_recheck": "n/a",
                "esm_basis": "parked",
                "esm_hosts": [hh] if hh else [],
                "esm_score": 2,
            }
            jf.write(json.dumps(rec) + "\n")
            tf.write("[low] %s | %s | %s\n" % (name, hh or u, label))
    print("parked=%d" % n)

# ---- dispatch --------------------------------------------------------------
def main(argv):
    if not argv:
        print("usage: js_secrets.py {plan|classify|hostclass|appendpoints|"
              "parkedfindings|collect|mapparse|post} ...", file=sys.stderr)
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "plan":
        cmd_plan(rest[0], rest[1], rest[2]); return 0
    if cmd == "classify":
        cmd_classify(rest[0], rest[1], rest[2], rest[3]); return 0
    if cmd == "hostclass":
        cmd_hostclass(rest[0], rest[1], rest[2], rest[3]); return 0
    if cmd == "appendpoints":
        cmd_appendpoints(rest[0], rest[1], rest[2], rest[3]); return 0
    if cmd == "parkedfindings":
        cmd_parkedfindings(rest[0], rest[1], rest[2], rest[3]); return 0
    if cmd == "collect":
        vs = True; mph = 0
        if "--vendor-skip" in rest:
            i = rest.index("--vendor-skip"); vs = rest[i + 1] != "0"; rest = rest[:i] + rest[i + 2:]
        if "--max-per-host" in rest:
            i = rest.index("--max-per-host")
            try: mph = int(rest[i + 1])
            except Exception: mph = 0
            rest = rest[:i] + rest[i + 2:]
        cmd_collect(rest[0], rest[1], rest[2], vs, mph); return 0
    if cmd == "mapparse":
        cmd_mapparse(rest[0], rest[1], rest[2], rest[3], rest[4]); return 0
    if cmd == "post":
        cmd_post(rest[0], rest[1], rest[2], rest[3], rest[4], rest[5]); return 0
    print("unknown subcommand: " + cmd, file=sys.stderr); return 2

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
