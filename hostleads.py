#!/usr/bin/env python3
"""r3conforg3 referenced-host leads (v4.19).

Finds host names the scanned sites REFER TO but that are not in the scan's
scope: backends named in JavaScript, domains allowed by Content-Security-Policy,
redirect targets, CORS origins, links in the fetched root pages. Built offline
from files the run already saved (httpx JSON with headers, the JS sweep's
downloaded scripts and root HTML, crawl endpoints). Nothing is contacted.

Each host is classified:
  internal     private IP or internal-only name (.local, .internal, .corp, single label)
  client       on a client domain (seed --domains, or the base domain of a
               scanned / in-scope hostname) but not itself in scope
  cloud        a tenant on a shared cloud / PaaS platform (azurewebsites.net,
               s3.amazonaws.com, herokuapp.com, firebaseio.com, …); flagged
               client-named when the tenant label contains the client's name
  third-party  anything else not on the common-vendor list (analytics, fonts,
               CDNs, payment, social … are dropped as noise)

Environment (newline- or space-separated lists where noted):
  HL_OUT            output TSV (required)
  HL_HTTPX          httpx JSONL files (newline list)
  HL_JS_FILEMAP     filemap.tsv (file <TAB> js-url) ; HL_JS_FILES_DIR its folder
  HL_BODYMAP        bodymap.tsv (page-url <TAB> html-file)
  HL_ENDPOINTS      crawl endpoints, one URL per line (newline list of files)
  HL_TARGETS_FILE   engagement targets file ; HL_TARGETS positional targets (space list)
  HL_INSCOPE_HOSTS  in-scope subdomain names file
  HL_DOMAINS        seed domains (space list) ; HL_CLIENT client names (newline list)
  HL_EXCLUDE        do-not-touch list (newline list; hosts / *.domain)
Prints a one-line summary: internal=N client=N cloud=N third-party=N
"""
import ipaddress
import json
import os
import re
import sys

MAX_READ = 6 * 1024 * 1024          # bytes read per JS/HTML file

# Two-label public suffixes common enough to matter for "base domain".
SLD2 = {"co.uk", "org.uk", "gov.uk", "ac.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk", "nhs.uk",
        "com.au", "net.au", "org.au", "gov.au", "edu.au", "co.nz", "org.nz", "govt.nz",
        "com.sg", "edu.sg", "gov.sg", "com.ph", "gov.ph", "net.ph", "org.ph", "com.my", "gov.my",
        "co.jp", "or.jp", "ne.jp", "go.jp", "co.kr", "or.kr", "co.in", "net.in", "org.in", "gov.in",
        "com.br", "gov.br", "net.br", "co.za", "org.za", "gov.za", "com.mx", "gob.mx", "com.ar",
        "com.tr", "gov.tr", "com.cn", "gov.cn", "net.cn", "com.hk", "gov.hk", "com.tw", "co.id",
        "go.id", "co.th", "go.th", "com.vn", "com.sa", "gov.sa", "co.il", "gov.il", "com.eg",
        "com.ng", "co.ke", "com.pk", "gov.pk", "com.bd", "ac.nz", "co.at", "or.at"}

# Shared cloud / PaaS platforms: <tenant>.<suffix> is a customer resource.
CLOUD_SUFFIXES = sorted([
    "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "blob.core.windows.net",
    "file.core.windows.net", "queue.core.windows.net", "table.core.windows.net", "web.core.windows.net",
    "dfs.core.windows.net", "azureedge.net", "azurefd.net", "azure-api.net", "azurecr.io",
    "azurestaticapps.net", "database.windows.net", "documents.azure.com", "servicebus.windows.net",
    "vault.azure.net", "trafficmanager.net", "b2clogin.com", "onmicrosoft.com", "sharepoint.com",
    "s3.amazonaws.com", "amazonaws.com", "cloudfront.net", "elasticbeanstalk.com", "amplifyapp.com",
    "awsapprunner.com", "elb.amazonaws.com",
    "appspot.com", "cloudfunctions.net", "run.app", "web.app", "firebaseapp.com", "firebaseio.com",
    "storage.googleapis.com", "herokuapp.com", "herokudns.com", "netlify.app", "netlify.com",
    "vercel.app", "now.sh", "pages.dev", "workers.dev", "r2.dev", "github.io", "gitlab.io",
    "ondigitalocean.app", "digitaloceanspaces.com", "fly.dev", "onrender.com", "railway.app",
    "glitch.me", "repl.co", "surge.sh", "bitbucket.io", "readthedocs.io", "myshopify.com",
    "wpengine.com", "wpenginepowered.com", "kinsta.cloud", "pantheonsite.io", "zendesk.com",
    "freshdesk.com", "atlassian.net", "okta.com", "oktapreview.com", "auth0.com", "my.salesforce.com",
    "force.com", "service-now.com", "servicenow.com", "box.com", "zoho.com", "hubspotpagebuilder.com",
    "supabase.co", "mongodb.net", "cosmos.azure.com", "oraclecloud.com", "ibmcloud.com", "appdomain.cloud",
], key=len, reverse=True)

# Common vendors referenced by almost every site: noise, never listed.
COMMON = sorted({
    "google.com", "googleapis.com", "gstatic.com", "google-analytics.com", "googletagmanager.com",
    "googleadservices.com", "googlesyndication.com", "doubleclick.net", "googleusercontent.com",
    "youtube.com", "youtube-nocookie.com", "ytimg.com", "ggpht.com", "recaptcha.net", "gvt1.com",
    "facebook.com", "facebook.net", "fbcdn.net", "instagram.com", "twitter.com", "x.com", "twimg.com",
    "linkedin.com", "licdn.com", "pinterest.com", "tiktok.com", "snapchat.com", "reddit.com",
    "jquery.com", "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "cloudflare.com",
    "cloudflareinsights.com", "bootstrapcdn.com", "fontawesome.com", "fonts.net", "typekit.net",
    "typekit.com", "adobe.com", "adobedtm.com", "omtrdc.net", "demdex.net", "hotjar.com", "hotjar.io",
    "segment.com", "segment.io", "mixpanel.com", "amplitude.com", "newrelic.com", "nr-data.net",
    "sentry.io", "sentry-cdn.com", "datadoghq.com", "datadoghq-browser-agent.com", "intercom.io",
    "intercomcdn.com", "zdassets.com", "hubspot.com", "hs-scripts.com", "hsforms.com", "hs-analytics.net",
    "hubspot.net", "onetrust.com", "cookielaw.org", "cookiebot.com", "trustarc.com", "usercentrics.eu",
    "stripe.com", "stripe.network", "paypal.com", "paypalobjects.com", "braintreegateway.com",
    "vimeo.com", "vimeocdn.com", "wistia.com", "wistia.net", "jwplayer.com", "brightcove.net",
    "bing.com", "microsoft.com", "msn.com", "clarity.ms", "live.com", "office.com", "office.net",
    "microsoftonline.com", "apple.com", "icloud.com", "mozilla.org", "w3.org", "schema.org",
    "ogp.me", "purl.org", "xmlns.com", "creativecommons.org", "gravatar.com", "wp.com", "wordpress.org",
    "wordpress.com", "akamaihd.net", "akamaized.net", "edgekey.net", "fastly.net", "polyfill.io",
    "cloudflare-dns.com", "example.com", "example.org", "example.net", "localhost.localdomain",
    "github.com", "githubusercontent.com", "gitlab.com", "npmjs.com", "npmjs.org", "reactjs.org",
    "angular.io", "vuejs.org", "getbootstrap.com", "openstreetmap.org", "mapbox.com", "maps.googleapis.com",
    "addthis.com", "sharethis.com", "disqus.com", "tawk.to", "livechatinc.com", "drift.com",
    "crazyegg.com", "optimizely.com", "vwo.com", "quantserve.com", "scorecardresearch.com",
    "criteo.com", "criteo.net", "taboola.com", "outbrain.com", "adsrvr.org", "rlcdn.com",
    "marketo.net", "marketo.com", "mktoutil.com", "mktoresp.com", "6sc.co", "6sense.com",
    "siteimproveanalytics.com", "siteimprove.com", "siteimproveanalytics.io", "ads-twitter.com", "t.co",
    "goo.gl", "bit.ly", "demandbase.com", "bizible.com", "pardot.com", "qualtrics.com", "linkedin.cn",
    "adroll.com", "bing.net", "msecnd.net", "aspnetcdn.com", "vimeo.net", "cookie-script.com", "iubenda.com", "termly.io", "osano.com", "jsdelivr.com", "cdn.ampproject.org",
    "ampproject.org", "wix.com", "wixstatic.com", "squarespace.com", "shopify.com", "shopifycdn.com",
    "cdn.shopify.com", "bunny.net", "b-cdn.net", "imgix.net", "cloudinary.com", "unsplash.com",
    "apis.google.com", "issuu.com", "calendly.com", "typeform.com", "mailchimp.com", "list-manage.com",
    "zoom.us", "slack.com", "discord.com", "discord.gg", "t.me", "whatsapp.com", "wa.me",
}, key=len, reverse=True)

# Vendors that register their brand under many country TLDs (google.ws, google.vu …,
# which ad-network CSP guidance lists in full): dropped whatever the TLD.
COMMON_BRANDS = {"google", "googleapis", "gstatic", "doubleclick", "googlesyndication", "googleadservices",
                 "youtube", "facebook", "bing", "yahoo", "yandex", "baidu", "amazon-adsystem"}

BRAND_RE = re.compile(r"^(?:[a-z0-9-]+\.)*(?:%s)\.(?:(?:com?|net|org|gov|edu)\.)?[a-z]{2,24}$"
                      % "|".join(re.escape(b) for b in sorted(COMMON_BRANDS)))

# Static / documentation hosting where unnamed tenants are almost always library
# docs or demos linked from licence comments: listed only when client-named.
DOC_HOSTS = {"github.io", "gitlab.io", "readthedocs.io", "bitbucket.io", "glitch.me", "repl.co", "surge.sh"}

# Bare cloud service endpoints (no customer tenant in the name).
SERVICE_ENDPOINT_RE = re.compile(
    r"^(?:s3|s3-[a-z0-9-]+|s3\.dualstack\.[a-z0-9-]+|s3-website[.-][a-z0-9-]+|[a-z0-9-]+\.s3-control)"
    r"(?:\.[a-z0-9-]+)?\.amazonaws\.com$"
    r"|^(?:[a-z0-9-]+\.)?(?:execute-api|lambda|sqs|sns|sts|dynamodb|cognito-idp|cognito-identity|kinesis|firehose)"
    r"\.[a-z0-9-]+\.amazonaws\.com$|^storage\.googleapis\.com$|^firebasestorage\.googleapis\.com$")

INTERNAL_TLDS = {"local", "internal", "lan", "corp", "intranet", "localdomain", "home", "intra",
                 "private", "priv", "domain", "test", "invalid", "cluster", "svc", "kube"}
# Bare (scheme-less) names are accepted on these only with 3+ labels (jira.acme.corp),
# so code fragments such as e.local or a.b.internal are not taken as hosts.
BARE_INTERNAL_TLDS = {"local", "internal", "corp", "lan", "intranet"}
BAD_TLDS = {"js", "mjs", "cjs", "css", "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "json",
            "html", "htm", "map", "woff", "woff2", "ttf", "eot", "ts", "tsx", "jsx", "min", "txt",
            "xml", "php", "asp", "aspx", "jsp", "md", "vue", "scss", "less", "prototype", "length",
            "value", "push", "call", "apply", "then", "catch", "default", "exports", "module",
            "concat", "join", "split", "replace", "indexof", "tostring", "bind", "data", "props", "state",
            "style", "target", "event", "window", "document", "location", "href", "src", "name", "id",
            "type", "key", "keys", "item", "items", "test", "log", "error", "warn", "info"}

URL_RE = re.compile(r"(?i)\b(?:https?|wss?|ftps?)://(\[[0-9a-f:.]+\]|[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9])?)(?::\d{1,5})?(?=[/\"'`?#\s:)\\,;<>]|$)")
PROTO_REL_RE = re.compile(r"""(?i)["'`(=]\s*//([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::\d{1,5})?[/"'`?)]""")
BARE_RE = re.compile(r"(?i)(?<![a-z0-9_.@/-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24})(?![a-z0-9_-]|\.[a-z0-9])")


def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def base_domain(host):
    parts = host.split(".")
    if len(parts) < 2:
        return host
    if len(parts) >= 3 and ".".join(parts[-2:]) in SLD2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def under(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def ip_of(host):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def clean_host(h):
    h = (h or "").strip().strip(".").lower()
    if h.startswith("*."):
        h = h[2:]
    if h.startswith("[") and h.endswith("]"):
        return h
    if ip_of(h):
        return h
    if not re.match(r"^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9])?$", h) or ".." in h:
        return ""
    labels = h.split(".")
    if any(len(l) > 63 or l.startswith("-") or l.endswith("-") for l in labels):
        return ""
    if len(labels) > 1:
        tld = labels[-1]
        if tld in BAD_TLDS or not re.match(r"^[a-z]{2,24}$", tld):
            return ""
    return h


class Leads:
    def __init__(self, scope_hosts, scope_ips, scope_nets, client_domains, client_tokens, exclude):
        self.scope_hosts = scope_hosts
        self.scope_ips = scope_ips
        self.scope_nets = scope_nets
        self.client_domains = client_domains
        self.client_tokens = client_tokens
        self.exclude = exclude
        self.hosts = {}       # host -> {"kinds": set, "count": int, "first": str}

    def in_scope(self, host):
        if host in self.scope_hosts:
            return True
        a = ip_of(host)
        if a is not None:
            return str(a) in self.scope_ips or any(a in n for n in self.scope_nets)
        return False

    def excluded(self, host):
        return any(under(host, e) if not e.startswith("=") else host == e[1:] for e in self.exclude)

    def common(self, host):
        if any(under(host, c) for c in COMMON):
            return True
        if SERVICE_ENDPOINT_RE.match(host) or host in CLOUD_SUFFIXES:
            return True
        return bool(BRAND_RE.match(host))

    def add(self, host, kind, src, strict=True):
        h = clean_host(host)
        if not h or h in ("localhost", "0.0.0.0", "127.0.0.1", "::1", "[::1]"):
            return
        if "." not in h and not ip_of(h):
            # single-label names only from a URL (http://backend:8080/) and not
            # template fragments; they are internal-name leaks.
            if strict or len(h) < 3 or h.isdigit():
                return
        if self.in_scope(h) or self.excluded(h):
            return
        if ip_of(h) is None and self.common(h):
            return
        rec = self.hosts.setdefault(h, {"kinds": set(), "count": 0, "first": ""})
        rec["kinds"].add(kind)
        rec["count"] += 1
        if not rec["first"]:
            rec["first"] = src

    def cloud_suffix(self, host):
        for s in CLOUD_SUFFIXES:
            if host.endswith("." + s):
                return s
        return ""

    def classify(self, host):
        """-> (category, client_named 0/1, note)"""
        a = ip_of(host)
        if a is not None:
            if not a.is_global:
                return "internal", 0, "private address referenced"
            return "third-party", 0, "public IP address referenced"
        labels = host.split(".")
        if len(labels) == 1 or labels[-1] in INTERNAL_TLDS or host.endswith(".svc.cluster.local"):
            return "internal", 0, "internal-only host name leaked"
        bd = base_domain(host)
        if bd in self.client_domains:
            return "client", 1, "on client domain %s but not in scope" % bd
        suf = self.cloud_suffix(host)
        named = 1 if any(t in norm(host) for t in self.client_tokens) else 0
        if suf in DOC_HOSTS and not named:
            return "third-party", 0, "%s page (documentation / demo hosting)" % suf
        if suf:
            return "cloud", named, ("%s tenant named after the client" % suf) if named else ("%s tenant" % suf)
        if named:
            return "client", 1, "host name contains the client's name"
        return "third-party", 0, ""

    # ---- sources -------------------------------------------------------------
    def scan_text(self, text, kind, src):
        for m in URL_RE.finditer(text):
            self.add(m.group(1), kind, src, strict=False)
        for m in PROTO_REL_RE.finditer(text):
            self.add(m.group(1), kind, src)
        # bare names: only those on a client domain or a cloud platform (minified
        # code is full of a.b.c member chains that look like host names).
        for m in BARE_RE.finditer(text):
            h = clean_host(m.group(1))
            if h and (base_domain(h) in self.client_domains or self.cloud_suffix(h)
                      or self.bare_internal(h)):
                self.add(h, kind, src)

    def bare_internal(self, h):
        """A scheme-less name on an internal suffix that looks like a real host:
        3+ labels, each 2+ chars, and the client's name or a digit/hyphen in it
        (jira.acme.corp, dc01.corp.local), so this.config.local is not taken."""
        labels = h.split(".")
        if len(labels) < 3 or labels[-1] not in BARE_INTERNAL_TLDS or any(len(l) < 2 for l in labels):
            return False
        return (any(t in norm(h) for t in self.client_tokens)
                or any(re.search(r"[0-9-]", l) for l in labels[:-1]))

    def scan_csp(self, csp, src):
        for directive in csp.split(";"):
            toks = directive.strip().split()
            for t in toks[1:]:
                t = t.strip().strip("'\"")
                if not t or t.startswith(("'", "data:", "blob:", "mediastream:", "filesystem:")) or t in ("*", "self", "none"):
                    continue
                t = re.sub(r"(?i)^[a-z][a-z0-9+.-]*://", "", t)
                t = t.split("/")[0]
                t = re.sub(r":(\d+|\*)$", "", t)
                if t.startswith("*."):
                    t = t[2:]
                if "." in t:
                    self.add(t, "csp", src)


def host_of(url):
    m = re.match(r"(?i)^[a-z][a-z0-9+.-]*://(\[[^]]+\]|[^/:?#]+)", url or "")
    return m.group(1).lower() if m else ""


def lines(path):
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                ln = ln.strip()
                if ln:
                    yield ln


def read_capped(path):
    try:
        with open(path, "rb") as f:
            return f.read(MAX_READ).decode("utf-8", "replace")
    except OSError:
        return ""


def build(env):
    out = env.get("HL_OUT", "")
    if not out:
        sys.exit("hostleads: HL_OUT not set")
    httpx_files = [p for p in env.get("HL_HTTPX", "").split("\n") if p.strip()]

    # ---- scope: what was scanned or is authorised ----------------------------
    scope_hosts, scope_ips, scope_nets = set(), set(), []
    toks = env.get("HL_TARGETS", "").split()
    toks += [t.split("#")[0].strip() for t in lines(env.get("HL_TARGETS_FILE", ""))]
    for t in toks:
        t = t.strip().lower()
        if not t:
            continue
        try:
            net = ipaddress.ip_network(t, strict=False)
            if net.num_addresses == 1:
                scope_ips.add(str(net.network_address))
            else:
                scope_nets.append(net)
            continue
        except ValueError:
            pass
        if re.match(r"^[0-9.,*-]+$", t):       # nmap octet range: keep the literal
            scope_hosts.add(t)
            continue
        scope_hosts.add(t.strip("."))
    for h in lines(env.get("HL_INSCOPE_HOSTS", "")):
        scope_hosts.add(h.split()[0].lower().strip("."))
    scanned = []
    for p in httpx_files:
        for ln in lines(p):
            try:
                o = json.loads(ln)
            except ValueError:
                continue
            scanned.append(o)
            for k in ("url", "input"):
                h = host_of(o.get(k, "")) or (o.get(k, "") if k == "input" else "")
                h = (h or "").split(":")[0].lower() if not h.startswith("[") else h
                if h:
                    scope_hosts.add(h) if not ip_of(h) else scope_ips.add(str(ip_of(h)))
            if o.get("host"):
                (scope_ips.add(str(ip_of(o["host"]))) if ip_of(o["host"]) else scope_hosts.add(o["host"].lower()))
            for a in o.get("a", []) or []:
                if ip_of(a):
                    scope_ips.add(str(ip_of(a)))

    # ---- client identity ------------------------------------------------------
    client_domains = {d.lower().strip(".") for d in env.get("HL_DOMAINS", "").split() if "." in d}
    for h in list(scope_hosts):
        if "." in h and not ip_of(h) and not re.match(r"^[0-9.,*-]+$", h):
            client_domains.add(base_domain(h))
    client_domains = {d for d in client_domains if not any(under(d, c) for c in COMMON)
                      and not any(d == s or d.endswith("." + s) or s.endswith("." + d) for s in CLOUD_SUFFIXES)}
    client_tokens = set()
    for name in env.get("HL_CLIENT", "").split("\n"):
        n = norm(name)
        if len(n) >= 4:
            client_tokens.add(n)
        for w in re.split(r"[^A-Za-z0-9]+", name):
            if len(w) >= 5:
                client_tokens.add(norm(w))
    for d in client_domains:                 # "acme" from acme.com
        lbl = norm(d.split(".")[0])
        if len(lbl) >= 4:
            client_tokens.add(lbl)
    client_tokens -= {"https", "http", "consulting", "group", "limited", "global", "services", "solutions",
                      "company", "holdings", "international", "technologies", "systems", "digital"}

    exclude = []
    for e in env.get("HL_EXCLUDE", "").split("\n"):
        e = e.split("#")[0].strip().lower()
        if not e:
            continue
        if e.startswith("*.") or e.startswith("."):
            exclude.append(e.lstrip("*."))
        elif not ip_of(e) and "/" not in e:
            exclude.append("=" + e)

    L = Leads(scope_hosts, scope_ips, scope_nets, client_domains, client_tokens, exclude)

    # ---- headers (httpx -irh) ---------------------------------------------------
    for o in scanned:
        url = o.get("url", "")
        hd = {str(k).lower().replace("-", "_"): str(v) for k, v in (o.get("header") or {}).items()}
        for key in ("content_security_policy", "content_security_policy_report_only"):
            if hd.get(key):
                L.scan_csp(hd[key], url)
        if hd.get("location"):
            loc = hd["location"]
            if host_of(loc):
                L.add(host_of(loc), "redirect", url, strict=False)
        fu = o.get("final_url", "")
        if fu and host_of(fu) and host_of(fu) != host_of(url):
            L.add(host_of(fu), "redirect", url, strict=False)
        acao = hd.get("access_control_allow_origin", "")
        if acao and acao.strip() not in ("*", "null"):
            L.add(host_of(acao.strip()), "cors", url, strict=False)
        for key in ("link", "report_to", "reporting_endpoints", "nel"):
            if hd.get(key):
                L.scan_text(hd[key], "header", url)

    # ---- JS files and root pages ---------------------------------------------------
    fdir = env.get("HL_JS_FILES_DIR", "")
    for ln in lines(env.get("HL_JS_FILEMAP", "")):
        parts = ln.split("\t")
        if len(parts) < 2:
            continue
        fp = parts[0] if os.path.isabs(parts[0]) else os.path.join(fdir, parts[0])
        L.scan_text(read_capped(fp), "js", parts[1])
    for ln in lines(env.get("HL_BODYMAP", "")):
        parts = ln.split("\t")
        if len(parts) >= 2:
            L.scan_text(read_capped(parts[1]), "html", parts[0])
    for p in env.get("HL_ENDPOINTS", "").split("\n"):
        for ln in lines(p.strip()):
            h = host_of(ln)
            if h:
                L.add(h, "crawl", ln, strict=False)

    # ---- write -------------------------------------------------------------------
    order = {"internal": 0, "client": 1, "cloud": 2, "third-party": 3}
    rows = []
    for h, r in L.hosts.items():
        cat, named, note = L.classify(h)
        rows.append((order[cat], -named, h, cat, named, ",".join(sorted(r["kinds"])), r["count"], r["first"], note))
    rows.sort()
    with open(out, "w", encoding="utf-8") as f:
        f.write("host\tcategory\tclient_named\tsources\tcount\tfirst_seen\tnote\n")
        for r in rows:
            f.write("\t".join(re.sub(r"[\t\r\n]+", " ", str(x)) for x in r[2:]) + "\n")
    n = {c: sum(1 for r in rows if r[3] == c) for c in order}
    print("internal=%d client=%d cloud=%d third-party=%d" % (n["internal"], n["client"], n["cloud"], n["third-party"]))
    return 0


if __name__ == "__main__":
    sys.exit(build(os.environ))
