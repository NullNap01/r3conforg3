#!/usr/bin/env python3
"""r3conforg3 target-ownership check (v4.18).

Looks up who each in-scope public IP is registered to, before any packet is
sent to the target, and flags addresses that belong to a CDN / cloud / hosting
provider or to an organisation other than the client.

Only the regional internet registries are queried (RDAP, found through the IANA
bootstrap files; `whois` is the fallback). The targets themselves are never
contacted by this script.

Usage:
  ownership.py lookup <tokens.tsv> <out.tsv> [--owner "Name A,Name B"]
                      [--max N] [--cache DIR] [--timeout S] [--whois PATH]

<tokens.tsv> lines: label <TAB> low-ip <TAB> high-ip   (high = low for one IP)

Test hook: R3_OWNER_FIXTURES=<dir> reads <dir>/<ip>.rdap.json or
<dir>/<ip>.whois instead of using the network (bootstrap is not fetched).
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

UA = "r3conforg3-ownership-check"
BOOTSTRAP = {4: "https://data.iana.org/rdap/ipv4.json",
             6: "https://data.iana.org/rdap/ipv6.json"}

# Known CDN / cloud / hosting / edge providers. Matched as whole words against
# the registration's network name, organisation and description text.
PROVIDERS = [
    (r"cloudflare", "Cloudflare"), (r"akamai|linode", "Akamai / Linode"),
    (r"fastly", "Fastly"), (r"amazon|aws", "Amazon AWS"),
    (r"google", "Google Cloud"), (r"microsoft|azure|msft", "Microsoft Azure"),
    (r"oracle", "Oracle Cloud"), (r"digitalocean|digital ocean", "DigitalOcean"),
    (r"ovh", "OVHcloud"), (r"hetzner", "Hetzner"), (r"contabo", "Contabo"),
    (r"godaddy|go daddy|secureserver", "GoDaddy"), (r"ionos|1&1|oneandone", "IONOS"),
    (r"hostgator", "HostGator"), (r"bluehost", "Bluehost"), (r"namecheap", "Namecheap"),
    (r"rackspace", "Rackspace"), (r"leaseweb", "Leaseweb"),
    (r"vultr|choopa|constant company", "Vultr"), (r"alibaba|aliyun", "Alibaba Cloud"),
    (r"tencent", "Tencent Cloud"), (r"incapsula|imperva", "Imperva"), (r"sucuri", "Sucuri"),
    (r"stackpath|highwinds", "StackPath"), (r"edgecast|edgio", "Edgio"),
    (r"limelight", "Limelight"), (r"cdn77|datacamp", "CDN77"), (r"bunnyway|bunny\.net", "Bunny CDN"),
    (r"zscaler", "Zscaler"), (r"netlify", "Netlify"), (r"vercel", "Vercel"),
    (r"github", "GitHub"), (r"wpengine|wp engine", "WP Engine"), (r"kinsta", "Kinsta"),
    (r"squarespace", "Squarespace"), (r"wix", "Wix"), (r"shopify", "Shopify"),
    (r"automattic", "Automattic"), (r"hostinger", "Hostinger"), (r"dreamhost", "DreamHost"),
    (r"siteground", "SiteGround"), (r"scaleway", "Scaleway"), (r"upcloud", "UpCloud"),
    (r"softlayer|ibm cloud", "IBM Cloud"), (r"a2 hosting", "A2 Hosting"),
]
_PROV_RE = [(re.compile(r"(?<![a-z0-9])(?:%s)(?![a-z0-9])" % p), n) for p, n in PROVIDERS]

NOTE = {
    "client":    "registered to the client",
    "provider":  "{prov} address space: confirm the client controls this IP (shared CDN/cloud/hosting; other customers may sit on it)",
    "other":     "registered to {who}, not to the client: confirm authorization or remove it from scope",
    "unchecked": "registered to {who}; no client name given (--owner) to compare against",
    "failed":    "registry lookup failed: ownership not verified",
    "private":   "private address: no public registry record",
    "skipped":   "not checked (over --owner-max)",
}


def clean(s):
    return re.sub(r"[\t\r\n]+", " ", str(s or "")).strip()


def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


# ---- registry record parsing ------------------------------------------------
def _vcard_fn(ent):
    try:
        for item in ent.get("vcardArray", [None, []])[1]:
            if item and item[0] == "fn":
                return item[3]
    except (TypeError, IndexError, AttributeError):
        pass
    return ""


def _walk_entities(ents, out):
    for e in ents or []:
        if not isinstance(e, dict):
            continue
        roles = [r.lower() for r in e.get("roles", []) if isinstance(r, str)]
        fn = _vcard_fn(e)
        if fn:
            out.append((roles, fn))
        for rm in e.get("remarks", []) or []:
            for d in rm.get("description", []) or []:
                out.append((roles, d))
        _walk_entities(e.get("entities"), out)


def parse_rdap(d):
    """RDAP ip-network object -> record dict, or None."""
    if not isinstance(d, dict) or not (d.get("startAddress") or d.get("handle")):
        return None
    ents = []
    _walk_entities(d.get("entities"), ents)
    org = ""
    for want in ("registrant", "administrative", "technical"):
        org = next((fn for roles, fn in ents if want in roles and "abuse" not in roles), "")
        if org:
            break
    if not org:
        org = next((fn for roles, fn in ents if "abuse" not in roles), "")
    descr = []
    for rm in d.get("remarks", []) or []:
        descr += [x for x in rm.get("description", []) or [] if isinstance(x, str)]
    text = " ".join([d.get("name", ""), d.get("handle", ""), org, " ".join(descr)] +
                    [fn for roles, fn in ents if "abuse" not in roles])
    return {"start": d.get("startAddress", ""), "end": d.get("endAddress", ""),
            "netname": clean(d.get("name", "")), "org": clean(org),
            "country": clean(d.get("country", "")), "text": text}


_WF = {
    "netname": ("netname", "net-name"),
    "org": ("orgname", "org-name", "owner", "organization", "organisation", "customer", "custname"),
    "descr": ("descr", "description"),
    "country": ("country",),
    "range": ("inetnum", "inet6num", "netrange", "cidr"),
}


def parse_whois(txt):
    """whois text -> record dict, or None. Takes the most specific (last) block."""
    vals = {k: [] for k in _WF}
    for line in (txt or "").splitlines():
        if ":" not in line or line.lstrip().startswith(("%", "#")):
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        v = v.strip()
        if not v:
            continue
        for field, keys in _WF.items():
            if k in keys:
                vals[field].append(v)
    if not (vals["netname"] or vals["org"] or vals["range"]):
        return None
    start = end = ""
    for r in reversed(vals["range"]):
        m = re.match(r"^\s*([0-9a-fA-F:.]+)\s*-\s*([0-9a-fA-F:.]+)\s*$", r)
        if m:
            start, end = m.group(1), m.group(2)
            break
        try:
            net = ipaddress.ip_network(r.split(",")[0].strip(), strict=False)
            start, end = str(net[0]), str(net[-1])
            break
        except ValueError:
            continue
    last = lambda f: vals[f][-1] if vals[f] else ""
    org = last("org") or (vals["descr"][0] if vals["descr"] else "")
    text = " ".join([last("netname"), org] + vals["descr"])
    return {"start": start, "end": end, "netname": clean(last("netname")),
            "org": clean(org), "country": clean(last("country")), "text": text}


# ---- classification ---------------------------------------------------------
def provider_of(rec):
    t = (rec.get("text") or "").lower()
    for rx, name in _PROV_RE:
        if rx.search(t):
            return name
    return ""


def classify(rec, owners):
    """-> (class, provider)."""
    prov = provider_of(rec)
    if owners:
        hay = norm(rec.get("text"))
        if any(o and o in hay for o in owners):
            return "client", prov
    if prov:
        return "provider", prov
    return ("other" if owners else "unchecked"), ""


# ---- lookups ----------------------------------------------------------------
class Lookup:
    def __init__(self, cache_dir, timeout, whois_bin):
        self.cache_dir = cache_dir
        self.timeout = timeout
        self.whois_bin = whois_bin
        self.fixtures = os.environ.get("R3_OWNER_FIXTURES", "")
        self.boot = {}
        self.net_calls = 0

    def _get(self, url, accept="application/rdap+json, application/json"):
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
        for attempt in (1, 2):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.loads(r.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt == 1:
                    time.sleep(3)
                    continue
                return None
            except (urllib.error.URLError, OSError, ValueError):
                return None
        return None

    def _bootstrap(self, ver):
        if ver in self.boot:
            return self.boot[ver]
        services = []
        path = os.path.join(self.cache_dir, "rdap_bootstrap_v%d.json" % ver) if self.cache_dir else ""
        data = None
        if path and os.path.isfile(path):
            try:
                data = json.load(open(path, encoding="utf-8"))
            except (OSError, ValueError):
                data = None
        if data is None:
            data = self._get(BOOTSTRAP[ver], "application/json")
            if data and path:
                try:
                    json.dump(data, open(path, "w", encoding="utf-8"))
                except OSError:
                    pass
        for svc in (data or {}).get("services", []):
            try:
                nets, urls = svc[0], svc[1]
            except (TypeError, IndexError):
                continue
            url = next((u for u in urls if u.startswith("https://")), urls[0] if urls else "")
            for n in nets:
                try:
                    services.append((ipaddress.ip_network(n, strict=False), url))
                except ValueError:
                    pass
        services.sort(key=lambda x: x[0].prefixlen, reverse=True)
        self.boot[ver] = services
        return services

    def rdap(self, ip):
        if self.fixtures:
            p = os.path.join(self.fixtures, "%s.rdap.json" % ip)
            if os.path.isfile(p):
                try:
                    return parse_rdap(json.load(open(p, encoding="utf-8")))
                except (OSError, ValueError):
                    return None
            return None
        a = ipaddress.ip_address(ip)
        base = next((u for n, u in self._bootstrap(a.version) if a in n), "")
        if not base:
            return None
        self.net_calls += 1
        return parse_rdap(self._get(base.rstrip("/") + "/ip/" + ip))

    def whois(self, ip):
        if self.fixtures:
            p = os.path.join(self.fixtures, "%s.whois" % ip)
            if os.path.isfile(p):
                return parse_whois(open(p, encoding="utf-8", errors="replace").read())
            return None
        if not self.whois_bin:
            return None
        self.net_calls += 1
        try:
            out = subprocess.run([self.whois_bin, ip], capture_output=True, text=True,
                                 timeout=self.timeout + 10, errors="replace").stdout
        except (OSError, subprocess.SubprocessError):
            return None
        return parse_whois(out)

    def get(self, ip):
        rec = self.rdap(ip)
        src = "rdap"
        if rec is None:
            rec, src = self.whois(ip), "whois"
        if rec is None:
            return None, ""
        return rec, src


def _in(rec, ip):
    try:
        a = ipaddress.ip_address(ip)
        return ipaddress.ip_address(rec["start"]) <= a <= ipaddress.ip_address(rec["end"])
    except (ValueError, KeyError, TypeError):
        return False


def main(argv):
    if len(argv) < 3 or argv[0] != "lookup":
        sys.stderr.write(__doc__)
        return 2
    tokens, out_tsv = argv[1], argv[2]
    opts = {"--owner": "", "--max": "100", "--cache": "", "--timeout": "10", "--whois": ""}
    rest = argv[3:]
    while rest:
        k = rest.pop(0)
        if k in opts and rest:
            opts[k] = rest.pop(0)
    owners = [norm(o) for o in re.split(r"[,;]", opts["--owner"]) if norm(o)]
    try:
        max_lookups = max(0, int(opts["--max"]))
        timeout = max(2, int(opts["--timeout"]))
    except ValueError:
        max_lookups, timeout = 100, 10
    lk = Lookup(opts["--cache"], timeout, opts["--whois"])

    rows, seen, cache = [], set(), []      # cache: records with a usable range
    lookups = 0

    def resolve(ip):
        nonlocal lookups
        for rec, src in cache:
            if _in(rec, ip):
                return rec, "cache"
        if lookups >= max_lookups:
            return "skip", ""
        if lookups and not lk.fixtures:
            time.sleep(0.4)                 # be polite to the registries
        lookups += 1
        rec, src = lk.get(ip)
        if rec is not None and rec.get("start") and rec.get("end"):
            cache.append((rec, src))
        return rec, src

    for line in open(tokens, encoding="utf-8", errors="replace"):
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 2 or not parts[1].strip():
            continue
        label, lo = parts[0].strip(), parts[1].strip()
        hi = parts[2].strip() if len(parts) > 2 and parts[2].strip() else lo
        try:
            lo_a, hi_a = ipaddress.ip_address(lo), ipaddress.ip_address(hi)
        except ValueError:
            continue
        if (label, lo, hi) in seen:
            continue
        seen.add((label, lo, hi))
        if not lo_a.is_global and not hi_a.is_global:
            rows.append([label, lo if lo == hi else "%s-%s" % (lo, hi), "private", "", "", "", "", "", "", NOTE["private"]])
            continue
        def emit(shown, rec, src):
            if rec == "skip":
                rows.append([label, shown, "skipped", "", "", "", "", "", "", NOTE["skipped"]])
            elif rec is None:
                rows.append([label, shown, "failed", "", "", "", "", "", "", NOTE["failed"]])
            else:
                cls, prov = classify(rec, owners)
                who = rec.get("org") or rec.get("netname") or "an unknown organisation"
                rng = "%s - %s" % (rec["start"], rec["end"]) if rec.get("start") else ""
                rows.append([label, shown, cls, prov, rec.get("netname", ""), rec.get("org", ""), rng,
                             rec.get("country", ""), src, NOTE[cls].format(prov=prov, who=who)])

        rec_lo, src_lo = resolve(lo)
        if lo == hi:
            emit(lo, rec_lo, src_lo)
        elif isinstance(rec_lo, dict) and _in(rec_lo, hi):
            emit("%s-%s" % (lo, hi), rec_lo, src_lo)      # one registration covers the range
        else:
            emit(lo, rec_lo, src_lo)                       # range spans registrations: check both ends
            rec_hi, src_hi = resolve(hi)
            emit(hi, rec_hi, src_hi)

    with open(out_tsv, "w", encoding="utf-8") as f:
        f.write("target\tip\tclass\tprovider\tnetname\torg\trange\tcountry\tsource\tnote\n")
        for r in rows:
            f.write("\t".join(clean(x) for x in r) + "\n")
    counts = {}
    for r in rows:
        counts[r[2]] = counts.get(r[2], 0) + 1
    print(" ".join("%s=%d" % (k, counts.get(k, 0)) for k in
                   ("client", "provider", "other", "unchecked", "failed", "private", "skipped")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
