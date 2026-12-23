import os, sys, re, json, csv, glob, zipfile, datetime, hashlib
import xml.etree.ElementTree as ET
E = os.environ.get
SCHEMA = 3   # v4.10 canonical findings model (fingerprint IDs + evidence refs); 3 = v4.16 matcher-aware IDs + IP/hostname aliasing
OUT, CL, CUR = E("X_OUT", "."), E("X_CLIENT", "client"), E("X_RUN", "")
SUM = E("X_SUMMARY", ".")
EXP = os.path.join(SUM, "exports")
SEVS = ["critical", "high", "medium", "low", "info", "unknown"]
SRANK = {s: i for i, s in enumerate(SEVS)}

def iter_json(path):
    try: data = open(path, errors="replace").read()
    except Exception: return
    if data.lstrip().startswith("["):
        try: arr = json.loads(data)
        except Exception: arr = []
        for o in arr:
            if isinstance(o, dict): yield o
        return
    for l in data.splitlines():
        l = l.strip()
        if not l: continue
        try: o = json.loads(l)
        except Exception: continue
        if isinstance(o, dict): yield o

def hostport(v, port=""):
    v = str(v or ""); scheme = ""
    m = re.match(r"^([a-z0-9+.-]+)://", v, re.I)
    if m: scheme = m.group(1).lower(); v = v[m.end():]
    v = re.split(r"[/?#]", v)[0].lower()
    if v.startswith("["):
        hp = v
    elif ":" not in v:
        p = str(port or {"https": "443", "http": "80"}.get(scheme, ""))
        hp = v + (":" + p if p else "")
    else: hp = v
    return hp

def split_hp(hp):
    if hp.startswith("["):
        m = re.match(r"^\[([^]]+)\](?::(\d+))?", hp); return (m.group(1), m.group(2) or "") if m else (hp, "")
    if hp.count(":") == 1: h, p = hp.split(":"); return h, p
    return hp, ""

def run_dirs(ts):
    nested = os.path.join(OUT, f"{CL}_{ts}")
    if ts == CUR and E("X_SUMMARY"):
        base = os.path.dirname(os.path.normpath(SUM)) or "."
    elif os.path.isfile(os.path.join(nested, f"{CL}_parse_{ts}", "targets_all.txt")):
        base = nested
    else:
        base = OUT
    return {stage: os.path.join(base, f"{CL}_{stage}_{ts}")
            for stage in ("nmap", "parse", "httpx", "nuclei", "tls", "js", "gowitness", "subs", "summary")}


def available_runs():
    base = glob.escape(OUT)
    flat = glob.glob(os.path.join(base, CL + "_parse_*"))
    nested = glob.glob(os.path.join(base, CL + "_*", CL + "_parse_*"))
    timestamps = set()
    for path in (*flat, *nested):
        match = re.fullmatch(re.escape(CL) + r"_parse_(\d{8}_\d{6})", os.path.basename(path))
        if match and os.path.isfile(os.path.join(path, "targets_all.txt")):
            parent = os.path.normpath(os.path.dirname(path))
            if parent in (os.path.normpath(OUT), os.path.normpath(os.path.join(OUT, f"{CL}_{match[1]}"))):
                timestamps.add(match[1])
    return sorted(timestamps)

# ---- v4.10 stable fingerprints ------------------------------------------
# A finding's identity = normalized (rule, host, port, path, param-names).
# Query VALUES are dropped (so ?id=1 and ?id=2 collapse to one finding) but
# param NAMES are kept (so a bug on ?q= differs from one on ?file=). This keeps
# the run-diff stable: the same issue on the same endpoint gets the same id
# across runs -> Fixed / Still-open / New instead of a fresh list each time.
def norm_target(matched, hp):
    v = str(matched or "")
    m = re.match(r"^[a-z0-9+.-]+://", v, re.I)
    if m: v = v[m.end():]
    seg = re.search(r"[/?#]", v)
    rest = v[seg.start():] if seg else ""
    path, query = rest, ""
    if "?" in rest:
        path, query = rest.split("?", 1)
    path = path.split("#", 1)[0]
    query = query.split("#", 1)[0]
    if len(path) > 1: path = path.rstrip("/")
    names = sorted(set(p.split("=", 1)[0] for p in query.split("&") if p))
    return path, ",".join(names)

def fingerprint(rule, host, port, path, params):
    base = "%s|%s|%s|%s|%s" % (str(rule).lower().strip(), str(host).lower().strip(), str(port or ""), path, params)
    return hashlib.sha1(base.encode("utf-8", "replace")).hexdigest()[:12]

def extract_evidence(o):
    """Pull whatever request/response/matcher evidence the tool emitted."""
    ev = {}
    for ko, ki in (("request", "request"), ("response", "response"), ("curl", "curl-command")):
        val = o.get(ki)
        if val: ev[ko] = val if isinstance(val, str) else json.dumps(val)
    if o.get("matcher-name"): ev["matcher"] = o["matcher-name"]
    er = o.get("extracted-results")
    if er: ev["extracted"] = er if isinstance(er, list) else [str(er)]
    if o.get("type"): ev["type"] = o["type"]
    if o.get("ip"): ev["ip"] = o["ip"]
    if o.get("esm_files"): ev["files"] = o["esm_files"]        # js-secret source files
    if o.get("esm_hosts"): ev["hosts"] = o["esm_hosts"]
    return ev

def gw_shotmap(gw_dir):
    """hostport -> screenshot file path, read from gowitness' own SQLite DB(s)."""
    m = {}
    if not gw_dir or not os.path.isdir(gw_dir): return m
    try: import sqlite3
    except Exception: return m
    for db in sorted(glob.glob(os.path.join(gw_dir, "**", "gowitness.sqlite3"), recursive=True)):
        try:
            c = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
            cols = [d[1] for d in c.execute("pragma table_info(results)")]
            if "url" not in cols or "filename" not in cols:
                c.close(); continue
            has_fail = "failed" in cols
            base = os.path.dirname(db)
            q = "select url, filename%s from results" % (", failed" if has_fail else "")
            for row in c.execute(q):
                url, fn = row[0], row[1]
                if not fn: continue
                if has_fail and row[2]: continue
                cand = [os.path.join(base, fn), os.path.join(base, "screenshots", fn), os.path.join(base, os.path.basename(fn))]
                fp = next((x for x in cand if os.path.isfile(x)), None)
                if fp: m.setdefault(hostport(url), fp)
            c.close()
        except Exception as ex:
            sys.stderr.write("facts: gowitness db %s: %s\n" % (db, ex))
    return m

def read_httpx_txt(p):
    rows = []
    if not os.path.isfile(p): return rows
    for line in open(p, errors="replace"):
        line = re.sub(r"\x1b\[[0-9;]*m", "", line.rstrip("\n"))
        if not line.strip(): continue
        url = line.split()[0]; g = re.findall(r"\[([^\]]*)\]", line)
        rows.append({"url": url, "status": g[0] if g else "", "title": g[1] if len(g) > 1 else "", "tech": g[2] if len(g) > 2 else ""})
    return rows

def nuclei_files(nd):
    rv = os.path.join(nd, "nuclei_review.jsonl")
    nj = os.path.join(nd, "nuclei.jsonl")
    review_current = os.path.isfile(rv) and os.path.getsize(rv) > 0 and (
        not os.path.isfile(nj) or os.stat(rv).st_mtime_ns >= os.stat(nj).st_mtime_ns)
    main = [rv] if review_current else []
    if not main:
        main = [nj] if os.path.isfile(nj) else sorted(x for x in glob.glob(os.path.join(nd, "nuclei_*.jsonl")) if not x.endswith("_subs.jsonl") and not x.endswith("_review.jsonl") and not x.endswith("_dl.jsonl") and not x.endswith("_crawl.jsonl") and not x.endswith("_content.jsonl") and not x.endswith("_cms.jsonl"))
    # net-check findings: nuclei_netcheck.jsonl since v4.16.1; older runs wrote
    # them to nuclei_net.jsonl (which is also the nuclei "net" pass), read only then.
    netf = "nuclei_netcheck.jsonl" if os.path.isfile(os.path.join(nd, "nuclei_netcheck.jsonl")) else "nuclei_net.jsonl"
    for extra in ("nuclei_dl.jsonl", "nuclei_crawl.jsonl", "nuclei_udp.jsonl", netf, "nuclei_svc.jsonl", "nuclei_dns.jsonl", "nuclei_bucket.jsonl", "nuclei_exposure.jsonl", "nuclei_content.jsonl", "nuclei_cms.jsonl"):   # default-login + crawl + udp + net (v4.12) + svc/dns/bucket (v4.13) + exposure (v4.16) + content discovery / CMS deep scan
        p = os.path.join(nd, extra)
        if os.path.isfile(p) and os.path.getsize(p) > 0 and p not in main:
            main.append(p)
    # v4.17.1: the subdomain pass has its own review (verdicts) — prefer it
    # when it is at least as new as the raw subdomain findings.
    sj, sr = os.path.join(nd, "nuclei_subs.jsonl"), os.path.join(nd, "nuclei_subs_review.jsonl")
    if os.path.isfile(sr) and os.path.getsize(sr) > 0 and (not os.path.isfile(sj) or os.stat(sr).st_mtime_ns >= os.stat(sj).st_mtime_ns):
        subs = [sr]
    else:
        subs = [x for x in [sj] if os.path.isfile(x)]
    return main, subs

# ---- v4.16 IP <-> hostname aliasing --------------------------------------
# The same asset is often scanned twice: by IP (port scan) and by name (scope
# hostnames / in-scope subdomains). alias_map() learns name -> {IPs} from the
# parse hostmap, the subdomain scope file and httpx's own "host" field.
def alias_map(d):
    m = {}
    def add(n, ip):
        n = str(n or "").lower().strip().rstrip("."); ip = str(ip or "").strip().strip("[]")
        if n and ip and n != ip and not re.match(r"^[0-9.]+$", n): m.setdefault(n, set()).add(ip)
    hm = os.path.join(d["parse"], "hostmap.tsv")
    if os.path.isfile(hm):
        for l in open(hm, errors="replace"):
            c = l.rstrip("\n").split("\t")
            if len(c) >= 2: add(c[1], c[0])
    sub = os.path.join(d["subs"], "in_scope.txt")
    if os.path.isfile(sub):
        for l in open(sub, errors="replace"):
            c = l.rstrip("\n").split("\t")
            if len(c) >= 2:
                for ip in c[1].split(","): add(c[0], ip)
    for hj in ("httpx.jsonl", "httpx_subs.jsonl"):
        for o in iter_json(os.path.join(d["httpx"], hj)):
            u = o.get("url") or o.get("input") or ""
            hh = split_hp(hostport(u))[0]
            ips = o.get("a") or ([o.get("host")] if o.get("host") else [])
            for ip in ips if isinstance(ips, list) else [ips]:
                if ip and re.match(r"^[0-9a-fA-F:.]+$", str(ip)): add(hh, ip)
    return m

# Merge a finding seen on a NAME into the identical finding (same rule+matcher,
# port, path, params) seen on one of that name's IPs, recording the name as an
# alias. Two different names are never merged with each other (shared hosting
# can put unrelated apps on one IP), and a name with no IP twin stays as is.
def merge_aliases(fd, amap):
    if not amap: return
    byk = {}
    for fid, r in fd.items():
        rk = r.get("_rk")
        if rk: byk[(r["host"].lower(),) + tuple(rk)] = fid
    for fid in list(fd.keys()):
        r = fd.get(fid)
        if not r or not r.get("_rk"): continue
        ips = amap.get(r["host"].lower())
        if not ips: continue
        twin = next((byk.get((ip.lower(),) + tuple(r["_rk"])) for ip in sorted(ips) if byk.get((ip.lower(),) + tuple(r["_rk"]))), None)
        if not twin or twin == fid or twin not in fd: continue
        t = fd[twin]
        t.setdefault("aliases", [])
        for a in [r.get("matched") or r["hostport"]] + (r.get("aliases") or []):
            if a and a not in t["aliases"]: t["aliases"].append(a)
        t["dupes"] = t.get("dupes", 1) + r.get("dupes", 1)
        if SRANK.get(r["severity"], 9) < SRANK.get(t["severity"], 9): t["severity"] = r["severity"]
        if not t.get("_ev") and r.get("_ev"): t["_ev"] = r["_ev"]
        del fd[fid]

def facts_for(ts, xml=""):
    d = run_dirs(ts)
    f = {"run": ts, "schema": SCHEMA, "have": {}, "hosts": {}, "services": {}, "web": {}, "findings": {}, "checks": {}, "scope": ""}
    try:
        for l in open(os.path.join(d["summary"], "run.log"), errors="replace"):
            if l.startswith("scope:"): f["scope"] = l.split(":", 1)[1].strip(); break
    except Exception: pass
    ta = os.path.join(d["parse"], "targets_all.txt")
    f["have"]["hosts"] = f["have"]["services"] = os.path.isfile(ta)
    svc = {}
    st = os.path.join(d["parse"], "services.tsv")
    if os.path.isfile(st):
        for l in open(st, errors="replace"):
            c = l.rstrip("\n").split("\t")
            if c and c[0]: svc[c[0]] = {"service": c[1] if len(c) > 1 else "", "product": c[2] if len(c) > 2 else "", "tunnel": c[3] if len(c) > 3 else ""}
    if os.path.isfile(ta):
        for l in open(ta, errors="replace"):
            hp = l.strip()
            if not hp: continue
            h, p = split_hp(hp)
            f["hosts"].setdefault(h, {"ports": []})["ports"].append(p)
            f["services"][hp] = svc.get(hp, {"service": "", "product": "", "tunnel": ""})
    hx = [os.path.join(d["httpx"], "httpx.txt"), os.path.join(d["httpx"], "httpx_subs.txt")]
    f["have"]["web"] = any(os.path.isfile(x) for x in hx + [os.path.join(d["httpx"], "httpx_urls.txt"), os.path.join(d["httpx"], "httpx.jsonl")])
    for x in hx:
        for r in read_httpx_txt(x): f["web"].setdefault(r["url"], r)
    main, subs = nuclei_files(d["nuclei"])
    js = [x for x in [os.path.join(d["js"], "js_secrets.jsonl"), os.path.join(d["js"], "parked.jsonl")] if os.path.isfile(x) and os.path.getsize(x) > 0]
    f["have"]["findings"] = bool(main or subs or js) or os.path.isfile(os.path.join(d["nuclei"], "nuclei.txt"))
    for src, files in (("main", main), ("subs", subs), ("js", js)):
        for fp in files:
            for o in iter_json(fp):
                info = o.get("info") or {}
                tid = o.get("template-id") or o.get("templateID") or ""
                matched = o.get("matched-at") or o.get("host") or ""
                hp = hostport(o.get("url") or o.get("host") or o.get("matched-at") or o.get("ip"), o.get("port"))
                host, port = split_hp(hp)
                path, params = norm_target(matched or o.get("url") or hp, hp)
                scope = "subs" if src == "subs" else "main"
                # v4.16 (schema 3): the matcher name is part of the identity, so a
                # template with several matchers (e.g. one per weak TLS version or
                # per exposed file) keeps each as its own finding.
                mname = str(o.get("matcher-name") or "").strip()
                fid = fingerprint((tid or (info.get("name") or "")) + ("#" + mname if mname else ""), host, port, path, params)
                cl = info.get("classification") or {}
                cve = cl.get("cve-id") or ""
                if isinstance(cve, list): cve = ",".join(str(x) for x in cve)
                cwe = cl.get("cwe-id") or ""
                if isinstance(cwe, list): cwe = ",".join(str(x) for x in cwe)
                ref = info.get("reference") or []
                if isinstance(ref, str): ref = [ref]
                rec = {"id": fid, "scope": scope, "template": tid, "name": info.get("name") or tid,
                       "severity": (info.get("severity") or "unknown").lower(),
                       "hostport": hp, "host": host, "port": port, "path": path, "params": params,
                       "matched": matched, "verdict": o.get("esm_verdict", ""),
                       "cvss": cl.get("cvss-score") if cl.get("cvss-score") not in (None, "") else "", "cvss_vector": cl.get("cvss-metrics") or "",
                       "cve": str(cve).upper(), "cwe": str(cwe).upper(), "description": (info.get("description") or "").strip(),
                       "remediation": (info.get("remediation") or "").strip(), "references": [str(r) for r in ref if r][:8],
                       "source": (o.get("esm_basis") if o.get("esm_basis") in ("default-login", "js-secret", "crawl-nuclei", "parked", "udp-service", "net-check", "svc-check", "dns-check", "cloud-bucket", "exposure", "content-discovery", "cms-scan") else src),
                       "matcher": o.get("matcher-name") or "", "extracted": o.get("extracted-results") or [],
                       "dupes": 1, "aliases": [], "_rk": [(tid or (info.get("name") or "")) + ("#" + mname if mname else ""), port, path, params],
                       "_ev": extract_evidence(o)}
                old = f["findings"].get(fid)
                if old is None:
                    f["findings"][fid] = rec
                else:
                    # de-dup within the run: same fingerprint -> one finding.
                    old["dupes"] = old.get("dupes", 1) + 1
                    if SRANK.get(rec["severity"], 9) < SRANK.get(old["severity"], 9):
                        rec["dupes"] = old["dupes"]
                        if not rec["_ev"]: rec["_ev"] = old.get("_ev") or {}
                        f["findings"][fid] = rec
                    elif not old.get("_ev") and rec["_ev"]:
                        old["_ev"] = rec["_ev"]
    merge_aliases(f["findings"], alias_map(d))
    for r_ in f["findings"].values(): r_.pop("_rk", None)
    cj = os.path.join(d["tls"], "checks.jsonl")
    f["have"]["checks"] = os.path.isfile(cj)
    for o in iter_json(cj):
        f["checks"][o.get("check-id", "") + "|" + o.get("target", "")] = o
    # host names / OS / proto from the nmap XML (exports only)
    f["nmap"] = {}
    if xml and os.path.isfile(xml):
        try:
            for h in ET.parse(xml).getroot().findall("host"):
                a = next((x.get("addr") for x in h.findall("address") if x.get("addrtype") in ("ipv4", "ipv6")), "")
                if not a: continue
                osm = h.find("os/osmatch")
                ent = {"names": [n.get("name") for n in h.findall("hostnames/hostname") if n.get("name")], "os": osm.get("name", "") if osm is not None else "", "ports": {}}
                for p in h.findall("ports/port"):
                    s = p.find("service")
                    ent["ports"][p.get("portid")] = {"proto": p.get("protocol", "tcp"), "version": (s.get("version") if s is not None else "") or "",
                                                     "product": (s.get("product") if s is not None else "") or "", "extrainfo": (s.get("extrainfo") if s is not None else "") or ""}
                f["nmap"][a] = ent
        except Exception as e:
            sys.stderr.write("exports: nmap XML: %s\n" % e)
    return f

cur = facts_for(CUR, E("X_NMAP_XML", ""))

# ---------------------------------------------------------------- evidence bundle (v4.10)
# Each finding gets: a screenshot (mapped from gowitness' own DB by host:port)
# and an evidence/<id>.txt holding the raw request/response + matcher/extracted
# output, so a finding is self-contained and defensible. Nothing is fabricated;
# we only package what the tools already captured (nuclei runs with -irr).
EVDIR = os.path.join(SUM, "evidence")
shotmap = {}
shotmap.update(gw_shotmap(E("X_GW_DIR", "")))
def _clip(v, n=20000):
    v = v if isinstance(v, str) else json.dumps(v, indent=1)
    return v if len(v) <= n else v[:n] + "\n…[truncated %d bytes]" % (len(v) - n)
_evwritten = 0
if cur["findings"]:
    try: os.makedirs(EVDIR, exist_ok=True)
    except Exception: pass
for fid, rec in cur["findings"].items():
    ev = rec.pop("_ev", {}) or {}
    # v4.20: keep the one-line command that produced a non-nuclei finding (service,
    # SMB/LDAP, UDP, DNS checks, WPScan …) so the report can offer it as the retest.
    # nuclei records carry a raw HTTP request instead (multi-line), so they never match.
    _rq = ev.get("request") if isinstance(ev.get("request"), str) else ""
    _rq = _rq.strip()
    rec["command"] = _rq if (_rq and "\n" not in _rq and len(_rq) <= 400
                             and rec.get("source") not in ("main", "subs", "crawl-nuclei")) else ""
    shot = shotmap.get(rec.get("hostport", ""))
    rec["screenshot"] = os.path.relpath(shot, SUM) if shot and os.path.isfile(shot) else ""
    rec["evidence_file"] = ""
    if ev and os.path.isdir(EVDIR):
        lines = ["Finding: %s" % rec["name"], "Severity: %s" % rec["severity"],
                 "Fingerprint: %s" % fid, "Template/check: %s" % rec["template"],
                 "Target: %s" % (rec["matched"] or rec["hostport"]), "Source: %s" % rec["source"]]
        if rec.get("verdict"): lines.append("Verdict: %s" % rec["verdict"])
        if ev.get("matcher"): lines.append("Matcher: %s" % ev["matcher"])
        if ev.get("extracted"): lines += ["", "Extracted:"] + ["  - %s" % str(x) for x in ev["extracted"][:50]]
        if ev.get("files"): lines += ["", "Found in source file(s):"] + ["  - %s" % str(x) for x in ev["files"][:50]]
        if ev.get("hosts"): lines.append("Served by host(s): %s" % ", ".join(str(x) for x in ev["hosts"][:20]))
        if ev.get("curl"): lines += ["", "Reproduce (curl):", _clip(ev["curl"], 4000)]
        if ev.get("request"): lines += ["", "=== Request / command ===", _clip(ev["request"])]
        if ev.get("response"): lines += ["", "=== Response / tool output ===", _clip(ev["response"])]
        try:
            open(os.path.join(EVDIR, fid + ".txt"), "w").write("\n".join(lines) + "\n")
            rec["evidence_file"] = os.path.join("evidence", fid + ".txt")
            _evwritten += 1
        except Exception as ex:
            sys.stderr.write("facts: evidence %s: %s\n" % (fid, ex))

json.dump(cur, open(os.path.join(SUM, "facts.json"), "w"))
# Canonical, export-ready findings model (one record per fingerprint). This is
# the single source the report + any future DOCX/PDF generator reads from.
_fl = sorted(cur["findings"].values(), key=lambda v: (SRANK.get(v["severity"], 9),
             -(float(v["cvss"]) if str(v["cvss"]).replace(".", "", 1).isdigit() else 0.0), v["template"], v["hostport"]))
json.dump({"schema": SCHEMA, "tool": "r3conforg3", "tool_version": E("X_VER", ""), "client": CL, "run": CUR,
           "nuclei": E("X_VNUCLEI", ""), "nuclei_templates": E("X_VNTPL", ""),
           "generated": datetime.datetime.now().isoformat(timespec="seconds"),
           "counts": {s: sum(1 for v in _fl if v["severity"] == s) for s in SEVS},
           "findings": _fl},
          open(os.path.join(SUM, "findings.json"), "w"), indent=1)

# ---------------------------------------------------------------- run diff
diff = None
if E("X_NO_DIFF", "0") != "1":
    want = E("X_DIFF_TS", "")
    tss = available_runs()
    prev_ts = ""
    if want:
        if want in tss and want != CUR: prev_ts = want
        else: sys.stderr.write("diff: run %s not found for %s (or it is this run); no comparison.\n" % (want, CL))
    else:
        older = [t for t in tss if t < CUR]
        prev_ts = older[-1] if older else ""
    if prev_ts:
        pf = os.path.join(run_dirs(prev_ts)["summary"], "facts.json")
        try: prev = json.load(open(pf))
        except Exception: prev = facts_for(prev_ts)
        # Older runs stored findings under tid|hp keys; recompute so both sides
        # use the same v4.10 fingerprints (stable Fixed/Still-open/New diff).
        if prev.get("schema") != SCHEMA:
            prev = facts_for(prev_ts)
        diff = {"previous": prev_ts, "current": CUR, "previous_scope": prev.get("scope", ""), "current_scope": cur.get("scope", ""), "categories": {}}
        # Hosts on this run's --exclude list were deliberately not scanned:
        # say so instead of letting them read as "fixed".
        import ipaddress
        xn, xs, xc = set(), [], []
        xf = E("X_EXCL", "")
        if xf and os.path.isfile(xf):
            for l in open(xf, errors="replace"):
                l = l.strip().lower()
                if not l: continue
                if re.match(r"^[0-9.]+(/\d+)?$", l):
                    try: xc.append(ipaddress.ip_network(l, strict=False))
                    except Exception: pass
                elif l.startswith("*.") or l.startswith("."): xs.append(l.lstrip("*"))
                else: xn.add(l)
        def is_x(hp):
            hh = split_hp(hostport(hp))[0]
            if hh in xn or any(hh == s_[1:] or hh.endswith(s_) for s_ in xs): return True
            try: return any(ipaddress.ip_address(hh) in c for c in xc)
            except Exception: return False
        def lab0(cat, k, v):
            if cat == "hosts": return k
            if cat == "services": return "%s %s" % (k, " ".join(x for x in (v.get("service", ""), v.get("product", "")) if x))
            if cat == "web": return "%s [%s] %s" % (k, v.get("status", ""), v.get("title", ""))
            if cat == "findings": return "[%s] %s (%s) @ %s" % (v.get("severity", ""), v.get("name", ""), v.get("template", ""), v.get("hostport", ""))
            if cat == "checks": return "[%s] %s @ %s" % (v.get("severity", ""), v.get("name", ""), v.get("target", ""))
        def lab(cat, k, v):
            t = lab0(cat, k, v)
            hp = k if cat in ("hosts", "services", "web") else (v.get("hostport") or v.get("target") or "")
            return t + (" (on this run's --exclude list, not scanned)" if (xc or xn or xs) and k not in cur[cat] and is_x(hp) else "")
        for cat in ("hosts", "services", "web", "findings", "checks"):
            ok_ = bool(cur["have"].get(cat)) and bool(prev.get("have", {}).get(cat))
            c = {"compared": ok_}
            if not ok_:
                c["reason"] = "not run in %s" % ("either run" if not cur["have"].get(cat) and not prev.get("have", {}).get(cat) else ("this run" if not cur["have"].get(cat) else "the previous run"))
            else:
                a, b = cur[cat], prev.get(cat, {})
                key = lambda k, v: (SRANK.get(v.get("severity", ""), 9), k) if cat in ("findings", "checks") else (0, k)
                c["new"] = [dict(key=k, label=lab(cat, k, a[k]), severity=a[k].get("severity", "") if cat in ("findings", "checks") else "") for k in sorted(set(a) - set(b), key=lambda k: key(k, a[k]))]
                c["gone"] = [dict(key=k, label=lab(cat, k, b[k]), severity=b[k].get("severity", "") if cat in ("findings", "checks") else "") for k in sorted(set(b) - set(a), key=lambda k: key(k, b[k]))]
                c["still"] = [dict(key=k, label=lab(cat, k, a[k]), severity=a[k].get("severity", "") if cat in ("findings", "checks") else "") for k in sorted(set(a) & set(b), key=lambda k: key(k, a[k]))] if cat in ("findings", "checks") else len(set(a) & set(b))
            diff["categories"][cat] = c
        json.dump(diff, open(os.path.join(SUM, "diff.json"), "w"), indent=1)
        TITLE = {"hosts": "Hosts", "services": "Open services (host:port)", "web": "Web services", "findings": "nuclei findings", "checks": "TLS & header checks"}
        md = ["# Changes since the previous run — %s" % CL, "", "- **This run:** %s" % CUR, "- **Compared with:** %s" % prev_ts]
        if diff["previous_scope"] != diff["current_scope"]:
            md += ["- **Scope changed:** previous `%s`, now `%s`. Hosts outside either scope show as new or gone." % (diff["previous_scope"], diff["current_scope"])]
        md += ["", "| Category | New | Gone | Unchanged |", "|---|---:|---:|---:|"]
        for cat, c in diff["categories"].items():
            if not c["compared"]: md.append("| %s | – | – | not compared (%s) |" % (TITLE[cat], c["reason"]))
            else: md.append("| %s | %d | %d | %d |" % (TITLE[cat], len(c["new"]), len(c["gone"]), len(c["still"]) if isinstance(c["still"], list) else c["still"]))
        md.append("")
        for cat, c in diff["categories"].items():
            if not c["compared"]: continue
            for kind, head in (("new", "New"), ("gone", "No longer observed" if cat in ("findings", "checks") else "Gone"), ("still", "Still present")):
                items = c.get(kind)
                if not isinstance(items, list) or not items: continue
                md += ["## %s — %s (%d)" % (TITLE[cat], head, len(items)), ""] + ["- " + x["label"].replace("|", "\\|") for x in items[:500]]
                if len(items) > 500: md.append("- … %d more (see diff.json)" % (len(items) - 500))
                md.append("")
        md += ["_\"Gone\" means not seen in this run. Before calling a finding fixed, check the host was in scope and reachable this time._", ""]
        open(os.path.join(SUM, "diff.md"), "w").write("\n".join(md))

# ---------------------------------------------------------------- exports
os.makedirs(EXP, exist_ok=True)
def safe(v):
    v = "" if v is None else (", ".join(str(x) for x in v) if isinstance(v, list) else str(v))
    v = v.replace("\r", " ").replace("\n", " ")
    return v
def csv_cell(v):
    v = safe(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t") else v   # no formula injection when opened in Excel
sheets = []
def table(name, header, rows):
    with open(os.path.join(EXP, name.lower() + ".csv"), "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(header)
        for r in rows: w.writerow([csv_cell(x) for x in r])
    sheets.append((name, header, rows))

nm = cur["nmap"]
def ipkey(h):
    p = h.split(".")
    return (0, tuple(int(x) for x in p)) if len(p) == 4 and all(x.isdigit() for x in p) else (1, h)
fby = {}
for v in cur["findings"].values():
    h = split_hp(v["hostport"])[0]; fby.setdefault(h, []).append(v)
cby = {}
for v in cur["checks"].values(): cby.setdefault(v.get("host", ""), []).append(v)
wby = {}
for u in cur["web"]: wby.setdefault(split_hp(hostport(u))[0], []).append(u)
def worst(lst):
    s = sorted((SRANK.get(x.get("severity", ""), 9) for x in lst)); return SEVS[s[0]] if s and s[0] < len(SEVS) else ""
rows = []
for h in sorted(cur["hosts"], key=ipkey):
    ports = sorted(cur["hosts"][h]["ports"], key=lambda x: int(x) if x.isdigit() else 0)
    n = nm.get(h, {})
    rows.append([h, ", ".join(n.get("names", [])), n.get("os", ""), len(ports), " ".join(ports), len(wby.get(h, [])),
                 len(fby.get(h, [])), worst(fby.get(h, [])), len(cby.get(h, [])), worst(cby.get(h, []))])
table("Hosts", ["host", "hostnames", "os_guess", "open_ports", "ports", "web_services", "findings", "worst_finding", "checks", "worst_check"], rows)
rows = []
for hp in sorted(cur["services"], key=lambda k: (ipkey(split_hp(k)[0]), int(split_hp(k)[1] or 0))):
    v = cur["services"][hp]; h, p = split_hp(hp); np_ = nm.get(h, {}).get("ports", {}).get(p, {})
    urls = [u for u in wby.get(h, []) if split_hp(hostport(u))[1] == p]
    rows.append([h, p, np_.get("proto", "tcp"), v.get("service", ""), np_.get("product", "") or v.get("product", ""), np_.get("version", ""), np_.get("extrainfo", ""), v.get("tunnel", ""), " ".join(urls)])
table("Services", ["host", "port", "proto", "service", "product", "version", "extra_info", "tunnel", "web_urls"], rows)
table("Web", ["url", "status", "title", "tech"], [[r["url"], r["status"], r["title"], r["tech"]] for r in cur["web"].values()])
fl = sorted(cur["findings"].values(), key=lambda v: (SRANK.get(v["severity"], 9), -(float(v["cvss"]) if str(v["cvss"]).replace(".", "", 1).isdigit() else 0), v["template"], v["hostport"]))
table("Findings", ["finding_id", "severity", "cvss", "cvss_vector", "cve", "cwe", "template_id", "name", "scope", "host", "port", "matched_at", "verdict", "description", "remediation", "references", "source", "evidence_file"],
      [[v.get("id", ""), v["severity"], v["cvss"], v["cvss_vector"], v["cve"], v["cwe"], v["template"], v["name"], v.get("scope", ""), v.get("host") or split_hp(v["hostport"])[0], v.get("port") or split_hp(v["hostport"])[1], v["matched"], v["verdict"], v["description"], v["remediation"], v["references"], v["source"], v.get("evidence_file", "")] for v in fl])
cl = sorted(cur["checks"].values(), key=lambda v: (SRANK.get(v.get("severity", ""), 9), v.get("check-id", ""), v.get("target", "")))
table("Checks", ["severity", "check_id", "name", "cwe", "target", "host", "port", "detail", "description", "remediation"],
      [[v.get("severity"), v.get("check-id"), v.get("name"), v.get("cwe"), v.get("target"), v.get("host"), v.get("port"), v.get("detail"), v.get("description"), v.get("remediation")] for v in cl])
if diff:
    rows = []
    for cat, c in diff["categories"].items():
        if not c["compared"]: rows.append([cat, "not compared", "", "", c["reason"]]); continue
        for kind in ("new", "gone", "still"):
            if isinstance(c.get(kind), list):
                for x in c[kind]: rows.append([cat, kind, x["severity"], x["key"], x["label"]])
    table("Changes", ["category", "change", "severity", "key", "detail"], rows)

# Minimal dependency-free XLSX (SpreadsheetML, inline strings).
def xesc(v):
    v = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", safe(v))[:32000]
    return v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
def col(i):
    s = ""
    while True:
        s = chr(65 + i % 26) + s; i = i // 26 - 1
        if i < 0: return s
def sheet_xml(header, rows):
    widths = [min(60, max([len(safe(header[i]))] + [len(safe(r[i])) for r in rows[:500]]) + 2) for i in range(len(header))]
    o = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
         '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
         '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>',
         "<cols>" + "".join('<col min="%d" max="%d" width="%d" customWidth="1"/>' % (i + 1, i + 1, w) for i, w in enumerate(widths)) + "</cols>", "<sheetData>"]
    for ri, r in enumerate([header] + list(rows)):
        cells = []
        for ci, v in enumerate(r):
            ref = "%s%d" % (col(ci), ri + 1)
            if ri > 0 and isinstance(v, (int, float)) and not isinstance(v, bool):
                cells.append('<c r="%s"><v>%s</v></c>' % (ref, v))
            else:
                cells.append('<c r="%s" t="inlineStr"%s><is><t xml:space="preserve">%s</t></is></c>' % (ref, ' s="1"' if ri == 0 else "", xesc(v)))
        o.append('<row r="%d">%s</row>' % (ri + 1, "".join(cells)))
    o.append("</sheetData>")
    if header: o.append('<autoFilter ref="A1:%s%d"/>' % (col(len(header) - 1), len(rows) + 1))
    o.append("</worksheet>")
    return "".join(o)
xp = os.path.join(EXP, "%s_%s.xlsx" % (CL, CUR))
with zipfile.ZipFile(xp, "w", zipfile.ZIP_DEFLATED) as z:
    n = len(sheets)
    z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
               '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
               '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
               '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
               + "".join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % (i + 1) for i in range(n)) + "</Types>")
    z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
               '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
    z.writestr("xl/workbook.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
               'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
               + "".join('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (xesc(nm_[:31]), i + 1, i + 1) for i, (nm_, _, _) in enumerate(sheets)) + "</sheets></workbook>")
    z.writestr("xl/_rels/workbook.xml.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
               + "".join('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>' % (i + 1, i + 1) for i in range(n))
               + '<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>' % (n + 1))
    z.writestr("xl/styles.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
               '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
               '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
               '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
               '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
               '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
               '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
               '</styleSheet>')
    for i, (_, hd, rw) in enumerate(sheets):
        z.writestr("xl/worksheets/sheet%d.xml" % (i + 1), sheet_xml(hd, rw))

parts = ["exports: %s" % " ".join("%s=%d" % (s[0].lower(), len(s[2])) for s in sheets)]
parts.append("findings model: %d finding(s) -> findings.json, %d evidence file(s) -> evidence/" % (len(cur["findings"]), _evwritten))
if diff:
    dc = diff["categories"]
    def fmt(c):
        return ("+%d/-%d" % (len(dc[c]["new"]), len(dc[c]["gone"]))) if dc[c]["compared"] else "n/a"
    parts.append("diff vs %s: hosts %s, services %s, web %s, findings %s (%d still open), checks %s" % (
        diff["previous"], fmt("hosts"), fmt("services"), fmt("web"), fmt("findings"),
        len(dc["findings"]["still"]) if dc["findings"]["compared"] else 0, fmt("checks")))
else:
    parts.append("diff: none (%s)" % ("--no-diff" if E("X_NO_DIFF", "0") == "1" else "no earlier run for this client"))
print("\n".join(parts))
