#!/usr/bin/env python3
# R3conForg3 web-depth helper: content discovery (feroxbuster) and CMS deep scan
# (wpscan / droopescan). Stdlib only; the engine runs it with `python3 -I`.
#
# Subcommands:
#   content-targets out.txt classfile clustersfile httpx.jsonl [httpx.jsonl ...]
#       Live in-scope web URLs to brute-force. Appliance and parked hosts are
#       skipped (JS-sweep classifier), and only one representative per
#       identical-fingerprint cluster is kept.
#   content-ingest ferox_dir hits.tsv dast.txt findings.jsonl classfile clustersfile max_per_host
#       Parse feroxbuster JSON output: hits table (report leads), DAST feed
#       for crawl-to-nuclei (app hosts only when the classifier ran) and
#       low/medium findings for notable paths (VCS metadata, config, backups ...).
#   cms-targets out.tsv max httpx.jsonl [httpx.jsonl ...]
#       WordPress / Drupal / Joomla sites httpx fingerprinted (one per host).
#   wpscan-optfile dir key_config
#       Writes dir/.wpscan/scan.yml (0600) with the WPScan API token when one is
#       available, so the token never appears on a command line or in a log.
#   wpscan-ingest url wpscan.json findings.jsonl inventory.tsv
#   droope-ingest url droopescan.json findings.jsonl inventory.tsv
import json
import os
import re
import stat
import sys

SEVS = ("critical", "high", "medium", "low", "info")


def host_of(u):
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/?#]+)", u or "")
    return m.group(1).lower() if m else ""


def base_of(u):
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://[^/?#]+)", u or "")
    return m.group(1) if m else (u or "")


def port_of(u):
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]+)", u or "")
    if not m:
        return ""
    hp = m.group(2)
    if hp.startswith("["):
        pm = re.search(r"\]:(\d+)$", hp)
    else:
        pm = re.search(r":(\d+)$", hp)
    if pm:
        return pm.group(1)
    return {"https": "443", "http": "80"}.get(m.group(1).lower(), "")


def iter_jsonl(path):
    if not path or not os.path.isfile(path):
        return
    for line in open(path, errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except Exception:
            continue


def read_tsv(path):
    rows = []
    if path and os.path.isfile(path):
        for line in open(path, errors="replace"):
            rows.append(line.rstrip("\n").split("\t"))
    return rows


def class_maps(classfile, clustersfile):
    """url -> class (rep and members), rep -> members, set of app hosts."""
    rep_class = {}
    for p in read_tsv(classfile):
        if len(p) >= 2 and p[0]:
            rep_class[p[0]] = p[1]
    members = {}
    for p in read_tsv(clustersfile):
        if p and p[0]:
            members[p[0]] = [x for x in (p[1].split(",") if len(p) > 1 else []) if x]
    url_class = {}
    for rep, cls in rep_class.items():
        url_class[rep] = cls
        for m in members.get(rep, []):
            url_class.setdefault(m, cls)
    app_hosts = set()
    for rep, cls in rep_class.items():
        if cls == "app":
            app_hosts.add(host_of(rep))
            for m in members.get(rep, []):
                app_hosts.add(host_of(m))
    app_hosts.discard("")
    return url_class, members, app_hosts, bool(rep_class)


def live_urls(httpx_files):
    """(url, [tech]) for every live httpx result, first occurrence wins."""
    seen = set()
    out = []
    for hf in httpx_files:
        for o in iter_jsonl(hf):
            if o.get("failed"):
                continue
            u = (o.get("url") or "").strip()
            if not u or u in seen:
                continue
            seen.add(u)
            out.append((u, [str(t) for t in (o.get("tech") or []) if t], o.get("status_code")))
    return out


def write_finding(fh, *, tid, basis, sev, url, matched, name, desc, rem,
                  verdict, refs=None, cves=None, cvss=None, cmd="", resp="", extracted=None):
    info = {"name": name, "severity": sev, "description": desc, "remediation": rem}
    if refs:
        info["reference"] = [r for r in refs if r][:8]
    cl = {}
    if cves:
        cl["cve-id"] = [c.upper() if c.upper().startswith("CVE-") else "CVE-" + c for c in cves]
    if cvss not in (None, ""):
        try:
            cl["cvss-score"] = float(cvss)
        except (TypeError, ValueError):
            pass
    if cl:
        info["classification"] = cl
    rec = {
        "template-id": tid, "type": basis, "url": base_of(url), "host": base_of(url),
        "matched-at": matched or url, "port": port_of(url), "info": info,
        "esm_basis": basis, "esm_verdict": verdict, "esm_recheck": "n/a",
        "curl-command": "curl -sk -i '%s'" % (matched or url).replace("'", "%27"),
    }
    if cmd:
        rec["request"] = cmd
    if resp:
        rec["response"] = resp
    if extracted:
        rec["extracted-results"] = [str(x) for x in extracted][:50]
    fh.write(json.dumps(rec) + "\n")


# ---------------------------------------------------------------- content ----
def cmd_content_targets(out, classfile, clustersfile, *httpx_files):
    url_class, members, _app, classified = class_maps(classfile, clustersfile)
    covered = {}          # member url -> rep, for clusters
    for rep, ms in members.items():
        for m in ms:
            covered[m] = rep
    n = {"targets": 0, "appliance": 0, "parked": 0, "cluster_member": 0, "unclassified": 0}
    picked = []
    seen = set()
    for u, _tech, _st in live_urls(httpx_files):
        # An identical-fingerprint cluster is brute-forced once, through its
        # representative (the same representative the JS sweep crawls).
        rep = covered.get(u, u)
        cls = url_class.get(rep, "") or url_class.get(u, "")
        if cls in ("appliance", "parked"):
            n[cls] += 1
            continue
        if rep in seen:
            n["cluster_member"] += 1
            continue
        if rep != u:
            n["cluster_member"] += 1
        if not cls:
            n["unclassified"] += 1
        seen.add(rep)
        picked.append(rep)
    with open(out, "w") as fh:
        for u in picked:
            fh.write(u + "\n")
    n["targets"] = len(picked)
    print("targets=%d skipped_appliance=%d skipped_parked=%d cluster_members=%d unclassified=%d classifier=%s"
          % (n["targets"], n["appliance"], n["parked"], n["cluster_member"], n["unclassified"],
             "yes" if classified else "no"))


# path category -> (severity on HTTP 200, finding name, remediation). Order matters.
_CATS = [
    ("vcs", re.compile(r"/\.(git|svn|hg|bzr)(/|$)", re.I), "medium",
     "Exposed version-control metadata",
     "Block access to version-control directories at the web server (deny /.git, /.svn, /.hg, /.bzr) "
     "and remove them from the web root; rotate any secret that was ever committed."),
    ("config", re.compile(r"(/\.env(\.[a-z0-9_-]+)?$|/\.htpasswd$|/web\.config$|/\.npmrc$|/\.aws/|/id_rsa|"
                          r"/appsettings(\.[a-z]+)?\.json$|/wp-config\.php\.|/config\.php\.|/settings\.py$|"
                          r"/\.config$|/[^/]+\.config$)", re.I), "medium",
     "Exposed configuration file",
     "Remove the file from the web root or deny it at the web server, and rotate any credential or key it contains."),
    ("backup", re.compile(r"(\.(bak|old|orig|backup|bkp|swp|save|tmp|sql|sql\.gz|zip|tar|tar\.gz|tgz|gz|7z|rar)$|~$)", re.I),
     "medium", "Exposed backup or archive file",
     "Remove backup/archive files from the web root; they often contain source code, credentials or data dumps."),
    ("debug", re.compile(r"(/phpinfo\.php$|/info\.php$|/server-status$|/server-info$|/trace\.axd$|/elmah\.axd$|"
                         r"/actuator(/|$)|/_profiler(/|$)|/debug(/|$))", re.I), "low",
     "Exposed debug or diagnostic endpoint",
     "Disable debug/diagnostic endpoints in production or restrict them to administrators on trusted networks."),
    ("admin", re.compile(r"(/admin(istrator)?(/|$)|/wp-admin(/|$)|/manager/html|/phpmyadmin(/|$)|/pma(/|$)|"
                         r"/adminer\.php$|/console(/|$)|/cpanel(/|$)|/webadmin(/|$))", re.I), "info",
     "Administrative interface reachable",
     "Restrict administrative interfaces to trusted networks (ACL/VPN) and enforce strong authentication with MFA."),
    ("api", re.compile(r"(/swagger(-ui)?(/|\.html|\.json|$)|/[^/]*swagger[^/]*\.(json|ya?ml)$|"
                       r"/(v[0-9]+/)?api-docs(/|$)|/openapi[^/]*\.(json|ya?ml)$|/graphi?ql(/|$))", re.I),
     "info", "API documentation or console exposed",
     "Restrict API documentation and consoles to authorized users if they are not meant to be public."),
]


def categorize(url):
    path = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]+", "", url or "") or "/"
    path = path.split("?", 1)[0].split("#", 1)[0]
    for name, rx, sev, fname, rem in _CATS:
        if rx.search(path):
            return name, sev, fname, rem
    return "other", "", "", ""


def cmd_content_ingest(ferox_dir, hits_tsv, dast_txt, findings_jsonl, classfile, clustersfile, max_per_host):
    try:
        max_per_host = int(max_per_host)
    except ValueError:
        max_per_host = 25
    _uc, _m, app_hosts, classified = class_maps(classfile, clustersfile)
    hits = {}
    if os.path.isdir(ferox_dir):
        for fn in sorted(os.listdir(ferox_dir)):
            if not fn.endswith(".jsonl"):
                continue
            for o in iter_jsonl(os.path.join(ferox_dir, fn)):
                if o.get("type") not in (None, "response"):
                    continue
                if o.get("wildcard"):
                    continue
                u = (o.get("url") or "").strip()
                try:
                    st = int(o.get("status") or 0)
                except (TypeError, ValueError):
                    st = 0
                if not u or st in (0, 404, 400, 429, 503):
                    continue
                if u in hits:
                    continue
                hits[u] = (st, o.get("content_length", ""), o.get("word_count", ""))
    rank = {"vcs": 0, "config": 1, "backup": 2, "debug": 3, "admin": 4, "api": 5, "other": 6}
    rows = []
    for u, (st, ln, wc) in hits.items():
        cat = categorize(u)[0]
        rows.append((rank.get(cat, 9), host_of(u), u, st, ln, wc, cat))
    rows.sort()
    nf = 0
    per_host = {}
    dast = []
    with open(hits_tsv, "w") as ht, open(findings_jsonl, "a") as fh:
        for _r, host, u, st, ln, wc, cat in rows:
            ht.write("%s\t%s\t%s\t%s\t%s\n" % (u, st, ln, wc, cat))
            # DAST only page-like hits (static/sensitive files have no inputs to
            # fuzz); app hosts only when the classifier ran, as crawl-to-nuclei does.
            if st == 200 and cat in ("other", "admin", "api") and (not classified or host in app_hosts):
                dast.append(u)
            _c, sev, fname, rem = categorize(u)
            if not sev:
                continue
            # sensitive files only count when served (200); admin/api also when protected
            if cat in ("vcs", "config", "backup", "debug") and st != 200:
                continue
            if cat in ("admin", "api") and st not in (200, 401, 403):
                continue
            if cat in ("admin", "api") and st in (401, 403):
                sev = "info"
            if per_host.get(host, 0) >= max_per_host:
                continue
            per_host[host] = per_host.get(host, 0) + 1
            write_finding(
                fh, tid="content-" + cat, basis="content-discovery", sev=sev, url=u, matched=u,
                name="%s (%s)" % (fname, re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]+", "", u) or "/"),
                desc=("Content discovery found %s answering HTTP %d (%s bytes). The path was located by "
                      "wordlist brute force; the response body was not inspected." % (u, st, ln)),
                rem=rem,
                verdict="unverified (content)",
                cmd="feroxbuster (r3conforg3 content discovery)",
                resp="HTTP %d, content-length %s, words %s" % (st, ln, wc))
            nf += 1
    with open(dast_txt, "w") as dt:
        for u in dast:
            dt.write(u + "\n")
    print("hits=%d findings=%d dast=%d hosts=%d" % (len(rows), nf, len(dast), len(set(r[1] for r in rows))))


# -------------------------------------------------------------------- cms ----
_CMS = (("wordpress", "wordpress"), ("drupal", "drupal"), ("joomla", "joomla"))


def cmd_cms_targets(out, maxn, *httpx_files):
    try:
        maxn = int(maxn)
    except ValueError:
        maxn = 20
    best = {}
    for u, tech, st in live_urls(httpx_files):
        for t in tech:
            tl = t.lower()
            for fam, prefix in _CMS:
                if tl == prefix or tl.startswith(prefix + ":") or tl.startswith(prefix + " "):
                    ver = t.split(":", 1)[1].strip() if ":" in t else ""
                    hostname = re.sub(r":\d+$", "", host_of(u))
                    key = (hostname, fam)
                    score = (1 if u.lower().startswith("https://") else 0, 1 if st == 200 else 0)
                    cur = best.get(key)
                    if cur is None or score > cur[0]:
                        best[key] = (score, u, fam, ver)
    # WordPress first: it is where a dedicated scanner adds the most over nuclei
    prio = {"wordpress": 0, "drupal": 1, "joomla": 2}
    picked = sorted(best.values(), key=lambda x: (prio.get(x[2], 9), x[1]))
    total = len(picked)
    picked = picked[:maxn] if maxn > 0 else picked
    with open(out, "w") as fh:
        for _s, u, fam, ver in picked:
            fh.write("%s\t%s\t%s\n" % (u, fam, ver))
    fams = {}
    for _s, _u, fam, _v in picked:
        fams[fam] = fams.get(fam, 0) + 1
    print("sites=%d total=%d %s" % (len(picked), total, " ".join("%s=%d" % kv for kv in sorted(fams.items()))))


def _private_config_value(path, name, rx):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return "", ""
    except OSError:
        return "", "unreadable"
    try:
        with os.fdopen(fd, encoding="utf-8") as fh:
            mode = os.fstat(fh.fileno()).st_mode
            if not stat.S_ISREG(mode) or mode & 0o077:
                return "", "not-private"
            content = fh.read(16385)
    except (OSError, ValueError):
        return "", "unreadable"
    if len(content) > 16384:
        return "", "oversized"
    for line in content.splitlines():
        key, sep, val = line.partition("=")
        if sep and key.strip() == name:
            val = val.strip()
            if re.fullmatch(rx, val):
                return val, "ok"
    return "", ""


def cmd_wpscan_optfile(d, key_config):
    tok, why = _private_config_value(key_config, "WPSCAN_API_TOKEN", r"[A-Za-z0-9_-]{1,128}")
    src = "private config file"
    if why == "not-private":
        sys.stderr.write("webdepth: ignoring key.config for WPSCAN_API_TOKEN; use a private file with permissions 600\n")
    if not tok:
        envtok = os.environ.get("WPSCAN_API_TOKEN", "").strip()
        if re.fullmatch(r"[A-Za-z0-9_-]{1,128}", envtok or ""):
            tok, src = envtok, "environment"
    if not tok:
        print("none")
        return
    cfgdir = os.path.join(d, ".wpscan")
    os.makedirs(cfgdir, mode=0o700, exist_ok=True)
    os.chmod(cfgdir, 0o700)
    p = os.path.join(cfgdir, "scan.yml")
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("cli_options:\n  api_token: %s\n" % tok)
    os.chmod(p, 0o600)
    print("token (%s)" % src)


def _load_json_any(path):
    if not path or not os.path.isfile(path):
        return None
    raw = open(path, errors="replace").read().strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:
        pass
    # JSON-lines output (e.g. droopescan mass mode): first object that parses
    for line in raw.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        if isinstance(o, dict):
            return o
    return None


def _cvss_sev(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return ""
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0:
        return "low"
    return "info"


def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", str(s or "").lower()).strip("-")[:60] or "x"


def _ver(v):
    if isinstance(v, dict):
        return str(v.get("number") or "")
    return str(v or "")


_WP_INTERESTING = {
    "config_backup": ("high", "WordPress configuration backup exposed"),
    "db_exports": ("high", "Database export exposed"),
    "backup_db": ("high", "Database backup exposed"),
    "upload_sql_dump": ("high", "SQL dump in uploads exposed"),
    "emergency_pwd_reset_script": ("high", "Emergency password-reset script exposed"),
    "debug_log": ("medium", "WordPress debug.log exposed"),
    "upload_directory_listing": ("medium", "Uploads directory listing enabled"),
    "duplicator_installer_log": ("medium", "Duplicator installer log exposed"),
    "tmm_db_migrate": ("medium", "Database migration export exposed"),
    "xmlrpc": ("low", "XML-RPC interface enabled"),
    "registration": ("low", "Open user registration enabled"),
    "full_path_disclosure": ("low", "Full path disclosure"),
}


def cmd_wpscan_ingest(url, path, findings_jsonl, inventory_tsv):
    data = _load_json_any(path)
    notes = []
    nfind = 0
    with open(findings_jsonl, "a") as fh:
        if not isinstance(data, dict):
            notes.append("no wpscan output")
            data = {}
        if data.get("scan_aborted"):
            notes.append("aborted: " + str(data["scan_aborted"])[:160])
        # Attribute every finding to the in-scope URL that was scanned; WPScan
        # follows redirects, so its target/effective URL may be another host.
        target = url
        eff = str(data.get("effective_url") or data.get("target_url") or "")
        if eff and host_of(eff) and host_of(eff) != host_of(url):
            notes.append("redirected to %s" % eff[:120])
        api = data.get("vuln_api") or {}
        if isinstance(api, dict) and api.get("error"):
            notes.append("no vuln data (%s)" % str(api["error"])[:80])
        cmd = "wpscan --url %s --format json" % url

        def emit_vulns(component, ver, vulns):
            nonlocal nfind
            for v in vulns or []:
                if not isinstance(v, dict):
                    continue
                title = str(v.get("title") or "Known vulnerability")
                refs_d = v.get("references") or {}
                cves = [str(c) for c in (refs_d.get("cve") or []) if c]
                refs = [str(r) for r in (refs_d.get("url") or []) if r]
                refs += ["https://wpscan.com/vulnerability/%s" % x for x in (refs_d.get("wpvulndb") or []) if x]
                refs += ["https://nvd.nist.gov/vuln/detail/CVE-%s" % c.upper().replace("CVE-", "") for c in cves]
                cv = v.get("cvss") or {}
                score = cv.get("score") if isinstance(cv, dict) else None
                sev = _cvss_sev(score) or "medium"
                fixed = v.get("fixed_in")
                # Include the component in the id: the same CVE can affect core
                # and a plugin on one site, and both findings share matched=target,
                # so without the component they collapse into one (losing a row).
                tid = "wpscan-" + _slug(component) + "-" + (("cve-" + cves[0].lower().replace("cve-", "")) if cves else _slug(title))
                write_finding(
                    fh, tid=tid, basis="cms-scan", sev=sev, url=target, matched=target,
                    name="WordPress %s%s: %s" % (component, (" " + ver) if ver else "", title),
                    desc=("WPScan matched %s%s against a known vulnerability: %s.%s Version-based match; "
                          "confirm the installed version and exploitability." %
                          (component, (" " + ver) if ver else "", title,
                           (" Fixed in %s." % fixed) if fixed else " No fixed version is listed.")),
                    rem=("Update %s to %s or later." % (component, fixed)) if fixed else
                        ("Update or remove %s; no fixed version is listed." % component),
                    verdict="version-match (verify)", refs=refs, cves=cves, cvss=score, cmd=cmd,
                    resp="%s %s" % (component, ver))
                nfind += 1

        core = data.get("version") or {}
        core_ver = _ver(core)
        emit_vulns("core", core_ver, core.get("vulnerabilities") if isinstance(core, dict) else [])
        if isinstance(core, dict) and core.get("status") == "insecure" and not core.get("vulnerabilities"):
            write_finding(
                fh, tid="wpscan-core-insecure", basis="cms-scan", sev="low", url=target, matched=target,
                name="Outdated WordPress core %s" % core_ver,
                desc="WPScan reports WordPress core %s as insecure (outdated with known security releases since)." % core_ver,
                rem="Update WordPress core to the latest release.", verdict="version-match (verify)", cmd=cmd)
            nfind += 1
        comps = []
        theme = data.get("main_theme") or {}
        if isinstance(theme, dict) and theme.get("slug"):
            tv = _ver(theme.get("version"))
            comps.append("theme:%s%s%s" % (theme["slug"], ("@" + tv) if tv else "", " (outdated)" if theme.get("outdated") else ""))
            emit_vulns("theme %s" % theme["slug"], tv, theme.get("vulnerabilities"))
        for kind in ("plugins", "themes"):
            for slug, p in sorted((data.get(kind) or {}).items()):
                if not isinstance(p, dict):
                    continue
                pv = _ver(p.get("version"))
                tag = "plugin" if kind == "plugins" else "theme"
                if not (kind == "themes" and isinstance(theme, dict) and slug == theme.get("slug")):
                    comps.append("%s:%s%s%s" % (tag, slug, ("@" + pv) if pv else "",
                                                (" (outdated, latest %s)" % p.get("latest_version")) if p.get("outdated") else ""))
                emit_vulns("%s %s" % (tag, slug), pv, p.get("vulnerabilities"))
        users = sorted((data.get("users") or {}).keys())
        if users:
            write_finding(
                fh, tid="wpscan-user-enum", basis="cms-scan", sev="low", url=target, matched=target,
                name="WordPress usernames enumerable",
                desc=("WPScan enumerated %d username(s): %s. Valid usernames make password spraying and "
                      "credential-stuffing against wp-login/xmlrpc easier." % (len(users), ", ".join(users[:20]))),
                rem=("Block author archives and /wp-json/wp/v2/users for anonymous users, and protect "
                     "wp-login.php/xmlrpc.php with rate limiting and MFA."),
                verdict="confirmed (enumerated)", cmd=cmd, extracted=users)
            nfind += 1
        for it in data.get("interesting_findings") or []:
            if not isinstance(it, dict):
                continue
            typ = str(it.get("type") or "")
            if typ not in _WP_INTERESTING:
                continue
            sev, nm = _WP_INTERESTING[typ]
            iu = str(it.get("url") or target)
            write_finding(
                fh, tid="wpscan-" + _slug(typ), basis="cms-scan", sev=sev, url=target, matched=iu,
                name=nm, desc="WPScan: %s" % str(it.get("to_s") or nm),
                rem="Remove or restrict the exposed resource; review the WordPress hardening guide.",
                verdict="detected", refs=[str(r) for r in ((it.get("references") or {}).get("url") or [])],
                cmd=cmd)
            nfind += 1
    with open(inventory_tsv, "a") as inv:
        inv.write("%s\t%s\t%s\t%s\t%s\t%s\n" % (
            url, "WordPress", core_ver or "?", ", ".join(comps[:60]) + (" …" if len(comps) > 60 else ""),
            ", ".join(users[:20]), "; ".join(notes)))
    print("findings=%d components=%d users=%d%s" % (nfind, len(comps), len(users),
                                                  (" note=" + notes[0]) if notes else ""))


def cmd_droope_ingest(url, path, findings_jsonl, inventory_tsv):
    data = _load_json_any(path)
    notes = []
    nfind = 0
    if not isinstance(data, dict):
        data = {}
        notes.append("no droopescan output")

    def finds(key):
        v = data.get(key)
        if not isinstance(v, dict):
            return []
        f = v.get("finds")
        return f if isinstance(f, list) else []

    versions = [str(x) for x in finds("version")]
    plugins = [str(p.get("name")) for p in finds("plugins") if isinstance(p, dict) and p.get("name")]
    themes = [str(p.get("name")) for p in finds("themes") if isinstance(p, dict) and p.get("name")]
    target = url   # attribute to the scanned in-scope URL, not the tool's view of it
    with open(findings_jsonl, "a") as fh:
        for it in finds("interesting urls"):
            if not isinstance(it, dict):
                continue
            iu = str(it.get("url") or "")
            desc = str(it.get("description") or "")
            if re.search(r"changelog|install\.php|update\.php|readme|upgrade", iu + " " + desc, re.I):
                write_finding(
                    fh, tid="droopescan-" + _slug(desc or iu), basis="cms-scan", sev="low", url=target,
                    matched=iu or target, name="Drupal metadata file exposed (%s)" % (desc or iu),
                    desc=("droopescan found %s (%s). Default Drupal files disclose the core version and "
                          "help an attacker match known vulnerabilities." % (iu, desc)),
                    rem="Remove or deny access to default Drupal text files and install/update scripts.",
                    verdict="detected", cmd="droopescan scan drupal -u %s -o json" % url)
                nfind += 1
    comps = ["module:%s" % p for p in plugins] + ["theme:%s" % t for t in themes]
    with open(inventory_tsv, "a") as inv:
        inv.write("%s\t%s\t%s\t%s\t%s\t%s\n" % (
            url, "Drupal", ("possible " + "/".join(versions[:6])) if versions else "?",
            ", ".join(comps[:60]), "", "; ".join(notes + ["no vuln DB (enumeration only)"])))
    print("findings=%d components=%d versions=%d" % (nfind, len(comps), len(versions)))


CMDS = {
    "content-targets": (cmd_content_targets, 4, None),
    "content-ingest": (cmd_content_ingest, 7, 7),
    "cms-targets": (cmd_cms_targets, 3, None),
    "wpscan-optfile": (cmd_wpscan_optfile, 2, 2),
    "wpscan-ingest": (cmd_wpscan_ingest, 4, 4),
    "droope-ingest": (cmd_droope_ingest, 4, 4),
}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in CMDS:
        print("usage: webdepth.py {%s} ..." % "|".join(CMDS), file=sys.stderr)
        sys.exit(2)
    fn, lo, hi = CMDS[sys.argv[1]]
    args = sys.argv[2:]
    if len(args) < lo or (hi is not None and len(args) > hi):
        print("webdepth.py %s: wrong number of arguments" % sys.argv[1], file=sys.stderr)
        sys.exit(2)
    fn(*args)
