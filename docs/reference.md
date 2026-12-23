# Technical reference

[Project home](../README.md) · [Usage](usage.md) · [Reporting](reporting.md) · [TUI](tui.md) · [Technical reference](reference.md)

Stage behavior, evidence sources, and operating constraints for R3conForg3.

## How the tools fit together

| Stage | Tool | What it does |
|-------|------|--------------|
| 5 | **hostleads.py** | *Referenced-host leads* (v4.19, report time, offline). Host names found in the scanned sites' JavaScript, root HTML, CSP / redirect / CORS headers and crawl URLs that are not in scope, classified internal-name leak / client-related / cloud resource / third-party; common vendors dropped. Never contacted or scanned — listed for the client to confirm. |
| O | **RDAP** / **whois** | *Target ownership* (v4.18, `--owner-check`, **ON external**, off internal). Before any packet is sent, each public target address (and each address a hostname target resolves to) is looked up in the regional registries — the targets are not contacted. Classified client (matches `--owner`), CDN/cloud/hosting, other organisation, not compared, lookup failed or private. Warnings + a report section; `strict` stops the run on another organisation or a failed lookup. |
| 0 | **nmap** + **naabu** | *Discovery + port + service scan* (3 phases, see below): nmap host discovery → **naabu** TCP port discovery by default → nmap service scan per port-set group. Produces the deep-scan XML the rest of the pipeline consumes. Skipped if you pass `-i <xml>`. |
| 1 | **parse** | Builds an `ip:port` target list from open TCP and UDP endpoints on eligible hosts. Applies exclusions and reports invalid open port records. |
| 2 | **httpx** | *Which open ports are actually web services?* Since v4.4 it probes **every open port** except those nmap identified as a non-HTTP service (SSH, SMB, LDAP, Kerberos, RDP, databases …), so web apps on odd ports are found. Reports live HTTP(S) endpoints with status code, title, tech. |
| 3 | **gowitness** | *Screenshots.* Captures live httpx URLs. If httpx did not run, eligible candidates can come from saved scan input. An empty result from httpx skips capture for that target set. |
| JS | **katana** + **trufflehog** | *JavaScript & secret sweep* (v4.8, `--js-scan`). **Classifies** each site app/appliance/parked/unknown (v4.9), then crawls app+unknown (appliance/parked skipped), fetches/dedupes their JS, parses source maps, and scans for leaked secrets. Parked hosts get a low-sev note. Emits an app-only crawled-endpoint list for crawl-to-nuclei. On by default on both profiles (external crawls gentler: 40 req/s, conc 4). See below. |
| DL | **nuclei** (default-login) | *Default-credential check on admin panels* (v4.7, `--dl-scan`). Runs the default-login templates only against the panels httpx fingerprinted, one host at a time, stop-at-first-match. A valid credential is a confirmed finding. ON on both profiles (real logins — lockout risk; `--no-default-login`). See below. |
| 4 | **nuclei** | *Template-based vulnerability scanner* against the live targets, using a safe profile (see below). Since v4.4: tech-aware template selection, a second run of every critical/high finding, and a verdict per finding. When the DL stage is active, `default-login` is excluded here. |
| CN | **nuclei** (crawl-to-nuclei) | *DAST over crawled endpoints* (v4.8, `--crawl-to-nuclei`, OFF by default). Feeds the endpoints/params the JS crawl found — **on app-classified hosts only** (v4.9) — into nuclei with DAST/fuzzing ON; hard-unsafe tags stay excluded, `--exclude` honoured, endpoint count capped. See below. |
| UDP | **nmap** (`-sU`) + onesixtyone/snmpget/NSE | *UDP top-ports + read-only service probes* (v4.12; **both profiles** since v4.15). UDP sweep on hosts with open TCP ports, then read-only follow-ups: SNMP community, IPMI Cipher-0, NTP monlist, TFTP exposure. Each positive → finding. Auto-skips a check whose tool is missing. External is gentler: top 50 + 623, 100 pps, SNMP `public` only. `--no-udp-scan` turns it off. |
| NET | **nxc** + nmap NSE + **ldapsearch** | *Read-only SMB/LDAP posture checks* (v4.12, **internal only**). SMB signing-not-required (relay candidates), SMBv1, SMB null/guest session, LDAP anonymous bind. No writes, no spraying. Each positive → finding. On internal, never on external. `--no-net-checks` turns it off. |
| SVC | **nmap NSE** + onesixtyone/showmount/**curl** | *Unauthenticated service checks* (v4.13, `--svc-checks`, **both profiles**). Triggered only by ports nmap already found open; one read-only check per service (no brute force, no writes): MySQL/MSSQL empty password, Redis/MongoDB/Elasticsearch no-auth, NFS exports, anonymous FTP, VNC no-auth, RDP without NLA, Docker/etcd/Kubernetes/kubelet exposure, SSH weak algorithms. Each positive → finding; a check whose tool is missing auto-skips. |
| DNS | **dig** + **nuclei** (takeover) | *DNS & email hygiene + subdomain takeover* (v4.13, `--dns-checks`, **external + `--domains`**). SPF (missing / multiple records / weak / `+all`, matched per mechanism token; `redirect=` accepted), DMARC (missing / `p=none`, read from the `p=` tag only), DKIM on common selectors, AXFR zone transfer per authoritative NS, and CNAMEs to claimable services along the whole chain: a chain that ends without an address is a medium *dangling CNAME* (verify), one that still resolves is info inventory; nuclei takeover templates confirm, and a confirmed takeover replaces its candidate. A failed lookup (timeout/SERVFAIL) is reported as "not assessed", never as a missing record. |
| CD | **feroxbuster** | *Content discovery* (`--content-scan`, **OFF by default, both profiles**). Wordlist brute force (default dirb `common.txt` × `php,asp,aspx,jsp,txt,bak,old,zip,config`, plus a built-in set of API-doc paths: swagger/openapi/api-docs/graphql) of live in-scope web hosts; appliance/parked hosts skipped, one host per identical-fingerprint cluster; per-profile rate, per-host time limit, recursion cap, wildcard filtering, `--exclude` honoured. Notable paths become unverified findings (sensitive files on HTTP 200; admin/API paths also on 401/403, as info); all paths are report leads; page-like paths on app hosts feed crawl-to-nuclei. |
| CMS | **WPScan** / **droopescan** | *CMS deep scan* (`--cms-scan`, **ON by default, both profiles**; runs only when httpx fingerprints a CMS, `--cms-scan off` to disable). WordPress → WPScan (core/plugins/themes/users; vulnerability data with a WPScan API token), Drupal → droopescan (enumeration only), Joomla → nuclei templates. Version-based matches marked to verify; no password attacks. |
| BKT | **curl** | *Cloud storage exposure* (v4.13, `--bucket-checks`, **external + `--domains`**). Candidate bucket names from the client/domains + common suffixes, checked unauthenticated against S3 / Azure Blob / GCS → public-listable / exists-private / not-found. List-only, no download, no writes. **Every finding marked "verify ownership before reporting."** |
| TLS | **tlsx** + httpx headers | *Passive TLS and security-header checks* (v4.5): protocol versions, cipher, certificate (expired, expiring, self-signed, name mismatch), and missing security headers read from the responses httpx already fetched. |
| 5 | **report** | *Consolidated client report.* Rolls the nmap XML, httpx results, gowitness screenshots, nuclei findings and TLS/header checks into one `report.md` + a self-contained `report.html`, with CVSS, description and remediation per finding. Also writes CSV/XLSX exports and a diff against the client's previous run (plus `run.log` and a file `manifest.txt`). |

Port discovery supplies candidate endpoints to httpx, which records the ones
that respond over HTTP(S). The default Nuclei scope uses those live web URLs
when httpx runs. The optional `split` and `all` modes use the inputs described
in [What Nuclei scans](#what-nuclei-scans---nuclei-scope-v43). The reporting
stage consolidates observations and records coverage gaps.

On the **external** profile, giving `--domains` adds a passive **subdomain
discovery** stage *before* nmap (Stage S) and a **subdomain web-scan** stage
after nuclei (Stage SW). Only subdomains that resolve into the authorized scope
are scanned, into separate `*_subs` outputs — see the dedicated section below.

---

## The nmap stage (Stage 0)

Live runs record the selected interface and its configured local address in
`scanner-source.tsv`. Naabu receives both values. See
[Reporting](reporting.md#reports-and-exports).

Runs when you give it targets (not with `-i`). Phases are written to
`<outdir>/<client>_<ts>/<client>_nmap_<ts>/` as `.nmap`, `.gnmap`, and `.xml` files. The
**`internal` profile runs three phases**; the **`external` profile runs two** —
it skips host discovery and goes straight to the port scan:

1. **Host discovery** (`-sn`) — *internal only.* A ping/probe sweep to find live
   hosts: ICMP echo + timestamp (`-PE -PP`), TCP SYN to common service ports
   (`-PS…`), TCP ACK (`-PA…`); nmap adds ARP automatically on local networks.
   Skip it with `--pn`. **The `external` profile skips this phase entirely and
   enforces `-Pn`** — external hosts commonly don't answer ICMP, so a discovery
   sweep would wrongly drop live hosts; the raw targets feed the port scan.
2. **Top-1000 TCP ports with naabu** (v4.14). Internal scans the discovered
   live hosts; external scans the raw targets directly (naabu does no host
   discovery by default, the same as `-Pn`). `--tcp-all` scans all 65535 ports
   (`-p -`). The command is
   `naabu -list <hosts> -top-ports 1000 -s s -rate <pps> -retries 2 -silent -json -duc -interface <name> -source-ip <local-ip> [-exclude-file …] -o phase2_naabu.json`.
   - **Scan type:** Both profiles request SYN (`-s s`) for the primary and
     recheck passes. Naabu can fall back internally when raw sockets
     are unavailable.
   - **Rate:** internal 2000 pps, external 500 pps (`--naabu-rate`). External is
     gentler on purpose: upstream IDS/IPS and rate limiters drop or flag bursts,
     and packet loss over the internet makes a fast scan *miss* ports.
   - **Recheck pass:** hosts with zero open ports get a second pass at half the
     rate and one more retry. `--naabu-recheck auto` (default) runs it only when
     phase 1 confirmed the hosts are up. Under `-Pn` (external, `--pn`) most
     silent addresses are simply empty, so re-probing them would double the
     traffic for little gain; force it with `--naabu-recheck on` (the scope is
     expanded to single hosts, capped at 65,536 addresses).
   - **Output:** `phase2_naabu.json` (+ `phase2_naabu_recheck.json`) is
     converted into `ports.gnmap`, `ports.xml` and `open_pairs.txt` in nmap's
     layout. `phase2_engine.txt` records the engine and the requested scan mode.
   - Phase 2 stops if Naabu is missing or its primary pass fails.
     Choose `--port-engine nmap` to use nmap for port discovery.
3. **Deep service scan** (`nmap -sV -Pn`) targeted at **only** the ports found
   open in phase 2 — version detection, optional default scripts (`--scripts` →
   `-sC`) and OS detection (`--os` → `-O`). Since v4.14, hosts with an
   **identical open-port set are grouped**, and each group gets one nmap run on
   exactly its ports (`deep_groups/index.tsv`, `deep_groups/g<N>.txt`,
   `deep_g<N>.*`). Above `--deep-max-groups` (default 32) distinct sets, the
   largest groups stay exact and the rest merge into one group scanned on the
   union of their ports. The groups merge into `deep.xml` / `deep.gnmap` /
   `deep.nmap`, and `deep.xml` becomes the parse input automatically. Each group
   has its own resume marker.

**Safe SMB enrichment:** when the deep scan sees SMB/NetBIOS open (139 or 445),
it automatically adds **discovery-only** NSE scripts — `smb-os-discovery`,
`smb2-security-mode`, `smb-security-mode`, `nbstat`, `smb-protocols` — to pull
OS / hostname / signing info. These are safe (no brute-force, no vuln, no
intrusive scripts). Disable them with `--no-nse`.

**Scope guard (profile-aware):** `internal` refuses a literal non-RFC1918
(public) IPv4 target unless `--allow-public`; `external` inverts it and refuses
a literal RFC1918 (private) target unless `--allow-private`. Hostnames are not
resolved (no DNS lookups), so only literal IPs are flagged.

**Tuning** (safe internal defaults, all overridable): `-T4` timing
(`--timing 0-5`), `--max-retries 2`, plus optional `--min-rate` / `--max-rate`
(packets/sec), `--host-timeout`, and `--min-hostgroup` (parallel host batch).
Defaults are brisk but not so aggressive they drop hosts on a healthy internal
net; add `--min-rate 1000+` to speed up large scopes.

**Privileges:** SYN scan (`-sS`) and OS detection (`-O`) need root/sudo. Without
root the script automatically falls back to a TCP **connect** scan (`-sT`) and
disables `-O`, printing a note (connect scans are slower and noisier). naabu's
SYN scan needs root **or** `cap_net_raw` on the naabu binary, which
`--install-deps` sets automatically (`setcap cap_net_raw,cap_net_admin+eip`).
Note that any local user who can execute that binary can then send raw packets,
so keep it in a user-only directory. Updating naabu drops the capability; re-run
`--install-deps` afterwards.

nmap is **not** granted a capability by default, because it is usually a shared
system binary in `/usr/bin` — a capability on it would let any local user raw-scan
with it. To let non-root nmap do SYN (`-sS`), OS detection (`-O`) and the full UDP
sweep, opt in once with `--install-deps --setcap-nmap` (grants `cap_net_raw` on the
nmap binary and prints the shared-binary caveat); otherwise run the scan with
`sudo`. As with naabu, an `apt upgrade` of nmap drops the capability — re-run
`--install-deps --setcap-nmap` afterwards. `setcap` is Linux-only; on macOS use
`sudo`.

Use `--dry-run` to print the exact command lines for all three phases (the
selected port engine command and the phase-3 group template) without
scanning anything.

---

## Passive subdomain discovery (external profile, `--domains`)

Clients often hand you IPv4/FQDN targets but don't know every DNS name that
points at them, and web scans are far more effective against a real hostname
(virtual hosts, TLS SNI, redirects) than against a bare IP. On the **external**
profile you can give one or more seed domains and the pipeline will discover
in-scope web hostnames for you — **passively, and strictly within the IPs the
client authorized.**

```bash
# auto-runs when --domains is given on the external profile
bash r3conforg3.sh -c acme --interface en0 --external --targets scope.txt \
     --domains "acme.com, acme.net"
```

**How it works (runs first, as Stage S):**

1. **Enumerate — passive only.** `subfinder` + `assetfinder` in passive mode
   against **exactly** the `--domains` seeds. **No brute-force, no DNS
   permutation.** Results are merged, de-duplicated, and kept only if the name
   is at or under a seed domain.
2. **Resolve A records.** The script reads `dnsx` JSONL with Python when both
   are available. Otherwise it uses the system resolver (`getent` / `host` /
   `dig`). IPv4 (A) records only. Wildcard DNS is detected
   with random nonce names and filtered out.
3. **Scope-match by IP.** A subdomain is **in scope only if one of its A records
   falls within the authorized scope** — the literal IPv4/CIDR targets you gave
   (`--targets` + positional), plus the resolved IPs of any FQDN scope targets.
   In-scope names are web-scanned; **out-of-scope and unresolved names are
   reported but never contacted** beyond the DNS lookup.
4. **Web-scan the in-scope subdomains** (Stage SW) — httpx, gowitness and nuclei
   run against them using the same safe profile, written to **separate**
   `*_subs` output files so they never mix with the nmap/IP-based results.

**Key rules**

- **External only.** Passing `--domains` with `--profile internal` is a **hard
  error** (internal engagements do no DNS/subdomain enumeration).
- **Seeds are exactly `--domains`.** Scope FQDNs are never used as seeds and no
  apex/registrable domain is derived.
- Multiple domains: comma- and/or space-separated, repeatable
  (`--domains a.com,b.com` or `--domains "a.com, b.com"`), or `--domains-file
  <file>` (one per line, `#` comments).
- Needs `subfinder`/`assetfinder` (and optionally `dnsx`) — `--install-deps`
  installs all three. If no enumerator is present the stage is skipped with a
  warning; the rest of the pipeline runs normally.

**Summary report.** `<client>_subs_<ts>/subdomains_summary.txt` records the
counts (identified / in-scope / out-of-scope / unresolved) and lists the DNS
answers for each name. For in-scope names, `scope_matches.tsv` records exactly
which IPv4 answers matched an IPv4, CIDR, or a resolved FQDN in the target
scope. The stage report and consolidated Markdown and HTML reports show the
match count and the matching addresses alongside the other DNS answers.
These matches describe enumeration-time DNS, while web results show observed
coverage. Older runs can lack the exact-match artifact.

## The nuclei profile (safe)

### What nuclei scans (`--nuclei-scope`, v4.3)

| Scope | Pass | Input | `-type` |
|---|---|---|---|
| **web** (default) | web | Live URLs from `httpx_urls.txt`. When httpx did not run and web probe candidates exist, the saved web-port list can supply the inputs. | `http,ssl` |
| split | web + net | the web pass above, **plus** the open ports that are *not* web ports (`targets_nonweb.txt`) | web `http,ssl`, net `tcp,ssl,dns` |
| all (pre-4.3) | all | URLs **+ every** open `host:port` | `http,tcp,ssl,dns` |

An empty live URL list skips the web pass. Each enabled pass requires
eligible inputs of its own.

Why it changed: in `all`, every one of the ~10,000 templates (mostly http) ran
against every open port, including SMB/LDAP/Kerberos (445/389/88/464/636/3268).
On a 487-target internal scope that came to 8.6 million requests, which is
about 35 hours at 68 req/s, with 58% of them erroring. The default now aims
nuclei at the real web services httpx found. Use `split` when you also want
nuclei's network templates on the non-web services. Each pass writes
`nuclei_<pass>.txt`, `.jsonl` and `.err`, and these are merged into
`nuclei.txt` / `nuclei.jsonl` for the report.

**Severity:** the standard run skips `info` templates. They are mostly
technology and version fingerprinting, and they make up a large part of the
request volume. Findings from low to critical are kept. To get the info
results back, add `--nuclei-severity info,low,medium,high,critical`.

`--nuclei-auto` adds nuclei's `-as`, which picks templates from the
technologies it detects on each site. It's faster but covers less, so it
isn't on by default.

**Stall watchdog.** nuclei's `-stats` line keeps printing even when nuclei is
stuck, so the engine watches the request counter itself. If the counter
hasn't moved for `--nuclei-stall` minutes (default 20, `0` = off), nuclei is
stopped, the findings it already wrote are kept, and the run carries on. A
warning goes to the log and the TUI. `--nuclei-max-time <min>` adds an
optional hard cap. `-duc` skips nuclei's start-up update check, which can
stall on boxes with restricted egress, so run `nuclei -ut` yourself. `-nc`
keeps colour codes out of the logs.

```
-type <per pass, see above>
-s low,medium,high,critical           # default since v4.3; info is opt-in:
                                      #   --nuclei-severity info,low,medium,high,critical
-etags fuzz,fuzzing,dos,intrusive,bruteforce,brute-force,oast   # (+default-login when off, or handled by the --dl-scan stage)
-ni            # no interactsh / out-of-band callbacks
-dast=false    # fuzzing off
-rl <profile> -c <profile> -bs <profile> -timeout 7 -retries 1 -mhe 10
-stats -duc -nc -jsonl
```

Fuzzing, DoS, intrusive, brute-force, and out-of-band tags are **always**
excluded — the safety set is never relaxed by either profile. Rate/concurrency
and `default-login` follow the engagement profile:

- **internal:** `-rl 50 -c 10 -bs 10`, `default-login` **ON**.
- **external:** `-rl 25 -c 8 -bs 5` (gentler on WAF/IPS), `default-login` **ON**
  (lockout risk is higher on internet-facing auth — disable with
  `--no-default-login` for a lockout-sensitive scope). The JS/secret sweep is **ON**
  but crawls gently (katana `-rl 40 -c 4`, same-origin); disable with `--no-js-scan`.

Override `default-login` either way with `--default-login` / `--no-default-login`,
and the rates with `--rl` / `--conc` / `--bulk`.

---

## The default-login stage (v4.7)

Default credentials on an exposed admin panel are one of the highest-signal
findings on an internal engagement, but blasting the whole `default-login`
template set at every live service is both noisy and a real account-lockout
risk. v4.7 splits default-login into a dedicated, tightly-scoped stage that
runs between gowitness and the blanket nuclei pass.

**How it is scoped.** The stage reads the technology fingerprints httpx already
produced (`httpx_tech.tsv`) and keeps only the URLs that match a known admin
panel — Tomcat, JBoss/WildFly, WebLogic, Jenkins, GitLab, Grafana, Kibana,
phpMyAdmin, Zabbix, Nexus, Artifactory, Keycloak, Vault, iLO/iDRAC/IPMI,
vCenter/ESXi, pfSense/OPNsense, Fortinet, and many more. For each matched panel
it runs **only** the default-login templates tagged with that panel's
technology:

```
nuclei -u <panel-url> -tags default-login -itags default-login \
       -tc "contains(tags,'tomcat')"  \   # only this panel's templates
       -s low,medium,high,critical -spm   \   # stop at the first match per host
       -ni -dast=false -bs 1 -mhe 5 ...       # one host at a time, low error cap
```

**Where the credentials come from.** R3conForg3 ships **no credential list of
its own**. The usernames and passwords tried are entirely those baked into
nuclei's `default-login` templates (updated with `nuclei -ut`); the stage only
*selects* which templates run, via the per-panel `-tc contains(tags,'<tech>')`
filter. So the credentials tested against, say, a Tomcat panel are whatever
that product's default-login templates carry, and the number of attempts per
panel is the number of credential pairs in the matched templates — not a value
this script sets — bounded by stop-at-first-match, the per-host error cap, and
the rate limit below. To change which passwords are tried, update or curate the
nuclei templates, not this script.

**Safety guards.**

- **On by default on both profiles** — `--dl-scan on|off` / `--no-dl-scan`.
  The lockout risk is higher on internet-facing auth, so disable it with
  `--no-default-login` for a lockout-sensitive external scope.
- **Needs templates enabled** — if `--no-default-login` is set, the stage does
  not run.
- **Panel-scoped, never a sweep** — only tech httpx fingerprinted; when the
  stage is active, `default-login` is removed from the blanket nuclei pass so
  it can never become a mass login attempt.
- **One host at a time, stop at first match** — `-bs 1 -spm`, so a panel gets
  at most one accepted credential and the run moves on.
- **Per-host error cap** — `-mhe` (default 5, `--dl-max-host-errors`) abandons a
  panel that keeps erroring instead of hammering it.
- **Panel cap** — at most `--dl-max-panels` panels (default 200) are touched.
- **`--exclude` honoured** — do-not-touch URLs are dropped from the panel list
  and every nuclei run also gets `-eh`.
- **No escalation** — a valid credential is reported and that is the end of it;
  the tool never logs in further, changes anything, or chains onward.

**The finding.** A valid default credential is written to
`<nuclei>/nuclei_dl.jsonl` / `nuclei_dl.txt` with the verdict
**`confirmed (default login)`** and flows straight into the report, the
`findings.csv` / XLSX exports (its `source` column reads `default-login`), and
the run diff — with a severity, a description, and a remediation (the template's
own, or a sensible default if the template omits one). Because an accepted
credential is already proof, these findings are **not** re-run by the
critical/high verification pass (that would just be another login attempt).

---

## The JS & secret sweep (v4.8)

Front-end JavaScript is where API keys, cloud credentials and internal endpoints
leak most often. The JS sweep (`--js-scan`, **on by default on both profiles**;
external crawls gentler — 40 req/s, concurrency 4 — and `--no-js-scan` turns it
off) runs after gowitness and turns the live sites httpx confirmed into a
catalogue of endpoints and a set of secret findings.

**Pipeline.**

1. **Cluster by app fingerprint.** Many hosts serve the *same* app (load
   balancers, multi-homed vhosts, a template across environments). The sweep
   fingerprints each live site from its title, tech, web server, favicon hash and
   body hash (from httpx), groups identical apps, and crawls **one representative
   per cluster** — then maps every finding back to all members. Auth/admin/API
   hosts are crawled first; marketing/static last.
1b. **Classify each representative** (app / appliance / parked / unknown) — see
   "[Host classifier](#host-classifier-v49)" below. Only **app** and **unknown**
   hosts go on to be crawled; **appliance** and **parked** hosts are skipped
   (crawling a device UI or a stock default page just wastes the budget). The
   per-class counts print in the stage line and the TUI, and every skip is
   logged in `debug.log` with its reason.
2. **Crawl** each representative with katana (`--js-depth`, default 2;
   same-origin; `--js-max-pages`, default 300), skipping images/fonts/CSS. The
   whole stage runs under a **time budget** (`--js-budget`, default 45 min): each
   site gets a slice of the remaining budget, and if the budget runs out the
   stage stops and keeps what it has. Each host is checkpointed as it finishes, so
   `--resume` picks up mid-sweep.
3. **Collect** a deduped endpoint list (for [crawl-to-nuclei](#crawl-to-nuclei-v48))
   and the unique JavaScript URLs. Known CDN/vendor library bundles (jQuery,
   Bootstrap, React, analytics, …) are skipped by default — they rarely hold the
   target's secrets — unless you pass `--no-js-vendor-skip`.
4. **Fetch each unique JS once, globally.** Files are de-duplicated by content
   hash, so a bundle served by 50 hosts is downloaded and scanned a single time
   and the result attributed to all 50.
5. **Parse source maps.** When a `.map` is exposed, the sweep reconstructs the
   original source files and scans *those* instead of the minified bundle — far
   better accuracy and fewer false positives.
6. **Scan with trufflehog.** Secrets are detected but **not live-verified by
   default** (no outbound requests to the credential providers). Pass
   `--js-verify` to let trufflehog confirm each candidate against its provider —
   findings are then marked **verified** vs **unverified**.

**Accuracy.** Obvious placeholders and test values (`your_api_key_here`,
`changeme`, single-char or very short strings, `${...}` templates) are dropped;
findings are de-duplicated by `(detector, redacted value)` and scored by detector
risk, whether the secret was verified, and whether a credential-ish
variable/keyword sits next to it — so real risks rank first. Each finding records
how many hosts served it ("secret X on N hosts").

**Output.** Secrets become report findings (verdict **`confirmed (secret)`** when
live-verified, else **`secret (unverified)`**) with a severity, description and
remediation, and flow into `findings.csv` / the XLSX (their `source` column reads
`js-secret`) and the run diff. The crawled endpoints are written to
`<client>_js_<ts>/endpoints.txt`. The TUI shows a **js-secrets** row.

> **Authorized scope only.** The crawl loads pages and their JavaScript against
> live targets. Secret detection is read-only, but `--js-verify` sends the
> candidate secret to its provider to check validity — enable it only when that
> is acceptable.

---

## Host classifier (v4.9)

Not every live web service is worth a deep JS crawl, and some should never be
fuzzed. Before crawling, each representative site is classified from signals the
pipeline already has — the httpx **title, tech, web-server/Server header and
favicon hash**, plus one cheap fetch of the root page — into four buckets:

| Class | What it is | JS/secrets sweep | crawl-to-nuclei DAST | Other stages |
|---|---|---|---|---|
| **app** | a real application (framework tech, first-party JS + real navigation, an auth/portal title, or an `app.`/`api.`/`admin.` style host) | **yes** | **yes** | yes |
| **unknown** | nothing conclusive either way | **yes** | **no** | yes |
| **appliance** | a device/management UI — iLO, iDRAC, IPMI/BMC, pfSense/OPNsense, FortiGate, Palo Alto, Cisco, MikroTik, SonicWall, F5, Citrix, VMware/vCenter/ESXi, Synology/QNAP, Ubiquiti, printers, cameras, Webmin, … (keyword or favicon match) | **skipped** | **skipped** | **yes** — normal nuclei, default-login and TLS still run |
| **parked** | a stock default landing page — IIS splash, Apache "It works!"/default, "Welcome to nginx!", Tomcat/XAMPP/WAMP default | **skipped** | **skipped** | reported as a **low-severity** finding |

After the crawl, a short **refinement** promotes an **unknown** host to **app**
when the crawl shows an application underneath (it served `/api`, `/graphql`,
JSON or OAuth endpoints, two or more first-party JS bundles, or many endpoints).
crawl-to-nuclei then fuzzes **app hosts only**.

**Parked hosts still get reported.** A stock default page usually means a
forgotten, freshly provisioned or misconfigured host, so each one becomes a
low-severity **"default web server page exposed"** finding (verdict `default
page (exposed)`, `source` column `parked`) in the report, CSV/XLSX and run diff —
even though it is skipped for the crawl.

**No override flag, by design.** There is deliberately no
`--js-include-appliances` or `--classify off`: appliances and parked pages are
always skipped for the deep crawl and DAST. The classification, the counts
(`app / appliance / parked / unknown`) and every skip-with-reason are written to
`debug.log`, and the counts also show in the stage summary line and the TUI's
**js-secrets** row (`a…/ap…/pk…/u…`).

---

## crawl-to-nuclei (v4.8)

By default nuclei only sees the httpx front-door URLs. `--crawl-to-nuclei`
(**OFF by default**) feeds the endpoints and parameters the JS crawl discovered
— admin paths, API routes, query-string params — into a dedicated nuclei pass
with **DAST/fuzzing templates enabled**, so those deeper surfaces actually get
tested.

- **App hosts only.** Only endpoints on hosts the [classifier](#host-classifier-v49)
  calls **app** are fuzzed — appliance, parked and (unpromoted) unknown hosts are
  excluded, so device UIs and stock pages never see a crafted request.
- Endpoints with query parameters (the fuzzable ones) are tested first; the list
  is capped by `--crawl-nuclei-max` (default 1500 internal / 600 external) to
  bound runtime.
- DAST/fuzzing is the point of this pass, so it is enabled — but the hard-unsafe
  tags stay excluded: **dos, intrusive, brute-force, destructive, out-of-band**.
  `--exclude` is honoured (nuclei `-eh`), and the engagement profile still sets
  the rate/concurrency.
- Findings land in the report and exports with `source` = `crawl-nuclei`, so they
  are distinguishable from the front-door nuclei pass. The TUI shows a
  **crawl-nuclei** row.

It needs the JS sweep to have run (that is where the endpoints come from). Run
e.g. `--js-scan on --crawl-to-nuclei on`.

> **Authorized scope only.** This sends crafted/fuzzing requests to the crawled
> endpoints. It is off by default for that reason.

---

## Anti-hang guards (v4.9.1)

The two web-depth stages are the only ones that follow links and fetch arbitrary
content, so they are the ones that could, in principle, stall or run away on a
slow server, a crawler trap or a page that isn't a real application. v4.9.1 puts
hard limits around them. **Every limit degrades gracefully: on a cutoff the stage
keeps what it already has, logs the reason to `debug.log`, notes it in the stage
summary, and moves on — it never hangs and never aborts the run.**

**Hard subprocess kill (the key guarantee).** katana and trufflehog are each run
under a wall-clock deadline. Coreutils `timeout`/`gtimeout` is used when present
(SIGTERM, then SIGKILL after a 10s grace); if neither is installed, a pure-bash
watchdog does the same. A tool that stops making progress is killed outright —
one hung process can never stall the whole run. (nuclei already had its own stall
watchdog; it keeps it, plus the stage budget below.)

**Timeouts & budgets:**

| Guard | Flag | Default | What it bounds |
|---|---|---|---|
| Per-host crawl kill | `--js-host-timeout` | 300s | A single katana crawl (trap/slow host); fires even if `--js-budget` is 0. |
| Whole JS stage | `--js-budget` | 45m | The entire sweep; each host gets a slice, and katana also gets `-ct` for that slice. |
| trufflehog kill | `--js-trufflehog-timeout` | 600s | The secret scan. |
| crawl-to-nuclei stage | `--crawl-nuclei-budget` | 30m | The whole DAST pass (the tighter of this and `--nuclei-max-time`). |
| nuclei stall-stop | `--nuclei-stall` | 20m | Stops nuclei if its request counter stops moving. |

**Caps against oversized / infinite sites:**

| Guard | Flag | Default | What it bounds |
|---|---|---|---|
| Pages per host | `--js-max-pages` | 300 | katana `-mdp`; a paginated/looping site. |
| JS files per host | `--js-max-files-per-host` | 40 | A trap that mints endless distinct script URLs. |
| JS dedupe | *(always)* | — | Identical JS (by content hash) is fetched & scanned once globally. |
| Endpoints per host → nuclei | `--crawl-nuclei-per-host` | 300 | One host's parameter explosion can't fill the DAST budget. |
| Total endpoints → nuclei | `--crawl-nuclei-max` | 1500 / 600 | Overall DAST input size (params-first). |

**Useless / non-real-app pages are never crawled or fuzzed.** The
[host classifier](#host-classifier-v49) runs first: appliance (device UIs) and
parked (stock default pages) hosts are dropped before katana/trufflehog ever see
them, and crawl-to-nuclei DAST runs on **app-classified hosts only**. The
"unknown → sweep only" path is bounded by exactly the same per-host timeout, page
and file caps as app hosts, and unknown hosts are never fuzzed.

Set any flag to `0` to disable that one guard (not recommended). The defaults are
chosen so a normal engagement never hits them, while a pathological target is
always bounded. Every cutoff is visible in `debug.log` and the stage summary.

---

## Debug log (always on, v4.8 / v4.9)

A verbose `debug.log` is written into the run's summary directory **by default,
with no flag** (the `--debug` opt-in was removed in v4.9 — one less option to
think about), while stdout and the TUI stay clean. It records, with timestamps:

- every external command (nmap, httpx, katana, nuclei, trufflehog, tlsx, …) with
  its **full arguments**, start/end and **exit code** and elapsed time;
- **stage transitions** and `--resume` decisions (which stage was skipped and
  why, which output file was reused);
- **host-classification decisions** — the class (app/appliance/parked/unknown)
  and reason for every representative, and every skip (e.g. `SKIP crawl
  https://10.1.2.5 — appliance: HPE iLO (matched 'ilo')`);
- **per-step counts** (sites clustered, endpoints found, JS files unique vs
  total, trufflehog hits, secrets by verdict, app-only endpoints fed to nuclei);
- **decisions** — why a JS file was treated as a content duplicate, when a source
  map was parsed, when the time budget cut the sweep short, when a list was
  capped.

Use it to troubleshoot a run or to fine-tune the crawl depth, budget, rate limits
and caps for a given environment.

---

## Accuracy and efficiency (v4.4)

**Every open port is probed for web (accuracy).** httpx used to see only the
`--web-ports` list, so a portal on 8099 or 10443 was never found, screenshotted
or scanned. Now httpx probes every open port except those nmap -sV positively
identified as a non-HTTP service (`ssh`, `microsoft-ds`, `ldap`, `kerberos-sec`,
`ms-wbt-server`, `mysql`, `ms-sql-s` and similar). Ports nmap calls `unknown`,
`tcpwrapped` or `ssl` are probed. The log says how many ports were skipped and
why. `--httpx-ports web` restores the old behaviour. gowitness now screenshots
exactly the URLs httpx confirmed, so odd-port apps get screenshots too.

**Tech-aware nuclei templates (efficiency).** httpx's tech detection (now read
from its JSON output) splits the live URLs into groups with the same tech, up
to 10 groups. Each group is one nuclei run that:

- runs every **non-CVE** template (misconfigurations, exposures, panels,
  default logins …), so generic coverage is unchanged;
- runs a **CVE** template only if it is tagged with one of the group's tech
  words (nuclei `-tc`), e.g. Apache/PHP CVEs for an Apache+PHP group, and no
  Tomcat, IIS or Exchange CVEs;
- skips the WordPress, Joomla, Drupal and Magento families unless that CMS was
  detected.

URLs where httpx saw no tech get the full template set. If your nuclei build
can't filter on tags with `-tc`, only the CMS trimming is applied, and the log
says so. Turn it off with `--nuclei-tech off`. `--nuclei-auto` (nuclei's own
`-as`) replaces it when given.

**Critical/high findings are re-checked (accuracy).** After the scan, each
critical/high template is run once more against the target it hit, with
double the timeout and 2 retries. Every finding then gets a verdict:

| Verdict | Meaning |
|---|---|
| **confirmed** | critical/high, and the second run hit again |
| **not reproduced** | critical/high, the second run did not hit: flaky or a false positive. Kept in the report, flagged. |
| **needs manual check** | the template only compared a **version number** (`compare_versions` in its matchers): the banner says vulnerable, nothing was proven. Confirm the patch level by hand. Any severity. |
| **detected** | medium/low/info, single pass |

Verdicts are in `<client>_nuclei_<ts>/findings_review.tsv`, in
`nuclei_review.jsonl` (each finding plus `esm_verdict`/`esm_recheck`/
`esm_basis`), in a Verdict column in `report.md`/`report.html`, and in the
TUI's nuclei stage summary. Turn the re-check off with `--no-verify`. The
version-only flag needs the templates on disk (`~/nuclei-templates`), which
`nuclei -ut` puts there.

**Output fix.** nuclei findings were written with `-o x.txt -jsonl -je
x.jsonl`, which made `x.txt` JSONL and `x.jsonl` one JSON array. The report
read that file line by line and could crash on it. Each pass now writes real
JSONL (`-jsonl -o nuclei_<pass>.jsonl`), and `nuclei.txt` is the plain
`[template] [type] [severity] url` list built from it. The report also reads
the old array format, so older runs still render.

## TLS & security headers

Runs after the web scans, before the report, as its own step (TUI row
"tls checks"; `--force tls` redoes it; `--skip-tls` skips it).

- **TLS (tlsx):** every `https://` URL httpx confirmed (keeping the hostname)
  plus every open port nmap saw as SSL/TLS or on a well-known TLS port. One
  handshake per protocol version per port (`-tv -cipher -ve -ex -ss -mm -un`,
  timeout 5s, 1 retry). Concurrency follows the profile: **internal 25**,
  **external 10 with a 200ms delay** per connection. `--tls-ciphers` adds
  cipher-suite enumeration (`-ce -ct insecure,weak`), which costs about 30
  seconds and dozens of handshakes per port, so it is off by default.
- **Headers:** read from the response headers httpx already saved (`-irh`), so
  **no extra HTTP requests** are sent.

| Check | Severity |
|---|---|
| SSLv3 enabled / no TLS 1.2 or 1.3 | high |
| TLS 1.0 / 1.1 enabled · certificate expired · insecure cipher suites | medium |
| certificate expires within 30 days · self-signed · name mismatch (hostnames only; scanning by IP always "mismatches") · weak cipher suites · missing HSTS on HTTPS · missing clickjacking protection (no X-Frame-Options or CSP frame-ancestors) | low |
| untrusted CA · missing CSP / X-Content-Type-Options / Referrer-Policy · Server or X-Powered-By version disclosure | info |

Each check carries its own CWE, description and remediation into the report,
`checks.jsonl` and `checks.csv`. Without tlsx the header checks still run.

## Cautions

1. **Authorized scope only.** Only run this against hosts you have explicit
   written authorization to test. nmap will actively scan every target you give
   it (and the pipeline then probes whatever it finds open). The scope guard is
   profile-aware: `internal` refuses public (non-RFC1918) IPs unless
   `--allow-public`; `external` refuses private (RFC1918) IPs unless
   `--allow-private`. It's a guard against pointing a run at the wrong network,
   not a licence. The guard classifies literal addresses; it does not validate every final destination.
2. **`default-login` performs real login attempts.** ON by default on **both
   profiles**. Against targets with an account-lockout policy it **can lock out
   accounts** — the risk is higher on internet-facing auth, so for a
   lockout-sensitive external scope disable it with `--no-default-login`.
   Confirm it's acceptable for the engagement. The v4.7 panel-scoped stage
   (`--dl-scan`, on by default on both profiles) narrows this to
   httpx-fingerprinted admin panels, one
   host at a time with stop-at-first-match and a per-host error cap, but it is
   still a real login attempt — the lockout caution stands.
3. **gowitness drives a real headless browser** against every web service —
   it loads each page and runs its JavaScript. Expect outbound connections
   from the scanning host to every web target. Authorized scope only.
4. **`--exclude` protects what it can see.** It filters inputs the script prepares and limits the redirects followed by httpx when an exclusion list is active. A page that gowitness loads can
   still pull resources (scripts, images) from other hosts in the browser, so
   keep a hard network block in place for systems that must not be touched.
5. **The JS sweep crawls and downloads.** With `--js-scan` (on by default in both profiles), katana crawls live sites and fetches their JavaScript — real
   traffic to those hosts. Secret detection itself is read-only, but
   **`--js-verify`** sends each candidate secret to its third-party provider to
   check validity; enable it only when that is acceptable.
6. **`--crawl-to-nuclei` is active testing.** It is OFF by default. When on, it
   sends DAST/fuzzing requests to the crawled endpoints. dos/intrusive/
   brute-force/destructive/out-of-band templates stay excluded and `--exclude`
   is honoured, but enable it only on scope you are authorized to actively test.
