# Reporting and exports

[Project home](../README.md) · [Usage](usage.md) · [Reporting](reporting.md) · [TUI](tui.md) · [Technical reference](reference.md)

Use the client report for the engagement summary and the stage index to review saved observations, coverage gaps, and import files.

## Reports and exports

**The consolidated report (Stage 5).** After the tools run, the script builds a
client report in `<outdir>/<client>_<ts>/<client>_summary_<ts>/`:

- **Target ownership** (v4.18, external profile by default): the report lists who
  each target address is registered to, from a registry lookup made before the
  scan, with addresses in CDN/cloud/hosting space or registered to another
  organisation listed first. The executive summary carries a one-line count.
  The raw result is `ownership.tsv`.

- **Scan coverage** (v4.21): every stage with a status and reason (completed
  with its finding count, off and by which setting, not applicable, skipped
  because a tool was missing or there was nothing to test, partial, failed, or
  did not finish), plus **Targets not fully tested** (hosts with no open ports,
  WAF-blocked web services, the do-not-touch list). When nothing is found but a
  stage was skipped or partial, the rating reads "Incomplete coverage". The
  engine's raw notes are in `stage_notes.tsv`.

- **Per-finding confidence and closure** (v4.20): every finding states its
  confidence (confirmed / observed / unverified, from the recorded verdict, with
  a "To confirm" step where needed), why it has its rating, what counts as
  closed, and a retest command for each affected target. Unconfirmed instances
  are also listed under **Findings awaiting confirmation**, and every instance
  is in `exports/closure-tracker.csv` (with status / owner / due columns for
  remediation tracking). Built from the recorded results; nothing is re-tested.

- **Referenced hosts not in scope** (v4.19): host names the scanned sites refer
  to in their JavaScript, page HTML, CSP, redirect and CORS headers that are not
  in the scan's scope, classified as internal-name leaks, client-related, cloud
  resources (marked when named after the client) or third-party. Common vendors
  are left out. Built from saved responses; none of these hosts is contacted or
  scanned. They are leads to confirm with the client. The raw list is
  `host_leads.tsv`; rebuild it for an older scan with `--resume --force summary`.

- `stages/analyst-queue.md` and `stages/analyst-queue.csv` — a service playbook
  queue built from saved Nmap and UDP evidence. It groups endpoints into
  **Validate**, **Review**, and **Remediate** without changing findings totals.
  See the [service playbook section](#service-playbook) for how evidence is classified.

- `stages/index.md` — consolidated Markdown reports per stage, with one file
  per severity under `stages/nuclei/` for the main Nuclei stage. The index and
  executive summary show recorded coverage gaps, including screenshot failures,
  Nuclei skip notices, and SMB/LDAP check timeouts. The TLS stage groups
  equivalent certificate observations by check and endpoint while retaining
  the original observations in the stage reports and exports.
  When available, `nuclei/coverage.md` and the screenshot report include the
  affected endpoint, the logged reason, and the earlier HTTP probe result.
- `stages/service-inventory.csv` — offline service inventory from saved Nmap,
  NetExec/LDAP and service-check results, tlsx, UDP inventory, and httpx.
  Internal runs show `windows-infrastructure.md`. External runs show
  `mail-transport.md` and `vpn-remote-access.md`. If an older run has no
  recorded profile, the builder shows all three views. Open them from the
  stage index, client report, or TUI's Report stage details.
- `stages/imports/` — publishes `livehost`, `portscan`, and `deepscan` in
  `.gnmap`, `.nmap`, and `.xml` for each available scan phase. `livehost.txt`
  lists hosts found up and `portlist.txt` lists distinct open TCP ports.
  Skipped phases have no imports. Naabu's port discovery XML retains its
  scanner identity, and its text export uses the Nmap layout. The deep
  text exports use one aggregate footer. Start with `deepscan.xml` for
  third-party service and version reporting.

- `report.html` — the primary deliverable: a **self-contained** page (inline CSS,
  no CDN/JS; the R3conForg3 logo is embedded as a data URI). It opens with a branded
  cover and an **executive summary** (posture rating, severity rollup, the
  New / still observed / no longer observed counts, and the top 5 risks in plain English).
  The posture rating (v4.17.1) is set by findings whose verdict is not "unconfirmed"
  plus the TLS and header check issues. Findings marked *not reproduced*, *needs manual
  check* (version-only), *verify* or *unverified (content)* still appear in every list
  and count, but a line under the rating says how many there are and that they do not
  set it, so one flaky critical cannot make the whole report read "Critical".
  The **Host and service discovery** section shows the live-host count from saved
  host discovery, the number of hosts with open services, and endpoint counts
  by service family and observed service. It counts distinct open endpoints,
  including saved UDP results with an `open` state, and shows when dedicated
  host discovery was skipped or its results were unavailable. The same summary
  appears in the stage index. Directly under the executive summary a **Scan
  coverage & limitations** panel shows which stages ran, nmap's privilege and
  scan type (SYN vs connect, and whether OS detection / full UDP were available),
  nuclei template freshness, and an auto-derived list of what limited the run's
  completeness. These coverage facts are snapshotted to `coverage.json` as the
  scan runs, so regenerating the report from an existing run with
  `--resume --force summary` reproduces the panel for the *original* scan rather
  than for the regenerating invocation. The report then shows findings with their evidence, notable
  internal exposure, TLS/header checks, live web, an **Attack surface leads**
  section, per-host ports/NSE **with a per-host findings rollup**, the screenshot
  gallery, and a **methodology appendix**. In the **Live web services** tables, a
  host that answered with a WAF/CDN block or challenge page (a block status code
  plus an edge signature in the title or technology) is marked `⚠ WAF/edge block`
  and counted as a **coverage gap** — the application behind the WAF was not
  reached, so it is not treated as "no service". A sticky **"On this page"** bar at the
  top links to every section. Open it straight in a browser.
  The **Attack surface leads** section surfaces stage artifacts that previously
  required opening the run folders — detected login/admin panels, endpoints found
  by crawling and JavaScript parsing, the cloud-storage bucket names probed, and
  (when enabled) the **CMS inventory** and **Content discovery** paths —
  framed as leads for manual follow-up. Confirmed issues (default-login success,
  exposed buckets, dangling-CNAME takeovers, JS secrets) still appear as findings;
  the section and its subsections are omitted when there is nothing to show.
  Each host in **Hosts and open services** carries a **Findings on this host**
  rollup: a severity count and a compact finding/port/verdict table built from the
  canonical findings, so the issues on an IP are visible without scrolling the
  full findings list.
- `report.md` — the same content in Markdown.
- `findings.json` — the **canonical, export-ready findings model**: one record per
  stable fingerprint, de-duped, with severity/CVSS/CVE/CWE, source, verdict, the
  evidence refs (`evidence_file`, `screenshot`) and scope (main/subdomain). This is
  the single source the report reads from; a future DOCX/PDF generator reads the
  same file.
- Web-depth stage artifacts (content: only with `--content-scan on`; CMS: when httpx found a CMS and `--cms-scan` is not off):
  `<client>_content_<ts>/content_hits.tsv` (every discovered path: URL, status,
  size, words, category) and `<client>_cms_<ts>/cms_inventory.tsv` (site, CMS,
  version, components, users, notes) feed the report's leads; their findings are
  in the nuclei folder as `nuclei_content.jsonl` and `nuclei_cms.jsonl`, listed
  in the report under the *Content discovery* and *CMS deep scan* sources.
- `coverage.json` — the scan-time coverage snapshot: nmap privilege and scan type,
  nuclei template freshness, and the stage on/off map, written as each stage runs.
  The **Scan coverage & limitations** panel prefers it over the current
  invocation's live values, so a report regenerated with `--resume --force summary`
  describes the original scan. Runs made before this file existed simply fall back
  to the regenerating run's values.
- `evidence/<id>.txt` — one file per finding that had evidence: the raw HTTP
  request/response, matcher and extracted output, curl repro, (for secrets) the
  source file(s), or (for the v4.12 UDP/SMB/LDAP checks) the exact command run and
  the tool's raw output. Referenced from the report and from `findings.json`.
- `exports/` — `findings.csv` (now with a `finding_id` column), plus hosts/services/
  web/checks/changes CSVs and a combined `.xlsx`.
- `diff.md` / `diff.json` — the run-over-run comparison, keyed on the stable
  fingerprints (new / still observed / no longer observed).
- `activity.log` — **SOC audit trail.** One TSV line per recorded tool
  command the engine ran: start/end timestamp (ISO-8601 with timezone), duration,
  the configured **local source address**, the stage, the target(s), the exact command,
  and the **exit code**. It covers the engine's scan tools (nmap, httpx,
  gowitness, katana, trufflehog, nuclei, tlsx,
  default-login, subfinder/assetfinder/dnsx), and **appends across `--resume`** so a
  resumed run never loses earlier entries. Grep/ingest it for deconfliction.
- `run.log` — the full engagement log: header (client, operator, command, tool
  versions) plus every tool command with start/end/exit.
- `manifest.txt` — every output file in the run with its size.

To rebuild the stage files from saved artifacts with no network scanning, run
`python3 -I stage_reports.py '<outdir>/<client>_<ts>/<client>_summary_<ts>'`. Add `--skip-discovery`
for runs that bypassed host discovery, or `--skip-nmap` for runs that imported
an existing XML file. Keep the timestamped tool directories next to the
summary directory so the builder can find them.

Inventory rows distinguish protocol fingerprints, service labels, port-based
inference, and ambiguous UDP states. A VPN portal fingerprint does not verify
a VPN protocol. Mail DNS findings stay separate from transport observations,
and a TLS response alone does not verify STARTTLS. “No matching posture
finding recorded” does not establish that a check ran or passed. The inventory reads saved
artifacts and starts no scanners or credential checks.

**Branding / templating.** Pass `--engagement`, `--client-name`,
`--assessor`, `--scope-summary`, or keep them in a reusable `--report-config` file
(explicit flags win over the file; keys: `engagement`, `client_name`,
`assessor`, `scope_summary`, `methodology_note`). The engagement name defaults to
the client name. Both report formats use the bundled `assets/r3conforg3-logo.png`.
The HTML embeds the image. Keep `report-logo.png` beside `report.md` when moving
the Markdown report.

Build needs `python3`; skip it with `--skip-summary`.

When a run stops early, Stage 5 publishes `report.md`, `report.html`, and the
stage index from the evidence already saved. The **Run outcome** records the
last stage, why the run stopped, and the exit status. A completed discovery
with zero live hosts, a completed scan with no open endpoints, or an inventory
emptied by exclusions exits successfully. A fatal stage error retains its
nonzero exit status. Early reports link to the saved stage results and run log.
If TCP port discovery saved open endpoints and the deep service scan returned
none, the report flags the discrepancy and links to the earlier observations.

The wrapper records the selected interface and its configured local address in
`scanner-source.tsv` and the reports. Naabu receives these settings for port
discovery. Other stages may use the host's routing.

If HTTP probing completes with zero live URLs, the main Nuclei web pass and
screenshots skip that target set. Subdomain web coverage uses its own probe
results. Other enabled checks proceed when they have eligible inputs, and the
report still includes the saved host and service discovery results.

### Optional online CVE correlation

Add `--nvd-cves` to a run, or use
`python3 -I stage_reports.py '<outdir>/<client>_<ts>/<client>_summary_<ts>' --nvd-cves` on saved
artifacts. This checks versioned application CPEs recorded by Nmap for open
services in the filtered inventory. For an imported scan with no saved deep
XML, pass `--input-xml` with the original XML to the stage builder.

The lookup contacts the NVD CVE API with normalized product/version CPEs only.
Target addresses, hostnames, raw banners and scan files stay local. An
`NVD_API_KEY` is optional. If `key.config` is absent, copy
`key.config.example` to `key.config` beside the scripts. Set permissions with
`chmod 600 key.config`, uncomment `# NVD_API_KEY=`, and paste the key after
`=`. Set `R3CONFORG3_KEY_CONFIG` to
use a private file at another path. The reporting step reads the file first
and falls back to the `NVD_API_KEY` environment variable. The key is sent only
in the request header. A configured key does not turn on `--nvd-cves`.
Subfinder and Assetfinder still use their native credential settings.
Requests are paced and bounded. No local CVE database or Vulnx dependency
is needed.

Look for `stages/potential-cves.md` and `stages/potential-cves.csv`, linked from
the stage index. The client report and TUI Report stage link to the results
when available. The TUI shows the credential source selected for the saved
lookup: the private file, the environment, or the public API without a key.
Key values are never shown.
Potential matches do not enter the findings total. Missing
version evidence, no catalog match, and incomplete lookups are reported
separately. Rebuilding stage reports without the flag makes no API requests
and retains any saved lookup.

## Service playbook

The [catalog](../playbooks/services.json) covers 30 common service families.
Typical profile labels describe where each family merits attention. They do
not hide a service observed in the other profile.

| Queue | Evidence and next step |
|---|---|
| Validate | The evidence is a port inference, a saved service label, or an ambiguous UDP state. Confirm the service or its expected role before reporting exposure. |
| Review | A service fingerprint supports identification. Use the recorded service guidance and existing evidence to assess the role and access policy. |
| Remediate | A fingerprint supports identifying a cleartext legacy remote administration service, with no TLS tunnel reported. Review the intended exposure and migration path with the owner. |

For example, TCP port 23 alone is **Possible Telnet**, while a Telnet
fingerprint can be queued for remediation. A probe that identifies a different
service on port 23 does not create a Telnet queue item. UDP port 69 marked
`open|filtered` is **unconfirmed**, and a TFTP fingerprint does not establish
file access. Each queue row links to the source artifact.

Eligible observations without a catalog match appear under **Unmapped services**
in the Markdown queue and use that service-family label in the CSV.
A fingerprinted service goes to **Review**. An inferred or unidentified
service or an ambiguous UDP result goes to **Validate**. These rows retain
the endpoint, protocol, observed service label, confidence, and evidence.

Stage 5 publishes the queue and links it from the client report and the TUI
Report stage. Rebuild it for a saved run with `stage_reports.py`. The playbook
contains only service labels, port hints, and analyst guidance. It cannot
launch tools, make network requests, or change canonical findings.

## Output layout

Each new run gets a folder named `<client>_<ts>` under the `-o` base directory
(`recon_out` by default). The stage folders keep the sanitized client name and
timestamp (`<ts>` = `YYYYmmdd_HHMMSS`):

```
<outdir>/
 <client>_<ts>/
  <client>_nmap_<ts>/        discovery.* ports.* deep.* (-oA: .nmap/.gnmap/.xml),
                             live_hosts.txt, open_pairs.txt, hosts_open.txt,
                             phase2_naabu.json, phase2_engine.txt (v4.14),
                             deep_groups/ + deep_g<N>.* (merged into deep.*)
  <client>_subs_<ts>/        (external + --domains only) all_subdomains.txt,
                             resolved.txt, in_scope.txt, out_of_scope.txt,
                             unresolved.txt, in_scope_hosts.txt,
                             subdomains_summary.txt
  <client>_parse_<ts>/       targets_all.txt, targets_web.txt, nuclei_input.txt,
                             hostmap.tsv + targets_probe_vhosts.txt (v4.16)
  <client>_httpx_<ts>/       httpx.txt, httpx_urls.txt, httpx.err
                             (+ httpx_subs.txt/_urls for in-scope subdomains)
  <client>_gowitness_<ts>/   gowitness.sqlite3, screenshots, gowitness.log/.err
                             (+ subs/ subfolder for in-scope subdomains)
  <client>_nuclei_<ts>/      nuclei.txt, nuclei.jsonl, nuclei.err
                             (+ nuclei_subs.txt/.jsonl for in-scope subdomains)
  <client>_tls_<ts>/         tls_targets.txt, tlsx.jsonl, checks.jsonl, checks.tsv
  <client>_summary_<ts>/     report.md, report.html, report-logo.png,
                             run.log, manifest.txt, scanner-source.tsv,
                             run-outcome.json (early exits),
                             ownership.tsv (v4.18 target-ownership check),
                             host_leads.tsv (v4.19 referenced hosts not in scope),
                             stage_notes.tsv (v4.21 why a stage skipped or was partial),
                             diff.md, diff.json, facts.json, stages/,
                             exports/ (hosts, services, web, findings, checks,
                             changes .csv + <client>_<ts>.xlsx,
                             closure-tracker.csv from v4.20)
                             (+ console.log when run through the TUI)
```

| File | Folder | Contents |
|------|--------|----------|
| `deep.xml` | nmap | Final service-scan XML; feeds the parse stage. `discovery.*`/`ports.*` are the earlier phases. |
| `subdomains_summary.txt` | subs | Human-readable subdomain report: identified / in-scope / out-of-scope / unresolved counts and lists (external + `--domains`). |
| `in_scope.txt` / `out_of_scope.txt` | subs | `subdomain<TAB>A-record(s)` — in-scope names are web-scanned; out-of-scope are reported only. `in_scope_hosts.txt` is the bare in-scope name list fed to the web stages. |
| `httpx_subs.txt` / `nuclei_subs.*` | httpx / nuclei | In-scope-subdomain web results, kept separate from the nmap/IP-based ones. |
| `targets_all.txt` | parse | Open TCP and UDP endpoints on eligible hosts after exclusions |
| `targets_web.txt` | parse | Subset on web ports → httpx input |
| `hostmap.tsv` | parse | (v4.16) ip → in-scope hostname (from `--targets`/positional FQDNs and "user" names in the XML; never PTR). Drives by-name probing and IP/name alias merging. |
| `nuclei_exposure.jsonl` | report prep | (v4.16) Exposure findings built from `services.tsv` — external: sensitive internet-facing services; internal: cleartext remote access only. |
| `nuclei_input.txt` | parse | Deduplicated live web URLs and open endpoints for Nuclei's `all` mode |
| `httpx.txt` / `httpx_urls.txt` | httpx | Live web services, and the clean URL list |
| `gowitness.sqlite3` + screenshots | gowitness | Screenshot DB and images |
| `nuclei.txt` / `nuclei.jsonl` | nuclei | Findings (human-readable + JSONL) |
| `checks.tsv` / `checks.jsonl` | tls | TLS and security-header issues: severity, check, target, detail (JSONL adds CWE, description, remediation) |
| `exclude.txt` | parse | The normalized `--exclude` list (plus `exclude_nmap.txt` for nmap and `exclude_hosts.txt` for nuclei `-eh`) |
| `report.md` / `report.html` | summary | Consolidated client report (Markdown + self-contained HTML) |
| `report-logo.png` | summary | Bundled R3conForg3 image used by the Markdown report |
| `scanner-source.tsv` | summary | Selected interface and its configured local source address |
| `run-outcome.json` | summary | Early exit status, stage, and reason |
| `exports/` | summary | `hosts.csv`, `services.csv`, `web.csv`, `findings.csv`, `checks.csv`, `changes.csv` and one `<client>_<ts>.xlsx` with a sheet each |
| `diff.md` / `diff.json` | summary | What changed since the previous run of this client |
| `run.log` / `manifest.txt` | summary | Engagement log (commands, timings, tool versions) + file inventory |
| `*.err` / `*.log` | each | Tool stderr/stdout, for troubleshooting |

All stages share one timestamp. To move a report with its linked artifacts,
move the entire run folder so its stage folders stay together. `--resume`,
run comparisons, and standalone stage rebuilds also support older runs
stored directly under the output base.

## Findings and retests

### Report-ready findings

nuclei findings in `report.md`/`report.html` are grouped **per template**
instead of one row per hit. Each finding shows severity, CVSS score and vector,
CVE and CWE, the template's description and remediation, up to five
references, and the affected list with each instance's verdict. A summary
table at the top sorts findings by severity, then CVSS. When a template has no
remediation text the report says so instead of leaving a gap. The TUI's nuclei
stage summary shows CVSS and CVE next to each critical/high instance.

### Spreadsheet exports

Stage 5 writes `<client>_summary_<ts>/exports/`:

| File / sheet | One row per |
|---|---|
| `hosts.csv` | host: names, OS guess, open ports, web services, findings and worst severity, checks |
| `services.csv` | open `host:port`: service, product, version, TLS tunnel, web URLs |
| `web.csv` | live URL: status, title, tech |
| `findings.csv` | nuclei finding instance: severity, CVSS, vector, CVE, CWE, template, host, port, verdict, description, remediation, references |
| `checks.csv` | TLS/header issue: severity, check, CWE, target, detail, description, remediation |
| `changes.csv` | change since the previous run (when there is one) |
| `closure-tracker.csv` (v4.20, written by the report step; CSV only) | affected finding instance: confidence, counts toward rating, to-confirm step, remediation, retest command, closed-when, and blank status / owner / due / notes for remediation tracking |

`<client>_<ts>.xlsx` holds the same tables as sheets, with a bold, frozen
header row and filters. It is written by plain Python, so no extra packages
are needed. CSV cells that start with `=`, `+`, `-` or `@` get a leading `'`, so
a page title can't turn into a formula when the CSV is opened in Excel.

### Run diff (retests)

Every run is compared with the **previous run of the same client** in the same
output folder (or the one you name with `--diff <YYYYMMDD_HHMMSS>`;
`--no-diff` turns it off). Five things are compared: hosts, open `host:port`
services, web URLs, nuclei findings (keyed by template + `host:port`) and
TLS/header checks. For each you get **new**, **gone** and **unchanged**, and
for findings and checks the list of what is still present. Output:
`diff.md`, `diff.json`, `exports/changes.csv`, a "Changes since previous run"
section near the top of the report, and cards for new findings and findings no longer observed in the HTML.

The diff compares categories with data available in both runs and notes scope changes. Review exclusions and incomplete coverage before treating a result no longer observed as remediated. Each run saves `facts.json` so later runs can compare even if the raw
folders were moved; older runs are read from their raw files.
