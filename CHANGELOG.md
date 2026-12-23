# Changelog

[Project home](README.md) · [Usage](docs/usage.md) · [Reporting](docs/reporting.md)

## Unreleased

- **v4.21.0 — a reason for every stage that did not fully run** ("no findings" is never confused with "not tested").
  - The coverage table (HTML, and now also in `report.md` as **Scan coverage**) gives each stage a status and a reason: **Completed** (with its finding count), **Off** (and what turned it off: the mode, the config file or the command line with the flag, the profile default, or the thorough-mode content-discovery prompt), **Not applicable**, **Skipped — tool missing**, **Skipped — nothing to test**, **Partial** (time budget, site cap, a helper tool missing, lookup errors, or the gaps the stage reports already recorded), **Failed**, or **Did not finish** (on, but no completion marker).
  - The engine records these as they happen: a short note at about 50 skip points (`<summary>/stage_notes.tsv`), and which setting set each stage switch. A stage that runs again drops its older notes, so an install-then-resume never keeps a stale "tool missing".
  - New **Targets not fully tested** list: hosts with no open ports, web services that only answered with a WAF/edge block page, and the do-not-touch list.
  - The overall rating now reads **Incomplete coverage** instead of **No findings observed** when nothing was found but a stage was skipped for a missing tool, partial, failed or did not finish ("nothing to test" alone does not count). An executive-summary line counts the stages by status, and real gaps are added to Limitations.
  - Tuned on a real external scan: Nuclei and screenshots shown as partial (unresponsive targets, failed captures), 6 Cloudflare-blocked web services and 2 hosts with no open ports listed. Older runs without notes still render (stage on/off from the saved map; "did not finish" is only claimed when completion markers exist).
  - The stage map gains `httpx`. Tests: `tests/test_skipreasons.sh` (29 checks).

- **v4.20.0 — confidence, rationale and closure ask for every finding.**
  - Each finding in the report now says **how sure the result is** in plain words, from the recorded verdict: confirmed (re-run reproduced it, default login worked, secret valid live, takeover answered unclaimed), observed (seen directly, or found in one pass) or unverified (version-only match, content not inspected, secret not tested live, check undecided), with a **To confirm** step where one is needed. Mixed groups say how many instances are which.
  - **Why this rating:** where the severity comes from (CVSS, the nuclei template author, or r3conforg3's own check), whether it is reachable from the internet or the internal test position, and whether it counts toward the overall rating (unconfirmed instances do not, as since v4.17.1).
  - **To close:** what counts as fixed (for example "the port shows closed or filtered from the internet", "the key is revoked at its provider — removing it from the file alone does not revoke it") and a **retest command** per affected target: the command that produced the finding where the stage recorded one (service, SMB/LDAP, UDP, DNS checks; descriptive records such as "nmap --script X against host:port" are turned into runnable commands, and ones that can't be are replaced by an `nmap -p` reachability check), otherwise `nuclei -id <template> -u <target>`, `nmap -p`, a status-only `curl` or `dig`. Targets are shell-quoted.
  - New section **Findings awaiting confirmation** listing every unconfirmed instance with its step, and an executive-summary line with the confirmed / observed / unverified counts.
  - New export **`exports/closure-tracker.csv`**: one row per affected instance with confidence, whether it counts toward the rating, remediation, retest command, closed-when, and empty status/owner/due/notes columns for the client's remediation tracking (spreadsheet-formula cells neutralised).
  - `findings.json` records gain a `command` field (the one-line command that produced a non-nuclei finding). Older runs still render: they fall back to generic closure text. Rebuild an old report with `--resume --force summary`.
  - Templates only, no new traffic: nothing is re-tested or exploited to fill these in. Tests: `tests/test_closure.sh` (49 checks).

- **v4.19.0 — referenced-host leads** (assets the scanned sites point to that are not in scope).
  - At report time, host names are collected from the scanned sites' **JavaScript** (the JS sweep's downloaded scripts and source maps), **root HTML pages**, **Content-Security-Policy** (and report-only), **redirects** (`Location`, and an httpx redirect ending on another host), **CORS** `Access-Control-Allow-Origin`, `Link`/`Report-To` headers and crawl URLs. Built offline from files the run already saved: no host is contacted and none is scanned.
  - Names already in scope (targets, CIDRs, in-scope subdomains, every host httpx probed) and `--exclude` entries are dropped, and so are common vendors: analytics, fonts, CDNs, payment, social, marketing, Google/Facebook/… under any country TLD, bare cloud service endpoints and unnamed library-documentation pages (`*.github.io`). The rest are classified **internal name leaked** (private IPs, `.local`/`.corp`/`.internal`, single-label hosts), **client-related** (on a `--domains` domain or the base domain of a scanned host, or containing the client's name), **cloud resource** (a tenant on Azure, AWS, GCP, Firebase, Heroku, Netlify, Vercel and about 70 other platforms, marked when named after the client) or **third-party**.
  - New report section **Referenced hosts not in scope**: internal, client and cloud rows in a table with where each was found and the first page it was seen on; third-party hosts summarised in one line. Also an executive-summary line and a methodology step; full list in `<summary>/host_leads.tsv`. Also works on an existing scan with `--resume --force summary`.
  - Tuned on a real external scan: the first version listed about 190 Google country domains copied from an ad-network CSP, library doc links and bare S3 endpoints; with the filters, 6 hosts were left to review (client-domain hosts, Azure test environments, a CloudFront distribution and an S3 bucket) and third-party names fell from 279 to 83.
  - New helper `hostleads.py` (deploy it beside the engine). Tests: `tests/test_hostleads.sh` (53 checks).

- **v4.18.0 — target-ownership check** (who each target IP is registered to, checked before the scan starts).
  - New **Stage O**, ON by default on the external profile and off on internal (`--owner-check on|off|strict`). Before any packet is sent, every public target address, and every address a hostname target resolves to, is looked up in the regional internet registries: RDAP, found through the IANA bootstrap files, with `whois` as the fallback. The targets themselves are never contacted. One lookup covers a whole registered block, so a /24 costs one query; `--owner-max N` caps the lookups (default 100).
  - Each address is classified as **client** (the registration matches `--owner "Acme Ltd,ACME-NET"`, compared ignoring case and punctuation), **CDN / cloud / hosting** (Cloudflare, Akamai, AWS, Azure, Google, OVH, Hetzner, GoDaddy and about 40 other providers, matched as whole words), **other organisation**, **not compared** (no `--owner` given), **lookup failed** or **private**. A CIDR or range that spans two registrations has both ends checked.
  - Provider space and other organisations are printed as warnings with a run alert; nothing is removed from scope automatically. `--owner-check strict` (needs `--owner`) stops the run before scanning when any address is registered to another organisation, could not be looked up, or was over the lookup cap.
  - Results go to `<summary>/ownership.tsv` and a new **Target ownership** section in the report (Markdown and HTML, most serious rows first), plus a line in the executive summary and a methodology step. The stage resumes like the others (`--force owner-check` to redo); `--show-plan` shows it; config keys `owner-check`, `owner`, `owner-max`. `--install-deps` installs `whois`. New helper `ownership.py` (deploy it beside the engine).
  - Tests: `tests/test_ownership.sh` (28 checks) feeds RIPE/ARIN-shaped RDAP and whois answers from fixtures (no network): classification, abuse contacts never taken as the owner, whole-word provider matching, block caching, split ranges, the lookup cap, the engine's target-list builder, strict mode and the report section.

- **v4.17.1 — accuracy fixes from the technical review** (false findings, report rating, coverage).
  - **False findings removed.** SPF `+all` is now matched as a whole mechanism token (`include:spf.firewall.com -all` was reported as HIGH "+all"); multiple SPF records are reported (permerror) and `redirect=` is accepted. DMARC reads only the `p=` tag (`p=reject; sp=none` was reported as p=none). A DNS lookup that times out or fails (SERVFAIL, no answer) is reported as "not assessed" instead of "SPF/DMARC missing"; an NXDOMAIN domain is skipped. NFS: the nmap fallback flagged every host with 111/2049 open because the nmap banner URL and the `111/tcp` line contain a "/" — only listed export paths count now, once per host. RDP: nmap prints `CredSSP (NLA): SUCCESS`, so the old check flagged every RDP host; "NLA not required" now means Native RDP or SSL is accepted. MSSQL/MySQL empty-password checks match only nmap's success lines.
  - **Subdomain takeover**: the whole CNAME chain is followed (not just the first hop). A chain ending without an address is a medium *dangling CNAME* (verify); a CNAME to CloudFront/Azure/Fastly/… that still resolves is info inventory only. A takeover nuclei confirms replaces its own candidate instead of being listed twice.
  - **Report rating**: the overall posture is set by findings that are not unconfirmed plus the TLS/header issues. *not reproduced*, version-only (*needs manual check*), *verify* and *unverified (content)* findings stay listed and counted but no longer set the rating; a line under the rating says how many there are. SSLv3, legacy TLS and certificate problems now count toward the rating (they were left out).
  - **Re-check on resume**: the critical/high re-check is reused only when it ran on the identical critical/high set (hash in `verify.basis`); the review no longer compares file times, which marked every critical/high "re-check did not run" after a resume. The verify output file is always created.
  - **Subdomain nuclei**: no longer sends default-login attempts to every subdomain when the panel-scoped default-login stage is on (the default); its critical/high findings get the same re-check and version-only flag as the main pass (`nuclei_subs_review.jsonl`).
  - **Coverage**: a version-only `tlsx -sm ztls` pass is merged into the protocol checks, because tlsx's default Go client cannot negotiate SSL 3.0. Header checks are skipped when httpx's redirect ends on another host (SSO/IdP pages were attributed to the client URL). Hosts the deep service scan loses (host-timeout or a failed group) keep their phase-2 open ports, listed in `deep_fallback_hosts.txt` with a run alert.
  - SVC/DNS checks use here-strings instead of `printf | grep -q`, which can fail spuriously under `pipefail`. New `tests/test_check_parsers.sh` (46 checks) feeds real nmap/dig/tlsx/httpx output shapes to every fixed check and to the report rating; the test extractor now accepts a comment after a function header.

- **v4.17.0 — engagement config files and run modes**, so a scan no longer needs a long list of flags.
  - **Config file**: `bash r3conforg3.sh acme.conf` (or `--config acme.conf`). Plain `key = value` lines, where the key is a long flag name without the dashes (`profile = external`, `targets = ips.txt`, `domains = acme.com, acme.net`, `target = 10.0.0.0/24`, `content-scan = on`). The file is read as data and never sourced or executed; unknown keys, malformed lines and bad on/off values stop the run with the file name and line number. Run-control flags (`resume`, `force`, `dry-run`, `install-deps`, …) are refused in a config and stay on the command line. Relative file paths resolve against the config's folder. Secrets do not belong in it: API keys stay in `key.config`. Template: `engagement.conf.example`.
  - **`--mode quick|standard|thorough|stealth`**, default `standard` (identical to a run without `--mode`). A mode is a named bundle of existing flags placed on top of the internal/external profile, which is unchanged and still sets the rates and scope rules. `quick` drops the JS sweep, UDP, default-login and CMS scan and runs nuclei medium+; `thorough` adds all 65535 TCP ports, nmap `-sC`, UDP top 100, JS depth 3, nuclei `split`, the TLS cipher list and NVD lookups, and **asks** before content discovery (no terminal to ask = not run; `--content-scan on|off` skips the question); `stealth` lowers rates (naabu 200 pps, `-T2`, nuclei 10 req/s, httpx 20, tlsx c=5 with a 200 ms delay) and drops the JS sweep, UDP, default-login, CMS, service, net, DNS and bucket checks. No mode raises a profile's rate limits and no mode enables crawl-to-nuclei (DAST). Precedence: command-line flags > config file > mode > profile defaults.
  - **`--show-plan`** prints the resolved profile, mode, config and a stage on/off plan for the command, then exits without scanning.
  - Every run writes its settings to `<client>_summary_<ts>/run.conf` (absolute paths, no secrets), so a scan can be resumed or re-run without retyping it: `bash r3conforg3.sh <…>/run.conf --resume [--force <stage>]`. A resumed run keeps the original file. The run log and banner show the mode and config; the `Context:` line carries `mode=`.
  - New off switches so mode bundles can be undone from the command line: `--no-tcp-all`, `--no-scripts`, `--no-tls-ciphers`, `--no-nvd-cves`, and `--udp-scan on|off` / `--net-checks on|off` (the bare pre-v4.15 `--udp-scan` / `--net-checks` are still refused with the old explanation).
  - TUI: a config file is expanded through the engine's own parser before the dashboard starts, so profile/domain detection matches the engine; in `thorough` mode the TUI asks the content-discovery question itself (the engine runs detached from the terminal under the dashboard).
  - Tests: `tests/test_config.sh` (37 assertions: precedence, refusals, path resolution, no execution of config content, DAST never enabled by a mode, TUI expansion).
- Add a **unit-test harness** for the scope-safety code under `tests/` (run with `bash tests/run.sh`; `bash tests/shellcheck.sh` for static analysis; `.github/workflows/tests.yml` runs both in CI). The tests extract the individual functions from the engine (`tests/extract.awk`) and exercise them offline with stubbed logging/DNS — no scans run. Coverage: `is_private_ip`/`is_private_ip6`, `ip_to_int`, `_guard_endpoints` (CIDR network+broadcast incl. a `/7` spilling into public space, nmap ranges/wildcards), `target_is_public`/`target_is_private`, `scope_guard` end-to-end (both profiles, literals, hostname resolution incl. the #1 regression, unresolved warn-and-keep, `--allow-*` overrides) and `is_excluded` (IP/CIDR/exact-host/`*.domain`). 85 assertions.
- Fix an IPv6 scope-guard gap found by the new tests: a bare IPv6 literal was not caught by the IPv4-only endpoint classifier and fell through to the hostname-resolution path, where a resolver that does not echo IP literals (`host`/`dig`, unlike glibc `getent`) would treat a private IPv6 literal as "unresolved, kept" — so a private IPv6 target could slip through on the external profile. IPv6 literals (any token containing `:`) are now classified directly via `target_is_public`/`target_is_private`, independent of the resolver.
- Fix a fragile `$E[0m`-style escape-sequence expansion in the TUI colour setup (`${E}[0m`); flagged by shellcheck (SC1087). No behaviour change.
- Content discovery now also probes a built-in set of **API-documentation / spec endpoints** (`swagger`, `swagger.json`, `swagger-ui.html`, `openapi.json`/`.yaml`, `api-docs`, `v2`/`v3/api-docs`, `graphql`, `graphiql`) alongside the wordlist. The paths carry their own extensions, so no JSON/YAML extension is added to every wordlist entry (the per-host request budget is unchanged apart from ~13 extra words). Any hit is categorised as `api` and reported as an unverified *API documentation or console exposed* finding (info when login-protected). The `api` path classifier was broadened to match these spec filenames.
- Flag **WAF/CDN block and challenge pages as a coverage gap** in the report. A host answering the unauthenticated probe with a block status code (403/406/429/503) plus an edge signature in its title or technology (Cloudflare "Attention Required"/"Just a moment", Akamai/Incapsula/Imperva deny pages, bot-management/security-check interstitials, etc.) is marked `⚠ WAF/edge block` in the Live web services tables (main and in-scope subdomains, Markdown and HTML), counted under the summary (`↳ behind a WAF/CDN block`) and explained in the methodology — so the application behind the WAF is treated as *not reached*, not as "no service". A plain 403, a 401 auth prompt and a normal 200 behind a CDN are deliberately not flagged. The TUI's httpx detail shows a `WAF/edge blocks (coverage gap)` count.
- Report methodology now states explicitly that CMS/app frameworks without a dedicated deep scanner here (Joomla, Craft, Magento, …) are covered by the technology-aware nuclei template pass, rather than by WPScan/droopescan — clarifying that a CMS seen by httpx but absent from the CMS inventory is still scanned.
- Add an opt-in **content discovery** stage (`--content-scan on`, off by default on both profiles). feroxbuster brute-forces unlinked paths on live in-scope web hosts with dirb's `common.txt` (SecLists' copy as fallback) and the extensions `php,asp,aspx,jsp,txt,bak,old,zip,config`; override with `--content-wordlist` and `--content-ext`, tune with `--content-depth`, `--content-rate`, `--content-time` and `--content-max-hosts`. Appliance and parked hosts are skipped, identical-fingerprint clusters are scanned once, `--exclude` is honoured, and each host is checkpointed for resume. The stage prints the expected request volume and warns when the per-host time limit will cut scans short. Every path is listed under *Attack surface leads → Content discovery*; notable paths become unverified findings: version-control metadata, config and backup files and debug endpoints when served with HTTP 200, and admin interfaces and API docs when served or login-protected (HTTP 401/403, as info); page-like paths on app hosts are added to crawl-to-nuclei.
- Add a **CMS deep scan** stage (on by default on both profiles, `--cms-scan off` to disable; it does nothing unless httpx fingerprints a CMS) for sites httpx fingerprinted as a CMS: WPScan for WordPress (core, plugins, themes, users; passive detection, or `--cms-aggressive` for WPScan's mixed detection), droopescan for Drupal; Joomla stays with nuclei's templates. A WPScan API token is read from `WPSCAN_API_TOKEN` in a private `key.config` (or the environment) and passed through a private option file, never on the command line or in logs. Findings are version-based matches marked to verify and are attributed to the scanned in-scope URL; the report adds a *CMS inventory* lead table. `--cms-max-sites` caps the site count (WordPress first, after `--exclude`).
- Fix the scope guard passing hostname targets without resolving them: a hostname (no IP/CIDR/range literal) was accepted into scope unchecked, so an out-of-scope host could be scanned on either profile (e.g. a public name under `--profile internal`). The guard now resolves each hostname's A and AAAA records and classifies it like a literal — public names are refused on the internal profile, private/RFC1918/ULA names on the external profile. A name that does not resolve is warned about and kept (so a legitimately-not-yet-live target is not silently dropped), and the summary reports the unresolved names rather than claiming everything fits. Resolution runs on `--dry-run` too, so the preview reflects the real verdict.
- Fix an XML parse issue aborting the whole run even when usable endpoints were recovered: a non-fatal parse warning (`PARSE_ISSUE`) called `die` before the "zero endpoints" check, discarding valid rows the parser had already saved. The run now continues with a warning when at least one endpoint survived (recording a `fallback` alert), and aborts only when no usable endpoint was recovered.
- Fix the report verdict rollups silently dropping any verdict not in a hardcoded list: the grouped "Verdicts" column and the "Verification" summary showed nothing for `verify` (DKIM/takeover/bucket candidates), `confirmed (takeover)`, `confirmed (enumerated)`, and the CMS/content verdicts. They now render every verdict actually present (known order first, then any others), so nothing is lost. The content-discovery verdict was also shortened to a rollup-friendly `unverified (content)` (the HTTP status stays in the finding description).
- Fix WPScan findings collapsing when the same CVE affects both WordPress core and a plugin/theme on one site: the finding id did not include the component, so two findings shared an id (and target) and de-duplicated into one, losing a row. The component is now part of the id.
- Fix content discovery being skipped on Kali even when dirb is installed: the engine only probed `/usr/share/wordlists/dirb/common.txt`, but the Kali `dirb` package installs its wordlist at `/usr/share/dirb/wordlists/common.txt`. Both dirb layouts and SecLists' path are now probed, in `content_wordlist()`, `--install-deps` and the setup report.
- TUI 3.6: the two new stages get their own rows, between nuclei and crawl-to-nuclei. **content scan** shows per-host progress (`host 2/4`, raw hit count) and ends as `N notable / M paths`, `off`, or the missing tool/wordlist; **cms scan** shows per-site progress and ends as `N finding(s)`, `no CMS found`, or `N site(s), no scanners` when httpx found a CMS but neither WPScan nor droopescan is installed. Both show `resumed` on `--resume`. Selecting a row opens its details: content paths (status · category · URL) and the crawl-to-nuclei hand-off count; the CMS inventory (CMS · version · URL · notes) and findings.
- Both new stages are parsed by a new stdlib-only helper, `webdepth.py`, deployed beside the engine. `--install-deps` adds feroxbuster, dirb (for the default wordlist) and WPScan via the package manager and droopescan via pipx (isolated, never system pip). The coverage panel and methodology appendix list both stages; crawl-to-nuclei now also accepts content-discovery paths.
- Fix the in-scope subdomain web scan (httpx, gowitness, nuclei over subdomains) re-running on every `--resume`, including `--resume --force summary` report rebuilds. It now records completion like the other stages (only after clean httpx and nuclei passes); `--force subs-web` redoes it, and `--force subs` also redoes it. Runs made before this fix have no completion record, so their first resume still re-runs it once — `touch <run>/<client>_summary_<ts>/.done/subs-web` to mark an already-finished run.
- Fix subdomain screenshots never being taken: gowitness ran inside its output folder but was given a relative input path, so every subdomain screenshot run failed with a missing-file error. The input path is now absolute, as in the main gowitness stage.
- Move the large embedded Python blocks out of the engine into sibling modules it calls, cutting the shell from ~9,500 to ~6,700 lines (embedded Python from ~3,560 to ~700, now only small stage-local snippets). The exports/findings builder is the already-present `facts.py` (the engine stopped carrying a byte-identical inline copy); the `report.md`/`report.html` writer is extracted to a new `report.py`; and the JS/secret sweep helper is copied from the shipped `js_secrets.py` into each run's js dir (still self-contained per run) instead of being embedded as a here-doc, so the repo module is the single source of truth. **Deployment:** the engine now loads `facts.py`, `report.py`, `js_secrets.py` and `stage_reports.py` from its own directory — deploy the folder, not `r3conforg3.sh` alone. Each is guarded: a missing module degrades the matching stage with a clear warning rather than crashing. No report output changes (the extracted code is identical; verified byte-for-byte against a real run). The early-exit/stage report path (`stage_reports.py`) remains a separate generator from `report.py`; unifying the two into one engine is still outstanding.
- Pin the Go-based scanners to a reproducible version set at `--install-deps` instead of floating `@latest`: nuclei `v3.11.1`, httpx `v1.12.0`, gowitness `v3.2.2`, tlsx `v1.4.0`, subfinder `v2.17.0`, dnsx `v1.3.1`, katana `v1.8.0`, naabu `v2.7.0`. assetfinder stays `@latest` (its only release predates Go modules). Override one tool with `R3_PIN_<NAME>=vX.Y.Z` (e.g. `R3_PIN_NAABU=v2.8.0`), or float the whole set with `--no-pin`. Pins apply only to a fresh install — a tool already on `PATH` is never reinstalled or downgraded. nuclei-templates (`nuclei -ut`), system nmap/chromium and the already-pinned, SHA256-verified trufflehog are unaffected.
- Group new results under `<outdir>/<client>_<timestamp>/`. Resume and run comparisons also support existing flat-layout results.
- Pass the selected interface and its local IP to Naabu. When `--interface` is omitted, select the first physical interface with a usable local address and skip loopback. The TUI shows the selection in its header and port-scan details.
- Set Naabu's default rate to 2,000 packets/sec internally and 500 externally. Keep `--naabu-rate` available as an override.
- Request SYN mode from Naabu in both profiles. Retry with CONNECT if the SYN command exits with an error.
- Add live-host and service counts to the client reports and stage index, with endpoint counts by service family and observed service.
- Write early reports for valid empty runs and fatal stage errors. Preserve exit status and flag disagreements between TCP port discovery and the deep service scan.
- Skip empty web, screenshot, crawl, and port-discovery inputs. Reject malformed CLI arguments and invalid open port records with a clear error.
- Validate imported XML scope regardless of attribute order, keep excluded hosts out of client reports, and prevent stale deep-scan results from appearing after a zero-port run is resumed.
- Refresh missing or outdated client reports on resume, including when the local source address changes.
- Use the bundled R3conForg3 logo in HTML and Markdown reports. Remove the custom client logo flag and configuration keys.
- Added a 30-family service playbook and evidence-linked analyst queue for saved runs.
- Consolidated stage reports, with main Nuclei findings grouped by severity and phase-level Nmap import files.
- Added endpoint-level Nuclei skip notices and screenshot failure reasons, plus coverage and source counts in the final report.
- Added Windows infrastructure, mail transport, and VPN inventory views from saved observations.
- Added optional online NVD correlation and private `key.config` support. Candidate matches remain separate from findings.
- Updated the TUI with live events, an attention row, and fewer idle redraws.
- Split the README into linked usage, reporting, dashboard, and technical guides.
- Remove unused option tracking, calculations, and report inputs from the engine and its JavaScript sweep helper.
- Read `dnsx` JSONL so bracketed display output cannot cause resolved subdomains to be counted as unresolved.
- Install trufflehog from a pinned release tarball (v3.100.1) verified against SHA256 hashes stored in the script, instead of piping the upstream install script from the `main` branch into `sh`.
- Reject unusual user names before the `~user` home-directory fallback, so a crafted `SUDO_USER` cannot inject commands through `eval` (most relevant on macOS, which has no `getent`).
- Correct the usage guide: remove a duplicate `--js-rate-limit` row that listed the wrong external default (60 instead of 40), state which `--install-deps` steps need apt, and note that UDP checks run on both profiles.
- Enable the default-login check (both the nuclei templates and the panel-scoped `--dl-scan` stage) by default on the external profile as well as internal. It performs real logins against httpx-fingerprinted admin panels using credentials from nuclei's own `default-login` templates, with stop-at-first-match and a per-host error cap; the lockout risk is higher on internet-facing auth, so disable it with `--no-default-login` for a lockout-sensitive external scope. Documented where the tested credentials come from (nuclei templates, not this script).
- Add `--setcap-nmap` (opt-in, with `--install-deps`): grant nmap `cap_net_raw,cap_net_admin,cap_net_bind_service` so SYN scans, OS detection (`-O`) and a full UDP sweep work without root, mirroring what the installer already does for naabu. Scan-time privilege detection now treats nmap-with-capability as privileged, so a non-root run gets `-sS`/`-O`/full UDP instead of falling back to a connect scan. Warns that nmap is usually a shared system binary and that an apt upgrade drops the capability.
- Warn at scan start when the nuclei-templates set is older than `--template-max-age` days (default 14; `0` disables), or when no templates are installed, so stale templates don't silently miss recent detections. The notice is also written to `alerts.log`.
- Add a sticky "On this page" navigation bar to `report.html` that jumps to any section, and a new **Attack surface leads** section that surfaces stage artifacts previously only visible by opening the run folders: detected login/admin panels (`dl_panels.tsv`), discovered endpoints from crawling and JavaScript (`endpoints.txt`/`app_endpoints.txt`), and the cloud-storage bucket names probed (`bucket/candidates.txt`). These are framed as leads, not findings — confirmed issues (default-login success, exposed buckets, dangling-CNAME takeovers, JS secrets) still appear under Findings by severity. The section and each subsection are omitted when there is nothing to show.
- Add a **Scan coverage & limitations** panel to `report.html` (directly under the executive summary): a stage-by-stage on/off table, nmap's privilege and scan type (SYN vs TCP connect, and whether OS detection / full UDP were available), nuclei template freshness, and an auto-derived list of what limited completeness (no raw-socket privilege, stale/absent templates, stages not run, recorded coverage gaps). The privilege line points to `sudo` or `--install-deps --setcap-nmap` when a connect-scan fallback limited coverage.
- Add a per-host **Findings on this host** rollup under each IP in the Hosts and open services section: a severity count and a compact finding/port/verdict table built from the canonical findings, with a jump link to the full Findings by severity list. Host-less findings (e.g. domain-level DNS/email checks) are not attached to an IP.
- Persist the scan-time coverage facts (nmap privilege/scan type, nuclei template freshness, and the stage on/off map) to `summary/coverage.json` as each stage runs. When a report is regenerated from an existing run (`--resume --force summary`), the **Scan coverage & limitations** panel now reproduces the *original* scan's environment and flags from this snapshot instead of the regenerating invocation's. Older runs without the snapshot fall back to the current invocation's live values, as before.

## 4.16.1 / TUI 3.5

> **New in TUI v3.5 / engine v4.16.1 — the TUI shows what the engine decided.**
> 1. **Live findings counter.** The top bar shows `C/H/M/L` and the bottom row
>    is now **FINDINGS** (was NUCLEI-only), counted across every source:
>    nuclei passes, default-login, crawl-to-nuclei, UDP, net/svc/DNS/bucket
>    checks, exposure findings, JS secrets/parked pages and the subdomain pass.
>    Until the report stage it is a raw "live" count (before dedup); once
>    `findings.json` exists it switches to the deduped totals.
> 2. **Alerts.** New engine helper `alert()` writes one TSV line per notable
>    event to `<summary>/alerts.log` (`iso · kind · message`), kind =
>    `fallback` (naabu → nmap, SYN → CONNECT, nmap -sS → -sT, deep-scan XML
>    missing, awk parser), `missing` (a tool absent, its check skipped:
>    httpx, gowitness/Chromium, nuclei, tlsx, katana, trufflehog, nmap for
>    UDP, nxc, ldapsearch, onesixtyone/snmpget, dig, curl), `budget` (JS
>    site cap/time budget, crawl-to-nuclei caps, bucket cap, default-login
>    panel cap, nuclei wall-clock budget, naabu recheck skipped), `timeout`
>    (hard-killed commands, trufflehog, nuclei stall watchdog) and `scope`.
>    The console is unchanged (the matching warn line was already there); the
>    end-of-run summary adds an `alerts:` count. The TUI shows the count and the
>    latest alert on line 2 and the full list in view **5 Alerts** (or `!`).
> 3. **Context line** (TUI line 2): port engine actually used (`naabu SYN`,
>    `naabu CONNECT`, `nmap`), source IP, `(non-root)` when relevant,
>    engagement name, scope-guard verdict and `--exclude` drops. The engine
>    prints one `Context: profile=… src_ip=… engagement=… port_engine=…
>    root=…` line at start for this.
> 4. **Activity view** (**4** or `a`): tail of `activity.log` with time,
>    duration, exit code (amber = timed out, red = non-zero), stage, target
>    and command, plus totals and the source IP, for a SOC call mid-test.
> 5. **Scope guard up front.** The guard writes its verdict to
>    `<summary>/scope_guard.txt` (`ok|off|refused`, source, detail, then the
>    refused targets) and prints a one-line "Scope guard: N target(s)
>    checked" when it passes. A refusal turns TUI line 2 red with the refused
>    targets and the override flag, and the final screen opens on view 5.
>    View 5 also lists `--exclude` drops and out-of-scope subdomains.
>
> Also fixed (engine): net-check findings moved from `nuclei_net.jsonl` to
> `nuclei_netcheck.jsonl`. The old name is also the nuclei "net" pass under
> `--nuclei-scope split`, so a re-run of that pass could wipe the net-check
> findings. facts.py still reads `nuclei_net.jsonl` for older runs. The TUI
> needs a terminal of at least 64×16 now (was 64×15).
>
> Tested in a pseudo-terminal (140×30) with stub httpx/nxc: an internal `-i`
> run and an external run refused by the scope guard; rendered screens of
> views 1, 4 and 5 checked. **Not live-tested:** naabu/nmap fallback and
> SYN→CONNECT alerts (no naabu/nmap here, logic only), budget/timeout alerts
> on a real slow target, and small or odd-sized real terminals.

## 4.16

> **New in v4.16 — accuracy and safety fixes (no new flags, defaults unchanged).**
> 1. **Hostnames are scanned by name.** A hostname in `--targets` (or a "user"
>    hostname in an `-i` XML) used to reach httpx/nuclei only as `https://<ip>`,
>    which meant the wrong vhost/SNI, CDN default pages and a meaningless
>    cert-name check. The parse stage now writes `hostmap.tsv` (ip → in-scope
>    name; never PTR names) and adds `name:port` for every probed port of that
>    IP. The `ip:port` line stays, so the default vhost is still tested.
>    In-scope subdomains are probed on every non-default port open on their IP
>    (not just 80/443). IPv6 targets are written as `[addr]:port`.
> 2. **Scope guard closes holes.** It now also checks `-i` XML addresses, nmap
>    ranges (`10.0.0.1-50`, `192.168.1.*`), CIDR broadcast ends (`10.0.0.0/7`
>    spills into public `11/8`), IPv6 literals (ULA/link-local = private) and
>    CGNAT `100.64/10` (= private). Same `--allow-public` / `--allow-private`.
> 3. **CISA-KEV CVEs always run.** Tech-aware nuclei groups still filter CVEs by
>    detected tech, but `kev`/`vkev` templates run on every group, since httpx
>    often only sees the reverse proxy in front of the real product.
> 4. **Exposure becomes findings, per profile.** External: every sensitive
>    service reachable from the internet (RDP, SMB, DBs, Redis, Mongo, ES,
>    memcached, Docker API, VNC, telnet, r-services, FTP) is a finding in
>    `findings.json` / CSV / XLSX / diff (`nuclei_exposure.jsonl`, source
>    `exposure`). Internal: only cleartext remote access (telnet, r-services,
>    plain FTP) is a finding; SMB/RDP/DBs on a LAN stay table-only. The report
>    table is titled "Notable internet exposure" on external runs. No packets
>    are sent (post-processing of `services.tsv`).
> 5. **The DNS-takeover nuclei run uses the safety bundle** (`-etags`, `-ni`,
>    `-dast=false`, profile `-rl/-c/-bs`, `-timeout/-retries/-mhe`) like every
>    other nuclei run.
> 6. **Dedup (findings schema 3).** The matcher name is now part of a
>    finding's fingerprint, so multi-matcher templates keep one finding per
>    matcher. The same finding seen on a NAME and on that name's IP (same
>    rule, matcher, port, path, params) is merged into the IP finding, with the
>    name listed under `aliases` ("also as:" in the report). Two different names
>    are never merged. A run diff against an older run recomputes that run with
>    the schema-3 rules, so Fixed/Still-open/New stays consistent.
> 7. **net-checks are quieter and do less work.** SMBv1 reuses the deep scan's
>    `smb-protocols` result from the nmap XML (nmap only for hosts without
>    one). Null AND guest sessions are tested; **medium** only when a share
>    other than `IPC$` is readable (the finding names them), a login that reads
>    nothing is **info** ("context only"), so domain controllers stop
>    generating findings by default.
> 8. **TUI v3.4 shows the UDP, net-checks, svc-checks, DNS and bucket stages**
>    as rows with live finding counts, skip reasons ("off", "no --domains",
>    "no nmap") and ↑/↓ stage summaries. Rows for checks that never run on the
>    active profile are hidden (net-checks on external; DNS and bucket checks
>    on internal) to keep the list short. Also fixes "Stage SVC" being
>    mistaken for the subdomain stage.
> 9. **nuclei-templates version is recorded** (`nuclei -tv`, else the templates
>    config JSON) in run.log, the report's tool versions and `findings.json`
>    (`nuclei_templates`), next to the engine version.
>
> Tested with stub tools only (see "Testing status" below).

> **Testing status (v4.16).** `bash -n` clean on both scripts; `--help` works;
> the embedded facts.py equals the standalone file. Unit-tested: scope-guard
> endpoints (IPv4/CIDR/range/IPv6/CGNAT), `-i` XML guard, hostmap + vhost
> probe list, subdomain extra ports, exposure findings per profile, nxc
> null/guest share parsing, SMBv1-from-XML, facts.py matcher IDs + alias merge,
> and an in-engine `-i` run with stub httpx/nuclei. **Not live-tested** against
> real nmap / naabu / httpx / nuclei / nxc output (none are installed here):
> real `nuclei -tv` wording, real nxc share-table layout across nxc versions,
> nuclei `kev`/`vkev` tag coverage in the installed template set, and the TUI
> against a live engine run.

## 4.15

> **New in v4.15 — UDP runs on external too; simpler off switches.**
> - **UDP stage is on by default on both profiles.** Exposed SNMP, IPMI, NTP and
>   IKE/VPN are common external findings. Both profiles sweep nmap's **top 50
>   UDP ports** (v4.15.1; v4.15.0 used top 20 on external). External always adds
>   **623 (IPMI)** if it isn't in the list, and is gentler: `--max-rate 100`, and
>   SNMP tries only the community **`public`** (a guess list against a client's
>   edge can read as login attempts). Per-host timeout is **180s** on both, so
>   50 ports at 100 pps can finish under ICMP rate limiting. Internal keeps the
>   built-in community list and no rate cap.
>   The external list is built from nmap's own `nmap-services` frequencies (the
>   same ports `--top-ports 50` picks) plus 623, as one `-p U:` list. If that
>   file can't be found, it runs `--top-ports 50` plus a tiny separate 623 sweep.
> - **net-checks (SMB/LDAP) stay internal only.** They are AD/LAN checks; an
>   exposed 445/389 on external is still flagged by the service checks and nuclei.
> - **Only two off switches:** `--no-udp-scan` and `--no-net-checks`, on either
>   profile. `--udp-scan on|off` and `--net-checks on|off` were removed (the
>   engine stops with a message pointing to the new flags). The tuning flags
>   `--udp-top-ports`, `--udp-host-timeout`, `--net-host-timeout` and
>   `--snmp-community-file` still override the profile defaults on both profiles.

## 4.14

> **v4.14 — phase 2 port discovery runs on naabu.**
> - **Phase 2 only changes.** Phase 1 host discovery (`nmap -sn`) and phase 3
>   service scan (`nmap -sV`) stay on nmap, and so does UDP (naabu is TCP only).
> - **naabu is the default on every scope size** (`--port-engine naabu|nmap`).
>   If naabu is missing or exits with an error, phase 2 re-runs on nmap
>   automatically and the run log says so.
> - **SYN when it can, CONNECT when it can't.** SYN when running as root or when
>   the naabu binary has `cap_net_raw` (`--install-deps` sets it); otherwise a
>   CONNECT scan (`-s c`), with a warning. A failed SYN run is retried once as
>   CONNECT before falling back to nmap.
> - **Per-profile rates:** internal 3000 pps, external 500 pps (`--naabu-rate`).
>   `-retries 2` (`--naabu-retries`), plus a **recheck pass** (half rate, one more
>   retry) on hosts that came back with zero open ports. The recheck runs by
>   default only when phase 1 confirmed those hosts are up; under `-Pn`
>   (external, `--pn`) a silent address is usually empty, so it's off unless
>   `--naabu-recheck on`.
> - `--exclude` is passed as `-exclude-file`, excluded literal hosts are dropped
>   from the input, and results are filtered again. `--tcp-all` → `-p -`.
> - **Same output as before:** naabu's JSON is turned into `ports.gnmap`,
>   `ports.xml` and `open_pairs.txt` in nmap's layout, so phase 3, the parse
>   stage, the report, `activity.log`, resume markers and the TUI work unchanged.
> - **Phase 3 groups hosts by identical open-port set** and runs one
>   `nmap -Pn -sV` per group on exactly those ports (instead of the union of
>   every port on every host). Groups are capped at `--deep-max-groups` (32);
>   group outputs merge into `deep.xml` / `deep.gnmap` / `deep.nmap`. SMB NSE is
>   added only to groups that have 139/445 open. Each group has its own resume
>   marker, so an interrupted phase 3 picks up at the next unfinished group.
> - **`--install-deps`** installs libpcap headers + gcc + setcap, builds naabu
>   with `CGO_ENABLED=1 go install`, and sets `cap_net_raw,cap_net_admin+eip`.


## 4.13

> **New in v4.13 — three read-only check groups (no API keys, all feed `findings.json`).**
> - **Unauthenticated service checks (`--svc-checks`, BOTH profiles, on by default).**
>   Triggered only by ports nmap already found open. One read-only check per
>   service — at most a single anonymous/empty-credential attempt, no brute force,
>   no writes: MySQL/MSSQL empty password, Redis/MongoDB/Elasticsearch no-auth,
>   NFS exports, anonymous FTP, VNC no-auth, RDP without NLA, Docker API,
>   Kubernetes anonymous API, kubelet, etcd, and SSH weak algorithms.
> - **DNS & email hygiene + subdomain takeover (`--dns-checks`, EXTERNAL + `--domains`).**
>   SPF (missing/weak/`+all`), DMARC (missing / `p=none`), DKIM on common selectors,
>   AXFR zone transfer per authoritative nameserver, and dangling CNAMEs to
>   claimable third-party services (confirmed with nuclei takeover templates).
> - **Cloud storage exposure (`--bucket-checks`, EXTERNAL + `--domains`).**
>   Candidate bucket names from the client/domains + common suffixes, checked
>   unauthenticated against S3 / Azure Blob / GCS and classified public-listable /
>   exists-private / not-found. Read/list only — no download, no writes — and
>   **every bucket finding is marked "verify ownership before reporting"** because a
>   matching name may belong to a third party.
>
> All three honour `--exclude`, use per-check timeouts with partial results kept,
> log every command to `activity.log`, keep stdout/TUI clean, and follow the
> external-vs-internal principle. `--install-deps` now also installs `dig`
> (dnsutils/bind-utils), `curl` and `showmount`. New flags: `--svc-checks`,
> `--no-svc-checks`, `--svc-host-timeout`, `--dns-checks`, `--no-dns-checks`,
> `--bucket-checks`, `--no-bucket-checks`, `--bucket-max`.

## 4.12

> **v4.12 — UDP + network posture checks.** *(v4.15: UDP now also runs on
> external with lighter settings; net-checks stay internal only; the off
> switches are `--no-udp-scan` / `--no-net-checks`.)*
> - **UDP services (default on).** A UDP top-ports sweep
>   (`nmap -sU --top-ports 50 --open`) on live hosts, then **read-only** follow-ups
>   on what's open: **SNMP** default/guessable community strings (onesixtyone, or
>   snmpget), **IPMI** Cipher-0 authentication bypass + version (nmap NSE), **NTP**
>   monlist (nmap NSE), and **TFTP** exposure. No writes, no file transfer.
> - **SMB & LDAP posture (default on, internal only).** **Read-only**
>   checks for **SMB message-signing not required** (NTLM-relay candidates, via
>   `nxc --gen-relay-list`), **SMBv1 enabled** (nmap NSE), **SMB null/guest session**
>   (nxc, empty creds), and **LDAP anonymous bind** (ldapsearch rootDSE). No writes,
>   no password spraying, no brute force.
>
> Every positive becomes a finding in `findings.json`, so it flows into the
> executive summary, evidence bundle, CSV/XLSX, run diff and audit trail like any
> other finding. Each check has a **per-host timeout** and **auto-skips with a
> logged note** if its optional tool is missing. `--install-deps` now also installs
> **and configures** the needed tools (netexec/`nxc` — kept in an **isolated
> pipx/venv**, never system pip — plus onesixtyone, net-snmp, ldap-utils) and
> confirms the nmap NSE scripts. Turn off with `--no-udp-scan` /
> `--no-net-checks`; `--udp-top-ports`, `--udp-host-timeout`, `--net-host-timeout` and
> `--snmp-community-file` tune them.

## 4.11

> **New in v4.11 — always-on SOC audit trail (`activity.log`).** Every external
> tool command the engine runs is recorded to `activity.log` in the run's summary
> folder: a machine-parseable TSV line with the start/end timestamp (ISO-8601 +
> timezone), duration, the **source IP** the scan ran from, the stage, the
> target(s), the exact command, and the **exit code**. It is **always on — there
> is no flag to turn it off** — hooks the same central command-runner every stage
> uses, writes to the file only (stdout and the TUI stay clean, like debug.log),
> and **appends across `--resume`**. Built for SOC deconfliction.

## 4.10

> **New in v4.10 — hand-in-quality reporting (built on one structured findings model).**
> The report goes from "scan output" to a deliverable you can hand a client:
> - **Executive summary + posture.** An auto-generated one-page exec section:
>   an overall posture rating (Critical / High / Elevated / Low / Informational /
>   Clean), a severity rollup, the run-over-run New / Fixed / Still-open line, and
>   the **top 5 risks written in plain English** — all derived from the findings,
>   nothing hand-written.
> - **Evidence bundle per finding.** Each finding carries its evidence: the raw
>   HTTP request/response (nuclei now runs with `-irr`), the matcher/extracted
>   output, and the matching gowitness screenshot (mapped from gowitness' own DB).
>   It is written to `evidence/<id>.txt` and linked/embedded in the report, so a
>   finding is self-contained and defensible. Nothing is fabricated — only what
>   the tools already captured is packaged.
> - **Stable fingerprints + de-dup.** Every finding gets a stable fingerprint
>   (normalized rule + host + path/param-names). Duplicates within a run collapse,
>   and the run diff reads as **Fixed / Still-open / New** across runs.
> - **Report templating / branding.** `--engagement`, `--client-name`,
>   `--client-logo` (embedded on the HTML cover), `--assessor`, `--scope-summary`,
>   or a reusable `--report-config` file — plus an auto-generated **methodology
>   appendix**. Sane defaults when unset (engagement falls back to the client).
> - **Canonical `findings.json`.** One export-ready structured model is the single
>   source the HTML/MD report reads from; `report.md`, `findings.csv`/`.xlsx` and
>   the diff all still work. DOCX/PDF can be added later off the same JSON.
>
> The HTML stays self-contained (inline CSS, logo as a data URI). The TUI is
> unchanged (v3.2).

## 4.9.1

> **New in v4.9.1 — hard anti-hang guards on the web-depth stages.** The JS
> sweep and crawl-to-nuclei can no longer get stuck or run for hours on a slow,
> oversized or non-real-app target:
> - **Hard subprocess kill.** Every katana and trufflehog run is wrapped in a
>   wall-clock deadline (coreutils `timeout`, or a bash watchdog fallback) —
>   TERM then KILL. A hung tool is killed and the stage keeps its partial output
>   and moves on; nothing can stall the run.
> - **Per-host katana timeout** (`--js-host-timeout`, default **300s**) kills a
>   crawl that chases a crawler trap past its budget slice, even when the whole
>   stage is unbounded.
> - **crawl-to-nuclei wall-clock budget** (`--crawl-nuclei-budget`, default
>   **30m**) on top of the existing stall watchdog.
> - **Caps against oversized/infinite sites:** `--js-max-files-per-host` (default
>   **40**) and `--crawl-nuclei-per-host` (default **300**) stop one host (a
>   pagination loop, a parameter explosion) from eating the whole budget — on top
>   of the existing global JS dedupe and `--crawl-nuclei-max` total cap.
> - **Appliance & parked hosts never reach katana/trufflehog/nuclei at all** (the
>   classifier filters them before the crawl, and DAST runs on app hosts only),
>   so no time is ever spent fuzzing a device UI or a stock default page.
> - Every budget/cap/timeout cutoff keeps partial results, logs the reason to
>   `debug.log`, and notes it in the stage summary — never a hang, never an abort.
>
>   See "[Anti-hang guards](docs/reference.md#anti-hang-guards-v491)".

## 4.9 / TUI 3.2

> **New in v4.9 / TUI v3.2 — host classifier, and the debug log is now always
> on.**
> - **Host classifier (app / appliance / parked / unknown).** Before the JS
>   crawl runs, every representative site is classified from signals already
>   collected — httpx title/tech/web-server/favicon plus a single cheap
>   root-page fetch:
>   - **app** → gets the JS/secrets sweep **and** crawl-to-nuclei DAST.
>   - **unknown** → gets the sweep only (no DAST). A post-crawl refinement
>     promotes an unknown host to **app** when it served API/JSON endpoints or
>     first-party JS bundles.
>   - **appliance** (device management UIs: iLO, iDRAC, pfSense, FortiGate,
>     Palo Alto, Cisco, MikroTik, VMware, Synology, printers, cameras, …) →
>     **skipped** for the sweep and DAST. Normal nuclei, default-login and TLS
>     still run against it as before.
>   - **parked** (stock default pages: IIS / Apache "It works!" / "Welcome to
>     nginx!" / Tomcat / XAMPP / WAMP splash) → **skipped** for the sweep and
>     DAST, but still reported as a **low-severity** "default web server page
>     exposed" finding (a forgotten/misconfigured host is worth knowing about).
>
>   There is **no override flag** — appliances and parked pages are always
>   skipped for the deep crawl, because crawling a device UI or a stock splash
>   just burns the time budget. crawl-to-nuclei DAST hits **app hosts only**.
>   Every decision and skip is logged in `debug.log` with its reason, and the
>   app/appliance/parked/unknown counts show in the stage summary and the TUI.
>   See "[The JS & secret sweep](docs/reference.md#the-js--secret-sweep-v48)".
> - **`debug.log` is always written** to the run's summary folder — the
>   `--debug` flag is gone (one less option to think about). stdout and the TUI
>   stay clean; the verbose detail just always lands in `debug.log`.

## 4.8 / TUI 3.1

> **New in v4.8 / TUI v3.1 — JavaScript & secret sweep, crawl-to-nuclei, and a
> debug log.**
> - **JS & secret sweep (`--js-scan`, on by default on both profiles).** A new stage
>   crawls live in-scope sites with **katana**, fetches and globally de-duplicates
>   their JavaScript, parses any exposed **source maps** (so the original source
>   is scanned, not the minified bundle), and runs **trufflehog** to find leaked
>   credentials. Sites are clustered by app fingerprint (one representative
>   crawled per cluster, findings mapped back to all), auth/admin/API hosts are
>   crawled first, and the whole stage honours a time budget with per-host
>   checkpoints. Secrets are reported **unverified** unless `--js-verify` is
>   given. See "[The JS & secret sweep](docs/reference.md#the-js--secret-sweep-v48)".
> - **crawl-to-nuclei (`--crawl-to-nuclei`, OFF by default).** Feeds the endpoints
>   and parameters the crawl found into nuclei with **DAST/fuzzing templates
>   enabled**, so admin paths, API routes and query params get tested — hard-unsafe
>   tags (dos/intrusive/brute-force/destructive/oast) stay excluded and `--exclude`
>   is honoured. See "[crawl-to-nuclei](docs/reference.md#crawl-to-nuclei-v48)".
> - **Debug log.** A verbose `debug.log` (every external command with full
>   args, start/end timestamps and exit codes, stage transitions, resume
>   decisions and per-step counts) is written to the summary dir while stdout
>   and the TUI stay clean. (In v4.9 this became always-on; the `--debug` flag
>   was removed.)
> - New tools required for the sweep: **katana** and **trufflehog** (both added to
>   `--install-deps`). The TUI gains **js-secrets** and **crawl-nuclei** rows.

## 4.7 / TUI 3.0

> **New in v4.7 / TUI v3.0 — default-login admin-panel stage.** A dedicated
> stage runs the nuclei `default-login` templates **only** against the admin
> panels httpx actually fingerprinted (Tomcat, Jenkins, iLO, GitLab, …), one
> nuclei run per host with stop-at-first-match and a low per-host error cap,
> honouring `--exclude`. A valid default credential becomes a confirmed
> finding (severity, description, remediation) and nothing escalates. On by
> default for internal, off for external; toggle with `--dl-scan on|off`. When
> on, `default-login` is removed from the blanket nuclei pass so it is never a
> mass login sweep. The TUI shows it as a **default-login** row. See
> "[The default-login stage](docs/reference.md#the-default-login-stage-v47)".

## 4.6 / TUI 2.9

> **Renamed (v4.6 / TUI v2.9):** this tool was called *esmiringhoy*. The
> scripts are now `r3conforg3.sh` and `r3conforg3_tui.sh`; every flag, output
> folder and file format is unchanged, so `--resume` and the run diff still
> pick up runs made under the old name. The TUI's engine override is now
> `R3CONFORG3_ENGINE` (the old `ESMIRINGHOY_ENGINE` still works).

## 4.5 and earlier changes

The reporting, retest, and exclusion features introduced in v4.5 are described in
the [reporting guide](docs/reporting.md#findings-and-retests) and
[usage guide](docs/usage.md#scope-and-exclusions).

### Other fixes in v4.5

- Tools started by the engine no longer read standard input. Before, when the
  engine ran with a non-terminal stdin (a socket or pipe, as some remote shells
  and job runners give it), httpx and tlsx could wait on it forever.
- Tool versions in `run.log` and the report no longer show colour codes or
  ASCII-art banner lines; `run.log` also records the Chromium version.
- gowitness gets an explicit browser: the engine finds Chrome/Chromium
  (`CHROME_PATH`, then `chromium`, `chromium-browser`, `google-chrome` … on
  PATH, then the usual install folders) and passes it with `--chrome-path`.
  If there is none, Stage 3 (and the subdomain screenshots) is skipped with a
  message saying how to fix it, instead of gowitness failing.

## 4.4

See [accuracy and efficiency](docs/reference.md#accuracy-and-efficiency-v44)
for the resume, classification, and findings review changes introduced in v4.4.
