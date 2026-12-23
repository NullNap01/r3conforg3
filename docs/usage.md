# Usage

[Project home](../README.md) · [Usage](usage.md) · [Reporting](reporting.md) · [TUI](tui.md) · [Technical reference](reference.md)

Install the required tools, choose a profile, and use the flag reference for engagement-specific settings.

## Requirements

- `bash` 3.2+ (works on default macOS bash)
- [`nmap`](https://nmap.org) — stage 0 (system package; SYN/OS scans need root)
- `python3` for XML parsing and reporting
- `iproute2` (`ip`) on Linux for local address lookup. macOS uses its built-in
  `ifconfig` utility.
- [`httpx`](https://github.com/projectdiscovery/httpx) — stage 2
- [`gowitness`](https://github.com/sensepost/gowitness) — stage 3, plus a
  Chrome/Chromium for it to drive headless. `--install-deps` installs
  Chromium; `CHROME_PATH=/path/to/chrome` picks a specific browser. With no
  browser the gowitness stage is skipped with a clear message and the rest of
  the run carries on.
- [`nuclei`](https://github.com/projectdiscovery/nuclei) — stage 4
- [`tlsx`](https://github.com/projectdiscovery/tlsx) — TLS checks (optional;
  without it only the header checks run)
- **Internal-check tools (v4.12, all optional; the matching check auto-skips if
  missing):** [`netexec`](https://github.com/Pennyw0rth/NetExec) (`nxc`) for the
  SMB signing/null-session checks, `onesixtyone` (or `snmpget` from net-snmp) for
  the SNMP community check, and `ldapsearch` (ldap-utils) for the LDAP anonymous-
  bind check. The IPMI/NTP/SMBv1 checks use nmap's bundled NSE scripts. `netexec`
  is Python and is kept in an **isolated pipx/venv** (never system pip) — see
  `--install-deps` below.
- **v4.13-check tools (all optional; the matching check auto-skips if missing):**
  [`dig`](https://linux.die.net/man/1/dig) (dnsutils / bind-utils) for the DNS &
  email-hygiene / AXFR / takeover-fingerprint checks, `curl` for the cloud-bucket
  checks (and some HTTP service probes), and `showmount` (nfs-common / nfs-utils)
  for the NFS-exports service check. The remaining service checks reuse nmap NSE,
  onesixtyone and curl. `--install-deps` installs all three.

A missing downstream tool (httpx/gowitness/nuclei) is skipped with a clear
message rather than failing the run. nmap is required only when scanning from
targets; with `-i <xml>` it isn't needed at all.

### Installing the tools (`--install-deps`)

The script can install httpx, gowitness, nuclei, tlsx, katana, trufflehog and
Chromium for you. It **only** installs when you pass the flag — a normal scan
never installs anything.

```bash
# set up the box (can be run on its own, no XML needed)
bash r3conforg3.sh --install-deps

# or install and scan in one go
bash r3conforg3.sh --install-deps -c acme --interface en0 -i scan.xml -o recon_out
```

What it does, with guardrails:

- Installs **python3 first — it is a hard requirement** (v4.12.2), via the
  detected package manager (apt/dnf/yum/pacman/brew). The canonical
  `findings.json` model, the HTML/Markdown report, and all nmap/httpx/JSON
  parsing need it, so if python3 genuinely can't be installed the script says so
  loudly rather than pretending the run is fine; the final readiness line flags
  it as REQUIRED. (The optional internal-check tools still auto-skip; python3
  does not.)
- Installs **nmap** via `apt-get install -y nmap`, the Go toolchain via
  `apt-get install -y golang-go`, then `go install` for nuclei, httpx,
  gowitness, tlsx and **katana**.
- **Pins the Go-based scanners to a reproducible version set** rather than
  floating `@latest`, so a fresh box installs the same, known-good tooling every
  time (important for retest/diff integrity): nuclei `v3.11.1`, httpx `v1.12.0`,
  gowitness `v3.2.2`, tlsx `v1.4.0`, subfinder `v2.17.0`, dnsx `v1.3.1`, katana
  `v1.8.0`, naabu `v2.7.0`. assetfinder stays `@latest` because its only release
  predates Go modules. Override a single tool with `R3_PIN_<NAME>=vX.Y.Z` (e.g.
  `R3_PIN_NAABU=v2.8.0 bash r3conforg3.sh --install-deps`), or install the
  absolute latest of everything with `--no-pin`. Pins apply only to a **fresh**
  install: a tool already on `PATH` is left untouched (never downgraded), so this
  will not disturb an existing box. nuclei-templates (updated with `nuclei -ut`)
  and system nmap/Chromium are not version-pinned.
- Installs **trufflehog** (for the JS secret scan) from a **pinned release
  tarball** (default v3.100.1, Linux/macOS on amd64/arm64) into the Go bin dir.
  The download is checked against SHA256 hashes stored in the script before it
  is extracted; a mismatch, an unknown version or platform, or a missing
  `sha256sum`/`shasum` stops the install rather than running an unverified
  binary. It can't be `go install`ed because its module uses replace
  directives. If the download is blocked, the script says so and points you at
  the releases page; the JS sweep still crawls for endpoints without it. To
  upgrade, bump `TRUFFLEHOG_VERSION` in the script and replace the four hashes
  with the matching lines from that release's `checksums.txt`.
- Installs **Chromium** for gowitness if no Chrome/Chromium is found (v4.5):
  `apt-get install -y chromium` (Kali/Debian), falling back to
  `chromium-browser` (Ubuntu); on other systems `dnf`/`yum`/`zypper`/`pacman`
  `install chromium` or `brew install --cask chromium`. An existing
  `chromium`, `chromium-browser`, `google-chrome` or Chrome.app is used as is.
- Installs **and configures the internal-check tools** (v4.12): `onesixtyone`,
  net-snmp (`snmpget`) and ldap-utils (`ldapsearch`) via the system package
  manager (apt/dnf/yum/pacman/brew). **netexec** (`nxc`) is the only Python tool,
  so it is **always installed into an isolated Python environment, never system
  pip** (v4.12.1): a real distro package where one exists (Kali/newer Debian),
  else **pipx** (which gives each app its own venv), else a **dedicated
  virtualenv** created under `R3_VENV_DIR` (default `~/.r3conforg3/venv`) with
  pip run *inside that venv only*. If the `python3 -m venv` module is missing
  (Debian/Kali split it out), the script installs `python3-venv` /
  `python3-full` and **retries the venv install** rather than just warning, and
  uses `ensurepip` to guarantee pip exists inside the venv. This avoids PEP 668
  "externally-managed-environment" failures and never touches the host Python.
  The Go tools (nuclei/httpx/katana/…) are unaffected. At scan time the engine
  resolves `nxc` from the pipx/venv location directly (independent of `PATH`), or
  from `NXC_BIN` if you set it. It also confirms the nmap NSE scripts the UDP/net
  stages use (`ipmi-cipher-zero`, `ipmi-version`, `ntp-monlist`, `smb-protocols`)
  and tells you to run `nmap --script-updatedb` if any are missing. Each tool that
  can't be installed gets a clear message, and the matching check auto-skips.
- Installs **naabu** (v4.14, phase-2 port engine): libpcap headers
  (`libpcap-dev` / `libpcap-devel` / `libpcap`), `gcc` and setcap
  (`libcap2-bin` / `libcap`) via the package manager, then
  `CGO_ENABLED=1 go install …/naabu/v2/cmd/naabu@<pinned>` (see the pinned
  version set above), then
  `setcap cap_net_raw,cap_net_admin+eip` on the binary so SYN scans work without
  root. On macOS, SYN scans require raw-socket privileges. Phase 2 requires
  Naabu when it is the selected port engine.
- Does **not** grant **nmap** a capability by default — unlike naabu (installed
  into a user-owned Go bin dir), nmap is usually a shared system binary, so a
  capability on it lets any local user send raw packets. Without the capability,
  non-root nmap falls back to a TCP **connect** scan (`-sT`) and disables OS
  detection (`-O`) and the full UDP sweep. To let non-root nmap do SYN/`-O`/UDP,
  either run the scan with `sudo`, or opt in once with
  `--install-deps --setcap-nmap` (grants `cap_net_raw` on the nmap binary; prints
  the shared-binary caveat). An `apt upgrade` of nmap **drops** the capability —
  re-run `--install-deps --setcap-nmap` afterwards. On macOS (`setcap` is
  Linux-only) use `sudo`.
- Installs the **v4.13 check tools** via the system package manager: **`dig`**
  (dnsutils / bind-utils / bind-tools / bind) for the DNS/takeover checks,
  **`curl`** for the cloud-bucket checks, and **`showmount`** (nfs-common /
  nfs-utils) for the NFS-exports service check. All three are optional — the
  matching check auto-skips if one is missing — and the readiness summary lists
  each as present or not.
- Uses `sudo` for apt **only when you're not already root**.
- Detects the package manager. System packages (python3, Chromium, the
  internal-check tools, libpcap, dig, curl, showmount) use apt, dnf, yum,
  pacman or brew as available. **nmap and the Go toolchain are installed through
  apt only**: on a non-apt system, install them yourself (Go from
  <https://go.dev/dl/>), then re-run.
- Adds the Go bin dir (`$(go env GOPATH)/bin`, default `~/go/bin`) to `PATH`
  for the run and reminds you to add it to your shell profile to make it
  permanent:
  ```bash
  export PATH="$PATH:$HOME/go/bin"
  ```
- Skips anything already installed, and if a tool still can't be installed the
  run continues and just skips that stage.

### Finding the binaries (auto PATH + overrides)

Go installs tools into `$(go env GOPATH)/bin` (usually `~/go/bin`), which often
isn't on `PATH`. At startup the script **auto-prepends** these dirs to `PATH`
so httpx/nuclei are found on a normal run without you touching your profile —
in priority order:

```
--go-bin <dir>  >  $GOBIN  >  $(go env GOPATH)/bin  >  <detected-home>/go/bin  >  $SUDO_USER's ~/go/bin
```

The home directory is **detected**, not assumed to be `/root`: it uses `$HOME`,
and under `sudo` resolves the invoking user's home (via `$SUDO_USER` /
`getent passwd`). The "make it permanent" hint prints that user's real profile
path (`~/.zshrc` vs `~/.bashrc`, chosen from `$SHELL`) as a copy-paste line.
It logs the absolute path of each tool it uses (`[*] Using nuclei: …/go/bin/nuclei`).
To pin an exact binary, use an env override or `--go-bin`:

```bash
# pin exact binaries
HTTPX_BIN=/root/go/bin/httpx NUCLEI_BIN=/root/go/bin/nuclei bash r3conforg3.sh -i scan.xml

# or add a dir to search first
bash r3conforg3.sh -i scan.xml --go-bin /root/go/bin
```

> **httpx name collision:** there is also a Python HTTP client called `httpx`
> (often at `/usr/bin/httpx`). The script never treats that as "present" — it
> verifies the real ProjectDiscovery httpx via `httpx -version`. During a scan
> it prefers the PD binary in the Go bin dir even if the Python one is first on
> PATH, and skips with a clear message if only the impostor exists.
> `--install-deps` installs the real PD httpx even when the Python one is on
> PATH, into the Go bin dir.

**Update nuclei templates once before your first run:**

```bash
nuclei -ut
```

## Engagement profiles (`--profile internal | external`)

One switch sets a coherent bundle of defaults across every stage. `internal`
is the default; `--external` (or `--profile external`) flips the whole pipeline
to an internet-facing posture. Most explicit flags override profile defaults. External discovery and SMB/LDAP posture have profile-specific restrictions.

| Setting | `internal` (default) | `external` |
|---|---|---|
| **Intended for** | Trusted, low-latency LAN | Internet-facing hosts |
| **Scope guard** | Expects RFC1918; **refuses public** IPs unless `--allow-public` | Expects public IPs; **refuses private** (RFC1918) unless `--allow-private` |
| **nmap phases** | 3: discovery → port scan → deep | **2: port scan → deep** (no host-discovery phase) |
| **nmap host discovery** | On (ping/ARP/TCP sweep) → live-host list feeds the port scan | **Off — `-Pn` enforced** (public hosts commonly drop ICMP; raw targets feed the port scan directly) |
| **Naabu default scan** | SYN (`-s s`), 2,000 packets/sec | SYN (`-s s`), 500 packets/sec |
| **nmap timing** | `-T4` (brisk) | `-T3` (quieter) |
| **nmap `--max-retries`** | 2 | 3 (internet packet loss) |
| **nmap `--host-timeout`** | none | `15m` (don't hang on filtered hosts) |
| **SMB discovery NSE** | On (when 139/445 open) | Off (SMB rarely external + noisy) |
| **httpx rate limit** | 100 req/s | 50 req/s |
| **nuclei rate / conc / bulk** | `rl 50  c 10  bs 10` | `rl 25  c 8  bs 5` (gentler on WAF/IPS) |
| **nuclei default-login** | **ON** | **ON** (real logins — lockout risk higher on internet auth; `--no-default-login` to disable) |
| **default-login panel stage (`--dl-scan`)** | **ON** (panel-scoped) | **ON** (panel-scoped) |
| **JS & secret sweep (`--js-scan`)** | **ON** | **ON** *(passive; gentler crawl)* |
| **JS crawl rate (`--js-rate-limit`)** | 120 req/s | 40 req/s |
| **JS crawl concurrency (`--js-concurrency`)** | 10 | 4 |
| **crawl-to-nuclei endpoint cap** | 1500 | 600 |
| **crawl-to-nuclei (`--crawl-to-nuclei`)** | OFF | OFF |
| **UDP scan + follow-ups (`--no-udp-scan` to disable)** | **ON** *(top 50, 180s/host, built-in SNMP community list)* | **ON** *(top 50 + 623, `--max-rate 100`, 180s/host, SNMP `public` only)* |
| **SMB/LDAP net-checks (`--no-net-checks` to disable)** | **ON** *(read-only signing/SMBv1/null/anon-bind)* | **never** *(internal only)* |
| **Unauth service checks (`--svc-checks`)** | **ON** *(port-triggered, one read-only probe/service)* | **ON** *(same — exposed services matter on both sides)* |
| **DNS/email hygiene + takeover (`--dns-checks`)** | **—** *(external only)* | **ON** *(needs `--domains`; SPF/DMARC/DKIM/AXFR/dangling-CNAME)* |
| **Cloud storage exposure (`--bucket-checks`)** | **—** *(external only)* | **ON** *(needs `--domains`; list-only, "verify ownership before reporting")* |
| **Content discovery (`--content-scan`)** | OFF *(opt-in; 100 req/s per dir, 15 min/host)* | OFF *(opt-in; 20 req/s per dir, 10 min/host)* |
| **CMS deep scan (`--cms-scan off` to disable)** | **ON** *(only when httpx fingerprints a CMS)* | **ON** *(only when httpx fingerprints a CMS; WPScan throttled 200 ms/request)* |
| **nuclei safety excludes** | fuzz/dos/intrusive/brute/oast, `-ni`, `-dast=false` | *same* (never relaxed) |
| **Passive subdomain discovery** | Off | Available when `--domains` is supplied |
| **Target ownership check (`--owner-check`)** | off *(private ranges have no registry record)* | **ON** *(registry lookup before the scan; add `--owner "<client org>"` to compare)* |

The active profile is printed prominently at the start of every run, recorded
in `run.log` (with the effective settings), and shown at the top of the report.

**Overriding a profile** — explicit flags take precedence:

```bash
# external engagement, but turn default-login OFF (lockout-sensitive scope)
bash r3conforg3.sh -c acme --interface en0 --external 203.0.113.0/24 --no-default-login

# internal engagement, but slow nuclei right down
bash r3conforg3.sh -c acme --interface en0 10.0.0.0/24 --rl 10 --conc 3
```

> **Note:** `--discovery` is honored only in the `internal` profile. Under
> `--profile external`, `-Pn` is **enforced** (no host-discovery phase) — the
> script warns and ignores `--discovery` there, since external hosts commonly
> drop ICMP and a discovery sweep would wrongly mark live hosts down.

Override flags: `--timing`, `--max-retries`, `--host-timeout`, `--min-rate` /
`--max-rate`, `--pn` / `--discovery`, `--nse` / `--no-nse`,
`--default-login` / `--no-default-login`, `--rl` / `--conc` / `--bulk`,
`--httpx-rl`, `--allow-public` / `--allow-private`.

## Config files and modes

Since v4.17 you don't have to remember the flags. Put an engagement's settings
in a config file once, pick a **mode** for how much to run, and check the plan
before you scan.

### Config file

```ini
# acme.conf — one setting per line: key = value
# key = a long flag name without the dashes
client       = acme
profile      = external
targets      = public_ips.txt          # relative to this file's folder
domains      = acme.com, acme.net
exclude      = donottouch.txt
interface    = eth0
mode         = standard
nvd-cves     = on
# target     = 203.0.113.0/28          # bare targets (repeatable, comma list ok)
```

```bash
bash r3conforg3.sh acme.conf                       # run it
bash r3conforg3.sh acme.conf --mode quick          # any flag on the command line wins
bash r3conforg3.sh --config acme.conf --show-plan  # show what would run, scan nothing
bash r3conforg3_tui.sh acme.conf                   # same, with the live dashboard
```

Rules:

- The file is **read as data, never executed** (`$(…)` or backticks are just text).
- A typo stops the run with the file name and line number (`unknown setting
  'profil'`), instead of being silently ignored.
- On/off settings take `on`/`off` (also `yes`/`no`, `true`/`false`, `1`/`0`):
  `tcp-all = on`, `default-login = off`, `pn = on`.
- Relative file paths (`targets`, `exclude`, `input`, `domains-file`,
  `content-wordlist`, `snmp-community-file`, `report-config`) are taken from
  the config file's folder. `output` is taken from where you run the command.
- Run control is **command line only**: `resume`, `force`, `dry-run`,
  `install-deps`/`setup`, `setcap-nmap`, `no-pin` are refused in a config.
- **No secrets.** API keys (NVD, WPScan) stay in the private `key.config`.
- A full template with every common setting: `engagement.conf.example`.

### Modes (`--mode`)

The profile says **where** you are scanning (internal LAN or internet-facing:
rates, scope guard, -Pn). The mode says **how much** to run. Default is
`standard`, which is exactly a run without `--mode`.

| Stage | quick | standard | thorough | stealth |
|---|---|---|---|---|
| subdomain discovery (external + `--domains`) | ✅ | ✅ | ✅ | ✅ |
| host discovery (internal) | ✅ | ✅ | ✅ | ✅ |
| naabu TCP port scan | top 1000 | top 1000 | **all 65535** | top 1000, **200 pps** |
| nmap -sV service scan | ✅ | ✅ | ✅ + `-sC` | ✅, `-T2` |
| UDP + SNMP/IPMI/NTP/TFTP | ❌ | top 50 | **top 100** | ❌ |
| SMB/LDAP net-checks (internal) | ✅ | ✅ | ✅ | ❌ |
| unauthenticated service checks | ✅ | ✅ | ✅ | ❌ |
| httpx | ✅ | ✅ | ✅ | ✅, 20 req/s |
| gowitness | ✅ | ✅ | ✅ | ✅ |
| JS secret sweep (katana + trufflehog) | ❌ | ✅ | ✅, depth 3 | ❌ |
| default-login | ❌ | ✅ | ✅ | ❌ |
| nuclei | medium+ | low+, web | low+, **web + non-web** | low+, **10 req/s** |
| CMS deep scan | ❌ | ✅ | ✅ | ❌ |
| content discovery (feroxbuster) | ❌ | ❌ | **asks first** | ❌ |
| TLS checks | ✅ | ✅ | ✅ + cipher list | ✅, c=5, 200 ms delay |
| DNS/email, takeover, buckets (external + `--domains`) | ✅ | ✅ | ✅ | ❌ |
| NVD CVE lookups | ❌ | ❌ | ✅ | ❌ |
| crawl-to-nuclei DAST | ❌ | ❌ | ❌ | ❌ |

- A mode is only a bundle of ordinary flags. **Precedence:** command-line flags
  > config file > mode > profile defaults. Example:
  `--mode thorough --udp-scan off` is thorough without UDP.
- No mode raises a profile's rate limits (thorough on external still uses the
  external rates); stealth only lowers them.
- No mode turns on **crawl-to-nuclei (DAST)**; it is always your own
  `--crawl-to-nuclei on`.
- `thorough` asks before **content discovery**. Without a terminal to ask, it
  is not run (the log says so). `--content-scan on|off` (or the config key)
  answers in advance.
- Off switches for bundles: `--no-tcp-all`, `--no-scripts`, `--no-tls-ciphers`,
  `--no-nvd-cves`, `--udp-scan on|off`, `--net-checks on|off`.

### See the plan first (`--show-plan`)

```bash
bash r3conforg3.sh acme.conf --mode stealth --show-plan
```

prints the profile, mode, config, scope and every stage as ON/off with its
rate, then exits. Nothing is scanned.

### Saved settings: `run.conf`

Every run writes its settings to `<client>_summary_<ts>/run.conf`
(absolute paths, no secrets). Use it to resume or repeat the scan without
retyping anything:

```bash
bash r3conforg3.sh recon_out/acme_20261211_090000/acme_summary_20261211_090000/run.conf --resume
bash r3conforg3.sh recon_out/acme_20261211_090000/acme_summary_20261211_090000/run.conf --resume --force nuclei
```

A resumed run keeps the original `run.conf`.

## Usage

Pass `--interface <name>` to select an interface for either profile. If the
flag is omitted, the script selects the first physical interface with a usable
local IP address, excluding loopback. It prefers IPv4 on the chosen interface
and falls back to IPv6. Naabu receives `-interface` and `-source-ip`. If the
script cannot find an address for a Naabu scan, it stops with an error.

```
r3conforg3.sh -c <client> --targets <file> [options]      # scan from scratch
r3conforg3.sh -c <client> <cidr|ip|host> [more...] [opts]  # targets on the command line
r3conforg3.sh -c <client> -i <nmap.xml> [options]         # use existing XML
```

**What runs by default** (any flag overrides; a normal run never fuzzes):

| Stage | internal | external |
|---|:---:|:---:|
| nmap / httpx / gowitness | on | on *(host discovery off; `-Pn` enforced)* |
| JS & secret sweep (`--js-scan`) | **ON** | **ON** *(passive/read-only; external crawls gentler: 40 req/s, conc 4)* |
| default-login (`--dl-scan`) | **ON** | **ON** *(lockout risk higher externally; `--no-default-login` to disable)* |
| nuclei (safe profile) | on | on *(no fuzz/dos/intrusive/brute-force/OOB, ever)* |
| **crawl-to-nuclei / DAST** | **OFF** | **OFF** — **opt-in**, you must pass `--crawl-to-nuclei on` |
| UDP scan + follow-ups | **ON** | **ON** *(gentler: top 50 + 623, 100 pps, SNMP `public` only)* |
| SMB/LDAP net-checks | **ON** | **never** *(internal only)* |
| Unauth service checks (`--svc-checks`) | **ON** | **ON** *(both profiles; port-triggered, one read-only probe/service)* |
| DNS/email hygiene + takeover (`--dns-checks`) | **—** | **ON** *(external-only; needs `--domains`)* |
| Cloud storage exposure (`--bucket-checks`) | **—** | **ON** *(external-only; needs `--domains`; list-only)* |
| Content discovery (`--content-scan`) | **OFF** | **OFF** — **opt-in** (wordlist brute force) |
| CMS deep scan (`--cms-scan`) | **ON** | **ON** *(only on sites httpx fingerprints as a CMS; passive, throttled)* |
| TLS & header checks | on | on |

> **Is DAST on by default? No.** `--crawl-to-nuclei` is the only stage that sends
> crafted/fuzzing requests, and it is **off unless you explicitly enable it**. A
> plain `r3conforg3.sh -c acme --interface en0 --targets scope.txt` will not fuzz anything.
> Content discovery (`--content-scan on`), the wordlist brute force, also never
> runs unless you turn it on. The CMS deep scan is on by default but does
> nothing unless httpx fingerprints WordPress, Drupal or Joomla; it uses passive
> detection, never brute-forces passwords, and `--cms-scan off` disables it.

### Web-depth stages: content discovery (opt-in) and CMS deep scan (default on)

Both run after the JavaScript sweep and the subdomain web scan, before
crawl-to-nuclei. Content discovery runs only with `--content-scan on`; the CMS
deep scan runs by default whenever httpx fingerprints a CMS (`--cms-scan off`
to disable). Both honour `--exclude`, skip cleanly
when their tools are missing, resume per stage (`--force content-scan` /
`--force cms-scan` to redo), and need `webdepth.py` beside the engine.

**Content discovery (`--content-scan on`)** runs feroxbuster against live
in-scope web hosts. Appliance and parked hosts (from the JavaScript sweep's host
classifier) are skipped, and an identical-fingerprint cluster is scanned once
through its representative.

Alongside the wordlist, a small built-in set of **API-documentation / spec
endpoints** is always probed — `swagger`, `swagger.json`, `swagger-ui.html`,
`openapi.json` / `openapi.yaml`, `api-docs`, `v2`/`v3/api-docs`, `graphql` and
`graphiql`. These carry their own extensions, so they do not inflate the
per-wordlist request count (about a dozen extra words), and any hit is reported
as an *API documentation or console exposed* finding.

| Option | Default |
|---|---|
| `--content-wordlist <file>` | dirb's `common.txt` — `/usr/share/wordlists/dirb/` or `/usr/share/dirb/wordlists/`, then SecLists' `Discovery/Web-Content/common.txt` |
| `--content-ext <csv>` | `php,asp,aspx,jsp,txt,bak,old,zip,config` |
| `--content-depth N` | 2 |
| `--content-rate N` (req/s per directory) | internal 100, external 20 |
| `--content-time N` (minutes per host) | internal 15, external 10 |
| `--content-max-hosts N` | 50 |

Every extension is another full pass over the wordlist: dirb's ~4,600 words ×
10 variants is ~46,000 requests per directory, about 38 minutes at the external
20 req/s. The stage prints this estimate and warns when the per-host limit will
cut a scan short — raise `--content-time` or `--content-rate`, or trim
`--content-ext`. feroxbuster filters wildcard/soft-404 responses and stops a
host that returns too many errors (`--auto-bail`). Each host's output is
checkpointed, so an interrupted run resumes at the next host.

Results: every path is listed in the report under *Attack surface leads →
Content discovery* (`content_hits.tsv`). Notable paths also become
**unverified** findings: version-control metadata, configuration and backup
files (medium) and debug endpoints (low) when served with HTTP 200; admin
interfaces and API documentation (info) when served or login-protected
(HTTP 401/403), capped at 25 per host; confirm the content before
reporting. Page-like paths on app-classified hosts are passed to crawl-to-nuclei
when it is enabled.

**CMS deep scan (on by default; `--cms-scan off`)** targets sites httpx fingerprinted as a CMS,
WordPress first, up to `--cms-max-sites` (default 20):

- **WordPress → WPScan**: core version, plugins, themes and up to 10 users.
  Passive plugin/theme detection by default; `--cms-aggressive` switches to
  WPScan's *mixed* detection, which also probes the paths of known-vulnerable
  plugins and themes (thousands of requests). Vulnerability data needs a free
  WPScan API token — set `WPSCAN_API_TOKEN` in a private (`chmod 600`)
  `key.config`, or in the environment. The engine hands the token to WPScan
  through a private option file in a temporary directory; it never appears on a
  command line, in `run.log` or in the audit trail. Without a token, sites are
  still enumerated and outdated components are listed as leads.
- **Drupal → droopescan**: version candidates, modules, themes and exposed
  default files. droopescan has no vulnerability database.
- **Joomla**: no dedicated scanner is integrated; nuclei's joomla templates
  cover it, and the site is listed in the inventory.

Known vulnerabilities are version-based matches marked *version-match
(verify)*. Findings are attributed to the in-scope URL that was scanned, even
when the scanner followed a redirect (the redirect is noted in the inventory).
No password attacks are made.

> **The JS/secret sweep is now ON by default on external too** (v4.9.2). It is
> passive and read-only (it crawls pages and reads their JavaScript — it does not
> fuzz), but the crawl **does generate normal HTTP traffic**, so on external it
> runs at a gentler rate (40 req/s, concurrency 4) and stays same-origin. For a
> stealthy or tightly-scoped job, turn it off with **`--no-js-scan`**.

### Examples

```bash
# 0) First time only — install the scanners + Chromium, then update templates
bash r3conforg3.sh --install-deps && nuclei -ut

# 1) Plain INTERNAL scan (the common case; JS sweep + default-login ON, DAST OFF)
bash r3conforg3.sh -c acme --targets scope.txt
#    …or pass targets straight on the command line:
bash r3conforg3.sh -c acme --interface en0 10.0.0.0/24 10.1.2.5 intranet.acme.local

# 2) EXTERNAL scan (quieter/slower; JS sweep ON but gentle, default-login ON)
bash r3conforg3.sh -c acme --external --targets public_ips.txt
#    …or choose eth1 on Linux and enable NVD lookups during reporting:
bash r3conforg3.sh -c acme --external --interface eth1 --targets public_ips.txt --nvd-cves
#    …with passive subdomain discovery for owned domains:
bash r3conforg3.sh -c acme --interface en0 --external --domains acme.com,acme.net --targets public_ips.txt

# 3) Turn ON the optional DAST pass (needs the JS sweep; authorized scope only)
bash r3conforg3.sh -c acme --interface en0 --targets scope.txt --crawl-to-nuclei on

# 4) Re-use an existing nmap XML (skip the nmap stage)
bash r3conforg3.sh -c acme -i acme_nmap.xml

# 5) RESUME the latest run (skip finished stages) — or force a redo
bash r3conforg3.sh -c acme --interface en0 --targets scope.txt --resume
bash r3conforg3.sh -c acme --interface en0 --targets scope.txt --force          # redo everything
bash r3conforg3.sh -c acme --interface en0 --targets scope.txt --force nuclei   # redo one stage

# 6) Honour a do-not-touch list at EVERY stage
bash r3conforg3.sh -c acme --interface en0 --targets scope.txt --exclude donottouch.txt

# 7) Tame a huge/slow environment (optional; sane defaults already apply)
bash r3conforg3.sh -c acme --interface en0 --targets scope.txt --js-budget 20 --crawl-nuclei-budget 15
```

Each new run writes to `<out>/<client>_<timestamp>/`. Inside it,
`<client>_summary_<ts>/` holds the client reports, CSV/XLSX exports, run diff,
and `debug.log`. Other stage folders are alongside the summary folder.

A `--targets` file saved on Windows (CRLF line endings, or a UTF-8 BOM) is
cleaned into `<client>_parse_<ts>/targets_input.txt` automatically, and the
run log says how many entries it holds.

### Flags

| Flag | Description |
|------|-------------|
| `-c, --client <name>`| **(required)** Client/engagement name. Prefixes every output folder (sanitized for safe folder names). |
| `--targets <file>`   | Scope file: IPs/CIDRs/hostnames, one per line (`nmap -iL`). |
| *(positional)*       | Bare CIDRs/IPs/hostnames as arguments (may combine with `--targets`). |
| `-i, --input <file>` | Existing nmap XML (`-oX`). If given, the nmap stage is **skipped**. One of `--targets`/positional/`-i` is required. |
| `--exclude <file>`   | Do-not-touch list (IPs, CIDRs, hostnames, `*.domain`), enforced at every stage. See "Do-not-touch list (v4.5)". Alias `--exclude-file`. |
| `-o, --output <dir>` | Base output directory (default: `recon_out`) |
| **profile:** | |
| `--profile <name>`   | `internal` (default) or `external`. Sets the per-stage default bundle (see the profile table above). |
| `--interface <name>` | Overrides automatic physical-interface selection. Naabu receives the interface and its local source IP. |
| `--internal` / `--external` | Shorthand for `--profile internal` / `--profile external`. |
| **subdomain discovery (external only):** | |
| `--domains <csv>`    | Seed domains for passive subdomain discovery (e.g. `--domains acme.com,acme.net`). Comma/space-separated, repeatable. On the **external** profile this auto-runs enumeration (subfinder+assetfinder, no brute-force) → resolve → scope-match by IP → web-scan only the in-scope names into separate `*_subs` files. **Hard error** with `--profile internal`. |
| `--domains-file <f>` | Read seed domains from a file (one per line, `#` comments). |
| `--pn` / `--discovery` | Force host discovery off (`-Pn`) / on. `--discovery` applies to `internal` only — `external` always skips host discovery and enforces `-Pn` (warns and ignores `--discovery`). |
| `--tcp-all`          | Phase 2 scans all 65535 TCP ports (naabu `-p -`, nmap `-p-`) instead of top-1000. |
| `--port-engine <e>`  | Phase-2 engine: `naabu` (default) or `nmap`. With Naabu selected, phase 2 stops if Naabu is missing or its primary pass fails. |
| `--naabu-rate <pps>` | naabu packets/sec (profile: internal 2000, external 500). |
| `--naabu-retries <n>`| naabu retries per port (default 2). |
| `--naabu-recheck <m>`| `auto` (default: only when phase 1 confirmed hosts up) / `on` / `off` — second naabu pass on hosts with 0 open ports. |
| `--deep-max-groups <n>` | Cap on phase-3 nmap runs (hosts grouped by identical port set; default 32). |
| `--scripts`          | Add default NSE scripts (`-sC`) to the deep scan. |
| `--os`               | OS detection (`-O`) in the deep scan (needs root, or nmap with `cap_net_raw` via `--install-deps --setcap-nmap`). |
| `--nse` / `--no-nse` | Force the safe SMB discovery NSE on / off (auto when 139/445 open; on for `internal`, off for `external`). |
| `--allow-public`     | Permit public (non-RFC1918) targets (relaxes the `internal` guard). |
| `--allow-private`    | Permit private (RFC1918) targets (relaxes the `external` guard). |
| `--timing <0-5>`     | nmap timing template (profile: internal 4, external 3). |
| `--min-rate <n>` / `--max-rate <n>` | Packets/sec floor / ceiling. |
| `--max-retries <n>`  | Probe retransmissions (profile: internal 2, external 3). |
| `--host-timeout <t>` | Give up on a slow host (profile: external `15m`). |
| `--min-hostgroup <n>`| Parallel host batch size. |
| `--nmap-stats <t>`   | Emit an nmap progress line (`About NN% done; ETC …`) into each phase log at interval `<t>` (default `30s`; `0` = off). |
| `--dry-run`          | Preview commands for a target-based run, including Naabu's selected interface and source IP. With `-i`, exit before assessment stages. |
| **downstream:** | |
| `--httpx-ports all\|web` | Which open ports httpx probes. `all` (default, v4.4): every open port except those nmap identified as a non-HTTP service. `web`: only the `--web-ports` set (pre-4.4). |
| `--web-ports <csv>`  | The common web-port set: used by `--httpx-ports web`, and to split web/non-web targets for nuclei. |
| `--nuclei-tech on\|off` | Tech-aware nuclei templates (default **on**, see "Accuracy and efficiency (v4.4)"). |
| `--nuclei-verify on\|off`, `--no-verify` | Re-run each critical/high finding once to confirm it (default **on**). |
| `--nuclei-scope <s>` | What nuclei scans: `web` (default — only httpx-confirmed web services, `-type http,ssl`), `split` (web pass **plus** network templates `-type tcp,ssl,dns` on non-web open ports), or `all` (every template type against URLs + every open `host:port`; very slow on big scopes). See reference.md. |
| `--nuclei-severity <list>` | nuclei severities (default `low,medium,high,critical`; add `info` with `info,low,medium,high,critical`). |
| `--nuclei-auto`      | Add nuclei `-as`: pick templates from the tech detected on each site (faster, narrower coverage). |
| `--nuclei-stall <m>` | Stop nuclei if its request counter hasn't moved for `<m>` minutes; findings so far are kept (default 20; `0` = never). |
| `--nuclei-max-time <m>` | Hard wall-clock cap on a nuclei run, minutes (default: none). |
| `--httpx-rl <n>`     | httpx rate limit, req/s (profile: internal 100, external 50). |
| `--rl <n>`           | nuclei rate limit, req/s (profile: internal 50, external 25). |
| `--conc <n>`         | nuclei template concurrency (profile: internal 10, external 8). |
| `--bulk <n>`         | nuclei host bulk size (profile: internal 10, external 5). |
| `--default-login` / `--no-default-login` | Force nuclei default-login templates on / off (**ON on both profiles**; real logins — lockout risk, `--no-default-login` to disable). |
| `--dl-scan on\|off`, `--no-dl-scan` | Dedicated admin-panel default-login stage (v4.7). When on, default-login runs only against httpx-fingerprinted panels, per host, stop-at-first-match, and is removed from the blanket nuclei pass. Needs default-login templates enabled. **ON on both profiles.** |
| `--dl-max-panels <n>` | Cap how many fingerprinted panels the default-login stage touches (default 200). |
| `--dl-max-host-errors <n>` | Give up on a panel after n connection errors (nuclei `-mhe`; default 5). |
| `--js-scan on\|off`, `--no-js-scan` | JavaScript & secret sweep (v4.8): katana crawl + trufflehog secret scan on live in-scope sites. Read-only (no fuzzing), same-origin. **ON by default on both profiles** (v4.9.2); `--no-js-scan` disables it for stealthy/tightly-scoped jobs. |
| `--js-rate-limit <n>` | katana requests/sec (default internal 120, external 40). |
| `--js-concurrency <n>` | katana concurrent fetchers (default internal 10, external 4); lower = gentler on WAFs/rate-limiters. |
| `--js-depth <n>` | katana crawl depth (default 2; shallow on purpose). |
| `--js-budget <min>` | Whole-stage time budget in minutes (default 45; 0 = unbounded). Degrades gracefully, keeping partial results. |
| `--js-max-sites <n>` | Cap representative sites crawled (0 = all fingerprint clusters). |
| `--js-max-pages <n>` | Max pages crawled per site (katana `-mdp`; default 300). |
| `--js-verify` | Let trufflehog **live-verify** candidate secrets against the third-party APIs (confirms real vs stale; makes outbound requests to those providers). Off by default. |
| `--no-js-vendor-skip` | Also scan known CDN/vendor library bundles (jQuery, Bootstrap, analytics …), which are skipped by default. |
| `--js-host-timeout <s>` | Hard per-host katana kill, seconds (default 300; 0 = only the `--js-budget` slice). Kills a hung crawl / crawler trap; partials kept. (v4.9.1) |
| `--js-max-files-per-host <n>` | Cap unique JS files fetched & scanned per host (default 40; 0 = unlimited). (v4.9.1) |
| `--js-trufflehog-timeout <s>` | Hard kill for the trufflehog scan, seconds (default 600; 0 = none). Partial hits kept. (v4.9.1) |
| `--crawl-to-nuclei on\|off` | Feed the endpoints/params the JS crawl found into nuclei with DAST/fuzzing ON (v4.8), on app-classified hosts only. dos/intrusive/brute-force/destructive/oast stay excluded; `--exclude` honoured. **OFF by default.** Needs `--js-scan` to have run. |
| `--crawl-nuclei-max <n>` | Cap TOTAL endpoints fed to nuclei, params-first (default internal 1500, external 600). |
| `--crawl-nuclei-per-host <n>` | Cap endpoints PER HOST fed to nuclei (default 300; 0 = unlimited). (v4.9.1) |
| `--crawl-nuclei-budget <m>` | Wall-clock cap on the crawl-to-nuclei stage, minutes (default 30; 0 = unbounded). Partial findings kept. (v4.9.1) |
| *(debug log)* | A verbose `debug.log` is **always** written to the summary dir (no flag as of v4.9): every command with full args, timings and exit codes, stage transitions, resume decisions, per-step counts, and every host-classification decision/skip with its reason. stdout/TUI stay clean. |
| **UDP and internal network checks (v4.12):** UDP runs on both profiles; SMB/LDAP net-checks are internal only. | |
| `--no-udp-scan` | Turn off the UDP sweep + read-only SNMP/IPMI/NTP/TFTP follow-ups (on by default on both profiles). |
| `--no-net-checks` | Turn off the read-only SMB signing/SMBv1/null-session + LDAP anonymous-bind checks (internal only; no-op on external). |
| `--udp-top-ports <n>` | UDP ports to sweep (`nmap -sU --top-ports`; default 50). |
| `--udp-host-timeout <s>` | Per-host UDP timeout, seconds (default 180). |
| `--net-host-timeout <s>` | Per-host SMB/LDAP check timeout, seconds (default 60). |
| `--snmp-community-file <f>` | Extra SNMP community strings to try (one per line) on top of the built-in default list. |
| **service / DNS / bucket checks (v4.13):** | |
| `--svc-checks on\|off`, `--no-svc-checks` | Unauthenticated service checks (**both profiles**, default ON): port-triggered, one read-only probe per service (MySQL/MSSQL/Redis/Mongo/ES no-auth, NFS exports, anon FTP, VNC, RDP-without-NLA, Docker/etcd/k8s/kubelet, SSH weak algos). |
| `--svc-host-timeout <s>` | Per-host service-check timeout, seconds (default 60). |
| `--dns-checks on\|off`, `--no-dns-checks` | DNS & email hygiene + subdomain takeover (**external + `--domains`**, default ON): SPF/DMARC/DKIM, AXFR, dangling-CNAME takeover (nuclei-confirmed). |
| `--bucket-checks on\|off`, `--no-bucket-checks` | Cloud storage exposure (**external + `--domains`**, default ON): S3 / Azure Blob / GCS, list-only, every finding marked "verify ownership before reporting". |
| `--bucket-max <n>` | Cap candidate bucket names probed (default 120). |
| `--skip-httpx`       | Skip the httpx stage; feed all open targets straight to nuclei |
| `--skip-gowitness`   | Skip the gowitness screenshot stage |
| `--skip-nuclei`      | Skip the nuclei stage; just build the target lists |
| `--skip-summary`     | Skip building the consolidated report (and the exports and diff) |
| `--nvd-cves`        | Opt into online NVD correlation of saved versioned CPEs during reporting |
| `--skip-tls`         | Skip the TLS & security-header checks |
| `--tls-ciphers`      | Also enumerate insecure/weak cipher suites on each TLS port (tlsx `-ce`; slower, opt-in) |
| `--diff <ts>` / `--no-diff` | Compare with this earlier run of the client (default: the newest earlier run) / don't compare |
| **run control:** | |
| `--resume`           | Reuse the latest run folders for this client and skip finished stages. |
| `--force [stage]`    | Redo everything, or one stage: `nmap`\|`httpx`\|`gowitness`\|`nuclei`\|`subs`\|`subs-web`\|`tls`\|`content-scan`\|`cms-scan`\|`owner-check`\|`summary` (repeatable). |
| **setup:** | |
| `--install-deps`     | Install missing tools (nmap + Go via apt, then httpx + gowitness + nuclei + tlsx via `go install`), then run. Alias: `--setup`. Can be used alone to just set up. See above. |
| `--setcap-nmap`      | With `--install-deps`: grant nmap `cap_net_raw` so SYN (`-sS`), OS detection (`-O`) and a full UDP sweep work **without root** (mirrors what the installer already does for naabu). Opt-in; off by default. nmap is usually a shared system binary, so any local user could then raw-scan with it, and an nmap apt-upgrade drops the capability (re-run to re-apply). |
| `--template-max-age <days>` | Warn at scan start if the nuclei-templates set is older than N days (default 14; `0` disables). Template freshness is the biggest lever on nuclei accuracy — refresh with `nuclei -ut`. |
| `--go-bin <dir>`     | Extra Go bin dir to search first for the tools. |
| `-h, --help`         | Full help |

Env overrides: `NMAP_BIN`, `HTTPX_BIN`, `NUCLEI_BIN`, `GOWITNESS_BIN`, `TLSX_BIN`
pin exact binaries; `CHROME_PATH` pins the browser gowitness uses (passed as
`--chrome-path`).

Each stage writes its own folder, so you can re-run any single stage later
(e.g. tweak `--web-ports` and re-run, or `--skip-httpx --skip-gowitness` to go
straight to nuclei).

## Resume and rebuild

Each stage records its output, so you can stop and
pick up where you left off:

```bash
# first run (may be interrupted)
bash r3conforg3.sh -c acme --interface en0 --targets scope.txt -o recon_out

# resume: reuse the latest run folders for 'acme' and skip finished stages
bash r3conforg3.sh -c acme --interface en0 --targets scope.txt -o recon_out --resume

# force a full redo, or just one stage
bash r3conforg3.sh -c acme --interface en0 -i scan.xml --resume --force
bash r3conforg3.sh -c acme --interface en0 -i scan.xml --resume --force nuclei
bash r3conforg3.sh -c acme --interface en0 -i scan.xml --resume --force summary
```

Easier: every run saves its settings to `<client>_summary_<ts>/run.conf`, so
`bash r3conforg3.sh <…>/run.conf --resume` resumes with the original mode,
profile and targets (see [Config files and modes](#config-files-and-modes)).

`--resume` finds the most recent run for that client in the same output base.
New runs keep every stage inside `<outdir>/<client>_<ts>/`. Older flat-layout
runs are resumed in place. Since v4.4 a step is skipped only if it **finished**: every finished
step writes a marker in `<client>_summary_<ts>/.done/` (`nmap.discovery`,
`nmap.ports`, `nmap`, `httpx`, `gowitness`, `nuclei.groups`, one per nuclei
group or pass such as `nuclei.web-g3`, `nuclei.verify`, `nuclei`, `tls`, `summary`).
A step that was interrupted half-way has output but no marker, so it is run
again instead of a half-written file being trusted, and the log says so. That
makes resume work **inside** stages too: an interrupted deep scan keeps phases
1 and 2, and an interrupted nuclei keeps every finished tech group. When any
step re-runs, the report is rebuilt. Runs made before v4.4 have no markers;
for those the old "output file exists" rule is used. `--force [stage]`
overrides the skip for the selected stage. Other enabled stages still apply
their normal resume rules. A resumed run refreshes the client reports when
they are missing, their bundled logo is outdated, or the scanner source
or exclusion context changes. An imported XML run rebuilds the client reports
from its current input. To rebuild stage reports using saved files alone,
see [Reporting](reporting.md#reports-and-exports).

## Scope and exclusions

Use only approved targets. The profile guard classifies literal addresses and does not validate every final network destination. Exclusion rules affect the inputs the script prepares, but browsers can make requests for external page resources. Use network-level controls when the engagement requires a hard boundary.

### Do-not-touch list (`--exclude <file>`)

```
# exclude.txt
10.143.2.15            # production DB, client asked us not to touch it
10.143.17.0/28         # OT segment
legacy-erp.osk.local   # name: also resolved, its IPs excluded too
*.payments.osk.local   # this domain and every subdomain
```

The file takes IPs, CIDRs, hostnames and `*.domain` (or `.domain`) entries, one
per line, with `#` comments; Windows line endings are fine. Invalid lines are
reported and ignored.

### Target ownership check (`--owner-check`, v4.18)

On the external profile, the tool first checks who each target IP is registered
to, before any packet is sent. It asks the regional internet registries (RDAP,
with `whois` as fallback); the targets are never contacted.

```bash
bash r3conforg3.sh -c acme --profile external --targets ips.txt --owner "Acme Ltd,ACME-NET"
bash r3conforg3.sh -c acme --profile external --targets ips.txt --owner "Acme Ltd" --owner-check strict
```

- **`--owner`** is the client's organisation name as it appears in the
  registry (check one known IP with `whois` to see it). Several names can be
  given, comma-separated; case and punctuation are ignored. Without it, owners
  are listed but not compared.
- Each address is reported as **client**, **CDN / cloud / hosting**,
  **other organisation**, **not compared**, **lookup failed** or **private**.
  A cloud address can still be the client's (a server they rent), but other
  customers may share it, so confirm it. An address registered to another
  organisation usually means a scope typo or a stale DNS record.
- By default the result is a warning plus a **Target ownership** section in
  the report; nothing is dropped from scope. **`--owner-check strict`** stops the
  run before scanning if any address is registered to another organisation,
  could not be looked up, or was over the `--owner-max` cap (default 100 lookups;
  one lookup covers a whole registered block).
- `--owner-check off` skips it; `--owner-check on` turns it on for the internal
  profile (only public addresses are looked up). Results: `<summary>/ownership.tsv`.

### Why a stage did not run (v4.21)

The report's **Scan coverage** table says, for every stage, whether it
completed, was off (and which setting turned it off: the mode, the config file
or the command line), was skipped because a tool was missing or there was
nothing to test, ran only partly, or failed, and lists targets that could not be
fully tested (no open ports, WAF block pages, excluded). Use it to plan a
rerun: install the missing tool, then `--resume` (or `--force <stage>`), and
the old "tool missing" label is replaced by the new result.

### Finding confidence and closure (v4.20)

Every finding in the report says how sure the result is (confirmed, observed or
unverified, with the step to confirm it), why it has its rating, what counts as
fixed, and a retest command per affected target. Unconfirmed instances are
collected under **Findings awaiting confirmation**: resolve those before
sending the report. `exports/closure-tracker.csv` is a ready remediation
tracker for the client. To add this to a report from an older run, use
`--resume --force summary`.

### Referenced hosts not in scope (v4.19)

The report also lists host names the scanned sites **refer to** but that are not
in scope: backends named in their JavaScript, domains in their
Content-Security-Policy, redirect targets and CORS origins. They are grouped as
internal-name leaks, client-related, cloud resources (marked when named after
the client) and third-party; common vendors are left out. Nothing is contacted:
the list is built from responses the scan already saved, and none of these
hosts is scanned. Confirm with the client before adding any to scope. The JS
part needs the JS sweep (off in `quick` and `stealth`); headers are always used.

For credential use, crawler behavior, and stage-specific limitations, see the [technical reference](reference.md#cautions). For `key.config` and NVD, see [reporting](reporting.md#optional-online-cve-correlation).
