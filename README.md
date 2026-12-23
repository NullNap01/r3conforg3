# R3conForg3

R3conForg3 is a Bash toolkit for authorized internal and external network assessments.
It records discovered hosts and services, collects web and configuration observations,
and produces HTML, Markdown, and spreadsheet reports. Run it through the CLI or the
terminal dashboard.

## Documentation

| Guide | What you'll find |
|---|---|
| [Usage](docs/usage.md) | Installation, profile differences, options, and resume |
| [Reporting](docs/reporting.md) | Client reports, stage reports, import files, and optional NVD lookups |
| [Terminal dashboard](docs/tui.md) | Live events, keyboard controls, and troubleshooting views |
| [Technical reference](docs/reference.md) | Stage behavior, tool roles, and limitations |
| [Service playbook catalog](playbooks/services.json) | Common internal and external services with analyst follow-up guidance |
| [Changelog](CHANGELOG.md) | Unreleased changes and version history |

## Quick start

Keep the project files together on the scanner: the engine loads its helper
modules (`facts.py`, `report.py`, `js_secrets.py`, `webdepth.py`,
`ownership.py`, `hostleads.py`, `stage_reports.py`) and `assets/` from its own directory, so deploy the folder,
not `r3conforg3.sh` alone. Both profiles select the first physical interface with a usable
local IP by default and skip loopback. Use `--interface <name>` to choose a
specific interface. The engine requests SYN mode and passes the interface and
local IP to Naabu. [Installation and usage](docs/usage.md)

```bash
bash r3conforg3.sh --help
bash r3conforg3_tui.sh --help
```

First-time setup installs the tools and can grant the scanner the privileges it
needs to run unprivileged:

```bash
sudo bash r3conforg3.sh --install-deps --setcap-nmap
```

`--install-deps` installs the dependencies and automatically grants **naabu**
`cap_net_raw`. nmap is **not** granted a capability unless you add
`--setcap-nmap`, because nmap is usually a shared system binary and a capability
on it lets any local user send raw packets. Without that capability (or `sudo`),
non-root nmap falls back to a TCP connect scan (`-sT`) and disables OS detection
(`-O`) and the full UDP sweep. An `apt upgrade` of nmap drops the capability —
re-run `--install-deps --setcap-nmap` afterwards. `setcap` is Linux-only; on
macOS run the scan with `sudo`. See [Privileges](docs/reference.md) for details.

The easy way: copy `engagement.conf.example` to `acme.conf`, fill in the
client, profile and targets, and run it. Pick how much to run with `--mode`
(`quick`, `standard` by default, `thorough`, `stealth`) and check the plan
before scanning. Every run saves its settings to `<client>_summary_<ts>/run.conf`
for an easy `--resume`. [Config files and modes](docs/usage.md#config-files-and-modes)

```bash
cp engagement.conf.example acme.conf          # then edit it
bash r3conforg3.sh acme.conf --show-plan      # what would run (no scanning)
bash r3conforg3_tui.sh acme.conf              # run it with the dashboard
bash r3conforg3.sh acme.conf --mode thorough  # same engagement, more coverage
```

To preview an external run through `eth1` on Linux, use your authorized public
target list:

```bash
bash r3conforg3.sh -c acme --external --interface eth1 --targets public_ips.txt --nvd-cves --dry-run
```

Each new run has its own `<client>_<timestamp>/` folder inside `recon_out/`
or your `--output` directory. Its scan files, logs, and reports stay together.
For a saved run, rebuild the stage reports from local artifacts:

```bash
python3 -I stage_reports.py 'recon_out/<client>_<timestamp>/<client>_summary_<timestamp>'
```

Replace the placeholder directory with the path to your run. This command
rebuilds `stages/index.md` and its supporting files from saved evidence. Open
the run's `report.html` or `report.md` for the client report. Keep the bundled
`report-logo.png` beside the Markdown file if you move it. Consolidated Nmap
import files are in `stages/imports/`.

Only assess assets you are authorized to test. Keep run output, screenshots,
evidence, and real API keys out of public repositories. Copy `key.config.example`
for local NVD credentials. [Credential setup](docs/reporting.md#optional-online-cve-correlation)
