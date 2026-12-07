# Terminal dashboard

[Project home](../README.md) · [Usage](usage.md) · [Reporting](reporting.md) · [TUI](tui.md) · [Technical reference](reference.md)

The TUI wraps the same engine and displays live events, progress, and coverage alerts.

`r3conforg3_tui.sh` is a minimalist split-screen front end for the same
pipeline. It runs `r3conforg3.sh` **unchanged** as its engine (keep both
files in the same folder) and draws a live dashboard with plain ANSI codes.
It needs nothing extra: no tmux, ncurses libraries or Python, just bash
3.2+ and `stty`.

```
┌─ R3CONFORG3 · acme · internal──────────────── ⠙ running 00:12:44 ─────────┐
│ PIPELINE                       │ LIVE EVENTS · nuclei · active 2s ago       │
│ ✔ nmap disco      22 up        │ ATTENTION No alerts recorded               │
│ ✔ nmap ports      87 open      │ 17:12:52 INFO  Deep scan started           │
│ ✔ nmap deep       3m12s        │ 17:16:04 INFO  Probing 31 web targets      │
│ ✔ parse           0s           │ 17:16:09 OK    31 live web endpoints       │
│ ✔ httpx           31 live      │ 17:16:40 INFO  Nuclei pass started         │
│ ▶ nuclei          pass 50%     │                                            │
│ · report                       │                                            │
│ 5/7 complete                   │                                            │
├────────────────────────────────┴────────────────────────────────────────────┤
│ INVENTORY  live 22  with-ports 14  services 87  web 31                    │
│ FINDINGS   crit 0  high 2  med 5  low 11  info 40                         │
└─ q abort · ctrl-c abort ────────────────────────────────────────────────┘
```

- **Left pane:** every stage, with nmap split into its three phases. On the
  external profile with `--domains`, a **subdomains** row is added at the top
  (it runs first) showing the in/out-of-scope count, and the bottom strip gains
  a `subs <in>/<out>` total. A **js-secrets** row (v3.1, engine v4.8) sits after
  gowitness and shows endpoints found and secrets exposed; a **default-login** row
  (v3.0, engine v4.7) sits just before nuclei and shows how many admin panels
  were fingerprinted and how many accepted a default credential; a
  **crawl-nuclei** row (v3.1, engine v4.8) sits after nuclei when
  `--crawl-to-nuclei` is on. A **tls checks** row (v2.8, engine v4.5) sits
  between nuclei and report and shows the TLS and header issue counts; the
  report row shows new/fixed findings since the previous run. Finished stages turn **green ✔** with their
  duration. The running stage is yellow ▶
  with a progress bar where one can be measured (nmap ports and deep by hosts
  done and Nuclei by its current pass) or elapsed time otherwise. Screenshots
  show captures so far during the run. Skipped stages are dimmed, a missing
  tool or a tool error shows a yellow `!`, and a failed stage a red ✖. On
  short terminals, the pipeline window follows the running or selected stage.
- **Right pane:** the engine's live events with text severity labels and
  shortened paths. The attention row shows the latest alert or error.
- **Bottom strip:** running totals (live hosts, hosts with open ports, open
  ports, live web services, screenshots) and nuclei findings by severity.
- **Is it stuck? The ACTIVITY panel** (left, under the overall bar) tells you:
  - `engine` shows the pipeline's PID and a green ● while it's alive.
  - `tool` shows what is running right now (`nmap`, `httpx`, `gowitness`,
    `nuclei`, `python3` for the report) with its PID and CPU time, so you
    can check it with `ps`/`top` yourself.
  - `active` shows how long since the run last did something. Activity means
    a new log line, any file in this run's folders growing (nuclei refreshes
    its stats every 5s), or the scan's processes using CPU.

  It stays green while things move. After `--stall-warn` seconds (default
  120) of nothing it turns amber ("quiet"), and the top bar says
  `⚠ quiet 2m`. After `--stall-crit` seconds (default 600) it turns red
  ("may be stuck"), and the bottom bar points you at the tool's
  `.err`/`.log` in its run folder. It never kills anything by itself. A quiet
  spell can be normal, for example nmap `-sV` on slow hosts, so raise the
  thresholds for big or slow scopes. The spinner in the top bar shows that
  the TUI itself is still drawing.
- **Views (←/→, Tab or 1-5).** The bottom bar shows `1 overview  2 process
  3 errors(N)  4 activity  5 alerts(N)` (v3.5: see the box at the top for 4/5).
  - **1 Overview** is the dashboard described above.
  - **2 Process** shows the tool that's running right now: PID, state (R
    running / S waiting on network, which is normal / T stopped / D blocked),
    uptime, CPU, its full command line, and a live tail of its own log
    (`ports.log`, `httpx.err`, `gowitness.err`, `nuclei_web.err` …). nmap
    prints `About NN% done; ETC` lines there every 30s. For nuclei it
    reads the `-stats` line (text or JSON) and shows requests done/total,
    req/s, an **ETA**, the **error rate** and when the request counter last
    moved. A verdict line then reads **RUNNING**, **RUNNING but SLOW** (ETA
    over 6h) or **STUCK?** (counter frozen).
  - **3 Errors** gathers error-looking lines from every tool log of the run,
    plus engine failures and watchdog stops, labelled by folder/file. It also
    counts the host:port targets nuclei dropped as unresponsive.

  ↑/↓ and PgUp/PgDn scroll views 2 and 3. End (or `f`) follows the bottom
  again. The views still work on the final screen after the run ends; press
  `q` to leave (Enter/Esc also leave, unless a stage summary is open: then
  they close it first).
- **Stage summaries (v2.6):** on the overview, ↑/↓ moves a cursor (`▸`) over
  the stage list, and the right pane shows that stage's summary instead of the
  live log. Esc goes back to the log; PgUp/PgDn scroll a long summary. A
  running stage shows its numbers so far and refreshes every few seconds.

  | Stage | Summary shows |
  |---|---|
  | nmap disco | addresses scanned, live hosts (list) |
  | nmap ports | hosts with open ports, open pairs, most common ports, busiest hosts |
  | nmap deep | services found, products and versions |
  | parse | all / web / non-web targets, do-not-touch entries and how many targets they removed |
  | httpx | live web services, status codes, technologies, page titles |
  | gowitness | screenshots taken vs web targets |
  | nuclei | findings by severity, affected hosts, findings by template (worst first), every critical/high instance with CVSS and CVE, unresponsive targets skipped |
  | tls checks (v2.8) | TLS ports checked, issues by severity, tlsx vs header issues, issues by check, every medium-or-worse issue |
  | subdomains | identified / resolved / in-scope / out-of-scope / unresolved, in-scope list |
  | report | total run time, report paths, exports folder, changes since the previous run (new / gone / unchanged per category, new and fixed findings) |

  When the run ends (or is aborted), the same summaries are written as
  Markdown to `<client>_summary_<ts>/stage_summaries.md`, ready to paste into
  a report. Each stage has a status/duration table on top and a section below.
- **Keys:** `q` asks to abort (`y`/`n`), Ctrl-C aborts at once. Either way the
  whole engine process tree (nmap, nuclei, …) is stopped, the terminal is
  restored, and partial output is kept. Re-run the same command with
  `--resume` to continue.
- **When the run ends** the final screen stays up until you press a key. The
  engine's plain summary is then printed into your normal scrollback, and the
  full console is saved as `<client>_summary_<ts>/console.log`.
- **Empty log at start (v2.5):** the engine traces its own setup (until the
  `Client:` line) into `<console>.trace`. If it prints nothing for 10s, the
  log shows the exact engine line it is on (`[tui] engine is at: + line N: …`),
  and view 2 shows the last trace lines. The trace is capped at ~2 MB and
  saved as `<client>_summary_<ts>/startup_trace.log`. Outside the TUI:
  `R3CONFORG3_TRACE=/tmp/t.log ./r3conforg3.sh …`.
- **Resizing** redraws the layout. Below 64×16 it shows a one-line status
  until the window grows again.

```bash
# exactly the same flags as r3conforg3.sh
bash r3conforg3_tui.sh -c acme --targets scope.txt
bash r3conforg3_tui.sh -c acme --external --interface eth1 --targets public_ips.txt --nvd-cves
bash r3conforg3_tui.sh -c acme --targets scope.txt --resume
```

| TUI-only flag | Effect |
|---|---|
| `--no-tui` / `--plain` | Plain log output, identical to running `r3conforg3.sh` |
| `--no-wait` | Leave the TUI as soon as the run ends |
| `--ascii` | ASCII borders and glyphs (automatic when the locale isn't UTF-8) |
| `--engine <path>` | Use a different engine script (or set `R3CONFORG3_ENGINE`) |
| `--stall-warn <sec>` | No activity this long turns ACTIVITY amber (default 120) |
| `--stall-crit <sec>` | No activity this long turns it red, "may be stuck" (default 600) |

It falls back to plain output by itself when stdout isn't a terminal (piped to
`tee`, redirected to a file, run from cron), when `TERM=dumb`, and for
`--help`, `--dry-run` and `--install-deps` (which may prompt for sudo).
`NO_COLOR=1` keeps the layout but drops colours.

The header and port-scan details show the selected interface and its configured
local IP. Omit `--interface` to use the first physical interface with a usable
local address. The engine skips loopback during automatic selection and passes
both values to Naabu. Append `--dry-run` to preview the command in plain output.

The dashboard saves its console and stage summaries in the summary folder
inside the current run directory. When resuming a legacy flat-layout run, it
uses that run's existing summary folder.

For long runs over SSH, start it inside `tmux` or `screen`. If the SSH session
drops, the TUI stops the scan the same way the plain script would. Resume it
with `--resume`.
