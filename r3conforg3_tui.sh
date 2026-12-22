#!/usr/bin/env bash
# =============================================================================
#  r3conforg3_tui.sh — minimalist split-pane TUI for r3conforg3.sh
#
#  Runs the existing pipeline (r3conforg3.sh, the "engine") unchanged and
#  draws a live dashboard over it with plain ANSI escape codes:
#
#    ┌ R3CONFORG3 · acme · internal ─────────────── ▶ running 00:12:44 ┐
#    │ STAGES                    │ LIVE LOG                            │
#    │ ✔ nmap disco   12s        │ 17:02:10 [+] Phase 1 — 22 live host │
#    │ ✔ nmap ports   1m04s      │ 17:03:14 [*] Phase 3 — deep service │
#    │ ▶ nmap deep    ████░░ 62% │ ...                                 │
#    │ · parse                   │                                     │
#    ├───────────────────────────┴─────────────────────────────────────┤
#    │ SUMMARY  hosts 22 · open 14 · ports 87 · web 31 · shots 29      │
#    │ NUCLEI   crit 0 · high 2 · med 5 · low 11 · info 40             │
#    └ q abort · ctrl-c abort ─────────────────────────────────────────┘
#
#  Completed stages and finished progress bars turn GREEN.
#
#  Every engine flag works exactly as before; this wrapper only adds:
#    --no-tui      plain log output (same as running r3conforg3.sh)
#    --no-wait     exit as soon as the run ends (don't wait for a key)
#    --ascii       ASCII-only borders/glyphs (auto when the locale isn't UTF-8)
#    --engine <f>  path to r3conforg3.sh (default: next to this script,
#                  or $R3CONFORG3_ENGINE)
#    --stall-warn <s> / --stall-crit <s>
#                  seconds with no activity before the ACTIVITY panel turns
#                  amber / red (default 120 / 600)
#
#  Views (←/→, Tab or 1-5):  1 Overview · 2 Process · 3 Errors · 4 Activity · 5 Alerts
#    Activity (also "a") = tail of activity.log: time, duration, exit, stage,
#              target and command of every tool run (for a SOC call).
#    Alerts (also "!") = scope-guard verdict + refused targets, --exclude
#              drops, out-of-scope subdomains, and every fallback / skipped
#              check / budget or timeout cut-off from <summary>/alerts.log.
#    Process = the tool running right now: PID, state, CPU, uptime, full
#              command line, nuclei request counter (and when it last moved)
#              and a live tail of that tool's own stdout/stderr log.
#    Errors  = error/warning lines gathered from every tool log of this run.
#    ↑/↓ PgUp/PgDn scroll those views, End or f follows the bottom again.
#
#  "Is it stuck?" — the ACTIVITY panel answers it: engine PID + alive state,
#  the tool running right now (nmap, nuclei, …) with its PID and CPU time,
#  and how long since anything new was written. Activity = new console lines,
#  any run-folder file growing, or the engine's process tree using CPU.
#
#  Falls back to plain output automatically when stdout isn't a terminal,
#  TERM is dumb, or for --help / --dry-run / --install-deps.
#  The full engine console is saved to <client>_summary_<ts>/console.log.
#
#  No dependencies beyond bash, stty and coreutils. Bash 3.2+ (macOS ok).
#  For AUTHORIZED engagements only — the engine's scope guards still apply.
# =============================================================================

set -uo pipefail

TUI_VERSION="3.7"
SELF_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd)"
ENGINE="${R3CONFORG3_ENGINE:-${ESMIRINGHOY_ENGINE:-$SELF_DIR/r3conforg3.sh}}"   # old env name still honoured

NO_TUI=0; NO_WAIT=0; FORCE_ASCII=0; PASSTHRU=0; SHOW_HELP=0
STALL_WARN=120; STALL_CRIT=600   # seconds of no activity -> amber / red
SUBS_DOMAINS=0; PROF_EXT=0     # detect --domains on the external profile -> extra stage row
ARGS=()

tui_die() { printf '[-] %s\n' "$*" >&2; exit 1; }

tui_help() {
  cat <<EOF
R3conForg3 TUI (r3conforg3_tui.sh) v${TUI_VERSION} — split-pane TUI for r3conforg3.sh

Config file: r3conforg3_tui.sh acme.conf [--mode quick|standard|thorough|stealth]
  The config is read by the engine's own parser (see the engine --help). In
  thorough mode the TUI asks before content discovery starts.

TUI options (everything else is passed to the engine unchanged):
  --no-tui, --plain   Plain log output, no TUI (also automatic when stdout
                      is not a terminal, e.g. piped to tee or a file)
  --no-wait           Leave the TUI as soon as the run ends
  --ascii             ASCII-only borders and glyphs
  --engine <path>     Engine script (default: $ENGINE)
  --stall-warn <sec>  No activity this long -> ACTIVITY turns amber (default 120)
  --stall-crit <sec>  No activity this long -> red "may be stuck" (default 600)

Liveness: the ACTIVITY panel shows the engine PID, the tool running now with
its PID and CPU time, and seconds since the last output. Activity means new
log lines, run-folder files growing, or the scan's processes using CPU.

Views:  ←/→, Tab or 1-5 switch between Overview, Process (live output of the
        running tool, its PID/state/command line), Errors (error lines
        from all tool logs), Activity (a: activity.log tail — what ran, on
        what target, exit code) and Alerts (!: scope guard, exclusions,
        fallbacks, skipped checks, budget/timeout cut-offs).
        ↑/↓ PgUp/PgDn scroll, End or f follows the end.
Header: live finding counts (C/H/M/L, all sources; "live" = raw until
        findings.json exists). Line 2: port engine, interface, source IP, engagement,
        scope-guard verdict, alert count + latest alert.

Keys while running:  q = abort (asks y/n) · Ctrl-C = abort now
Aborted runs keep their partial output; continue them with --resume.

Naabu: --interface <name> selects the interface and its local source IP.
       Omit it to use the first physical interface with a usable local IP.

NVD: --nvd-cves is passed to the engine and is off by default. An optional
     NVD_API_KEY in a private key.config beside the scripts takes precedence
     over the environment. R3CONFORG3_KEY_CONFIG selects another private file.
     The Report stage shows lookup status and credential source, without the key.

-------------------------------------------------------------------------------
EOF
}

# ---- engagement config file (engine v4.17) ----------------------------------
# A config file (--config <f>, or a bare *.conf first argument) is expanded by
# the ENGINE's own parser, so the dashboard and the engine always agree on the
# profile, domains and mode. The expanded flags replace "$@" below.
_cfg=0
case "${1:-}" in -*) : ;; *.conf|*.cfg) [ -f "$1" ] && _cfg=1 ;; esac
_prev=""
for _a in "$@"; do
  [ "$_a" = --config ] && _cfg=1
  [ "$_prev" = --engine ] && ENGINE="$_a"
  _prev="$_a"
done
if [ "$_cfg" -eq 1 ]; then
  [ -f "$ENGINE" ] || tui_die "Engine not found: $ENGINE"
  _xf="$(mktemp "${TMPDIR:-/tmp}/r3cfg.XXXXXX")" || tui_die "mktemp failed"
  if ! bash "$ENGINE" "$@" --expand-config > "$_xf"; then rm -f "$_xf"; exit 1; fi
  _x=()
  while IFS= read -r -d '' _a; do _x+=("$_a"); done < "$_xf"
  rm -f "$_xf"
  set -- ${_x[@]+"${_x[@]}"}
fi
unset _cfg _prev _a _x _xf

# thorough mode asks before content discovery. The engine runs detached from
# the terminal under the dashboard, so ask here and pass the answer on.
_mode=""; _cs=0; _dry=0; _prev=""
for _a in "$@"; do
  [ "$_prev" = --mode ] && _mode="$_a"
  case "$_a" in --content-scan) _cs=1 ;; --dry-run|--show-plan|-h|--help) _dry=1 ;; esac
  _prev="$_a"
done
if [ "$_mode" = thorough ] && [ "$_cs" -eq 0 ] && [ "$_dry" -eq 0 ] && [ -t 0 ]; then
  printf '[?] thorough mode includes content discovery (feroxbuster): a directory brute-force,\n    thousands of requests per web host, clearly visible in the client'"'"'s logs.\n    Run it in this scan? [y/N] '
  _ans=""; read -r _ans || _ans=""
  case "$_ans" in y|Y|yes|YES|Yes) set -- "$@" --content-scan on ;; *) set -- "$@" --content-scan off ;; esac
fi
unset _mode _cs _dry _prev _a _ans

# ---- split our flags from the engine's -------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --no-tui|--plain) NO_TUI=1; shift ;;
    --no-wait)        NO_WAIT=1; shift ;;
    --ascii)          FORCE_ASCII=1; shift ;;
    --engine)         [ $# -ge 2 ] || tui_die "--engine needs a path"; ENGINE="$2"; shift 2 ;;
    --stall-warn|--stall-crit)
                      case "${2:-}" in ''|*[!0-9]*) tui_die "$1 needs a number of seconds" ;; esac
                      if [ "$1" = "--stall-warn" ]; then STALL_WARN="$2"; else STALL_CRIT="$2"; fi
                      shift 2 ;;
    -h|--help)        SHOW_HELP=1; PASSTHRU=1; ARGS+=("$1"); shift ;;
    --dry-run|--install-deps|--setup) PASSTHRU=1; ARGS+=("$1"); shift ;;
    --domains|--domains-file) SUBS_DOMAINS=1; ARGS+=("$1"); shift ;;
    --external)       PROF_EXT=1; ARGS+=("$1"); shift ;;
    --internal)       PROF_EXT=0; ARGS+=("$1"); shift ;;
    --profile)        case "${2:-}" in external) PROF_EXT=1 ;; internal) PROF_EXT=0 ;; esac
                      ARGS+=("$1"); shift ;;
    --)               while [ $# -gt 0 ]; do ARGS+=("$1"); shift; done ;;
    *)                ARGS+=("$1"); shift ;;
  esac
done

[ -f "$ENGINE" ] || tui_die "Engine not found: $ENGINE (put r3conforg3.sh next to this script, or use --engine / R3CONFORG3_ENGINE)"

run_plain() {
  [ "$SHOW_HELP" -eq 1 ] && tui_help
  exec bash "$ENGINE" ${ARGS[@]+"${ARGS[@]}"}
}

# Plain mode: asked for, not a terminal, dumb terminal, or an interactive /
# one-shot engine mode (help, dry-run, dependency install with sudo prompts).
[ "$NO_TUI" -eq 1 ] && run_plain
[ "$PASSTHRU" -eq 1 ] && run_plain
[ -t 1 ] || run_plain
case "${TERM:-dumb}" in dumb|"") run_plain ;; esac
have() { command -v "$1" >/dev/null 2>&1; }
have stty || run_plain
exec 5</dev/tty 2>/dev/null || run_plain

# =============================================================================
#  Terminal setup
# =============================================================================
UTF=0
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) UTF=1 ;; esac
[ "$FORCE_ASCII" -eq 1 ] && UTF=0

if [ "$UTF" -eq 1 ]; then
  B_H="─"; B_V="│"; B_TL="┌"; B_TR="┐"; B_BL="└"; B_BR="┘"
  B_LT="├"; B_RT="┤"; B_TT="┬"; B_BT="┴"
  G_DONE="✔"; G_RUN="▶"; G_PEND="·"; G_SKIP="–"; G_WARN="!"; G_FAIL="✖"
  G_FULL="█"; G_EMPTY="░"; G_DOT="·"; G_ELL="…"; G_LIVE="●"; G_ALERT="⚠"; G_TABL="◀"; G_TABR="▶"; G_SEL="▸"; G_UD="↑↓"; G_BUL="•"
  SPIN=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
else
  B_H="-"; B_V="|"; B_TL="+"; B_TR="+"; B_BL="+"; B_BR="+"
  B_LT="+"; B_RT="+"; B_TT="+"; B_BT="+"
  G_DONE="+"; G_RUN=">"; G_PEND="."; G_SKIP="-"; G_WARN="!"; G_FAIL="x"
  G_FULL="#"; G_EMPTY="."; G_DOT="|"; G_ELL="~"; G_LIVE="*"; G_ALERT="!"; G_TABL="<"; G_TABR=">"; G_SEL=">"; G_UD="up/down"; G_BUL="-"
  SPIN=('|' '/' '-' '\')
fi

if [ -z "${NO_COLOR:-}" ]; then
  E=$'\033'
  R="${E}[0m"; BD="${E}[1m"; DM="${E}[2m"
  RD="${E}[31m"; GR="${E}[32m"; YL="${E}[33m"; BL="${E}[34m"; MG="${E}[35m"; CY="${E}[36m"
  BGR="${E}[1;32m"; BRD="${E}[1;31m"; INV="${E}[7m"
else
  R=""; BD=""; DM=""; RD=""; GR=""; YL=""; BL=""; MG=""; CY=""; BGR=""; BRD=""; INV=""
fi

# Key-poll tick: bash 4+ supports fractional read timeouts; bash 3.2 needs 1s.
if [ "${BASH_VERSINFO[0]}" -ge 4 ]; then TICK="0.25"; else TICK="1"; fi

SAVED_STTY="$(stty -g <&5 2>/dev/null || true)"
TERM_ON=0
term_enter() {
  printf '\033[?1049h\033[?25l\033[2J\033[H'
  stty -echo <&5 2>/dev/null || true
  TERM_ON=1
}
term_leave() {
  [ "$TERM_ON" -eq 1 ] || return 0
  TERM_ON=0
  printf '\033[0m\033[?25h\033[?1049l'
  [ -n "$SAVED_STTY" ] && stty "$SAVED_STTY" <&5 2>/dev/null || true
}

term_size() {
  local s
  s="$(stty size <&5 2>/dev/null || true)"
  ROWS="${s%% *}"; COLS="${s##* }"
  case "$ROWS" in ''|*[!0-9]*) ROWS="$(tput lines 2>/dev/null || echo 24)" ;; esac
  case "$COLS" in ''|*[!0-9]*) COLS="$(tput cols  2>/dev/null || echo 80)" ;; esac
  [ "$ROWS" -gt 0 ] 2>/dev/null || ROWS=24
  [ "$COLS" -gt 0 ] 2>/dev/null || COLS=80
  # Pre-built runs of border / space characters, sliced while drawing.
  HLINE=""; SPACES=""
  local i=0
  while [ $i -lt "$COLS" ]; do HLINE="$HLINE$B_H"; i=$((i+1)); done
  printf -v SPACES '%*s' "$COLS" ''
}

# =============================================================================
#  State
# =============================================================================
# Engine stage indices are FIXED (0..7); "subdomains" is appended at index 8 so
# none of the existing hardcoded indices shift. ORDER sets the on-screen row
# order, putting the subdomain stage first (it runs first) WITHOUT reindexing.
[ -z "${SUBS_ON:-}" ] && SUBS_ON=0
[ "$SUBS_DOMAINS" -eq 1 ] && [ "$PROF_EXT" -eq 1 ] && SUBS_ON=1
# Index 9 = the TLS & security-header checks (engine v4.5), shown between
# nuclei and the report. Index 10 = the default-login admin-panel stage
# (engine v4.7), shown just before the blanket nuclei pass. NALL = every
# index; NST = rows on screen (ORDER).
ST_NAME=("nmap disco" "port scan" "nmap deep" "parse" "httpx" "gowitness" "nuclei" "report" "subdomains" "tls checks" "default-login" "js-secrets" "crawl-nuclei" "udp" "net-checks" "svc-checks" "dns-checks" "buckets" "content scan" "cms scan")
NALL=20
# v3.6: indices 18-19 = the web-depth stages (engine: content discovery via
# feroxbuster, opt-in; CMS deep scan via WPScan/droopescan, on by default).
# They run after the nuclei pass and before crawl-to-nuclei.
# v3.4: indices 13-17 = the engine v4.12/v4.13 check stages (UDP, SMB/LDAP
# net-checks, unauth service checks, DNS/email + takeover, cloud buckets),
# which run after crawl-to-nuclei and before TLS. They used to run with no row.
# Each shows "skipped (internal only)" / "(external only)" per profile.
# Index 11 = JS & secret sweep (engine v4.8), shown after gowitness/before the
# default-login + nuclei passes. Index 12 = crawl-to-nuclei (engine v4.8),
# shown after nuclei, before tls.
# Profile-only check rows are hidden on the other profile to keep the stage
# list short on small terminals: net-checks (14) never runs on external,
# DNS (16) and bucket (17) checks never run on internal.
if [ "$PROF_EXT" -eq 1 ]; then _CHK=(13 15 16 17); else _CHK=(13 14 15); fi
if [ "$SUBS_ON" -eq 1 ]; then
  ORDER=(8 0 1 2 3 4 5 11 10 6 18 19 12 "${_CHK[@]}" 9 7)
else
  ORDER=(0 1 2 3 4 5 11 10 6 18 19 12 "${_CHK[@]}" 9 7)
fi
NST=${#ORDER[@]}
ST=(); ST_NOTE=(); ST_T0=(); ST_T1=(); ST_WARN=(); ST_PCT=()
i=0; while [ $i -lt $NALL ]; do
  ST[i]="pend"; ST_NOTE[i]=""; ST_T0[i]=""; ST_T1[i]=""; ST_WARN[i]=0; ST_PCT[i]=""; i=$((i+1))
done

LOGMAX=300; LOG_N=0; LOG_TXT=(); LOG_COL=()
RUN_STATE="run"        # run | done | fail | abort
CLIENT=""; RUN=""; BASE=""; PROFILE=""; LAST_ERR=""
S_HOSTS="-"; S_OPENH="-"; S_PORTS="-"; S_WEB="-"; S_SHOTS="-"
S_SUBS_IN="-"; S_SUBS_OUT="-"; CMS_NOTOOLS=""
N_CRIT=0; N_HIGH=0; N_MED=0; N_LOW=0; N_INFO=0
# v3.5: posture across EVERY finding source (nuclei passes + default-login,
# crawl, UDP, net/svc/DNS/bucket checks, exposure, JS secrets, subdomains).
# F_MODE = live (raw lines as they land, before dedup) | final (findings.json).
F_CRIT=0; F_HIGH=0; F_MED=0; F_LOW=0; F_INFO=0; F_MODE="live"
# v3.5 context / alerts / scope guard (from the engine's "Context:" line,
# <summary>/alerts.log and <summary>/scope_guard.txt).
CTX_SRC=""; CTX_IFACE=""; CTX_ENG=""; CTX_ROOT=""; CTX_PORTENG=""
AL_N=0; AL_LAST=""; AL_KIND=""; AL_LINES=""
SG_STATE=""; SG_DETAIL=""; SG_SRC=""; SG_BAD=""; SG_FAILVIEW=0
S_EXCL_DROP=""
ABORT=0; CONFIRM=0; RESIZED=1; PARTIAL=""; LAST_REFRESH=-99; SPIN_I=0
LAST_DRAW=-99; DRAW_DIRTY=1; RUN_ENDED=""
SHOTS_SETTLED=0; PORT_ENGINE_LABEL=""
NUC_SIGNATURE=""; FINDINGS_SIGNATURE=""
START=$SECONDS
# Liveness: when output / CPU last moved, and what the engine is running now.
LAST_OUT=$SECONDS; LAST_CPU=$SECONDS; LAST_ACT=$SECONDS
CPU_PREV=-1; CPU_NOW=0; TOOL_PID=""; TOOL_NAME=""; TOOL_CPU=0; NPROC=0
ENGINE_UP=1
# Views: 1 overview, 2 process, 3 errors, 4 activity, 5 alerts (v3.5). Scroll = lines up from the bottom.
CON_LINES=0; QUIET_NOTE=0
VIEW=1; SCROLL=0; NVIEWS=5; SCROLL_HINT=""; ERR_LINES=""
VH_N=0; VB_N=0; VH_TXT=(); VH_COL=(); VB_TXT=(); VB_COL=()
ERR_N=0; ERR_AT=-99
NUC_REQ=""; NUC_TOT=""; NUC_PCT=""; NUC_RPS=""; NUC_ERRS=""; NUC_MATCH=""; NUC_CHG=$SECONDS
PF=""; PF_SIZE=-1; PF_CHG=$SECONDS
D_N=""; D_P=""; D_H=""; D_G=""; D_U=""; D_S=""; D_SUB=""; D_T=""; D_CD=""; D_CMS=""

set_state() {   # $1 idx, $2 state, [$3 note]
  local i=$1 st=$2
  if { [ "$i" -eq 5 ] || [ "$i" -eq 8 ]; } && [ "${ST[i]}" = run ]; then
    SHOTS_SETTLED=0
  fi
  if [ "$st" = "run" ]; then
    ST_T0[i]=$SECONDS; ST_T1[i]=""; ST_PCT[i]=""
  elif [ -n "${ST_T0[i]}" ] && [ -z "${ST_T1[i]}" ]; then
    ST_T1[i]=$SECONDS
  fi
  ST[i]=$st
  [ $# -ge 3 ] && ST_NOTE[i]="$3"
  LAST_REFRESH=-99
}
close_running() {
  local i=0
  while [ $i -lt $NALL ]; do
    if [ "${ST[i]}" = "run" ]; then
      if [ "${ST_WARN[i]}" -eq 1 ]; then set_state $i warn; else set_state $i done; fi
    fi
    i=$((i+1))
  done
}
running_idx() {
  local i=0
  while [ $i -lt $NALL ]; do [ "${ST[i]}" = "run" ] && { echo $i; return; }; i=$((i+1)); done
  echo -1
}
stage_idx() {
  case "$1" in httpx) echo 4 ;; gowitness) echo 5 ;; nuclei) echo 6 ;; summary) echo 7 ;; tls) echo 9 ;; *) echo -1 ;; esac
}

log_add() {   # $1 text, $2 colour
  local k=$((LOG_N % LOGMAX))
  LOG_TXT[k]="$1"; LOG_COL[k]="$2"; LOG_N=$((LOG_N+1))
}

RE_LOG='^\[([0-9-]+) ([0-9:]+)\] (\[[-+*!]\]) (.*)$'
RE_RUN='^Client: (.*)   Run: ([0-9_]+)   Base: (.*)$'

# Turn one engine console line into stage transitions + a log-pane entry.
proc_line() {
  local l="$1" t="" mk="" msg col="" n i
  l="${l//$'\r'/}"
  [ -n "${l//[[:space:]]/}" ] || return 0
  if [[ $l =~ $RE_LOG ]]; then
    t="${BASH_REMATCH[2]}"; mk="${BASH_REMATCH[3]}"; msg="${BASH_REMATCH[4]}"
  else
    msg="$l"
  fi

  case "$msg" in
    "Context: "*)
      local kv context_fields=()
      IFS=' ' read -r -a context_fields <<< "${msg#Context: }"
      for kv in ${context_fields[@]+"${context_fields[@]}"}; do
        case "$kv" in
          profile=*)     PROFILE="${kv#profile=}" ;;
          src_ip=*)      CTX_SRC="${kv#src_ip=}" ;;
          scan_interface=*) CTX_IFACE="${kv#scan_interface=}" ;;
          engagement=*)  CTX_ENG="${kv#engagement=}"; CTX_ENG="${CTX_ENG//_/ }" ;;
          port_engine=*) CTX_PORTENG="${kv#port_engine=}" ;;
          root=*)        CTX_ROOT="${kv#root=}" ;;
        esac
      done ;;
    "Exclusions: dropped "[0-9]*) n="${msg#Exclusions: dropped }"; S_EXCL_DROP="${n%% *}" ;;
    "Exclusions: no open target matched"*) S_EXCL_DROP=0 ;;
    *"target(s) in an EXTERNAL-profile scope"*|*"target(s) in an INTERNAL-profile scope"*)
      SG_STATE="refused"; SG_BAD="${msg#*scope (}"; SG_SRC="${SG_BAD%%)*}"; SG_BAD="${SG_BAD#*): }" ;;
    "==== PROFILE: "*)
      case "$msg" in *EXTERNAL*) PROFILE="external" ;; *) PROFILE="internal" ;; esac ;;
    # v3.4: the check stages. These MUST come before the subdomain pattern —
    # "==== Stage SVC" used to match "==== Stage S"* and restart that row.
    "==== Stage UDP"*)    close_running; set_state 13 run ;;
    "==== Stage NET"*)    close_running; set_state 14 run ;;
    "==== Stage SVC"*)    close_running; set_state 15 run ;;
    "==== Stage DNS"*)    close_running; set_state 16 run ;;
    "==== Stage BUCKET"*) close_running; set_state 17 run ;;
    "UDP stage: off"*)                       set_state 13 skip "off" ;;
    "UDP stage: nmap not found"*)            set_state 13 warn "no nmap" ;;
    "UDP stage (resumed)"*)                  set_state 13 cached "resumed" ;;
    "UDP stage: no live hosts"*)             set_state 13 done "no hosts" ;;
    "UDP stage: no open UDP"*)               set_state 13 done "0 open" ;;
    "UDP stage: "[0-9]*" finding(s)"*)       n="${msg#UDP stage: }"; set_state 13 done; ST_WARN[13]=1; ST_NOTE[13]="${n%% *} finding(s)" ;;
    "UDP stage: "[0-9]*" open UDP service(s), no issues"*) n="${msg#UDP stage: }"; set_state 13 done "${n%% *} open, no issues" ;;
    "net-checks stage: internal profile only"*) set_state 14 skip "internal only" ;;
    "net-checks stage: off"*)                set_state 14 skip "off" ;;
    "net-checks stage (resumed)"*)           set_state 14 cached "resumed" ;;
    "net-checks stage: no SMB/LDAP posture"*) set_state 14 done "no issues" ;;
    "net-checks stage: no SMB"*)             set_state 14 done "no SMB/LDAP" ;;
    "net-checks stage: cannot create"*)      set_state 14 warn "no dir" ;;
    "net-checks stage: "[0-9]*" finding(s)"*) n="${msg#net-checks stage: }"; set_state 14 done; ST_WARN[14]=1; ST_NOTE[14]="${n%% *} finding(s)" ;;
    "service checks: off"*)                  set_state 15 skip "off" ;;
    "service checks: neither nmap nor curl"*) set_state 15 warn "no tools" ;;
    "service checks (resumed)"*)             set_state 15 cached "resumed" ;;
    "service checks: no open-port"*)         set_state 15 done "no ports" ;;
    "service checks: "[0-9]*" finding(s)"*)  n="${msg#service checks: }"; set_state 15 done; ST_WARN[15]=1; ST_NOTE[15]="${n%% *} finding(s)" ;;
    "service checks: "[0-9]*" service(s) probed"*) n="${msg#service checks: }"; set_state 15 done "${n%% *} probed, clean" ;;
    "DNS checks: off"*)                      set_state 16 skip "off" ;;
    "DNS checks: external-profile only"*)    set_state 16 skip "external only" ;;
    "DNS checks: no --domains"*)             set_state 16 skip "no --domains" ;;
    "DNS checks: 'dig' not found"*)          set_state 16 warn "no dig" ;;
    "DNS checks (resumed)"*)                 set_state 16 cached "resumed" ;;
    "DNS checks: "[0-9]*" finding(s)"*)      n="${msg#DNS checks: }"; set_state 16 done; ST_WARN[16]=1; ST_NOTE[16]="${n%% *} finding(s)" ;;
    "DNS checks: no DNS/email"*)             set_state 16 done "no issues" ;;
    "bucket checks: off"*)                   set_state 17 skip "off" ;;
    "bucket checks: external-profile only"*) set_state 17 skip "external only" ;;
    "bucket checks: no --domains"*)          set_state 17 skip "no --domains" ;;
    "bucket checks: 'curl' not found"*)      set_state 17 warn "no curl" ;;
    "bucket checks (resumed)"*)              set_state 17 cached "resumed" ;;
    "bucket checks: "[0-9]*" candidate finding(s)"*) n="${msg#bucket checks: }"; set_state 17 done; ST_WARN[17]=1; ST_NOTE[17]="${n%% *} to verify" ;;
    "bucket checks: no matching"*)           set_state 17 done "none found" ;;
    "==== Stage S —"*|"==== Stage SW"*) close_running; set_state 8 run ;;
    "subs: existing output found"*) set_state 8 cached "resumed" ;;
    "subs: neither subfinder"*)     set_state 8 skip "no tool" ;;
    "subs: identified "[0-9]*)      n="${msg#subs: identified }"; ST_NOTE[8]="${n%% *} found" ;;
    "subs: in-scope "*)
      if [[ $msg =~ in-scope\ ([0-9]+)\ /\ out-of-scope\ ([0-9]+)\ /\ unresolved\ ([0-9]+) ]]; then
        S_SUBS_IN="${BASH_REMATCH[1]}"; S_SUBS_OUT="${BASH_REMATCH[2]}"
        ST_NOTE[8]="${BASH_REMATCH[1]} in/${BASH_REMATCH[2]} out"
      fi ;;
    "subs: complete"*) set_state 8 done ;;
    "==== Stage 0"*SKIPPED*)
      close_running; for i in 0 1 2; do set_state $i skip "-i xml"; done ;;
    "==== Stage 0"*) close_running ;;
    "==== Stage "[1-5]*)
      n="${msg:11:1}"; i=$((n+2)); close_running
      case "$msg" in
        *"(SKIPPED)"*)      set_state $i skip "skipped" ;;
        *UNAVAILABLE*)      set_state $i warn "missing" ;;
        *"WRONG BINARY"*)   set_state $i warn "wrong bin" ;;
        *"nothing to do"*)  set_state $i skip "no targets" ;;
        *)                  set_state $i run ;;
      esac ;;
    "==== TLS & security headers"*)
      close_running
      case "$msg" in
        *"(SKIPPED)"*)      set_state 9 skip "skipped" ;;
        *UNAVAILABLE*)      set_state 9 warn "no python3" ;;
        *)                  set_state 9 run ;;
      esac ;;
    "==== Stage JS"*) close_running; set_state 11 run ;;
    "JS sweep (resumed)"*) set_state 11 cached "resumed" ;;
    "JS sweep: off"*) set_state 11 skip "off" ;;
    "JS sweep: katana not found"*) set_state 11 warn "no katana" ;;
    "JS sweep: no live web URLs"*) set_state 11 done "no web" ;;
    "JS sweep: "[0-9]*" representative site"*)
      n="${msg#JS sweep: }"; ST_NOTE[11]="${n%% *} sites" ;;
    "JS sweep: host classes"*|"JS sweep: classes"*)
      # app=.. appliance=.. parked=.. unknown=.. -> compact a/ap/pk/u note
      if [[ $msg =~ app=([0-9]+)\ appliance=([0-9]+)\ parked=([0-9]+)\ unknown=([0-9]+) ]]; then
        ST_NOTE[11]="a${BASH_REMATCH[1]}/ap${BASH_REMATCH[2]}/pk${BASH_REMATCH[3]}/u${BASH_REMATCH[4]}"
      fi ;;
    "JS sweep: skipping "*" — "*" (JS crawl + DAST not run"*) : ;;
    "JS sweep: "[0-9]*" default/parked web page"*)
      n="${msg#JS sweep: }"; ST_NOTE[11]="${n%% *} parked" ;;
    "JS crawl "[0-9]*"/"[0-9]*" — "*)
      n="${msg#JS crawl }"; i="${n#*/}"; i="${i%% *}"
      ST_PCT[11]="$(pct "${n%%/*}" "$i")"; ST_NOTE[11]="crawl ${n%% *}" ;;
    "JS sweep: "[0-9]*" unique endpoint"*)
      n="${msg#JS sweep: }"; ST_NOTE[11]="${n%% *} endpoints" ;;
    "JS sweep: "[0-9]*" exposed secret"*)
      n="${msg#JS sweep: }"; set_state 11 done; ST_WARN[11]=1; ST_NOTE[11]="${n%% *} secret(s)" ;;
    "JS sweep: no exposed secrets"*) set_state 11 done; ST_NOTE[11]="no secrets" ;;
    "JS sweep: time budget"*) ST_WARN[11]=1; ST_NOTE[11]="budget hit (partial)" ;;
    # v3.6: web-depth stages. "Stage CMS"/"Stage CD" never match "Stage CN".
    "==== Stage CD"*)  close_running; set_state 18 run ;;
    "content scan: off"*)                        set_state 18 skip "off" ;;
    "content scan: feroxbuster not found"*)      set_state 18 warn "no feroxbuster" ;;
    "content scan: no wordlist"*|"content scan: wordlist not readable"*) set_state 18 warn "no wordlist" ;;
    "content scan: webdepth.py not found"*)      set_state 18 warn "no webdepth.py" ;;
    "content scan: cannot create"*)              set_state 18 warn "no dir" ;;
    "content scan: target selection failed"*)    set_state 18 warn "target error" ;;
    "content scan (resumed)"*)                   n="${msg#*reusing }"; set_state 18 cached "resumed, ${n%% *} path(s)" ;;
    "content scan: no live web URLs"*)           set_state 18 done "no web" ;;
    "content scan: no eligible web hosts"*)      set_state 18 done "no eligible hosts" ;;
    "content scan: "[0-9]*" host(s) · wordlist"*) n="${msg#content scan: }"; ST_NOTE[18]="${n%% *} host(s)" ;;
    "content scan: "[0-9]*" eligible host(s) exceeds"*) ST_WARN[18]=1 ;;
    "content scan: one directory needs"*)        ST_WARN[18]=1 ;;
    "content scan "[0-9]*"/"[0-9]*" — "*)
      # "i/n" = starting item i, so i-1 are finished
      n="${msg#content scan }"; i="${n#*/}"; i="${i%% *}"
      ST_PCT[18]="$(pct $(( ${n%%/*} - 1 )) "$i")"; ST_NOTE[18]="host ${n%% *}" ;;
    "content scan: result parsing failed"*)      ST_WARN[18]=1; ST_NOTE[18]="parse error" ;;
    "content scan: "[0-9]*" notable path(s)"*)
      n="${msg#content scan: }"; i="${msg#*; }"; set_state 18 done; ST_WARN[18]=1; ST_NOTE[18]="${n%% *} notable / ${i%% *} paths" ;;
    "content scan: "[0-9]*" path(s) found, none notable"*)
      n="${msg#content scan: }"; set_state 18 done "${n%% *} path(s), none notable" ;;
    "==== Stage CMS"*) close_running; set_state 19 run; CMS_NOTOOLS="" ;;
    "cms scan: off"*)                            set_state 19 skip "off" ;;
    "cms scan: webdepth.py not found"*)          set_state 19 warn "no webdepth.py" ;;
    "cms scan: cannot create"*)                  set_state 19 warn "no dir" ;;
    "cms scan: site selection failed"*)          set_state 19 warn "site error" ;;
    "cms scan (resumed)"*)                       n="${msg#*reusing }"; set_state 19 cached "resumed, ${n%% *} site(s)" ;;
    "cms scan: no live web URLs"*)               set_state 19 done "no web" ;;
    "cms scan: no WordPress, Drupal or Joomla"*) set_state 19 done "no CMS found" ;;
    "cms scan: "[0-9]*" CMS site(s) exceeds"*)   ST_WARN[19]=1 ;;
    "cms scan: "[0-9]*" CMS site(s) found but neither"*)
      n="${msg#cms scan: }"; CMS_NOTOOLS="${n%% *}"; ST_WARN[19]=1; ST_NOTE[19]="$CMS_NOTOOLS site(s), no scanners" ;;
    "cms scan: "[0-9]*" CMS site(s) · WPScan not installed · droopescan not installed"*) : ;;
    "cms scan: "[0-9]*" CMS site(s) · "*)       n="${msg#cms scan: }"; ST_NOTE[19]="${n%% *} site(s)" ;;
    "cms scan "[0-9]*"/"[0-9]*" — "*)
      # "i/n" = starting item i, so i-1 are finished
      n="${msg#cms scan }"; i="${n#*/}"; i="${i%% *}"
      ST_PCT[19]="$(pct $(( ${n%%/*} - 1 )) "$i")"; ST_NOTE[19]="site ${n%% *}" ;;
    "cms scan: "[0-9]*" finding(s) on "*)
      n="${msg#cms scan: }"; set_state 19 done; ST_WARN[19]=1; ST_NOTE[19]="${n%% *} finding(s)" ;;
    "cms scan: no findings on "*)
      # keep "no scanners" visible: an inventory-only run is not a clean pass
      if [ -n "$CMS_NOTOOLS" ]; then set_state 19 warn "$CMS_NOTOOLS site(s), no scanners"
      else set_state 19 done "no findings"; fi ;;
    "==== Stage CN"*) close_running; set_state 12 run ;;
    "crawl-to-nuclei (resumed)"*) set_state 12 cached "resumed" ;;
    "crawl-to-nuclei: off"*) set_state 12 skip "off" ;;
    "crawl-to-nuclei: nuclei unavailable"*) set_state 12 warn "no nuclei" ;;
    "crawl-to-nuclei: no crawled endpoints"*) set_state 12 done "no endpoints" ;;
    "crawl-to-nuclei: "[0-9]*" crawled endpoint(s) ->"*)
      n="${msg#crawl-to-nuclei: }"; ST_NOTE[12]="${n%% *} endpoints" ;;
    "crawl-to-nuclei: "[0-9]*" finding"*)
      n="${msg#crawl-to-nuclei: }"; set_state 12 done; ST_WARN[12]=1; ST_NOTE[12]="${n%% *} findings" ;;
    "crawl-to-nuclei: no findings"*) set_state 12 done "no findings" ;;
    "==== Stage DL"*) close_running; set_state 10 run ;;
    "default-login (resumed)"*) set_state 10 cached "resumed" ;;
    "default-login stage: off"*) set_state 10 skip "off" ;;
    "default-login stage: skipped"*) set_state 10 skip "templates off" ;;
    "default-login stage: nuclei unavailable"*) set_state 10 warn "no nuclei" ;;
    "default-login stage: no live web URLs"*) set_state 10 done "no web" ;;
    "default-login stage: no admin panels"*) set_state 10 done "0 panels" ;;
    "default-login stage: "[0-9]*" fingerprinted admin panel"*)
      n="${msg#default-login stage: }"; ST_NOTE[10]="${n%% *} panels" ;;
    "default-login "[0-9]*"/"[0-9]*" — "*)
      n="${msg#default-login }"; i="${n#*/}"; i="${i%% *}"
      ST_PCT[10]="$(pct "${n%%/*}" "$i")"; ST_NOTE[10]="panel ${n%% *}" ;;
    "default-login stage: "[0-9]*" VALID default credential"*)
      n="${msg#default-login stage: }"; set_state 10 done; ST_WARN[10]=1; ST_NOTE[10]="${n%% *} valid cred(s)" ;;
    "default-login stage: no default credentials accepted"*)
      set_state 10 done; ST_NOTE[10]="no default creds" ;;
    "gowitness: no Chrome/Chromium"*) ST_NOTE[5]="no browser" ;;
    "tlsx not found"*) ST_WARN[9]=1; ST_NOTE[9]="no tlsx, headers only" ;;
    "TLS checks: "[0-9]*)
      if [[ $msg =~ TLS\ checks:\ ([0-9]+)\ issue.*header\ checks:\ ([0-9]+)\ issue ]]; then
        ST_NOTE[9]="${BASH_REMATCH[1]} tls, ${BASH_REMATCH[2]} hdr"
      fi ;;
    "diff vs "*)
      if [[ $msg =~ findings\ \+([0-9]+)/-([0-9]+) ]]; then ST_NOTE[7]="+${BASH_REMATCH[1]}/-${BASH_REMATCH[2]} findings"; fi ;;
    "Exclusions: dropped "[0-9]*" open host:port"*) n="${msg#Exclusions: dropped }"; ST_NOTE[3]="${n%% *} excluded" ;;
    "==== Summary"*)
      close_running
      i=0; while [ $i -lt $NALL ]; do [ "${ST[i]}" = "pend" ] && set_state $i skip "-"; i=$((i+1)); done ;;

    "nmap: existing deep-scan output found"*)
      for i in 0 1 2; do set_state $i cached "resumed"; done ;;
    "nmap: existing port-scan output found"*)
      set_state 0 cached "resumed"; set_state 1 cached "resumed"; set_state 2 skip "ports.xml" ;;
    "Phase 1 — host discovery SKIPPED"*) set_state 0 skip "-Pn" ;;
    "Phase 1 — host discovery"*)          set_state 0 run ;;
    "Phase 1 — "[0-9]*)
      n="${msg#Phase 1 — }"; set_state 0 done "${n%% *} up" ;;
    "Phase 2 — no open ports"*)
      set_state 1 done "0 open"; set_state 2 skip "no ports" ;;
    "Phase 2 — "[0-9]*)
      n="${msg#Phase 2 — }"; set_state 1 done "${n%% *} open" ;;
    "Phase 2 — "*)  close_running; set_state 1 run ;;
    "Phase 3 — deep scan XML"*) set_state 2 done "" ;;
    "Phase 3 — "*)  close_running; set_state 2 run ;;
    "Deep scan produced no XML"*) set_state 2 warn "no xml" ;;

    *": existing output found, skipping"*)
      i="$(stage_idx "${msg%%:*}")"
      if [ "$i" -ge 0 ]; then [ "$i" -eq 7 ] && close_running; set_state "$i" cached "resumed"; fi ;;
    "nuclei (resumed)"*) set_state 6 cached "resumed" ;;
    "nuclei review: "*|"nuclei verify: no "*) ST_NOTE[6]="${ST_NOTE[6]%%, re-checking*}" ;;
    "httpx found "[0-9]*)         n="${msg#httpx found }";         ST_NOTE[4]="${n%% *} live" ;;
    "gowitness complete: "[0-9]*) n="${msg#gowitness complete: }"; ST_NOTE[5]="${n%% *} shots" ;;
    "nuclei complete: "[0-9]*)    n="${msg#nuclei complete: }";    ST_NOTE[6]="${n%% *} hits" ;;
    "nuclei incomplete: "*) set_state 6 warn "incomplete" ;;
    "nuclei ["*"]: "[0-9]*" target(s)"*)
      n="${msg#nuclei [}"; ST_NOTE[6]="${n%%]*} pass" ;;
    "nuclei watchdog: "*)
      i="$(running_idx)"; [ "$i" -ge 0 ] && { ST_WARN[i]=1; ST_NOTE[i]="stopped: stalled"; } ;;
    *"exited non-zero"*|*"returned no live services and logged errors"*)
      i="$(running_idx)"; [ "$i" -ge 0 ] && ST_WARN[i]=1 ;;
    "Client: "*)
      if [[ $msg =~ $RE_RUN ]]; then
        CLIENT="${BASH_REMATCH[1]}"; RUN="${BASH_REMATCH[2]}"; BASE="${BASH_REMATCH[3]}"
      fi ;;
  esac
  [ "$mk" = "[-]" ] && LAST_ERR="$msg"

  # ---- log pane entry ----
  case "$mk" in
    "[+]") col="$GR" ;; "[!]") col="$YL" ;; "[-]") col="$RD" ;; *) col="" ;;
  esac
  case "$msg" in
    "===="*) col="$BD$CY"; t=""; mk=""
             msg="${msg#==== }"; msg="${msg% ====}" ;;
    "  "*)   [ -z "$mk" ] && col="$DM" ;;
  esac
  # Shorten long paths for the narrow pane: drop the output base, ~ for $HOME.
  local pat tl="~"
  if [ -n "$BASE" ]; then pat="$BASE/"; msg="${msg//"$pat"/}"; fi
  if [ -n "${HOME:-}" ] && [ "$HOME" != "/" ]; then pat="$HOME"; msg="${msg//"$pat"/$tl}"; fi
  local severity=""
  case "$mk" in
    "[+]") severity="OK   " ;;
    "[!]") severity="WARN " ;;
    "[-]") severity="ERROR" ;;
    "[*]") severity="INFO " ;;
  esac
  local text="${t:+$t }${severity:+$severity  }$msg"
  [ "$UTF" -eq 0 ] && text="${text//[^[:print:]]/?}"
  log_add "$text" "$col"
}

# Read whatever the engine has appended to its console since last time.
read_new() {
  local l
  while IFS= read -r l <&4; do
    proc_line "$PARTIAL$l"; PARTIAL=""; LAST_OUT=$SECONDS; CON_LINES=$((CON_LINES+1))
  done
  [ -n "$l" ] && PARTIAL="$PARTIAL$l"
  return 0
}

# =============================================================================
#  Live counters (cheap: a few awk/find calls, every 2s)
# =============================================================================
cnt()   { if [ -f "$1" ]; then awk 'END{print NR+0}' "$1"; else echo 0; fi; }
uhost() { if [ -f "$1" ]; then awk -F: 'NF{h[$1]=1} END{n=0; for(k in h)n++; print n}' "$1"; else echo 0; fi; }
# Phase 2 records its engine and mode in phase2_engine.txt (e.g. "naabu SYN requested").
p2_engine_label() { printf '%s\n' "${PORT_ENGINE_LABEL:-naabu / nmap}"; }
ghost() { if [ -f "$1" ]; then awk '/^Host: /{h[$2]=1} END{n=0; for(k in h)n++; print n}' "$1"; else echo 0; fi; }
# Last "About NN.NN% done" from an nmap log (engine runs nmap --stats-every).
nmap_about() { [ -f "$1" ] || return 0; tail -c 3000 "$1" 2>/dev/null | awk '/About [0-9.]+% done/{ if (match($0, /About [0-9.]+%/)) { v=substr($0, RSTART+6, RLENGTH-7); p=int(v) } } END{ if (p != "") { if (p > 99) p = 99; print p } }'; }
pct()   { [ "$2" -gt 0 ] 2>/dev/null || { echo ""; return; }; local p=$(( $1 * 100 / $2 )); [ $p -gt 99 ] && p=99; echo $p; }

artifact_signature() {
  case "$OSTYPE" in
    darwin*|*bsd*) stat -f '%N:%i:%z:%m' "$@" ;;
    *)             stat -c '%n:%i:%s:%y' "$@" ;;
  esac
}

# ---- v3.5 live posture counter --------------------------------------------
# findings.json (deduped, written at the report stage) wins once it exists.
# Before that, every finding file is counted raw as it fills: the merged
# nuclei.jsonl (or its review/per-pass files while nuclei runs) plus each
# check stage's JSONL, JS secrets/parked pages and the subdomain pass.
count_findings() {
  local fj="${D_S:-}/findings.json" files=() f c signature
  if [ -n "${D_S:-}" ] && [ -s "$fj" ]; then
    signature="$(artifact_signature "$fj" 2>/dev/null)" || signature=""
    [ -n "$signature" ] && [ "$FINDINGS_SIGNATURE" = "$signature" ] && return 0
    FINDINGS_SIGNATURE="$signature"
    c="$(grep -oE '"(critical|high|medium|low|info)": [0-9]+' "$fj" 2>/dev/null | head -n 6 | awk -F'": ' '{gsub(/"/, "", $1); n[$1]=$2} END{printf "%d %d %d %d %d", n["critical"], n["high"], n["medium"], n["low"], n["info"]}')"
    set -- $c; F_CRIT=${1:-0}; F_HIGH=${2:-0}; F_MED=${3:-0}; F_LOW=${4:-0}; F_INFO=${5:-0}; F_MODE="final"; return 0
  fi
  [ -n "${D_U:-}" ] && [ -d "$D_U" ] || return 0
  if [ -s "$D_U/nuclei_review.jsonl" ]; then files+=( "$D_U/nuclei_review.jsonl" )
  elif [ -f "$D_U/nuclei.jsonl" ]; then files+=( "$D_U/nuclei.jsonl" )
  else
    for f in "$D_U"/nuclei_web*.jsonl "$D_U"/nuclei_net.jsonl "$D_U"/nuclei_all.jsonl; do [ -f "$f" ] && files+=( "$f" ); done
  fi
  for f in dl crawl udp netcheck svc dns bucket exposure content cms subs; do
    [ -f "$D_U/nuclei_$f.jsonl" ] && files+=( "$D_U/nuclei_$f.jsonl" )
  done
  for f in "${D_JS:-/nonexistent}/js_secrets.jsonl" "${D_JS:-/nonexistent}/parked.jsonl"; do [ -f "$f" ] && files+=( "$f" ); done
  [ "${#files[@]}" -gt 0 ] || return 0
  signature="$(artifact_signature "${files[@]}" 2>/dev/null)" || signature=""
  [ -n "$signature" ] && [ "$FINDINGS_SIGNATURE" = "$signature" ] && return 0
  FINDINGS_SIGNATURE="$signature"
  c="$(awk 'match($0, /"severity": ?"(critical|high|medium|low|info)"/) { v=substr($0,RSTART,RLENGTH); sub(/^"severity": ?"/, "", v); sub(/"$/, "", v); n[v]++ }
       END{printf "%d %d %d %d %d", n["critical"], n["high"], n["medium"], n["low"], n["info"]}' "${files[@]}" 2>/dev/null)"
  set -- $c; F_CRIT=${1:-0}; F_HIGH=${2:-0}; F_MED=${3:-0}; F_LOW=${4:-0}; F_INFO=${5:-0}; F_MODE="live"
}
# ---- v3.5 alerts (engine alert(): fallback / missing / budget / timeout / scope)
read_alerts() {
  local f="${D_S:-}/alerts.log"
  [ -n "${D_S:-}" ] && [ -f "$f" ] || return 0
  AL_N=$(awk 'END{print NR+0}' "$f")
  if [ "$AL_N" -gt 0 ]; then
    AL_KIND="$(tail -n 1 "$f" | cut -f2)"; AL_LAST="$(tail -n 1 "$f" | cut -f3-)"
  fi
}
# ---- v3.5 scope guard verdict (<summary>/scope_guard.txt; console as fallback)
read_scope_guard() {
  local f="${D_S:-}/scope_guard.txt" l st
  [ -n "${D_S:-}" ] && [ -s "$f" ] || return 0
  # the most severe verdict wins: refused > ok > off
  if grep -q '^refused' "$f" 2>/dev/null; then
    l="$(grep '^refused' "$f" | tail -n 1)"; st=refused
    SG_BAD="$(awk 'NR>1 && $0 !~ /^(ok|off|refused)\t/' "$f" | head -n 200 | tr '\n' ' ')"
  elif grep -q '^ok' "$f" 2>/dev/null; then l="$(grep '^ok' "$f" | tail -n 1)"; st=ok
  else l="$(tail -n 1 "$f")"; st=off; fi
  SG_STATE="$st"; SG_SRC="$(printf '%s' "$l" | cut -f2)"; SG_DETAIL="$(printf '%s' "$l" | cut -f3-)"
}

refresh_data() {
  [ -n "$BASE" ] || return 0
  local p="$BASE/${CLIENT}"
  local ND="${p}_nmap_${RUN}" PD="${p}_parse_${RUN}" HD="${p}_httpx_${RUN}"
  local GD="${p}_gowitness_${RUN}" UD="${p}_nuclei_${RUN}"
  SUMDIR="${p}_summary_${RUN}"
  D_N="$ND"; D_P="$PD"; D_H="$HD"; D_G="$GD"; D_U="$UD"; D_S="$SUMDIR"; D_SUB="${p}_subs_${RUN}"; D_T="${p}_tls_${RUN}"; D_JS="${p}_js_${RUN}"
  D_CD="${p}_content_${RUN}"; D_CMS="${p}_cms_${RUN}"
  if [ -f "$ND/phase2_engine.txt" ] && { [ -z "$PORT_ENGINE_LABEL" ] || [ "${ST[1]}" = run ]; }; then
    IFS= read -r PORT_ENGINE_LABEL < "$ND/phase2_engine.txt"
  fi

  local TA="$PD/targets_all.txt"
  if   [ -f "$ND/live_hosts.txt" ]; then S_HOSTS=$(cnt "$ND/live_hosts.txt")
  elif [ -f "$TA" ];                then S_HOSTS=$(uhost "$TA")
  elif [ -f "$ND/open_pairs.txt" ]; then S_HOSTS=$(uhost "$ND/open_pairs.txt"); fi
  if   [ -f "$ND/hosts_open.txt" ]; then S_OPENH=$(cnt "$ND/hosts_open.txt")
  elif [ -f "$TA" ];                then S_OPENH=$(uhost "$TA"); fi
  if   [ -f "$TA" ];                then S_PORTS=$(cnt "$TA")
  elif [ -f "$ND/open_pairs.txt" ]; then S_PORTS=$(cnt "$ND/open_pairs.txt"); fi
  if   [ -f "$HD/httpx_urls.txt" ]; then S_WEB=$(cnt "$HD/httpx_urls.txt")
  elif [ -f "$HD/httpx.txt" ];      then S_WEB=$(cnt "$HD/httpx.txt"); fi
  if [ -d "$GD" ] && { [ "$SHOTS_SETTLED" -eq 0 ] || [ "${ST[5]}" = run ] || [ "${ST[8]}" = run ]; }; then
    S_SHOTS=$(find "$GD" -type f \( -name '*.jpeg' -o -name '*.jpg' -o -name '*.png' \) 2>/dev/null | wc -l | tr -d ' ')
    case "${ST[5]}" in done|warn|cached|skip|fail) SHOTS_SETTLED=1 ;; esac
  fi

  # subdomain discovery counts (external profile + --domains).
  if [ "$SUBS_ON" -eq 1 ]; then
    local SD="${p}_subs_${RUN}"
    [ -f "$SD/in_scope.txt" ]     && S_SUBS_IN=$(cnt "$SD/in_scope.txt")
    [ -f "$SD/out_of_scope.txt" ] && S_SUBS_OUT=$(cnt "$SD/out_of_scope.txt")
  fi

  # nuclei severities: "severity":"x" (JSONL output) or the first [x] tag
  # (text output). While nuclei runs, the per-pass files hold the findings.
  local nfiles=() candidate signature
  # (engine v4.4 writes each pass as nuclei_<pass>.jsonl while it runs and
  # merges them into nuclei.txt at the end; older engines wrote .txt as they went)
  if [ -f "$UD/nuclei.txt" ]; then nfiles+=( "$UD/nuclei.txt" )
  else
    for candidate in "$UD"/nuclei_web*.jsonl "$UD"/nuclei_net.jsonl "$UD"/nuclei_all.jsonl; do
      [ -f "$candidate" ] && nfiles+=( "$candidate" )
    done
    if [ "${#nfiles[@]}" -eq 0 ]; then
      for candidate in "$UD"/nuclei_web*.txt "$UD"/nuclei_net.txt "$UD"/nuclei_all.txt; do
        [ -f "$candidate" ] && nfiles+=( "$candidate" )
      done
    fi
  fi
  if [ "${#nfiles[@]}" -gt 0 ]; then
    local sev
    signature="$(artifact_signature "${nfiles[@]}" 2>/dev/null)" || signature=""
    if [ -z "$signature" ] || [ "$NUC_SIGNATURE" != "$signature" ]; then
      NUC_SIGNATURE="$signature"
      sev="$(awk '{ if (match($0, /"severity": ?"(critical|high|medium|low|info)"/)) { v=substr($0,RSTART,RLENGTH); sub(/^"severity": ?"/, "", v); sub(/"$/, "", v); c[v]++ }
               else if (match($0, /\[(critical|high|medium|low|info)\]/)) c[substr($0,RSTART+1,RLENGTH-2)]++ }
             END { printf "%d %d %d %d %d", c["critical"], c["high"], c["medium"], c["low"], c["info"] }' "${nfiles[@]}" 2>/dev/null)"
      set -- $sev
      N_CRIT=${1:-0}; N_HIGH=${2:-0}; N_MED=${3:-0}; N_LOW=${4:-0}; N_INFO=${5:-0}
    fi
  fi
  count_findings
  read_alerts
  read_scope_guard

  # Progress for whichever stage is running.
  local r tot done_n line
  r="$(running_idx)"
  case "$r" in
    0) ST_NOTE[0]="$(awk '/Status: Up/{n++} END{print n+0}' "$ND/discovery.gnmap" 2>/dev/null || echo 0) up" ;;
    1) if [ -f "$ND/live_hosts.txt" ]; then tot=$(cnt "$ND/live_hosts.txt"); else tot=0; fi
       if [ ! -f "$ND/ports.gnmap" ] && [ -f "$ND/phase2_naabu.json" ]; then
         # naabu (v4.14) writes JSON as it goes; the gnmap only appears at the end.
         done_n=$(awk 'match($0, /"ip":"[^"]*"/){h[substr($0,RSTART,RLENGTH)]=1} END{n=0; for(k in h)n++; print n}' "$ND/phase2_naabu.json" 2>/dev/null || echo 0)
         ST_PCT[1]=""; ST_NOTE[1]="naabu: $done_n host(s) w/ open ports"
       else
         done_n=$(ghost "$ND/ports.gnmap"); ST_PCT[1]="$(pct "$done_n" "$tot")"
         line="$(nmap_about "$ND/ports.log")"; [ -n "$line" ] && ST_PCT[1]="$line"
         ST_NOTE[1]="$done_n hosts"
       fi ;;
    2) tot=$(cnt "$ND/hosts_open.txt")
       # v4.14: phase 3 runs per port-set group (deep_g<N>.gnmap), merged at the end.
       if [ -f "$ND/deep.gnmap" ]; then done_n=$(ghost "$ND/deep.gnmap")
       else done_n=$(cat "$ND"/deep_g*.gnmap 2>/dev/null | awk '/^Host: /{h[$2]=1} END{n=0; for(k in h)n++; print n}'); fi
       ST_PCT[2]="$(pct "$done_n" "$tot")"; ST_NOTE[2]="$done_n/$tot"
       line="$(nmap_about "$ND/deep.log")"; [ -n "$line" ] && ST_PCT[2]="$line" ;;
    10) local dtot=0 dhit=0
        [ -f "$UD/dl_panels.tsv" ] && dtot=$(cnt "$UD/dl_panels.tsv")
        [ -f "$UD/nuclei_dl.jsonl" ] && dhit=$(cnt "$UD/nuclei_dl.jsonl")
        if [ "$dhit" -gt 0 ]; then ST_NOTE[10]="$dtot panel(s), $dhit valid cred(s)"
        else ST_NOTE[10]="$dtot panel(s)"; fi ;;
    11) local jep=0 jsec=0 jcls="" jclsf="$D_JS/hostclass.tsv"
        [ -f "$jclsf" ] || jclsf="$D_JS/classify.tsv"
        [ -f "$D_JS/endpoints.txt" ] && jep=$(cnt "$D_JS/endpoints.txt")
        [ -f "$D_JS/js_secrets.txt" ] && jsec=$(cnt "$D_JS/js_secrets.txt")
        if [ -f "$jclsf" ]; then
          jcls="$(awk -F'\t' '{c[$2]++} END{printf "a%d/ap%d/pk%d/u%d", c["app"]+0, c["appliance"]+0, c["parked"]+0, c["unknown"]+0}' "$jclsf" 2>/dev/null)"
        fi
        if [ "$jsec" -gt 0 ]; then ST_NOTE[11]="$jep endpoint(s), $jsec secret(s)${jcls:+ · $jcls}"
        elif [ "$jep" -gt 0 ]; then ST_NOTE[11]="$jep endpoint(s)${jcls:+ · $jcls}"
        elif [ -n "$jcls" ]; then ST_NOTE[11]="$jcls"; fi ;;
    12) local ctgt=0
        [ -f "$UD/crawl_targets.txt" ] && ctgt=$(cnt "$UD/crawl_targets.txt")
        [ "$ctgt" -gt 0 ] && ST_NOTE[12]="$ctgt endpoint(s) (app hosts)" ;;
    18) local cdone=0 ctot=0 chit=0
        [ -f "$D_CD/targets.txt" ] && ctot=$(cnt "$D_CD/targets.txt")
        cdone=$(ls "$D_CD/ferox"/*.ok 2>/dev/null | wc -l | tr -d ' ')
        [ "$ctot" -gt 0 ] && ST_PCT[18]="$(pct "$cdone" "$ctot")"
        chit=$(cat "$D_CD/ferox"/*.jsonl 2>/dev/null | grep -c '"type":"response"' || true)
        [ "$ctot" -gt 0 ] && ST_NOTE[18]="$cdone/$ctot host(s), ${chit:-0} raw hit(s)" ;;
    19) local stot=0 sinv=0 sf=0
        [ -f "$D_CMS/cms_sites.tsv" ] && stot=$(cnt "$D_CMS/cms_sites.tsv")
        [ -f "$D_CMS/cms_inventory.tsv" ] && sinv=$(cnt "$D_CMS/cms_inventory.tsv")
        [ -f "$D_U/nuclei_cms.jsonl" ] && sf=$(cnt "$D_U/nuclei_cms.jsonl")
        [ "$stot" -gt 0 ] && ST_NOTE[19]="$sinv/$stot site(s), $sf finding(s)" ;;
    13|14|15|16|17) local cf cn
        case "$r" in 13) cf=udp ;; 14) cf=netcheck ;; 15) cf=svc ;; 16) cf=dns ;; *) cf=bucket ;; esac
        cn=0; [ -f "$UD/nuclei_$cf.jsonl" ] && cn=$(cnt "$UD/nuclei_$cf.jsonl")
        ST_NOTE[r]="$cn finding(s) so far" ;;
    4) ST_NOTE[4]="$(cnt "$HD/httpx.txt") live" ;;
    5) ST_PCT[5]=""; ST_NOTE[5]="${S_SHOTS/#-/0} cap" ;;
    6) nuc_stats
       ST_PCT[6]=""
       if [ -n "$NUC_PCT" ]; then ST_PCT[6]="$NUC_PCT"; [ "${ST_PCT[6]}" -gt 99 ] && ST_PCT[6]=99; fi
       ST_NOTE[6]="$(( N_CRIT + N_HIGH + N_MED + N_LOW + N_INFO )) hits"
       case "$NUC_FILE" in *verify*) [ -f "$SUMDIR/.done/nuclei.verify" ] || ST_NOTE[6]="${ST_NOTE[6]}, re-checking crit/high" ;; esac ;;
  esac
  LAST_REFRESH=$SECONDS
}

# Latest nuclei -stats line from the newest nuclei*.err (web/net/all/subs
# pass). With -jsonl nuclei prints it as JSON ({"requests":"N","total":"M",
# "rps":"R","errors":"E","percent":"P",...}); otherwise as text ("Requests:
# N/M (P%)"). Both are parsed. nuclei keeps printing it even when stuck, so
# what matters is whether the request COUNTER moves: NUC_CHG = last change.
# Also derives NUC_ETA (seconds, from the remaining requests / rps) and
# NUC_ERRP (errors as % of requests).
NUC_ETA=""; NUC_ERRP=""; NUC_DUR=""; NUC_FILE=""
jnum() { [[ $1 =~ \"$2\":\"?([0-9]+) ]] && echo "${BASH_REMATCH[1]}"; }
nuc_stats() {
  local f line v
  [ -n "$D_U" ] && [ -d "$D_U" ] || return 0
  f="$(ls -t "$D_U"/nuclei*.err 2>/dev/null | head -1)"
  [ -n "$f" ] || return 0
  if [ "$f" != "$NUC_FILE" ]; then   # a new pass started: reset
    NUC_FILE="$f"; NUC_REQ=""; NUC_TOT=""; NUC_PCT=""; NUC_RPS=""; NUC_ERRS=""
    NUC_MATCH=""; NUC_ETA=""; NUC_ERRP=""; NUC_DUR=""; NUC_CHG=$SECONDS
  fi
  line="$(tail -c 6000 "$f" 2>/dev/null | tr '\r' '\n' | awk '/Requests: [0-9]|"requests":/{l=$0} END{print l}')"
  [ -n "$line" ] || return 0
  local req="" tot="" p=""
  case "$line" in
    *'"requests":'*)
      req="$(jnum "$line" requests)"; tot="$(jnum "$line" total)"; p="$(jnum "$line" percent)"
      NUC_RPS="$(jnum "$line" rps)"; NUC_ERRS="$(jnum "$line" errors)"; NUC_MATCH="$(jnum "$line" matched)"
      [[ $line =~ \"duration\":\"([0-9:]+)\" ]] && NUC_DUR="${BASH_REMATCH[1]}" ;;
    *)
      if [[ $line =~ Requests:\ ([0-9]+)/([0-9]+)\ \(([0-9]+)%\) ]]; then
        req="${BASH_REMATCH[1]}"; tot="${BASH_REMATCH[2]}"; p="${BASH_REMATCH[3]}"
      fi
      [[ $line =~ Matched:\ ([0-9]+) ]] && NUC_MATCH="${BASH_REMATCH[1]}"
      [[ $line =~ RPS:\ ([0-9]+) ]]     && NUC_RPS="${BASH_REMATCH[1]}"
      [[ $line =~ Errors:\ ([0-9]+) ]]  && NUC_ERRS="${BASH_REMATCH[1]}"
      [[ $line =~ ^\[([0-9:]+)\] ]]     && NUC_DUR="${BASH_REMATCH[1]}" ;;
  esac
  if [ -n "$req" ]; then
    if [ "$req" != "$NUC_REQ" ]; then NUC_CHG=$SECONDS; LAST_OUT=$SECONDS; fi
    NUC_REQ="$req"; NUC_TOT="$tot"; NUC_PCT="$p"
    [ -z "$NUC_PCT" ] && [ "${tot:-0}" -gt 0 ] && NUC_PCT=$(( req * 100 / tot ))
    if [ "${NUC_RPS:-0}" -gt 0 ] && [ "${tot:-0}" -ge "$req" ]; then NUC_ETA=$(( (tot - req) / NUC_RPS )); else NUC_ETA=""; fi
    if [ "$req" -gt 0 ] && [ -n "$NUC_ERRS" ]; then NUC_ERRP=$(( NUC_ERRS * 100 / req )); [ $NUC_ERRP -gt 100 ] && NUC_ERRP=100; fi
  fi
  return 0
}
# 8612108 -> 8.61M, 1332224 -> 1.33M, 45120 -> 45.1k
fmt_num() {
  local n=${1:-0}
  if   [ "$n" -ge 1000000 ]; then printf '%d.%02dM' $((n/1000000)) $((n%1000000/10000))
  elif [ "$n" -ge 10000 ];   then printf '%d.%dk' $((n/1000)) $((n%1000/100))
  else printf '%d' "$n"; fi
}

# ---- views 2 & 3: header lines (VH) + scrollable body lines (VB) -------------
vh() { VH_TXT[VH_N]="$1"; VH_COL[VH_N]="${2:-}"; VH_N=$((VH_N+1)); }
vb() { VB_TXT[VB_N]="$1"; VB_COL[VB_N]="${2:-}"; VB_N=$((VB_N+1)); }
line_col() {   # colour for a tool log line
  case "$1" in
    *"Requests:"*|*'"requests":'*|*"% done"*|"(latest)"*) echo "$CY"; return ;;
  esac
  case "$1" in
    *[Ee][Rr][Rr][Oo][Rr]*|*[Ff][Aa][Tt][Aa][Ll]*|*panic*|*"[FTL]"*|*"[ERR]"*|*[Ff]ailed*|*refused*|*"timed out"*|*[Ww]atchdog*) echo "$RD" ;;
    *"[WRN]"*|*[Ww]arn*|*timeout*) echo "$YL" ;;
    *"Requests:"*|*"% done"*) echo "$CY" ;;
    *) echo "" ;;
  esac
}
stage_dir() {
  case "$1" in 0|1|2) echo "$D_N" ;; 3) echo "$D_P" ;; 4) echo "$D_H" ;; 5) echo "$D_G" ;;
               6|10|12) echo "$D_U" ;; 7) echo "$D_S" ;; 8) echo "$D_SUB" ;; 11) echo "$D_JS" ;;
               18) echo "$D_CD" ;; 19) echo "$D_CMS" ;; *) echo "" ;; esac
}
# The log the running stage's tool writes to: newest .log/.err in its folder
# (nuclei/httpx/gowitness/nmap all log there); run.log / console otherwise.
pick_proc_file() {
  local r d f=""
  r="$(running_idx)"
  if [ "$r" -ge 0 ]; then
    d="$(stage_dir "$r")"
    case "$r" in
      0) f="$D_N/discovery.log" ;; 1) f="$D_N/ports.log" ;; 2) f="$D_N/deep.log" ;;
      *) [ -n "$d" ] && [ -d "$d" ] && f="$(ls -t "$d"/*.err "$d"/*.log "$d"/*/*.err "$d"/*/*.log 2>/dev/null | head -1)" ;;
    esac
  fi
  [ -n "$f" ] && [ -f "$f" ] || { [ -n "$D_S" ] && [ -f "$D_S/run.log" ] && f="$D_S/run.log"; }
  [ -n "$f" ] && [ -f "$f" ] || f="$CON"
  echo "$f"
}
stat_desc() {
  case "$1" in
    R*) echo "R running (on CPU)" ;;
    S*) echo "S sleeping (waiting on network/IO, normal for scanners)" ;;
    D*) echo "D blocked on disk/IO" ;;
    T*) echo "T STOPPED (suspended)" ;;
    Z*) echo "Z zombie (exited)" ;;
    I*) echo "I idle" ;;
    *)  echo "${1:-?}" ;;
  esac
}
# Engine + descendants as "pid stat time args", indented by depth.
proc_tree_lines() {
  ps -A -o pid= -o ppid= -o stat= -o time= -o args= 2>/dev/null | awk -v root="$EPID" -v w="$(( COLS - 14 ))" '
    { pid=$1; pp[pid]=$2; st[pid]=$3; tm[pid]=$4; a=$0
      sub(/^[ \t]*[0-9]+[ \t]+[0-9]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, "", a); args[pid]=a; order[++n]=pid }
    END {
      if (!(root in pp)) exit
      dep[root]=0; changed=1
      while (changed) { changed=0; for (k in pp) if (!(k in dep) && (pp[k] in dep)) { dep[k]=dep[pp[k]]+1; changed=1 } }
      out(root)
    }
    function out(p,   i, ind, line) {
      ind=""; for (i=0; i<dep[p]; i++) ind=ind "  "
      line=sprintf("%s%s %s %s %s", ind, p, st[p], tm[p], args[p])
      print substr(line, 1, w)
      for (i=1; i<=n; i++) if (pp[order[i]]==p && order[i]!=p) out(order[i])
    }'
}

build_proc_view() {
  local W=$COLS r st="" et="" args="" sz age c w k
  VH_N=0; VB_N=0
  r="$(running_idx)"
  if [ "$r" -ge 0 ]; then
    vh " PROCESS  $G_RUN ${ST_NAME[r]} $G_DOT stage running $(fmt_dur $(( SECONDS - ${ST_T0[r]:-$SECONDS} )))" "$BD$YL"
  elif [ "$RUN_STATE" = "run" ]; then vh " PROCESS  (engine between stages)" "$BD"
  else vh " PROCESS  (run finished $G_DOT showing the last log)" "$BD"; fi
  if [ "$RUN_STATE" = "run" ] && [ -n "$TOOL_PID" ] && kill -0 "$TOOL_PID" 2>/dev/null; then
    st="$(ps -o stat= -p "$TOOL_PID" 2>/dev/null | tr -d ' ')"
    et="$(ps -o etime= -p "$TOOL_PID" 2>/dev/null | tr -d ' ')"
    args="$(ps -o args= -p "$TOOL_PID" 2>/dev/null)"
    c=""; case "$st" in T*|Z*|D*) c="$RD" ;; esac
    vh " $TOOL_NAME $G_DOT pid $TOOL_PID $G_DOT state $(stat_desc "$st") $G_DOT up $et $G_DOT cpu $(fmt_cpu "$TOOL_CPU") $G_DOT $NPROC procs in tree" "$c"
    w=$(( W - 9 )); k=0
    while [ -n "$args" ] && [ $k -lt 3 ]; do
      if [ $k -eq 0 ]; then vh "   cmd  ${args:0:$w}" "$DM"; else vh "        ${args:0:$w}" "$DM"; fi
      args="${args:$w}"; k=$((k+1))
    done
  elif [ "$RUN_STATE" = "run" ]; then
    vh " no tool process right now $G_DOT engine pid $EPID $([ "$ENGINE_UP" -eq 1 ] && echo alive || echo gone)" "$DM"
  fi
  # The engine's whole process tree (shell helpers included), so a step that
  # isn't a scanner (go env, getent, a slow glob …) is visible too.
  if [ "$RUN_STATE" = "run" ] && [ "$ENGINE_UP" -eq 1 ]; then
    local tl k=0
    while IFS= read -r tl; do
      [ $k -ge 6 ] && { vh "          $G_ELL" "$DM"; break; }
      if [ $k -eq 0 ]; then vh " tree     $tl" "$DM"; else vh "          $tl" "$DM"; fi
      k=$((k+1))
    done < <(proc_tree_lines)
  fi
  local csz; csz=$(wc -c < "$CON" 2>/dev/null | tr -d ' ')
  vh " console  ${csz:-0} bytes written by the engine $G_DOT $CON_LINES line(s) read $G_DOT $CON" "$DM"
  if [ "$CON_LINES" -eq 0 ] && [ -s "${TRACE:-}" ]; then
    vh " trace    engine setup, last lines ($TRACE):" "$DM"
    while IFS= read -r tl; do vh "          $tl" "$DM"; done < <(tail -n 4 "$TRACE" 2>/dev/null | cut -c1-200)
  fi
  if [ -n "$NUC_REQ" ] && { [ "$r" -eq 6 ] || [ "$r" -eq 8 ] || [ "$TOOL_NAME" = "nuclei" ]; }; then
    age=$(( SECONDS - NUC_CHG ))
    if [ $age -ge "$STALL_CRIT" ]; then c="$BRD"; elif [ $age -ge "$STALL_WARN" ]; then c="$YL"; else c="$GR"; fi
    local eta="?"; [ -n "$NUC_ETA" ] && eta="$(fmt_dur "$NUC_ETA")"
    vh " nuclei   ${NUC_FILE##*/} $G_DOT requests $(fmt_num "$NUC_REQ")/$(fmt_num "$NUC_TOT") (${NUC_PCT:-?}%) $G_DOT ${NUC_RPS:-?} req/s $G_DOT ETA $eta $G_DOT running ${NUC_DUR:-?} $G_DOT matched ${NUC_MATCH:-0}" "$c"
    local ec=""; [ "${NUC_ERRP:-0}" -ge 30 ] && ec="$YL"
    vh "          errors $(fmt_num "${NUC_ERRS:-0}") (${NUC_ERRP:-?}% of requests) $G_DOT request counter last moved $(fmt_dur $age) ago" "$ec"
    # Verdict: stuck (counter frozen) vs slow (moving, but a long ETA).
    if [ $age -ge "$STALL_WARN" ]; then
      vh " verdict  STUCK? the request counter hasn't moved for $(fmt_dur $age). The engine's watchdog stops nuclei after --nuclei-stall minutes." "$BRD"
    elif [ -n "$NUC_ETA" ] && [ "$NUC_ETA" -ge 21600 ]; then
      vh " verdict  RUNNING but SLOW: about $(fmt_dur "$NUC_ETA") left at ${NUC_RPS} req/s. Narrow the scope, raise --rl, or try --nuclei-auto." "$YL"
    else
      vh " verdict  RUNNING: the request counter is moving." "$GR"
    fi
    [ "${NUC_ERRP:-0}" -ge 30 ] && vh "          high error rate: many targets aren't answering (closed/filtered ports, or http templates on non-web services)." "$YL"
  fi
  PF="$(pick_proc_file)"
  sz=$(wc -c < "$PF" 2>/dev/null | tr -d ' '); sz=${sz:-0}
  if [ "$sz" != "$PF_SIZE" ]; then PF_SIZE=$sz; PF_CHG=$SECONDS; fi
  local shown="$PF"; [ -n "$BASE" ] && shown="${PF#"$BASE"/}"; [ "$PF" = "$CON" ] && shown="engine console"
  vh " log      $shown $G_DOT grew $(fmt_dur $(( SECONDS - PF_CHG ))) ago" "$DM"
  vh "${HLINE:0:$((W-2))}" "$DM"
  local l
  while IFS= read -r l; do vb "$l" "$(line_col "$l")"; done < <(
    tail -n 400 "$PF" 2>/dev/null | tr '\r' '\n' | awk '
      { gsub(/\033\[[0-9;]*[A-Za-z]/, "") }
      /Requests: [0-9]+\/[0-9]+/ || /"requests":/ { last = $0; next }   # collapse nuclei stats spam
      NF { print }
      END { if (last != "") print "(latest) " last }' | tail -n 300)
  [ $VB_N -eq 0 ] && vb "  (no output yet)" "$DM"
  return 0
}
# Error/warning lines from every tool log of this run (+ engine [-]/watchdog).
ERR_RE='error|fatal|panic|\[ftl\]|\[err\]|failed|refused|timed out|could not|unable to|permission denied|watchdog|exit=[1-9]'
collect_errors() {
  local d
  ERR_LINES=""
  [ -n "$BASE" ] && [ -n "$RUN" ] || return 0
  ERR_LINES="$( {
    for d in "$D_SUB" "$D_N" "$D_P" "$D_H" "$D_G" "$D_U" "$D_S"; do
      [ -d "$d" ] || continue
      find "$d" -maxdepth 2 -type f \( -name '*.err' -o -name '*.log' \) ! -name console.log 2>/dev/null
    done | while IFS= read -r f; do
      tr '\r' '\n' < "$f" 2>/dev/null | grep -iE "$ERR_RE" 2>/dev/null \
        | grep -vE 'Requests: [0-9]+/|"requests":|^CMD: |-etags ' | tail -n 100 \
        | sed "s#^#$(basename "$(dirname "$f")" | sed 's/_[0-9]\{8\}_[0-9]\{6\}$//')/$(basename "$f"): #"
    done
    # engine-level failures and watchdog stops from the console
    local src="$CON"; [ -f "$src" ] || src="${CON_SAVED:-}"
    [ -n "$src" ] && [ -f "$src" ] && grep -E '\[-\]|watchdog|exited non-zero' "$src" 2>/dev/null | tail -n 50 | sed 's#^#engine: #'
    } | tail -n 300)"
  ERR_N=0; [ -n "$ERR_LINES" ] && ERR_N=$(printf '%s\n' "$ERR_LINES" | awk 'END{print NR}')
  ERR_AT=$SECONDS
}
build_err_view() {
  local l
  VH_N=0; VB_N=0
  collect_errors
  vh " ERRORS & WARNINGS  $G_DOT $ERR_N line(s) from this run's tool logs $G_DOT newest at the bottom" "$BD"
  vh " folder/file: line  (nuclei progress spam and command lines are filtered out)" "$DM"
  if [ -n "$D_U" ] && [ -d "$D_U" ]; then
    local un
    un="$(cat "$D_U"/nuclei*.err 2>/dev/null | grep -c 'unresponsive' 2>/dev/null)"
    [ "${un:-0}" -gt 0 ] && vh " nuclei recorded $un unresponsive skip notices; see nuclei*.err" "$YL"
  fi
  vh "${HLINE:0:$((COLS-2))}" "$DM"
  if [ -n "$ERR_LINES" ]; then
    while IFS= read -r l; do vb "$l" "$(line_col "$l")"; done <<< "$ERR_LINES"
  else
    vb "  no errors found so far" "$GR"
  fi
  return 0
}
# ---- v3.5 view 4: activity.log tail (what ran, against what, exit code) -----
build_act_view() {
  VH_N=0; VB_N=0
  local f="${D_S:-}/activity.log" n=0 bad=0 to=0
  if [ -n "${D_S:-}" ] && [ -f "$f" ]; then
    n=$(grep -vc '^#' "$f" 2>/dev/null); n=${n:-0}
    bad=$(awk -F'\t' '!/^#/ && $7 != "0" && $7 != "124" {c++} END{print c+0}' "$f")
    to=$(awk -F'\t' '!/^#/ && $7 == "124" {c++} END{print c+0}' "$f")
  fi
  vh " ACTIVITY  $G_DOT activity.log (SOC audit trail) $G_DOT $n command(s), $bad non-zero exit, $to timed out $G_DOT src ${CTX_SRC:-?}" "$BD"
  vh " time      dur   exit stage          target                    command" "$DM"
  vh "${HLINE:0:$((COLS-2))}" "$DM"
  if [ "$n" -gt 0 ]; then
    local st en du src stg tgt ex cmd col t
    while IFS="$(printf '\t')" read -r st en du src stg tgt ex cmd; do
      case "$st" in \#*|"") continue ;; esac
      t="${st#*T}"; t="${t:0:8}"
      case "$ex" in 0) col="" ;; 124) col="$YL" ;; *) col="$RD" ;; esac
      local c0="${cmd%% *}" crest=""; [ "$c0" = "$cmd" ] || crest=" ${cmd#* }"; cmd="${c0##*/}$crest"   # tool name, not its full path
      vb "$(printf '%-8s %5ss %4s  %-14.14s %-25.25s %s' "$t" "$du" "$ex" "$stg" "$tgt" "$cmd")" "$col"
    done < <(grep -v '^#' "$f" | tail -n 400)
  else
    vb "  no commands recorded yet" "$DM"
  fi
  return 0
}
# ---- v3.5 view 5: scope guard verdict + alerts (fallbacks, missing tools,
# budgets/timeouts) — the things that change what the run actually covered.
build_alert_view() {
  VH_N=0; VB_N=0
  vh " ALERTS & SCOPE  $G_DOT what changed this run's coverage $G_DOT $AL_N alert(s)" "$BD"
  vh "${HLINE:0:$((COLS-2))}" "$DM"
  vb "SCOPE" "$BD"
  case "$SG_STATE" in
    refused) vb "  $G_ALERT scope guard REFUSED the run (${SG_SRC:-scope}): ${SG_DETAIL:-out-of-profile targets}" "$BRD"
             local tk; for tk in $SG_BAD; do vb "      $tk" "$RD"; done
             vb "  Fix the scope, or re-run with $([ "$PROFILE" = external ] && echo --allow-private || echo --allow-public) if these are authorized." "$YL" ;;
    ok)      vb "  scope guard: ok ($SG_SRC) $G_DOT $SG_DETAIL" "$GR" ;;
    off)     vb "  scope guard: OFF ($SG_DETAIL) for $SG_SRC" "$YL" ;;
    *)       vb "  scope guard: not run yet (or nmap was resumed from an earlier run)" "$DM" ;;
  esac
  [ -n "$S_EXCL_DROP" ] && vb "  --exclude: $S_EXCL_DROP open host:port target(s) dropped as do-not-touch" "$([ "$S_EXCL_DROP" -gt 0 ] && echo "$YL")"
  if [ "$SUBS_ON" -eq 1 ] && [ "$S_SUBS_OUT" != "-" ]; then
    vb "  subdomains out of scope (not scanned): $S_SUBS_OUT  ($D_SUB/out_of_scope.txt)" "$YL"
    [ -n "$D_SUB" ] && [ -s "$D_SUB/out_of_scope.txt" ] && while IFS="$(printf '\t')" read -r a b c; do vb "      $a  ${b:+($b)} ${c:-}" "$DM"; done < <(head -n 15 "$D_SUB/out_of_scope.txt")
  fi
  vb "" ""
  vb "ALERTS  (fallback = a different method than planned, missing = check skipped, budget/timeout = stage cut short)" "$BD"
  local f="${D_S:-}/alerts.log"
  if [ "$AL_N" -gt 0 ] && [ -f "$f" ]; then
    local at ak am col
    while IFS="$(printf '\t')" read -r at ak am; do
      case "$ak" in scope) col="$BRD" ;; missing) col="$YL" ;; timeout|budget) col="$YL" ;; *) col="$CY" ;; esac
      vb "  ${at:11:8}  $(printf '%-8s' "$ak")  $am" "$col"
    done < "$f"
  else
    vb "  none so far" "$GR"
  fi
  return 0
}
build_view() {
  case "$VIEW" in 2) build_proc_view ;; 3) build_err_view ;; 4) build_act_view ;; 5) build_alert_view ;; esac
  return 0
}

# =============================================================================
#  Liveness probe (every 2s): is the run actually doing something?
# =============================================================================
# One `ps` call: walk the engine's process tree, total its CPU time, and pick
# the "tool" = shallowest descendant that isn't shell glue (nmap, nuclei,
# httpx, gowitness, python3 …). ps TIME is [[dd-]hh:]mm:ss on Linux and
# mm:ss.cc on macOS; both are parsed. comm may contain spaces.
probe_tree() {
  ps -A -o pid= -o ppid= -o time= -o comm= 2>/dev/null | awk -v root="$EPID" '
    function secs(t,   d, a, n, i, s) {
      d = 0; if (index(t, "-")) { d = substr(t, 1, index(t, "-") - 1); t = substr(t, index(t, "-") + 1) }
      n = split(t, a, ":"); s = 0
      for (i = 1; i <= n; i++) s = s * 60 + a[i]
      return d * 86400 + s
    }
    {
      pid = $1; pp[pid] = $2; cpu[pid] = secs($3)
      c = $0; sub(/^[ \t]*[0-9]+[ \t]+[0-9]+[ \t]+[^ \t]+[ \t]+/, "", c)
      n = split(c, parts, "/"); cm[pid] = parts[n]
    }
    END {
      if (!(root in pp)) { print "- - 0 0 0"; exit }
      dep[root] = 0; changed = 1
      while (changed) { changed = 0
        for (k in pp) if (!(k in dep) && (pp[k] in dep)) { dep[k] = dep[pp[k]] + 1; changed = 1 } }
      glue = " bash sh dash zsh sleep awk gawk mawk sed grep sort uniq tee head tail tr cut wc find xargs cat ps date mktemp dirname basename paste env timeout "
      tot = 0; np = 0; best = ""; bd = 99999
      for (k in dep) { tot += cpu[k]; np++
        if (k != root && index(glue, " " cm[k] " ") == 0 && dep[k] < bd) { bd = dep[k]; best = k } }
      if (best == "") print "- - 0 " tot " " np
      else { sub_cpu = 0
        for (k in dep) { x = k; while (x in dep && x != best && x != root) x = pp[x]; if (x == best) sub_cpu += cpu[k] }
        print best " " cm[best] " " int(sub_cpu) " " int(tot) " " np }
    }'
}

probe_alive() {
  local out
  if kill -0 "$EPID" 2>/dev/null; then ENGINE_UP=1; else ENGINE_UP=0; fi
  out="$(probe_tree)"
  set -- $out
  TOOL_PID="${1:--}"; TOOL_NAME="${2:--}"; TOOL_CPU="${3:-0}"; CPU_NOW="${4:-0}"; NPROC="${5:-0}"
  [ "$TOOL_PID" = "-" ] && { TOOL_PID=""; TOOL_NAME=""; }
  case "$CPU_NOW" in ''|*[!0-9]*) CPU_NOW=0 ;; esac
  if [ "$CPU_PREV" -ge 0 ] && [ "$CPU_NOW" -gt "$CPU_PREV" ]; then LAST_CPU=$SECONDS; fi
  CPU_PREV=$CPU_NOW

  # Any file in this run's folders (or the console) written since last probe?
  if [ -n "$BASE" ] && [ -n "$RUN" ]; then
    : > "$MARK_NEW" 2>/dev/null
    if [ -f "$MARK_OLD" ]; then
      local hit
      # nuclei*.err is skipped: nuclei rewrites its stats line there even when
      # stuck. Its progress is judged by the request counter (nuc_stats).
      hit="$(find "$BASE" -maxdepth 3 -path "*_${RUN}*" -type f ! -name 'nuclei*.err' -newer "$MARK_OLD" 2>/dev/null | head -1)"
      [ -n "$hit" ] && LAST_OUT=$SECONDS
    fi
    mv -f "$MARK_NEW" "$MARK_OLD" 2>/dev/null
  fi

  [ "$TOOL_NAME" = "nuclei" ] && nuc_stats
  LAST_ACT=$LAST_OUT; [ "$LAST_CPU" -gt "$LAST_ACT" ] && LAST_ACT=$LAST_CPU
}

# 0 = active, 1 = quiet (amber), 2 = no activity (red)
idle_level() {
  local idle=$(( SECONDS - LAST_ACT ))
  if   [ "$idle" -ge "$STALL_CRIT" ]; then echo 2
  elif [ "$idle" -ge "$STALL_WARN" ]; then echo 1
  else echo 0; fi
}
fmt_cpu() { local s=$1; if [ $s -lt 3600 ]; then printf '%d:%02d' $((s/60)) $((s%60)); else printf '%dh%02dm' $((s/3600)) $((s%3600/60)); fi; }

# =============================================================================
#  Drawing
# =============================================================================
# The current line is built in L, with LL = its visible width (no escapes).
s_add() {   # $1 text, $2 colour (optional), $3 max visible width (optional)
  local s="$1" c="${2:-}" m="${3:-}"
  if [ -n "$m" ] && [ "${#s}" -gt "$m" ]; then
    if [ "$m" -le 0 ]; then return 0; fi
    s="${s:0:$((m-1))}$G_ELL"
  fi
  if [ -n "$c" ]; then L="$L$c$s$R"; else L="$L$s"; fi
  LL=$((LL + ${#s}))
}
s_pad()  { local n=$(( $1 - LL )); [ $n -gt 0 ] && { L="$L${SPACES:0:$n}"; LL=$1; }; return 0; }
s_fill() { local n=$(( $1 - LL )); [ $n -gt 0 ] && { L="$L$DM${HLINE:0:$n}$R"; LL=$1; }; return 0; }
s_room() { echo $(( $1 - LL )); }

fmt_dur() {
  local s=$1
  if   [ $s -lt 60 ];   then printf '%ds' $s
  elif [ $s -lt 3600 ]; then printf '%dm%02ds' $((s/60)) $((s%60))
  else                       printf '%dh%02dm' $((s/3600)) $((s%3600/60)); fi
}
fmt_hms() { printf '%02d:%02d:%02d' $(($1/3600)) $(($1%3600/60)) $(($1%60)); }

bar() {   # $1 pct, $2 width, $3 colour  -> appends to L
  local p=$1 w=$2 c=$3 f e
  [ $w -lt 1 ] && return 0
  f=$(( p * w / 100 )); e=$(( w - f ))
  local fs="" es="" k=0
  while [ $k -lt $f ]; do fs="$fs$G_FULL"; k=$((k+1)); done
  k=0; while [ $k -lt $e ]; do es="$es$G_EMPTY"; k=$((k+1)); done
  L="$L$c$fs$R$DM$es$R"; LL=$((LL + w))
}

stage_row() {   # $1 idx, $2 absolute right edge of the left pane
  local i=$1 edge=$2 st="${ST[$1]}" icon col tail tw el
  case "$st" in
    done)   icon="$G_DONE"; col="$GR" ;;
    cached) icon="$G_DONE"; col="$GR" ;;
    run)    icon="$G_RUN";  col="$YL" ;;
    skip)   icon="$G_SKIP"; col="$DM" ;;
    warn)   icon="$G_WARN"; col="$YL" ;;
    fail)   icon="$G_FAIL"; col="$RD" ;;
    *)      icon="$G_PEND"; col="$DM" ;;
  esac
  if [ "${SROW_SEL:-0}" -eq 1 ]; then s_add "$G_SEL" "$CY$BD"; else s_add " "; fi
  s_add "$icon" "$col$BD"
  s_add " "
  local nm="${ST_NAME[i]}"
  if [ "${SROW_SEL:-0}" -eq 1 ]; then s_add "$nm" "$INV"
  else case "$st" in done|cached|run) s_add "$nm" "$col" ;; pend|skip) s_add "$nm" "$DM" ;; *) s_add "$nm" "$col" ;; esac; fi
  s_pad $((LL + 14 - ${#nm}))
  tw=$(( edge - LL - 1 ))
  [ $tw -lt 1 ] && return 0
  case "$st" in
    run)
      if [ "$i" -eq 6 ] && [ -n "${ST_PCT[i]}" ]; then
        s_add "pass ${ST_PCT[i]}%" "$YL" "$tw"
      elif [ -n "${ST_PCT[i]}" ] && [ $tw -ge 9 ]; then
        bar "${ST_PCT[i]}" $((tw - 5)) "$YL"
        s_add "$(printf '%4s' "${ST_PCT[i]}%")" "$YL"
      else
        el=$(( SECONDS - ${ST_T0[i]:-$SECONDS} ))
        s_add "$(fmt_dur $el)${ST_NOTE[i]:+ ${ST_NOTE[i]}}" "$YL" "$tw"
      fi ;;
    done|warn)
      tail=""
      [ -n "${ST_T0[i]}" ] && [ -n "${ST_T1[i]}" ] && tail="$(fmt_dur $(( ST_T1[i] - ST_T0[i] )))"
      [ -n "${ST_NOTE[i]}" ] && tail="${tail:+$tail }${ST_NOTE[i]}"
      [ "$st" = "warn" ] && [ -z "$tail" ] && tail="errors"
      s_add "$tail" "$col" "$tw" ;;
    cached) s_add "${ST_NOTE[i]:-resumed}" "$GR" "$tw" ;;
    skip)   s_add "${ST_NOTE[i]:-skipped}" "$DM" "$tw" ;;
    fail)   s_add "failed" "$RD" "$tw" ;;
  esac
}

# Full-width body for views 2/3: fixed header lines, then the body lines,
# following the bottom unless scrolled up (SCROLL = lines up from the end).
view_body() {
  local BR=$1 W=$COLS r=0 k nb first maxs
  VF=""
  nb=$(( BR - VH_N )); [ $nb -lt 1 ] && nb=1
  maxs=$(( VB_N - nb )); [ $maxs -lt 0 ] && maxs=0
  [ $SCROLL -gt $maxs ] && SCROLL=$maxs
  first=$(( VB_N - nb - SCROLL )); [ $first -lt 0 ] && first=0
  if [ $SCROLL -gt 0 ]; then SCROLL_HINT="scrolled $G_DOT End follows"; else SCROLL_HINT="following $G_DOT ↑↓ scroll"; fi
  [ "$UTF" -eq 0 ] && SCROLL_HINT="${SCROLL_HINT//↑↓/up/down}"
  while [ $r -lt $BR ]; do
    L=""; LL=0
    s_add "$B_V" "$DM"
    if [ $r -lt $VH_N ]; then
      s_add "${VH_TXT[r]}" "${VH_COL[r]}" $(( W - 1 - LL ))
    else
      k=$(( first + r - VH_N ))
      if [ $k -lt $VB_N ]; then
        local t="${VB_TXT[k]}"; [ "$UTF" -eq 0 ] && t="${t//[^[:print:]]/?}"
        s_add " $t" "${VB_COL[k]}" $(( W - 1 - LL ))
      fi
    fi
    s_pad $(( W - 1 )); s_add "$B_V" "$DM"
    VF="$VF"$'\033['"$((r+3))"';1H'"$L"
    r=$((r+1))
  done
}

# Read one key; arrows/PgUp/PgDn/End arrive as escape sequences.
read_key() {   # $1 timeout -> KEY = q,y,n,left,right,up,down,pgup,pgdn,end,tab,1-3,enter,esc,other,""
  local k="" rest="" more=""
  KEY=""
  IFS= read -rsn1 -t "$1" -u 5 k 2>/dev/null || { KEY=""; return 0; }
  case "$k" in
    $'\033')
      IFS= read -rsn2 -t 1 -u 5 rest 2>/dev/null || true
      case "$rest" in
        "[C"|"OC") KEY=right ;; "[D"|"OD") KEY=left ;;
        "[A"|"OA") KEY=up ;;    "[B"|"OB") KEY=down ;;
        "[F"|"OF") KEY=end ;;   "[H"|"OH") KEY=home ;;
        "[5"|"[6"|"[4"|"[8"|"[1")
          IFS= read -rsn1 -t 1 -u 5 more 2>/dev/null || true
          case "$rest" in "[5") KEY=pgup ;; "[6") KEY=pgdn ;; "[4"|"[8") KEY=end ;; "[1") KEY=home ;; esac ;;
        "") KEY=esc ;;
        *) KEY=other ;;
      esac ;;
    $'\t') KEY=tab ;;
    "") KEY=enter ;;
    *) KEY="$k" ;;
  esac
  return 0
}
# Navigation shared by the live loop and the final screen. Returns 0 if used.
nav_key() {
  local page=$(( ROWS - 10 )); [ $page -lt 3 ] && page=3
  if [ "$VIEW" -eq 1 ]; then
    case "$1" in
      up)        sel_move -1; RESIZED=1; return 0 ;;
      down)      sel_move 1;  RESIZED=1; return 0 ;;
      esc)       [ $SEL -ge 0 ] || return 1; SEL=-1; RESIZED=1; return 0 ;;
      pgdn|end|f|F) [ $SEL -ge 0 ] || return 1; SS_SCROLL=$(( SS_SCROLL + page )); [ "$1" = pgdn ] || SS_SCROLL=99999; RESIZED=1; return 0 ;;
      pgup|home|g)  [ $SEL -ge 0 ] || return 1; SS_SCROLL=$(( SS_SCROLL - page )); [ "$1" = pgup ] || SS_SCROLL=0; [ $SS_SCROLL -lt 0 ] && SS_SCROLL=0; RESIZED=1; return 0 ;;
    esac
  fi
  case "$1" in
    right|tab) VIEW=$(( VIEW % NVIEWS + 1 )); SCROLL=0 ;;
    left)      VIEW=$(( (VIEW + NVIEWS - 2) % NVIEWS + 1 )); SCROLL=0 ;;
    1|2|3|4|5) VIEW=$1; SCROLL=0 ;;
    a|A)       VIEW=4; SCROLL=0 ;;          # v3.5: activity.log tail (SOC call)
    "!")       VIEW=5; SCROLL=0 ;;          # v3.5: alerts + scope
    up)        SCROLL=$(( SCROLL + 1 )) ;;
    down)      SCROLL=$(( SCROLL - 1 )); [ $SCROLL -lt 0 ] && SCROLL=0 ;;
    pgup)      SCROLL=$(( SCROLL + page )) ;;
    pgdn)      SCROLL=$(( SCROLL - page )); [ $SCROLL -lt 0 ] && SCROLL=0 ;;
    end|f|F)   SCROLL=0 ;;
    home|g)    SCROLL=99999 ;;
    *) return 1 ;;
  esac
  build_view; RESIZED=1
  return 0
}

# =============================================================================
#  Stage summaries (v2.6): ↑/↓ on the overview picks a stage, and the right
#  pane shows a report-ready summary of it instead of the live log. The same
#  text is written to <client>_summary_<ts>/stage_summaries.md at the end.
# =============================================================================
# Line kinds: k = "Label|value" fact, h = sub-heading, i = list item, t = note.
SS_N=0; SS_KIND=(); SS_TXT=(); SS_FOR=-1; SS_AT=-99; SS_SCROLL=0
SS_TMP="${TMPDIR:-/tmp}/r3conforg3_ss.$$"
SEL=-1                 # selected display row (index into ORDER), -1 = live log
ss() { SS_KIND[SS_N]="$1"; SS_TXT[SS_N]="$2"; SS_N=$((SS_N+1)); }
ss_items() {   # $1 max, stdin = one item per line; adds "(+N more)"
  local max=$1 n=0 l
  while IFS= read -r l; do
    [ -n "$l" ] || continue
    n=$((n+1)); [ $n -le $max ] && ss i "$l"
  done
  [ $n -gt $max ] && ss t "(+$((n - max)) more)"
  return 0
}
st_title() {
  case "$1" in
    0) echo "Host discovery (nmap -sn)" ;;   1) echo "Port scan ($(p2_engine_label))" ;;
    2) echo "Service scan (nmap -sV)" ;;     3) echo "Target parsing" ;;
    4) echo "Web probing (httpx)" ;;         5) echo "Screenshots (gowitness)" ;;
    6) echo "Vulnerability scan (nuclei)" ;; 7) echo "Report" ;;
    8) echo "Subdomain discovery (passive)" ;; 9) echo "TLS & security headers" ;;
    10) echo "Default-login (admin panels)" ;;
    11) echo "JavaScript & secret sweep" ;;
    12) echo "Crawl-to-nuclei (DAST)" ;;
    13) echo "UDP top ports + read-only probes" ;;
    14) echo "SMB / LDAP posture (internal)" ;;
    15) echo "Unauthenticated service checks" ;;
    16) echo "DNS / email hygiene + takeover (external)" ;;
    17) echo "Cloud bucket exposure (external)" ;;
    18) echo "Content discovery (feroxbuster)" ;;
    19) echo "CMS deep scan (WPScan / droopescan)" ;;
  esac
}
st_status() {   # human status + duration of stage $1
  local i=$1 d=""
  [ -n "${ST_T0[i]}" ] && [ -n "${ST_T1[i]}" ] && d=" in $(fmt_dur $(( ST_T1[i] - ST_T0[i] )))"
  case "${ST[i]}" in
    done)   echo "completed$d" ;;
    cached) echo "reused from the earlier run (--resume)" ;;
    warn)   echo "completed with errors$d" ;;
    run)    echo "running for $(fmt_dur $(( SECONDS - ${ST_T0[i]:-$SECONDS} ))) (numbers so far)" ;;
    fail)   echo "failed$d" ;;
    skip)   echo "skipped${ST_NOTE[i]:+ (${ST_NOTE[i]})}" ;;
    *)      echo "not started" ;;
  esac
}
nocolor() { sed 's/\x1b\[[0-9;]*m//g' "$@" 2>/dev/null; }

build_stage_summary() {   # $1 stage idx -> SS_* arrays
  local i=$1 f n m t
  SS_N=0; SS_KIND=(); SS_TXT=()
  ss k "Status|$(st_status "$i")"
  case "${ST[i]}" in pend|skip) SS_FOR=$i; SS_AT=$SECONDS; return 0 ;; esac
  case "$i" in
    0)
      f="$D_N/discovery.log"
      t="$(grep -h 'Nmap done' "$f" 2>/dev/null | tail -n 1 | sed -E 's/^Nmap done: //; s/ scanned in.*//')"
      [ -n "$t" ] && ss k "Scanned|$t"
      ss k "Live hosts|$(cnt "$D_N/live_hosts.txt")"
      if [ -s "$D_N/live_hosts.txt" ]; then
        ss h "Live hosts"
        ss_items 12 < <(sort -t. -k1,1n -k2,2n -k3,3n -k4,4n "$D_N/live_hosts.txt" 2>/dev/null)
      fi
      ss k "Output|$D_N/live_hosts.txt" ;;
    1)
      f="$D_N/open_pairs.txt"
      ss k "Engine|$(p2_engine_label)"
      [ -n "$CTX_IFACE" ] && ss k "Selected interface|$CTX_IFACE"
      [ -n "$CTX_SRC" ] && ss k "Local source IP|$CTX_SRC"
      ss k "Hosts with open ports|$(cnt "$D_N/hosts_open.txt")"
      ss k "Open host:port pairs|$(cnt "$f")"
      if [ -s "$f" ]; then
        ss h "Most common open ports"
        ss_items 8 < <(awk -F: 'NF>1{c[$NF]++} END{for(p in c) printf "%d %s\n", c[p], p}' "$f" | sort -k1,1rn -k2,2n \
          | awk '{printf "%s/tcp on %d host(s)\n", $2, $1}')
        ss h "Hosts with the most open ports"
        ss_items 6 < <(awk -F: 'NF>1{c[$1]++; p[$1]=p[$1] (p[$1]?",":"") $NF} END{for(h in c) printf "%d %s %s\n", c[h], h, p[h]}' "$f" \
          | sort -rn | awk '{printf "%s: %d port(s) (%s)\n", $2, $1, $3}')
      fi
      ss k "Output|$f" ;;
    2)
      f="$D_N/deep.gnmap"
      [ -s "$D_N/deep_groups/index.tsv" ] && ss k "nmap runs (port-set groups)|$(cnt "$D_N/deep_groups/index.tsv")"
      ss k "Hosts service-scanned|$(ghost "$f")"
      if [ -s "$f" ]; then
        # gnmap "Ports:" field: port/state/proto/owner/service/rpc/version/, …
        awk -F'\t' '{ for (k=1;k<=NF;k++) if ($k ~ /^Ports: /) { s=substr($k,8); n=split(s, a, /, /)
                        for (j=1;j<=n;j++) { split(a[j], q, "/"); if (q[2]=="open") { sv=(q[5]!=""?q[5]:"unknown"); svc[sv]++; tot++
                          if (q[7]!="") ver[q[7] " (" sv ")"]++ } } } }
                     END { printf "T %d\n", tot; for (x in svc) printf "S %d %s\n", svc[x], x; for (x in ver) printf "V %d %s\n", ver[x], x }' "$f" > "$SS_TMP" 2>/dev/null
        ss k "Open services identified|$(awk '$1=="T"{print $2}' "$SS_TMP")"
        ss h "Services"
        ss_items 10 < <(awk '$1=="S"{print $2, $3}' "$SS_TMP" | sort -rn | awk '{printf "%s: %d\n", $2, $1}')
        if grep -q '^V ' "$SS_TMP"; then
          ss h "Products / versions"
          ss_items 10 < <(awk '$1=="V"{c=$2; $1=""; $2=""; sub(/^  /,""); printf "%s %s\n", c, $0}' "$SS_TMP" | sort -rn \
            | awk '{c=$1; $1=""; sub(/^ /,""); printf "%s (x%d)\n", $0, c}')
        fi
        rm -f "$SS_TMP"
      fi
      ss k "Output|$D_N/deep.xml" ;;
    3)
      ss k "Open host:port targets|$(cnt "$D_P/targets_all.txt")"
      ss k "Web-port targets|$(cnt "$D_P/targets_web.txt")"
      [ -f "$D_P/targets_nonweb.txt" ] && ss k "Non-web targets|$(cnt "$D_P/targets_nonweb.txt")"
      [ -s "$D_P/exclude.txt" ] && ss k "Do-not-touch entries (--exclude)|$(cnt "$D_P/exclude.txt")${ST_NOTE[3]:+, ${ST_NOTE[3]} target(s)}"
      ss k "Output|$D_P/" ;;
    4)
      f="$D_H/httpx.txt"
      ss k "Web targets probed|$(cnt "$D_P/targets_web.txt")"
      ss k "Live web services|$(cnt "$f")"
      if [ -s "$f" ]; then
        # WAF/CDN block or challenge pages = coverage gap (block code + edge signature)
        local nwaf
        nwaf="$(nocolor "$f" | awk '
          { n=0; s=$0; while (match(s, /\[[^]]*\]/)) { g[++n]=substr(s,RSTART+1,RLENGTH-2); s=substr(s,RSTART+RLENGTH) }
            st=(n>=1 && g[1] ~ /^[0-9][0-9][0-9]/) ? substr(g[1],1,3) : ""
            if (st!="403" && st!="406" && st!="429" && st!="503") next
            hay=tolower($0)
            if (hay ~ /cloudflare|akamai|incapsula|imperva|sucuri|attention required|just a moment|access denied|request rejected|request unsuccessful|you have been blocked|bot (detection|management)|security check|ddos protection/) c++
          } END { print c+0 }')"
        [ "${nwaf:-0}" -gt 0 ] && ss k "WAF/edge blocks (coverage gap)|$nwaf"
      fi
      if [ -s "$f" ]; then
        # url [status] [title] [tech,…] (title/tech may be missing)
        nocolor "$f" | awk '{ st=""; ti=""; te=""; n=0; s=$0
            while (match(s, /\[[^]]*\]/)) { g[++n]=substr(s, RSTART+1, RLENGTH-2); s=substr(s, RSTART+RLENGTH) }
            k=1; if (n>=1 && g[1] ~ /^[0-9][0-9][0-9]/) { st=substr(g[1],1,3); k=2 }
            if (n-k+1 >= 2) { ti=g[k]; te=g[n] } else if (n-k+1 == 1) ti=g[k]
            if (st!="") print "C " st; if (ti!="") print "T " ti
            m=split(te, a, ","); for (j=1;j<=m;j++) { gsub(/^ +| +$/, "", a[j]); if (a[j]!="") print "X " a[j] } }' > "$SS_TMP" 2>/dev/null
        ss h "Status codes"
        ss_items 8 < <(awk '$1=="C"{c[$2]++} END{for(k in c) printf "%s: %d\n", k, c[k]}' "$SS_TMP" | sort)
        if grep -q '^X ' "$SS_TMP"; then
          ss h "Technologies"
          ss_items 10 < <(awk '$1=="X"{$1=""; sub(/^ /,""); c[$0]++} END{for(k in c) printf "%d\t%s\n", c[k], k}' "$SS_TMP" | sort -rn \
            | awk -F'\t' '{printf "%s (%d)\n", $2, $1}')
        fi
        if grep -q '^T ' "$SS_TMP"; then
          ss h "Page titles"
          ss_items 8 < <(awk '$1=="T"{$1=""; sub(/^ /,""); c[$0]++} END{for(k in c) printf "%d\t%s\n", c[k], k}' "$SS_TMP" | sort -rn \
            | awk -F'\t' '{printf "%s (%d)\n", $2, $1}')
        fi
        rm -f "$SS_TMP"
      fi
      ss k "Output|$f" ;;
    5)
      t=""
      [ "$RUN_STATE" = run ] || t=$(sed -n 's/^\*\*Coverage:\*\* //p' "$D_S/stages/screenshots.md" 2>/dev/null)
      if [ -n "$t" ]; then
        ss k "Capture outcomes|$t"
      else
        n=0; [ -d "$D_G" ] && n=$(find "$D_G" -type f \( -name '*.jpeg' -o -name '*.jpg' -o -name '*.png' \) 2>/dev/null | wc -l | tr -d ' ')
        ss k "Capture files|$n"
      fi
      ss k "Output|$D_G/" ;;
    6)
      f="$D_U/nuclei.jsonl"
      [ -s "$f" ] || f="$(ls "$D_U"/nuclei_*.jsonl 2>/dev/null | grep -v '_subs' | tr '\n' ' ')"
      ss k "Findings|crit $N_CRIT, high $N_HIGH, medium $N_MED, low $N_LOW, info $N_INFO"
      m=$(cat "$D_U"/nuclei*.err 2>/dev/null | grep -c 'unresponsive' 2>/dev/null); m=${m:-0}
      [ "$m" -gt 0 ] && ss k "Unresponsive skip notices|$m"
      t="$D_U/findings_review.tsv"
      if [ -s "$t" ]; then
        ss k "Verification|$(tail -n +2 "$t" | awk -F'\t' '{c[$2]++} END{s=""; n=split("confirmed|needs manual check|not reproduced|detected", o, "|"); for(i=1;i<=n;i++) if (c[o[i]]) s=s (s?", ":"") o[i] " " c[o[i]]; print (s?s:"none")}')"
      fi
      n=$(ls -d "$D_U"/groups 2>/dev/null | wc -l); [ "$n" -gt 0 ] && [ -s "$D_U/groups/index.tsv" ] && ss k "Tech groups (web pass)|$(cnt "$D_U/groups/index.tsv")"
      if [ -n "$f" ] && [ -n "$(cat $f 2>/dev/null | head -c 1)" ]; then
        cat $f 2>/dev/null | awk '
          function fld(k,   r) { if (match($0, "\"" k "\":\"[^\"]*\"")) { r=substr($0, RSTART+length(k)+4, RLENGTH-length(k)-5); return r } return "" }
          { id=fld("template-id"); sv=fld("severity"); at=fld("matched-at"); nm=fld("name"); h=fld("host"); if (h=="") h=at
            sub(/^[a-z]+:\/\//, "", h); sub(/\/.*/, "", h); sub(/:[0-9]+$/, "", h); if (h!="") hosts[h]=1
            rk = (sv=="critical")?1:(sv=="high")?2:(sv=="medium")?3:(sv=="low")?4:5
            key=rk "\t" sv "\t" id "\t" nm; c[key]++
            if (rk<=2) printf "H\t%d\t%s\t%s\t%s\n", rk, sv, id, at }
          END { for (k in c) printf "F\t%s\t%d\n", k, c[k]; n=0; for (h in hosts) n++; printf "N\t%d\n", n }' > "$SS_TMP"
        ss k "Affected hosts|$(awk -F'\t' '$1=="N"{print $2}' "$SS_TMP")"
        ss h "Findings by template (worst first)"
        ss_items 12 < <(awk -F'\t' '$1=="F"{printf "%s\t%d\t%s\t%s\t%s\n", $2, 1000000-$6, $3, $4, $5}' "$SS_TMP" | sort -t "$(printf '\t')" -k1,1n -k2,2n \
          | awk -F'\t' '{c=1000000-$2; printf "[%s] %s%s x%d\n", $3, $4, ($5!="" && $5!=$4)?" - " $5:"", c}')
        if [ -s "$D_U/findings_review.tsv" ]; then
          ss h "Critical / high instances (verdict)"
          ss_items 12 < <(tail -n +2 "$D_U/findings_review.tsv" | awk -F'\t' '$1=="critical"||$1=="high"{print ($1=="critical"?1:2) "\t" $1 "\t" $3 "\t" $5 "\t" $2 "\t" $7 "\t" $8}' \
            | sort -t "$(printf '\t')" -k1,1n | awk -F'\t' '{x=""; if ($6!="") x=" CVSS " $6; if ($7!="") x=x (x?", ":" ") $7; printf "[%s%s] %s  %s  -> %s\n", $2, x, $3, $4, $5}')
          if grep -q '	needs manual check	' "$D_U/findings_review.tsv"; then
            ss h "Needs manual check (version match only)"
            ss_items 10 < <(tail -n +2 "$D_U/findings_review.tsv" | awk -F'\t' '$2=="needs manual check"{printf "[%s] %s  %s\n", $1, $3, $5}')
          fi
        elif grep -q '^H' "$SS_TMP"; then
          ss h "Critical / high instances"
          ss_items 12 < <(awk -F'\t' '$1=="H"{print $2 "\t" $3 "\t" $4 "\t" $5}' "$SS_TMP" | sort -t "$(printf '\t')" -k1,1n \
            | awk -F'\t' '{printf "[%s] %s  %s\n", $2, $3, $4}')
        fi
        rm -f "$SS_TMP"
      else
        ss t "No findings at the selected severities ($([ "$N_INFO" -gt 0 ] && echo "info included" || echo "info is off by default"))."
      fi
      ss k "Output|$D_U/nuclei.jsonl" ;;
    7)
      ss k "Total run time|$(fmt_dur $(( ${ST_T1[7]:-$SECONDS} - START )))"
      [ -f "$D_S/report.md" ]   && ss k "Markdown report|$D_S/report.md"
      [ -f "$D_S/report.html" ] && ss k "HTML report|$D_S/report.html"
      if [ -f "$D_S/stages/potential-cves.md" ]; then
        t="$(awk '/^\*\*Status:\*\* / { sub(/^\*\*Status:\*\* /, ""); print; exit } NR >= 5 { exit }' "$D_S/stages/potential-cves.md")"
        ss k "NVD lookup|${t:-see saved report}"
        t="$(awk '/^\*\*Credential source:\*\* / { sub(/^\*\*Credential source:\*\* /, ""); print; exit } NR >= 9 { exit }' "$D_S/stages/potential-cves.md")"
        case "$t" in "Private config file"|"Environment"|"None (public API)") ss k "NVD credentials|$t" ;; esac
        ss k "Potential CVEs|$D_S/stages/potential-cves.md"
      fi
      if [ -f "$D_S/stages/service-inventory.csv" ]; then
        ss h "Service inventory (saved observations)"
        [ -f "$D_S/stages/windows-infrastructure.md" ] && ss k "Windows|$D_S/stages/windows-infrastructure.md"
        [ -f "$D_S/stages/mail-transport.md" ] && ss k "Mail transport|$D_S/stages/mail-transport.md"
        [ -f "$D_S/stages/vpn-remote-access.md" ] && ss k "VPN / remote access|$D_S/stages/vpn-remote-access.md"
        ss k "Service inventory CSV|$D_S/stages/service-inventory.csv"
      fi
      [ -f "$D_S/stages/analyst-queue.md" ] && ss k "Service playbook queue|$D_S/stages/analyst-queue.md"
      if [ "$RUN_STATE" = "run" ]; then ss k "Stage summaries|$D_S/stage_summaries.md (written when the run ends)"
      else ss k "Stage summaries|$D_S/stage_summaries.md"; fi
      [ -d "$D_S/exports" ] && ss k "Spreadsheets (CSV + XLSX)|$D_S/exports/"
      if [ -s "$D_S/diff.md" ]; then
        ss k "Compared with run|$(sed -n 's/^- \*\*Compared with:\*\* //p' "$D_S/diff.md" | head -1)"
        ss h "Changes since the previous run (new / gone / unchanged)"
        ss_items 6 < <(awk -F'|' '/^\| [A-Za-z]/ && $2 !~ /Category/ { gsub(/^ +| +$/, "", $2); gsub(/ /, "", $3); gsub(/ /, "", $4); gsub(/^ +| +$/, "", $5)
                                  if ($3=="–") printf "%s: %s\n", $2, $5; else printf "%s: +%s / -%s / %s\n", $2, $3, $4, $5 }' "$D_S/diff.md")
        if grep -q '^## nuclei findings — New' "$D_S/diff.md"; then
          ss h "New findings"
          ss_items 8 < <(sed -n '/^## nuclei findings — New/,/^## /p' "$D_S/diff.md" | sed -n 's/^- //p')
        fi
        if grep -q '^## nuclei findings — Gone' "$D_S/diff.md"; then
          ss h "Findings no longer observed"
          ss_items 8 < <(sed -n '/^## nuclei findings — Gone/,/^## /p' "$D_S/diff.md" | sed -n 's/^- //p')
        fi
      elif [ "$RUN_STATE" != "run" ]; then ss t "No earlier run of this client to compare with (or --no-diff)."; fi ;;
    8)
      ss k "Subdomains identified|$(cnt "$D_SUB/all_subdomains.txt")"
      ss k "Resolved|$(cnt "$D_SUB/resolved.txt")"
      ss k "In scope (IP inside authorised scope)|$(cnt "$D_SUB/in_scope.txt")"
      ss k "Out of scope (not scanned)|$(cnt "$D_SUB/out_of_scope.txt")"
      ss k "Unresolved|$(cnt "$D_SUB/unresolved.txt")"
      if [ -s "$D_SUB/in_scope.txt" ]; then ss h "In-scope subdomains"; ss_items 12 < "$D_SUB/in_scope.txt"; fi
      ss k "Output|$D_SUB/subdomains_summary.txt" ;;
    9)
      f="$D_T/checks.tsv"
      ss k "TLS ports checked|$(cnt "$D_T/tls_targets.txt")"
      if [ -s "$f" ]; then
        ss k "Issues|$(awk -F'\t' '{c[$1]++} END{s=""; n=split("critical high medium low info", o, " "); for(i=1;i<=n;i++) if (c[o[i]]) s=s (s?", ":"") o[i] " " c[o[i]]; print s}' "$f")"
        ss k "From tlsx / from headers|$(awk -F'\t' '$2 ~ /^tls-/' "$f" | wc -l | tr -d ' ') / $(awk -F'\t' '$2 ~ /^hdr-/' "$f" | wc -l | tr -d ' ')"
        ss h "Issues by check (worst first)"
        ss_items 12 < <(awk -F'\t' '{k=$1 "\t" ($5!=""?$5:$2); c[k]++} END{for (k in c) print k "\t" c[k]}' "$f" \
          | awk -F'\t' '{r=($1=="critical")?1:($1=="high")?2:($1=="medium")?3:($1=="low")?4:5; print r "\t" $1 "\t" $2 "\t" $3}' | sort -t "$(printf '\t')" -k1,1n -k4,4rn \
          | awk -F'\t' '{printf "[%s] %s x%d\n", $2, $3, $4}')
        if awk -F'\t' '$1=="critical"||$1=="high"||$1=="medium"{f=1} END{exit !f}' "$f"; then
          ss h "Medium and above"
          ss_items 12 < <(awk -F'\t' '$1=="critical"||$1=="high"||$1=="medium"{printf "[%s] %s  %s  (%s)\n", $1, ($5!=""?$5:$2), $3, $4}' "$f")
        fi
      elif [ -f "$f" ]; then ss t "No TLS or header issues found."; fi
      ss k "Output|$f" ;;
    10)
      f="$D_U/dl_panels.tsv"
      ss k "Admin panels fingerprinted|$(cnt "$f")"
      if [ -s "$f" ]; then
        ss h "Panels checked (tech)"
        ss_items 12 < <(awk -F'\t' '{printf "%s  [%s]\n", $1, $2}' "$f")
      fi
      if [ -s "$D_U/nuclei_dl.jsonl" ]; then
        ss h "VALID default credentials (act on these)"
        ss_items 12 < <(awk 'match($0,/"matched-at":"[^"]*"/){m=substr($0,RSTART+14,RLENGTH-15)} match($0,/"template-id":"[^"]*"/){t=substr($0,RSTART+15,RLENGTH-16)} {printf "%s  %s\n", m, t; m="";t=""}' "$D_U/nuclei_dl.jsonl")
      elif [ -f "$D_U/nuclei_dl.txt" ]; then ss t "No default credentials accepted."; fi
      ss k "Output|$D_U/nuclei_dl.txt" ;;
    11)
      local _hcf="$D_JS/hostclass.tsv"; [ -f "$_hcf" ] || _hcf="$D_JS/classify.tsv"
      if [ -f "$_hcf" ]; then
        ss h "Host classes (app=sweep+DAST · unknown=sweep · appliance/parked skipped)"
        ss k "app|$(awk -F'\t' '$2=="app"{n++}END{print n+0}' "$_hcf")"
        ss k "unknown (sweep only)|$(awk -F'\t' '$2=="unknown"{n++}END{print n+0}' "$_hcf")"
        ss k "appliance (skipped)|$(awk -F'\t' '$2=="appliance"{n++}END{print n+0}' "$_hcf")"
        ss k "parked (skipped, low-sev note)|$(awk -F'\t' '$2=="parked"{n++}END{print n+0}' "$_hcf")"
      fi
      ss k "Representative sites crawled|$(cnt "$D_JS/crawl_list.txt")"
      ss k "Unique endpoints found|$(cnt "$D_JS/endpoints.txt")"
      ss k "Unique JS files scanned|$(cnt "$D_JS/jsurls.tsv")"
      if [ -s "$D_JS/parked.txt" ]; then
        ss h "Default / parked web pages (low severity)"
        ss_items 8 < "$D_JS/parked.txt"
      fi
      if [ -s "$D_JS/js_secrets.txt" ]; then
        ss h "Exposed secrets (rotate/revoke)"
        ss_items 12 < "$D_JS/js_secrets.txt"
      elif [ -f "$D_JS/js_secrets.txt" ]; then ss t "No exposed secrets found in scanned JS."; fi
      ss k "Output|$D_JS/js_secrets.txt" ;;
    12)
      ss t "DAST runs against app-classified hosts only (appliance/parked/unknown excluded)."
      ss k "Crawled endpoints tested (app hosts)|$(cnt "$D_U/crawl_targets.txt")"
      if [ -s "$D_U/nuclei_crawl.txt" ]; then
        ss h "Findings on crawled endpoints"
        ss_items 12 < "$D_U/nuclei_crawl.txt"
      elif [ -f "$D_U/nuclei_crawl.txt" ]; then ss t "No findings on crawled endpoints."; fi
      ss k "Output|$D_U/nuclei_crawl.txt" ;;
    18)
      ss t "Wordlist brute-force of paths on live web hosts (appliance/parked skipped; one host per identical-site cluster). Opt-in: --content-scan on."
      ss k "Hosts targeted|$(cnt "$D_CD/targets.txt")"
      ss k "Paths found|$(cnt "$D_CD/content_hits.tsv")"
      f="$D_U/nuclei_content.jsonl"
      ss k "Notable paths (unverified findings)|$(cnt "$f")"
      if [ -s "$D_CD/content_hits.tsv" ]; then
        ss h "Paths (status · category · url)"
        ss_items 12 < <(awk -F'\t' '{printf "%s  %s  %s\n", $2, $5, $1}' "$D_CD/content_hits.tsv")
      elif [ -f "$D_CD/content_hits.tsv" ]; then ss t "No paths found."; fi
      [ -s "$D_CD/content_dast.txt" ] && ss k "Queued for crawl-to-nuclei|$(cnt "$D_CD/content_dast.txt")"
      ss k "Output|$D_CD/content_hits.tsv" ;;
    19)
      ss t "WPScan (WordPress) / droopescan (Drupal) on sites httpx fingerprinted as a CMS. On by default; no-op when no CMS is found. No password attacks."
      ss k "CMS sites|$(cnt "$D_CMS/cms_inventory.tsv")"
      if [ -s "$D_CMS/cms_inventory.tsv" ]; then
        ss h "Inventory (cms · version · url · notes)"
        ss_items 12 < <(awk -F'\t' '{printf "%s %s  %s%s\n", $2, $3, $1, ($6!=""?"  ("$6")":"")}' "$D_CMS/cms_inventory.tsv")
      fi
      f="$D_U/nuclei_cms.jsonl"
      ss k "Findings|$(cnt "$f")"
      if [ -s "$f" ]; then
        ss h "Findings (severity · name · target)"
        ss_items 12 < <(awk 'function jv(k,  v) { if (!match($0, "\"" k "\": ?\"[^\"]*\"")) return ""; v = substr($0, RSTART, RLENGTH); sub("^\"" k "\": ?\"", "", v); sub(/"$/, "", v); return v }
                             { printf "[%s] %s  %s\n", jv("severity"), jv("name"), jv("matched-at") }' "$f")
      fi
      ss k "Output|$D_CMS/cms_inventory.tsv" ;;
    13|14|15|16|17)
      local cf
      case "$i" in
        13) cf=udp;    ss t "UDP top ports, then read-only SNMP / IPMI / NTP / TFTP follow-ups." ;;
        14) cf=netcheck; ss t "SMB signing, SMBv1, null/guest share access, LDAP anonymous bind. Internal profile only." ;;
        15) cf=svc;    ss t "One read-only, no-credential probe per exposed service (DB, Redis, NFS, FTP, VNC, Docker, k8s…)." ;;
        16) cf=dns;    ss t "SPF / DMARC / DKIM, zone transfer, dangling-CNAME takeover. External profile with --domains." ;;
        17) cf=bucket; ss t "S3 / Azure Blob / GCS list-only checks on derived names. Verify ownership before reporting." ;;
      esac
      f="$D_U/nuclei_$cf.jsonl"
      ss k "Findings|$(cnt "$f")"
      if [ -s "$f" ]; then
        ss h "Findings (severity · name · target)"
        ss_items 12 < <(awk 'match($0,/"severity":"[^"]*"/){s=substr($0,RSTART+12,RLENGTH-13)} match($0,/"name":"[^"]*"/){n=substr($0,RSTART+8,RLENGTH-9)} match($0,/"matched-at":"[^"]*"/){m=substr($0,RSTART+14,RLENGTH-15)} {printf "[%s] %s  %s\n", s, n, m; s="";n="";m=""}' "$f")
      fi
      ss k "Output|$f" ;;
  esac
  SS_FOR=$i; SS_AT=$SECONDS
}

# Selectable rows = stages that started (anything but "pending").
sel_move() {   # $1 = -1 up / +1 down
  local d=$1 r
  if [ $SEL -lt 0 ]; then
    r=$((NST - 1)); while [ $r -ge 0 ] && [ "${ST[${ORDER[r]}]}" = "pend" ]; do r=$((r-1)); done
    [ $r -lt 0 ] && r=0
    SEL=$r
  else
    r=$(( SEL + d ))
    while [ $r -ge 0 ] && [ $r -lt $NST ] && [ "${ST[${ORDER[r]}]}" = "pend" ]; do r=$(( r + d )); done
    [ $r -ge 0 ] && [ $r -lt $NST ] && SEL=$r
  fi
  SS_SCROLL=0; SS_FOR=-1
}

# Markdown for the report: every stage that ran, in screen order.
write_stage_summaries() {
  [ -n "${SUMDIR:-}" ] && [ -d "$SUMDIR" ] || return 0
  local out="$SUMDIR/stage_summaries.md" r i k t result
  case "$RUN_STATE" in
    done) result="completed" ;;
    fail) result="failed" ;;
    abort) result="aborted by user (partial)" ;;
    *) result="running" ;;
  esac
  {
    printf '# Stage summaries: %s\n\n' "${CLIENT:-run}"
    printf -- '- **Run:** %s\n- **Profile:** %s\n- **Result:** %s\n- **Duration:** %s\n\n' \
      "${RUN:-?}" "${PROFILE:-?}" "$result" "$(fmt_dur $(( SECONDS - START )))"
    printf '| Stage | Status |\n|---|---|\n'
    r=0; while [ $r -lt $NST ]; do i=${ORDER[r]}; printf '| %s | %s |\n' "$(st_title $i)" "$(st_status $i)"; r=$((r+1)); done
    printf '\n'
    r=0
    while [ $r -lt $NST ]; do
      i=${ORDER[r]}; r=$((r+1))
      case "${ST[i]}" in pend|skip) continue ;; esac
      build_stage_summary "$i"
      printf '## %s\n\n' "$(st_title $i)"
      k=0
      while [ $k -lt $SS_N ]; do
        t="${SS_TXT[k]}"
        [ "${SS_KIND[k]}" = k ] && [ $k -gt 0 ] && [ "${SS_KIND[k-1]}" != k ] && printf '\n'
        case "${SS_KIND[k]}" in
          k) printf -- '- **%s:** %s\n' "${t%%|*}" "${t#*|}" ;;
          h) printf '\n**%s**\n\n' "$t" ;;
          i) printf -- '- %s\n' "$t" ;;
          t) printf '\n_%s_\n' "$t" ;;
        esac
        k=$((k+1))
      done
      printf '\n'
    done
  } > "$out" 2>/dev/null && STAGE_MD="$out"
  SS_FOR=-1
}
STAGE_MD=""

# One rendered line of the summary pane (row $1 of the body, from 0).
ss_line() {   # $1 line index, $2 right edge
  local k=$1 edge=$2 t="${SS_TXT[$1]}"
  case "${SS_KIND[k]}" in
    k) s_add " ${t%%|*}: " "$DM"; s_add "${t#*|}" "$BD" $(( edge - LL )) ;;
    h) s_add " ${t}" "$CY$BD" $(( edge - LL )) ;;
    i) s_add "   $G_BUL $t" "" $(( edge - LL )) ;;
    t) s_add "   $t" "$DM" $(( edge - LL )) ;;
  esac
}

# ACTIVITY panel rows: 0 engine, 1 tool, 2 last activity.
act_row() {
  local which=$1 edge=$2 idle lvl c
  case "$which" in
    0) s_add " engine  " "$DM"
       if [ "$RUN_STATE" != "run" ]; then s_add "pid $EPID $G_DOT exited" "$DM" $(( edge - LL ))
       elif [ "$ENGINE_UP" -eq 1 ]; then
         s_add "$G_LIVE " "$GR"; s_add "pid $EPID alive" "" $(( edge - LL ))
       else s_add "$G_FAIL pid $EPID gone" "$RD" $(( edge - LL )); fi ;;
    1) s_add " tool    " "$DM"
       if [ "$RUN_STATE" != "run" ]; then s_add "-" "$DM"
       elif [ -n "$TOOL_NAME" ]; then
         s_add "$TOOL_NAME" "$CY" 12; s_add " $TOOL_PID" "$DM"
         if [ "$TOOL_NAME" = "nuclei" ] && [ -n "$NUC_ETA" ]; then s_add " ETA $(fmt_dur "$NUC_ETA")" "$YL" $(( edge - LL ))
         else s_add " cpu $(fmt_cpu "$TOOL_CPU")" "" $(( edge - LL )); fi
       else s_add "(between steps)" "$DM" $(( edge - LL )); fi ;;
    2) s_add " active  " "$DM"
       if [ "$RUN_STATE" != "run" ]; then s_add "-" "$DM"; return 0; fi
       idle=$(( SECONDS - LAST_ACT )); lvl="$(idle_level)"
       case "$lvl" in 0) c="$GR" ;; 1) c="$YL" ;; *) c="$BRD" ;; esac
       if [ "$idle" -le 2 ]; then s_add "now" "$c"
       else s_add "$(fmt_dur $idle) ago" "$c"; fi
       case "$lvl" in
         1) s_add " $G_DOT quiet" "$YL" $(( edge - LL )) ;;
         2) s_add " $G_DOT may be stuck" "$BRD" $(( edge - LL )) ;;
         *) if [ $(( SECONDS - LAST_CPU )) -le 4 ]; then s_add " $G_DOT cpu busy" "$DM" $(( edge - LL ))
            elif [ $(( SECONDS - LAST_OUT )) -le 4 ]; then s_add " $G_DOT writing" "$DM" $(( edge - LL )); fi ;;
       esac ;;
  esac
}

render() {
  local W=$COLS H=$ROWS F="" r elapsed=$(( ${RUN_ENDED:-$SECONDS} - START ))
  if [ "$RESIZED" -eq 1 ]; then F="$F"$'\033[2J'; RESIZED=0; fi

  if [ $W -lt 64 ] || [ $H -lt 16 ]; then
    L=""; LL=0
    s_add "r3conforg3: terminal too small (${W}x${H}, need 64x16)" "$YL" "$W"
    F="$F"$'\033[1;1H'"$L"$'\033[K'
    L=""; LL=0
    s_add "$RUN_STATE $G_DOT $(fmt_hms "$elapsed") $G_DOT ${TOOL_NAME:-engine}" "" "$W"
    F="$F"$'\033[2;1H'"$L"$'\033[K'
    printf '%s' "$F"; return
  fi

  local LW=$(( W / 3 )); [ $LW -lt 30 ] && LW=30; [ $LW -gt 40 ] && LW=40
  local DIV=$(( LW + 1 ))          # divider column (1-based)
  local BR=$(( H - 6 ))            # body rows (v3.5: row 2 is the context line)
  local LEDGE=$(( DIV - 1 ))       # last column of the left pane content
  local REDGE=$(( W - 1 ))         # last column of the right pane content
  local SC SL sp

  # ---- top border ----
  case "$RUN_STATE" in
    run)   SC="$YL";  SL="${SPIN[$((SPIN_I % ${#SPIN[@]}))]} running"
           case "$(idle_level)" in
             1) SL="$G_ALERT quiet $(fmt_dur $((SECONDS - LAST_ACT)))" ;;
             2) SC="$BRD"; SL="$G_ALERT no activity $(fmt_dur $((SECONDS - LAST_ACT)))" ;;
           esac ;;
    done)  if [ "$AL_N" -gt 0 ] || [ "$ERR_N" -gt 0 ]; then
             SC="$YL"; SL="$G_ALERT COMPLETE WITH ALERTS"
           else SC="$BGR"; SL="$G_DONE COMPLETE"; fi ;;
    fail)  SC="$BRD"; SL="$G_FAIL FAILED" ;;
    abort) SC="$BRD"; SL="$G_FAIL ABORTED" ;;
  esac
  local right=" $SL $(fmt_hms "$elapsed") "
  L=""; LL=0
  s_add "$B_TL$B_H" "$DM"
  s_add " R3CONFORG3 " "$BD"
  [ -n "$CLIENT" ]  && { s_add "$G_DOT " "$DM"; s_add "$CLIENT " "$CY" $(( W - LL - ${#right} - 4 )); }
  [ -n "$PROFILE" ] && { s_add "$G_DOT " "$DM"; s_add "$PROFILE " "$MG" $(( W - LL - ${#right} - 4 )); }
  # v3.5 live posture in the header: C/H/M/L across every finding source.
  if [ $(( W - LL - ${#right} - 4 )) -ge 22 ]; then
    s_add "$G_DOT " "$DM"
    local hk hv hc
    for hk in "C:$F_CRIT:$MG$BD" "H:$F_HIGH:$RD" "M:$F_MED:$YL" "L:$F_LOW:$BL"; do
      hv="${hk#*:}"; hc="${hv#*:}"; hv="${hv%%:*}"
      if [ "$hv" -gt 0 ]; then s_add "${hk%%:*}$hv " "$hc"; else s_add "${hk%%:*}$hv " "$DM"; fi
    done
    [ "$F_MODE" = live ] && s_add "live " "$DM"
  fi
  s_fill $(( W - ${#right} - 2 ))
  s_add "$right" "$SC"
  s_fill $(( W - 1 )); s_add "$B_TR" "$DM"
  F="$F"$'\033[1;1H'"$L"

  # ---- Context line: profile · port engine · interface · source IP · engagement ·
  # scope guard · alerts badge (turns red with the refused targets when the
  # scope guard stopped the run).
  L=""; LL=0
  s_add "$B_V" "$DM"
  if [ "$SG_STATE" = "refused" ]; then
    s_add " $G_ALERT SCOPE GUARD REFUSED " "$BRD"
    s_add "(${SG_SRC:-scope}) " "$RD"
    s_add "${SG_BAD:-see log}" "$RD" $(( W - 2 - LL - 40 ))
    s_add "  override: $([ "$PROFILE" = external ] && echo --allow-private || echo --allow-public) $G_DOT press 5 for details" "$YL" $(( W - 2 - LL ))
  else
    local pe="${PORT_ENGINE_LABEL:-${CTX_PORTENG:-?} (requested)}"
    s_add " port " "$DM"; s_add "$pe" "" 24
    [ -n "$CTX_IFACE" ] && { s_add "  iface " "$DM"; s_add "$CTX_IFACE" "$CY" 15; }
    s_add "  src " "$DM"; s_add "${CTX_SRC:-?}" "$CY" 18
    [ "$CTX_ROOT" = no ] && s_add " (non-root)" "$YL"
    [ -n "$CTX_ENG" ] && { s_add "  eng " "$DM"; s_add "$CTX_ENG" "" 24; }
    s_add "  guard " "$DM"
    case "$SG_STATE" in
      ok)  s_add "ok" "$GR" ;;
      off) s_add "off (${SG_DETAIL:-allow})" "$YL" 26 ;;
      *)   s_add "$([ "${ST[0]}${ST[1]}" = "skipskip" ] && echo "-i xml checked" || echo "pending")" "$DM" 16 ;;
    esac
    [ -n "$S_EXCL_DROP" ] && [ "$S_EXCL_DROP" -gt 0 ] && { s_add "  excl " "$DM"; s_add "$S_EXCL_DROP dropped" "$YL"; }
    if [ "$VIEW" -ne 1 ] && [ "$AL_N" -gt 0 ] && [ $(( W - 2 - LL )) -gt 12 ]; then
      s_add "  $G_ALERT $AL_N alert(s): " "$YL"
      s_add "$AL_LAST" "$YL" $(( W - 2 - LL ))
    fi
  fi
  s_pad $(( W - 1 )); s_add "$B_V" "$DM"
  F="$F"$'\033[2;1H'"$L"

  # ---- body ----
  if [ "$VIEW" -ne 1 ]; then
    view_body "$BR"
    F="$F$VF"
  else
  if [ $SEL -ge 0 ]; then
    SS_IDX=${ORDER[$SEL]}
    if [ "$SS_FOR" -ne "$SS_IDX" ] || { [ "${ST[SS_IDX]}" = "run" ] && [ $(( SECONDS - SS_AT )) -ge 3 ]; }; then
      build_stage_summary "$SS_IDX"
    fi
    local ssmax=$(( SS_N - (BR - 2) )); [ $ssmax -lt 0 ] && ssmax=0
    [ $SS_SCROLL -gt $ssmax ] && SS_SCROLL=$ssmax
  fi
  local slots=$(( BR - 2 )) top=0 focus=0 active_focus=-1 ordinal=0 completed=0 skipped=0 stage_index
  [ "$slots" -gt "$NST" ] && slots=$NST
  while [ "$ordinal" -lt "$NST" ]; do
    stage_index=${ORDER[ordinal]}
    case "${ST[stage_index]}" in
      done|cached) completed=$((completed+1)); focus=$ordinal ;;
      skip) skipped=$((skipped+1)) ;;
      run) active_focus=$ordinal ;;
      warn|fail) focus=$ordinal ;;
    esac
    ordinal=$((ordinal+1))
  done
  [ "$active_focus" -ge 0 ] && focus=$active_focus
  [ "$SEL" -ge 0 ] && focus=$SEL
  [ "$focus" -ge "$slots" ] && top=$((focus-slots+1))
  local first=$(( LOG_N - (BR - 2) ))
  [ $first -lt 0 ] && first=0
  [ $first -lt $(( LOG_N - LOGMAX )) ] && first=$(( LOG_N - LOGMAX ))
  r=0
  while [ $r -lt $BR ]; do
    L=""; LL=0
    s_add "$B_V" "$DM"
    # left pane
    if [ $r -eq 0 ]; then
      s_add " PIPELINE" "$BD"
      [ "$slots" -lt "$NST" ] && s_add "  $((top+1))-$((top+slots))/$NST" "$DM" $(( LEDGE - LL ))
    elif [ $r -le $slots ]; then
      ordinal=$((top+r-1))
      SROW_SEL=0; [ "$ordinal" -eq "$SEL" ] && SROW_SEL=1
      stage_row ${ORDER[ordinal]} $LEDGE; SROW_SEL=0
    elif [ $r -eq $((slots + 1)) ]; then
      s_add " $completed/$NST complete" "$BD"
      [ "$skipped" -gt 0 ] && s_add " $G_DOT $skipped skipped" "$DM" $(( LEDGE - LL ))
    elif [ $r -eq $((slots + 3)) ]; then
      s_add " ACTIVITY" "$BD"
    elif [ $r -ge $((slots + 4)) ] && [ $r -le $((slots + 6)) ]; then
      act_row $(( r - slots - 4 )) $LEDGE
    elif [ $r -eq $((slots + 8)) ] && [ -n "$RUN" ]; then
      s_add " run     " "$DM"; s_add "$RUN" "" $(( LEDGE - LL ))
    elif [ $r -eq $((slots + 9)) ] && [ -n "$BASE" ]; then
      s_add " out     " "$DM"; s_add "$BASE" "" $(( LEDGE - LL ))
    fi
    s_pad $LEDGE
    s_add "$B_V" "$DM"
    # right pane
    if [ $SEL -ge 0 ]; then
      if [ $r -eq 0 ]; then
        s_add " STAGE  " "$BD"; s_add "$(st_title "$SS_IDX")" "$CY$BD" $(( REDGE - LL ))
        s_add "  $G_DOT Esc live log" "$DM" $(( REDGE - LL ))
      else
        local sk=$(( SS_SCROLL + r - 1 ))
        if [ $r -eq $(( BR - 1 )) ] && [ $(( SS_SCROLL + BR - 1 )) -lt $SS_N ]; then
          s_add "   $G_ELL $(( SS_N - sk )) more line(s) $G_DOT PgDn" "$DM" $(( REDGE - LL ))
        elif [ $sk -lt $SS_N ]; then ss_line $sk $REDGE; fi
      fi
    elif [ $r -eq 0 ]; then
      s_add " LIVE EVENTS" "$BD"
      if [ "$RUN_STATE" = run ]; then
        s_add " $G_DOT ${TOOL_NAME:-engine} $G_DOT active $(fmt_dur $((SECONDS - LAST_ACT))) ago" "$DM" $(( REDGE - LL ))
      fi
    elif [ $r -eq 1 ]; then
      s_add " ATTENTION " "$BD"
      if [ "$RUN_STATE" = fail ] && [ -n "${LAST_ERR:-}" ]; then
        s_add "$LAST_ERR" "$RD" $(( REDGE - LL ))
      elif [ "$AL_N" -gt 0 ]; then
        s_add "$AL_N alert(s) $G_DOT " "$YL" $(( REDGE - LL ))
        s_add "${AL_KIND:+$AL_KIND: }${AL_LAST:-see Alerts}" "$YL" $(( REDGE - LL ))
      elif [ -n "${LAST_ERR:-}" ]; then
        s_add "$LAST_ERR" "$RD" $(( REDGE - LL ))
      elif [ "$ERR_N" -gt 0 ]; then
        s_add "$ERR_N error log entries $G_DOT press 3" "$YL" $(( REDGE - LL ))
      else
        s_add "No alerts recorded" "$DM" $(( REDGE - LL ))
      fi
    else
      local li=$(( first + r - 2 ))
      if [ $li -lt $LOG_N ]; then
        local k=$(( li % LOGMAX ))
        s_add " "
        s_add "${LOG_TXT[k]}" "${LOG_COL[k]}" $(( REDGE - LL ))
      fi
    fi
    s_pad $REDGE
    s_add "$B_V" "$DM"
    F="$F"$'\033['"$((r+3))"';1H'"$L"
    r=$((r+1))
  done

  fi

  # ---- separator ----
  L=""; LL=0
  if [ "$VIEW" -eq 1 ]; then
    s_add "$B_LT" "$DM"; s_fill $LEDGE; s_add "$B_BT" "$DM"; s_fill $REDGE; s_add "$B_RT" "$DM"
  else
    s_add "$B_LT" "$DM"; s_fill $REDGE; s_add "$B_RT" "$DM"
  fi
  F="$F"$'\033['"$((H-3))"';1H'"$L"

  # ---- summary strip ----
  L=""; LL=0
  s_add "$B_V" "$DM"; s_add " INVENTORY " "$BD"
  local kv strip="live:$S_HOSTS with-ports:$S_OPENH services:$S_PORTS web:$S_WEB captures:$S_SHOTS"
  [ "$SUBS_ON" -eq 1 ] && strip="$strip subs:$S_SUBS_IN/$S_SUBS_OUT"
  for kv in $strip; do
    [ $(s_room $REDGE) -lt 10 ] && break
    s_add "${kv%%:*} " "$DM"; s_add "${kv#*:}" "$BD"; s_add "  "
  done
  s_pad $REDGE; s_add "$B_V" "$DM"
  F="$F"$'\033['"$((H-2))"';1H'"$L"

  L=""; LL=0
  s_add "$B_V" "$DM"; s_add " FINDINGS " "$BD"
  local nm nv nc
  for kv in "crit:$F_CRIT:$MG$BD" "high:$F_HIGH:$RD" "med:$F_MED:$YL" "low:$F_LOW:$BL" "info:$F_INFO:$CY"; do
    [ $(s_room $REDGE) -lt 9 ] && break
    nm="${kv%%:*}"; nv="${kv#*:}"; nc="${nv#*:}"; nv="${nv%%:*}"
    if [ "$nv" -gt 0 ]; then s_add "$nm " "$nc"; s_add "$nv" "$nc$BD"
    else s_add "$nm " "$DM"; s_add "$nv" "$DM"; fi
    s_add "  "
  done
  [ $(s_room $REDGE) -ge 30 ] && s_add "$([ "$F_MODE" = final ] && echo "(deduped, findings.json)" || echo "(live, all sources, pre-dedup)")" "$DM" $(( REDGE - LL ))
  s_pad $REDGE; s_add "$B_V" "$DM"
  F="$F"$'\033['"$((H-1))"';1H'"$L"

  # ---- bottom border / hints ----
  local hint hc=""
  if [ "$CONFIRM" -eq 1 ]; then hint=" abort the scan? y / n "; hc="$BRD"
  else
    case "$RUN_STATE" in
      run)   hint=" q abort "
             [ "$(idle_level)" -eq 2 ] && { hint=" no output or CPU for $(fmt_dur $((SECONDS - LAST_ACT))) $G_DOT check the tool's .err/.log in its run folder $G_DOT q abort "; hc="$RD"; } ;;
      done)  hint=" ${NO_WAIT_HINT}report: ${REPORT_PATH:-n/a} "; hc="$GR" ;;
      fail)  hint=" ${LAST_ERR:-engine exited with an error} $G_DOT q exit "; hc="$RD" ;;
      abort) hint=" stopping the engine$G_ELL "; hc="$RD" ;;
    esac
  fi
  L=""; LL=0
  s_add "$B_BL$B_H" "$DM"
  if [ "$CONFIRM" -ne 1 ]; then
    local tv tn tl
    s_add " $G_TABL$G_TABR " "$DM"
    for tv in 1 2 3 4 5; do
      case $tv in 1) tn="overview" ;; 2) tn="process" ;; 3) tn="errors"; [ "$ERR_N" -gt 0 ] && tn="errors($ERR_N)" ;;
                  4) tn="activity" ;; 5) tn="alerts"; [ "$AL_N" -gt 0 ] && tn="alerts($AL_N)" ;; esac
      tl="$tv $tn"
      if [ "$tv" -eq "$VIEW" ]; then s_add " $tl " "$INV"
      elif [ $tv -eq 3 ] && [ "$ERR_N" -gt 0 ]; then s_add " $tl " "$YL"
      elif [ $tv -eq 5 ] && [ "$SG_STATE" = refused ]; then s_add " $tl " "$BRD"
      elif [ $tv -eq 5 ] && [ "$AL_N" -gt 0 ]; then s_add " $tl " "$YL"
      else s_add " $tl " "$DM"; fi
    done
    [ "$VIEW" -ne 1 ] && s_add " $G_DOT ${SCROLL_HINT}" "$DM"
    if [ "$VIEW" -eq 1 ]; then
      if [ $SEL -ge 0 ]; then s_add " $G_DOT $G_UD stage $G_DOT Esc log" "$CY"
      else s_add " $G_DOT $G_UD stage summary" "$DM"; fi
    fi
    s_add " $G_DOT" "$DM"
  fi
  s_add "$hint" "$hc" $(( W - 2 - LL )); s_fill $(( W - 1 )); s_add "$B_BR" "$DM"
  F="$F"$'\033['"$H"';1H'"$L"

  printf '%s' "$F"
}

draw_due() {
  if [ "$DRAW_DIRTY" -eq 1 ] || [ "$RESIZED" -eq 1 ] ||
     { [ "$RUN_STATE" = run ] && [ "$LAST_DRAW" -ne "$SECONDS" ]; }; then
    LAST_DRAW=$SECONDS; DRAW_DIRTY=0
    render
    SPIN_I=$((SPIN_I+1))
  fi
}

# =============================================================================
#  Engine control
# =============================================================================
descendants() {   # all descendant pids of $1 (portable ps)
  ps -A -o pid= -o ppid= 2>/dev/null | awk -v root="$1" '
    { p[$1]=$2 } END {
      changed=1; s[root]=1
      while (changed) { changed=0; for (k in p) if (!(k in s) && (p[k] in s)) { s[k]=1; changed=1 } }
      for (k in s) if (k != root) print k }'
}
stop_engine() {
  kill -0 "$EPID" 2>/dev/null || return 0
  local kids; kids="$(descendants "$EPID")"
  kill -TERM -- "-$EPID" 2>/dev/null || true       # whole process group
  kill -TERM "$EPID" $kids 2>/dev/null || true      # and the tree, explicitly
  local n=0
  while kill -0 "$EPID" 2>/dev/null && [ $n -lt 20 ]; do sleep 0.25 2>/dev/null || sleep 1; n=$((n+1)); done
  kids="$kids $(descendants "$EPID")"
  kill -KILL -- "-$EPID" 2>/dev/null || true
  kill -KILL "$EPID" $kids 2>/dev/null || true
}

save_console() {
  if [ -n "${SUMDIR:-}" ] && [ -d "$SUMDIR" ]; then
    [ -s "${TRACE:-}" ] && cp "$TRACE" "$SUMDIR/startup_trace.log" 2>/dev/null
    cp "$CON" "$SUMDIR/console.log" 2>/dev/null && { CON_SAVED="$SUMDIR/console.log"; rm -f "$CON" "${TRACE:-}"; return; }
  fi
  CON_SAVED="$CON"
}

on_exit() {
  rm -f "${MARK_OLD:-}" "${MARK_NEW:-}" "${SS_TMP:-}" 2>/dev/null
  [ "${CON_SAVED:-}" = "${CON:-x}" ] || rm -f "${TRACE:-}" 2>/dev/null
  term_leave
  if [ -n "${EPID:-}" ] && kill -0 "$EPID" 2>/dev/null; then stop_engine; fi
}

# =============================================================================
#  Main
# =============================================================================
CON="$(mktemp "${TMPDIR:-/tmp}/r3conforg3_tui.XXXXXX")" || tui_die "mktemp failed"
: > "$CON"
MARK_OLD="$CON.mark"; MARK_NEW="$CON.mark.new"
SUMDIR=""; CON_SAVED=""; REPORT_PATH=""; EPID=""
NO_WAIT_HINT="q exit $G_DOT "; [ "$NO_WAIT" -eq 1 ] && NO_WAIT_HINT=""

trap on_exit EXIT
trap 'ABORT=1' INT TERM HUP
trap 'RESIZED=1' WINCH
trap '' TSTP

# Start the engine in its own process group (set -m) so terminal Ctrl-C hits
# only this wrapper, which then stops the whole engine tree cleanly. stdin is
# /dev/null so tools never block on (or read targets from) the terminal.
set -m
TRACE="$CON.trace"; : > "$TRACE"
R3CONFORG3_TRACE="$TRACE" bash "$ENGINE" ${ARGS[@]+"${ARGS[@]}"} >>"$CON" 2>&1 </dev/null &
EPID=$!
set +m
exec 4<"$CON"

term_size
term_enter

# Say what was started, so the log is never blank while the engine sets up.
log_add "[tui] engine $ENGINE (pid $EPID)" "$DM"
log_add "[tui] args   ${ARGS[*]:-}" "$DM"
log_add "[tui] console $CON  (2 = Process view: live process tree)" "$DM"

RC=0
while :; do
  read_new
  if [ "$ABORT" -eq 1 ]; then
    RUN_STATE="abort"; RUN_ENDED=$SECONDS; CONFIRM=0; render
    stop_engine; read_new
    i="$(running_idx)"; [ "$i" -ge 0 ] && set_state "$i" fail
    refresh_data; save_console; write_stage_summaries
    rm -f "$MARK_OLD" "$MARK_NEW" 2>/dev/null
    term_leave
    printf '%s[!] Aborted by user.%s Partial output kept.\n' "$YL" "$R"
    [ -n "$BASE" ] && printf '    Continue this run with the same command plus --resume (run %s in %s).\n' "$RUN" "$BASE"
    printf '    Console log: %s\n' "$CON_SAVED"
    [ -n "$STAGE_MD" ] && printf '    Stage summaries (partial): %s\n' "$STAGE_MD"
    if [ "$CON_LINES" -eq 0 ] && [ -s "$TRACE" ]; then
      tail -n 200 "$TRACE" > "$TRACE.t" 2>/dev/null && cat "$TRACE.t" > "$TRACE"; rm -f "$TRACE.t"
      printf '    The engine printed nothing. Its startup trace (last lines): %s\n' "$TRACE"
      tail -n 5 "$TRACE" | cut -c1-160 | sed 's/^/      /'
    fi
    trap - EXIT; exit 130
  fi
  if ! kill -0 "$EPID" 2>/dev/null; then
    wait "$EPID" 2>/dev/null; RC=$?
    read_new
    [ -n "$PARTIAL" ] && { proc_line "$PARTIAL"; PARTIAL=""; }
    break
  fi
  if [ "$RESIZED" -eq 1 ]; then term_size; fi
  if [ $(( SECONDS - LAST_REFRESH )) -ge 2 ]; then
    refresh_data; probe_alive
    # Engine silent since start? Say so, with what it is running (from ps).
    if [ "$CON_LINES" -eq 0 ]; then
      # Keep the startup trace small: a busy loop can write MBs per second.
      _tsz=$(wc -c < "$TRACE" 2>/dev/null | tr -d ' ')
      if [ "${_tsz:-0}" -gt 2000000 ]; then
        tail -n 200 "$TRACE" > "$TRACE.t" 2>/dev/null && cat "$TRACE.t" > "$TRACE"; rm -f "$TRACE.t"
      fi
      _q=$(( SECONDS - START ))
      if { [ $_q -ge 10 ] && [ $QUIET_NOTE -lt 1 ]; } || { [ $_q -ge 60 ] && [ $QUIET_NOTE -lt 2 ]; } || { [ $_q -ge 300 ] && [ $QUIET_NOTE -lt 3 ]; }; then
        QUIET_NOTE=$((QUIET_NOTE+1))
        _csz=$(wc -c < "$CON" 2>/dev/null | tr -d ' ')
        _deep="$(proc_tree_lines | tail -n 1 | sed 's/^ *//')"
        log_add "[tui] no output from the engine after $(fmt_dur $_q) (console ${_csz:-0} bytes). Now running: ${_deep:-?}" "$YL"
        _tr="$(tail -n 1 "$TRACE" 2>/dev/null | cut -c1-160)"
        [ -n "$_tr" ] && log_add "[tui] engine is at: $_tr  (startup trace: $TRACE)" "$YL"
      fi
    fi
    [ "$VIEW" -ne 1 ] && build_view
    [ "$VIEW" -ne 3 ] && [ $(( SECONDS - ERR_AT )) -ge 10 ] && collect_errors
  fi
  draw_due

  read_key "$TICK"
  if [ "$CONFIRM" -eq 1 ]; then
    case "$KEY" in y|Y) ABORT=1 ;; "") : ;; *) CONFIRM=0; DRAW_DIRTY=1 ;; esac
  else
    case "$KEY" in
      q|Q) CONFIRM=1; DRAW_DIRTY=1 ;;
      "") : ;;
      *) nav_key "$KEY" || true ;;
    esac
  fi
done

# ---- run finished -----------------------------------------------------------
RUN_ENDED=$SECONDS
refresh_data
if [ "$RC" -eq 0 ]; then
  RUN_STATE="done"; close_running
  i=0; while [ $i -lt $NALL ]; do [ "${ST[i]}" = "pend" ] && set_state $i skip "-"; i=$((i+1)); done
else
  RUN_STATE="fail"
  i="$(running_idx)"
  if [ "$i" -lt 0 ]; then
    r=0; i=-1; while [ $r -lt $NST ]; do [ "${ST[${ORDER[r]}]}" = "pend" ] && { i=${ORDER[r]}; break; }; r=$((r+1)); done
  fi
  [ "$i" -ge 0 ] && set_state "$i" fail
  # v3.5: a scope-guard refusal is shown up front, not buried in the log.
  [ "$SG_STATE" = refused ] && { VIEW=5; SCROLL=0; RESIZED=1; }
fi
[ -n "$SUMDIR" ] && [ -f "$SUMDIR/report.html" ] && REPORT_PATH="$SUMDIR/report.html"
save_console
write_stage_summaries
collect_errors; build_view
rm -f "$MARK_OLD" "$MARK_NEW" 2>/dev/null
CONFIRM=0
DRAW_DIRTY=1

if [ "$NO_WAIT" -eq 0 ]; then
  while :; do
    [ "$RESIZED" -eq 1 ] && term_size
    draw_due
    read_key 1
    [ "$ABORT" -eq 1 ] && break
    case "$KEY" in
      "") : ;;
      q|Q) break ;;
      enter|esc|" ") if [ "$VIEW" -eq 1 ] && [ $SEL -ge 0 ]; then SEL=-1; RESIZED=1; else break; fi ;;
      *) nav_key "$KEY" || break ;;
    esac
  done
else
  render
fi
term_leave
trap - EXIT

# Leave a plain copy of the result in the normal scrollback.
if [ "$RC" -eq 0 ]; then
  awk '/^==== Summary ====/{p=1} p' "$CON_SAVED" 2>/dev/null \
    | sed -E "s/^(\[[^]]*\] )\[\+\]/\1${GR}[+]${R}/; s/^====(.*)====$/${BD}====\1====${R}/"
else
  printf '%s[-] Run failed (engine exit %s). Last output:%s\n' "$RD" "$RC" "$R"
  tail -n 15 "$CON_SAVED" 2>/dev/null
fi
printf '    Console log: %s\n' "$CON_SAVED"
[ -n "$STAGE_MD" ] && printf '    Stage summaries: %s\n' "$STAGE_MD"
[ -n "$SUMDIR" ] && [ -f "$SUMDIR/stages/service-inventory.csv" ] && \
  printf '    Service inventory: %s\n' "$SUMDIR/stages/service-inventory.csv"
exit "$RC"
