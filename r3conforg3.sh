#!/usr/bin/env bash
# =============================================================================
#  r3conforg3.sh — nmap -> httpx -> gowitness -> nuclei -> report
#
#  Stage 0  nmap: host discovery -> top-1000 (or -p-) port scan -> targeted deep
#           -sV service scan on the discovered open ports (safe SMB discovery
#           NSE added automatically when 139/445 are open). Skipped with -i XML.
#  Stage 1  Parse the nmap XML (-oX) -> ip:port target list (open ports only).
#  Stage 2  httpx over the web-capable targets to find live HTTP(S) services.
#  Stage 3  gowitness: headless-browser screenshots of the web services + DB.
#  JS       JavaScript & secret sweep (v4.8, --js-scan): katana crawls live
#           in-scope sites (clustered by app fingerprint, auth/admin/API first,
#           within a time budget), fetches & dedupes their JS, parses exposed
#           source maps, and trufflehog scans for leaked secrets. A secret is a
#           report finding (verified / unverified). Off on external. Also emits
#           a crawled-endpoint list for --crawl-to-nuclei.
#           Host classifier (v4.9): every representative is classed app /
#           appliance / parked / unknown from signals already collected (httpx
#           title/tech/server/favicon + a cheap root-page fetch). app+unknown
#           get crawled; appliances (devices: iLO/iDRAC/pfSense/FortiGate/…) and
#           parked default pages (IIS/Apache/nginx/Tomcat splash) are ALWAYS
#           skipped for the crawl + DAST — no override flag — since crawling them
#           just burns the budget. Parked hosts still get a low-sev finding.
#  DL       default-login stage (v4.7): runs ONLY against admin panels httpx
#           fingerprinted (Tomcat, Jenkins, iLO, …), one nuclei run per host,
#           stop-at-first-match, per-host error cap, honours --exclude, off on
#           external. A valid default credential is a confirmed finding (no
#           escalation). --dl-scan on|off. When on, default-login is removed
#           from the blanket Stage 4 pass so it is never a mass login sweep.
#  Stage 4  nuclei against the live web targets AND all open services, using a
#           SAFE internal profile (no fuzzing / DoS / intrusive / brute-force /
#           out-of-band). default-login IS included (requested).
#  CN       crawl-to-nuclei (v4.8, --crawl-to-nuclei, OFF by default): feeds the
#           endpoints the JS crawl found into nuclei with DAST/fuzzing ON (hard-
#           unsafe tags still excluded; --exclude honoured; endpoint count capped).
#           DAST hits app-classified hosts ONLY (appliance/parked/unknown never
#           fuzzed).
#  TLS      tlsx protocol/cipher/certificate checks + security-header checks
#           from the httpx response headers (passive; v4.5).
#  Stage 5  Consolidated client report (report.md + self-contained report.html),
#           CSV/XLSX exports, a diff against the client's previous run, run.log,
#           a file manifest, and a verbose debug.log (v4.8, always written) — all
#           in <client>_summary_<ts>/.
#
#  --exclude <file> keeps do-not-touch IPs/CIDRs/hostnames out of every stage.
#
#  Each stage writes intermediate files, so any stage can be re-run on its own.
#  --resume reuses the latest run for a client and skips finished stages;
#  --force [stage] redoes everything (or one stage).
#
#  For AUTHORIZED INTERNAL engagements only. Public (non-RFC1918) IPv4 targets
#  are refused unless --allow-public is given. Only scan hosts you are
#  explicitly authorized to test.
#
#  Before first use, update the nuclei templates:   nuclei -ut
#
#  Bash 3.2+ compatible (works on default macOS bash).
# =============================================================================

set -uo pipefail

VERSION="4.21.0"

# Startup trace (set by r3conforg3_tui.sh, or by hand: R3CONFORG3_TRACE=/tmp/t.log).
# Traces only the setup phase, up to the "Client:" line, so a slow or stuck
# start shows exactly which line it is on. Off when the variable is unset.
if [ -n "${R3CONFORG3_TRACE:-}" ] && exec 9>>"$R3CONFORG3_TRACE"; then
  BASH_XTRACEFD=9; PS4='+ line ${LINENO}: '; set -x
fi

# ── Colours (disabled when stdout isn't a terminal, so logs/tee stay clean) ──
if [ -t 1 ]; then
  C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'
  C_BLU=$'\033[34m'; C_BLD=$'\033[1m';  C_RST=$'\033[0m'
else
  C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_BLD=""; C_RST=""
fi

ts()   { date '+%Y-%m-%d %H:%M:%S'; }
info() { printf '%s[%s] [*]%s %s\n' "$C_BLU" "$(ts)" "$C_RST" "$*"; }
ok()   { printf '%s[%s] [+]%s %s\n' "$C_GRN" "$(ts)" "$C_RST" "$*"; }
warn() { printf '%s[%s] [!]%s %s\n' "$C_YEL" "$(ts)" "$C_RST" "$*" >&2; }
err()  { printf '%s[%s] [-]%s %s\n' "$C_RED" "$(ts)" "$C_RST" "$*" >&2; }
die()  { RUN_STOP_REASON="$*"; err "$*"; exit 1; }
hdr()  { RUN_STAGE="$*"; printf '\n%s==== %s ====%s\n' "$C_BLD" "$*" "$C_RST"; dbg "STAGE: $*"; }

have() { command -v "$1" >/dev/null 2>&1; }

# Count non-empty-ish lines in a file as ONE clean integer, 0 if missing.
# (awk NR counts a final line even without a trailing newline, and prints 0
#  for an empty/absent file — avoids the `grep -c` "prints 0 AND exits 1" trap.)
count() { [ -f "$1" ] || { echo 0; return; }; awk 'END{print NR+0}' "$1"; }

# Is the given httpx binary ProjectDiscovery httpx (not the Python HTTP client)?
# $1 = path/name of the httpx binary to test.
# PD httpx responds to `-version` (single dash) with a version line and exits 0,
# and its help lists PD-only flags (-silent / -status-code / -title). The Python
# `httpx` CLI rejects `-version` (it uses `--version`) and has none of those.
httpx_is_pd() {
  local bin="$1" out
  [ -n "$bin" ] || return 1
  if out="$("$bin" -version 2>&1)"; then
    printf '%s' "$out" | grep -qiE 'projectdiscovery|version[[:space:]]*v?[0-9]' && return 0
  fi
  "$bin" -h 2>&1 | grep -qiE 'projectdiscovery|-silent|-status-code|-title' && return 0
  return 1
}

# ----------------------------------------------------------------------------
# Home / profile / Go-bin resolution (portable, no hardcoded /root)
# ----------------------------------------------------------------------------
# Home dir of a named user, from the passwd DB (getent) or a ~ expansion.
home_of() {
  local u="$1" h=""
  [ -n "$u" ] || return 1
  # Only plain POSIX-style user names reach the ~user fallback below, so a
  # crafted SUDO_USER can't inject code through eval.
  case "$u" in -*|*[!A-Za-z0-9._-]*) return 1 ;; esac
  h="$(getent passwd "$u" 2>/dev/null | cut -d: -f6)"
  [ -n "$h" ] || h="$(eval echo "~$u" 2>/dev/null)"
  case "$h" in "~$u"|"") return 1 ;; *) printf '%s\n' "$h" ;; esac
}

# Resolve the real user's home: under sudo prefer $SUDO_USER's home, else $HOME,
# else the invoking user's passwd home. Never assume /root.
resolve_home() {
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    home_of "$SUDO_USER" && return 0
  fi
  [ -n "${HOME:-}" ] && { printf '%s\n' "$HOME"; return 0; }
  home_of "$(id -un 2>/dev/null)" && return 0
  printf '%s\n' "/root"   # last-ditch fallback
}

# The login shell's rc file for the resolved user: ~/.zshrc or ~/.bashrc,
# chosen from $SHELL (or the user's passwd shell), falling back to whatever rc
# file already exists, else ~/.bashrc.
user_profile() {
  local sh="${SHELL:-}"
  if [ -z "$sh" ] && [ -n "${SUDO_USER:-}" ]; then
    sh="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f7)"
  fi
  case "$sh" in
    */zsh)  printf '%s\n' "$USER_HOME/.zshrc";  return ;;
    */bash) printf '%s\n' "$USER_HOME/.bashrc"; return ;;
  esac
  if   [ -f "$USER_HOME/.zshrc" ];  then printf '%s\n' "$USER_HOME/.zshrc"
  elif [ -f "$USER_HOME/.bashrc" ]; then printf '%s\n' "$USER_HOME/.bashrc"
  else printf '%s\n' "$USER_HOME/.bashrc"; fi
}

# Resolved once at startup (see below). Exported so subshells see it too.
USER_HOME="$(resolve_home)"

# ----------------------------------------------------------------------------
# Dependency installer (only runs when --install-deps/--setup is passed)
# ----------------------------------------------------------------------------
# Primary GOPATH bin dir (where `go install` drops binaries).
go_bin_dir() {
  if have go; then go env GOPATH 2>/dev/null | sed 's#$#/bin#'; else echo "$USER_HOME/go/bin"; fi
}

# All candidate Go bin dirs, highest priority first:
#   --go-bin override, $GOBIN, $(go env GOPATH)/bin, <resolved-home>/go/bin,
#   $SUDO_USER's ~/go/bin, and /root/go/bin only if it exists.
go_bin_candidates() {
  { [ -n "${GO_BIN_OVERRIDE:-}" ] && echo "$GO_BIN_OVERRIDE"
    [ -n "${GOBIN:-}" ] && echo "$GOBIN"
    go_bin_dir
    echo "$USER_HOME/go/bin"
    [ -n "${SUDO_USER:-}" ] && { h="$(home_of "$SUDO_USER" || true)"; [ -n "$h" ] && echo "$h/go/bin"; }
    [ -d /root/go/bin ] && echo "/root/go/bin"
  } | awk 'NF && !seen[$0]++'
}

# Prepend every existing Go bin dir to PATH so already-installed PD tools are
# found on a NORMAL run (no --install-deps needed). Prepend, not append, so a
# PD binary wins over a same-named one earlier on PATH (e.g. Python httpx).
ensure_go_bin_on_path() {
  local d
  # Iterate LOW->HIGH priority (reverse of go_bin_candidates) so that after
  # repeated prepends the highest-priority dir (e.g. --go-bin) ends up first.
  # while/read (not for-in-$()) so dirs containing spaces are handled safely.
  while IFS= read -r d; do
    [ -n "$d" ] && [ -d "$d" ] || continue
    case ":$PATH:" in *":$d:"*) : ;; *) export PATH="$d:$PATH" ;; esac
  done <<EOF
$(go_bin_candidates | awk '{a[NR]=$0} END{for(i=NR;i>=1;i--)print a[i]}')
EOF
}

# Resolve the binary to use for a tool: an explicit override (absolute path or
# a name on PATH) wins; otherwise the first match on PATH. Prints absolute path.
resolve_bin() {
  local override="$1" name="$2" p
  if [ -n "$override" ]; then
    if [ -x "$override" ]; then printf '%s\n' "$override"; return 0; fi
    p="$(command -v "$override" 2>/dev/null)" && { printf '%s\n' "$p"; return 0; }
    return 1
  fi
  p="$(command -v "$name" 2>/dev/null)" && { printf '%s\n' "$p"; return 0; }
  return 1
}

# --- Python tooling isolation (v4.12.1) -------------------------------------
# netexec (nxc) is the ONLY Python tool the engine installs. It is ALWAYS kept
# in an isolated environment — pipx (its own per-app venv) or an explicit venv
# under R3_VENV_DIR — and NEVER pip-installed into the system/global Python
# (which would risk PEP 668 "externally-managed-environment" and pollute the
# host). The Go tools (nuclei/httpx/katana/…) are unaffected by any of this.
R3_VENV_DIR="${R3_VENV_DIR:-$USER_HOME/.r3conforg3/venv}"
# Candidate nxc/netexec paths, high->low priority — checked at BOTH install time
# and scan time so the engine finds the isolated copy regardless of PATH.
nxc_candidates() {
  printf '%s\n' "$R3_VENV_DIR/bin/nxc" "$R3_VENV_DIR/bin/netexec"
  [ -n "${PIPX_BIN_DIR:-}" ] && printf '%s\n' "$PIPX_BIN_DIR/nxc" "$PIPX_BIN_DIR/netexec"
  printf '%s\n' "$USER_HOME/.local/bin/nxc" "$USER_HOME/.local/bin/netexec" \
                "$USER_HOME/.local/pipx/venvs/netexec/bin/nxc"
  if [ -n "${SUDO_USER:-}" ]; then local h; h="$(home_of "$SUDO_USER" 2>/dev/null || true)"
    [ -n "$h" ] && printf '%s\n' "$h/.local/bin/nxc" "$h/.local/bin/netexec" "$h/.local/pipx/venvs/netexec/bin/nxc"
  fi
}
# Resolve nxc for a scan: explicit NXC_BIN override, then the isolated venv/pipx
# locations (reliable even if PATH is bare), then any nxc/netexec/crackmapexec a
# system package put on PATH. Empty + nonzero if none (the SMB checks auto-skip).
resolve_nxc_bin() {
  if [ -n "${NXC_BIN:-}" ]; then resolve_bin "$NXC_BIN" nxc; return $?; fi
  local c
  while IFS= read -r c; do [ -n "$c" ] && [ -x "$c" ] && { printf '%s\n' "$c"; return 0; }; done <<EOF
$(nxc_candidates)
EOF
  c="$(command -v nxc 2>/dev/null)"        && { printf '%s\n' "$c"; return 0; }
  c="$(command -v netexec 2>/dev/null)"    && { printf '%s\n' "$c"; return 0; }
  c="$(command -v crackmapexec 2>/dev/null)" && { printf '%s\n' "$c"; return 0; }
  return 1
}

# Find a REAL ProjectDiscovery httpx, checking the Go bin dirs first (so we
# never get fooled by a Python `httpx` sitting in /usr/bin). Prints the
# absolute path of the first PD httpx found; empty + non-zero if none.
find_pd_httpx() {
  local d c
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    c="$d/httpx"
    if [ -x "$c" ] && httpx_is_pd "$c"; then printf '%s\n' "$c"; return 0; fi
  done <<EOF
$(go_bin_candidates)
EOF
  c="$(command -v httpx 2>/dev/null)" || true
  if [ -n "$c" ] && httpx_is_pd "$c"; then printf '%s\n' "$c"; return 0; fi
  return 1
}

# Resolve the httpx to USE for a scan. Explicit override wins; else a real PD
# httpx (Go bin preferred); else whatever `httpx` is on PATH so the caller can
# report the impostor via the WRONG BINARY branch. Empty only if nothing exists.
resolve_httpx_bin() {
  if [ -n "${HTTPX_BIN:-}" ]; then resolve_bin "$HTTPX_BIN" httpx; return $?; fi
  local p
  p="$(find_pd_httpx || true)"; [ -n "$p" ] && { printf '%s\n' "$p"; return 0; }
  command -v httpx 2>/dev/null   # impostor (or nothing) -> gated in Stage 2
}

# --- run control: force / resume / idempotency -------------------------------
stage_forced() { case " $FORCE_STAGES " in *" all "*|*" $1 "*) return 0 ;; *) return 1 ;; esac; }
# v4.4 resume: a step is only skipped when it FINISHED. Each finished step
# writes a marker in <summary>/.done/<step> (nmap.discovery, nmap.ports, nmap,
# httpx, gowitness, nuclei.web.g3, nuclei.verify, nuclei, summary …). Output
# left by an interrupted step has no marker, so the step runs again instead of
# a half-written file being trusted. Runs made before v4.4 have no .done
# folder; for those the old "output file exists" rule is used (LEGACY_RESUME).
DONE_DIR=""; LEGACY_RESUME=0
mark_done()  { [ -n "$DONE_DIR" ] || return 0; mkdir -p "$DONE_DIR" 2>/dev/null && date '+%Y-%m-%d %H:%M:%S' > "$DONE_DIR/$1"; return 0; }
is_done()    { [ -n "$DONE_DIR" ] && [ -f "$DONE_DIR/$1" ]; }
clear_done() { [ -n "$DONE_DIR" ] || return 0; rm -f "$DONE_DIR/$1" "$DONE_DIR/$1".* 2>/dev/null; return 0; }
# v4.21: why a stage did not run fully, for the report's coverage labels. One
# line per event in <summary>/stage_notes.tsv: stage<TAB>state<TAB>reason<TAB>
# invocation. States: missing-tool, no-input, partial, failed, n/a. A stage
# that starts its work again drops its older notes (stage_should_run below), so
# a later successful run never keeps an old "tool missing" label.
INVOCATION_ID="$(date +%s).$$"
stage_note() {   # $1 = stage (marker name), $2 = state, $3 = reason
  [ -n "${SUMMARY_DIR:-}" ] || return 0
  mkdir -p "$SUMMARY_DIR" 2>/dev/null || return 0
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$(printf '%s' "$3" | tr '\t\n' '  ')" "$INVOCATION_ID" \
    >> "$SUMMARY_DIR/stage_notes.tsv" 2>/dev/null
  return 0
}
stage_notes_reset() {   # $1 = stage
  [ -n "${SUMMARY_DIR:-}" ] && [ -f "$SUMMARY_DIR/stage_notes.tsv" ] || return 0
  awk -F'\t' -v k="$1" '$1 != k' "$SUMMARY_DIR/stage_notes.tsv" > "$SUMMARY_DIR/stage_notes.tsv.tmp" 2>/dev/null \
    && mv -f "$SUMMARY_DIR/stage_notes.tsv.tmp" "$SUMMARY_DIR/stage_notes.tsv"
  return 0
}
# Run this stage? Skip (return 1) only when not forced AND it finished before.
stage_should_run() {   # $1 = stage name, $2 = its main output file
  if stage_forced "$1"; then dbg "resume: $1 forced -> run"; clear_done "$1"; stage_notes_reset "$1"; return 0; fi
  if is_done "$1" || { [ "$LEGACY_RESUME" -eq 1 ] && [ -s "$2" ]; }; then
    info "$1: existing output found, skipping (use --force $1 to redo)"
    dbg "resume: $1 already done -> skip (output $2)"
    return 1
  fi
  [ -s "$2" ] && warn "$1: output from an interrupted run found (not finished), running this step again."
  [ "$1" = summary ] || clear_done summary    # new results -> rebuild the report
  stage_notes_reset "$1"
  return 0
}
# nmap writes "# Nmap done at …" as the last line of a COMPLETE .gnmap.
nmap_finished() { [ -f "$1" ] && tail -n 3 "$1" 2>/dev/null | grep -q '^# Nmap done'; }

scan_xml_completed() {
  python3 -I - "$1" "${2:-}" <<'PYEOF'
import sys
import xml.etree.ElementTree as ET

try:
    root = ET.parse(sys.argv[1]).getroot()
except (OSError, ET.ParseError):
    sys.exit(1)
if root.tag != "nmaprun" or root.find("runstats/finished[@exit='success']") is None:
    sys.exit(1)
if sys.argv[2] == "no-live-hosts" and root.find("host/status[@state='up']") is not None:
    sys.exit(1)
if sys.argv[2] == "no-hosts" and root.find("host") is not None:
    sys.exit(1)
PYEOF
}

finish_without_targets() {
  RUN_STOP_REASON="$*"
  info "$RUN_STOP_REASON"
  exit 0
}

# nuclei findings: -jsonl -o <file>.jsonl is the one output (v4.4). Before,
# "-o x.txt -jsonl -je x.jsonl" made x.txt JSONL and x.jsonl a single JSON
# ARRAY, which the report could not read line by line. The plain text list
# ("[template-id] [type] [severity] matched-at") is derived from the JSONL.
nuc_jsonl_to_txt() {   # $1 jsonl in, $2 txt out
  [ -f "$1" ] || { : > "$2"; return 0; }
  awk '
    function fld(k,   r) { if (match($0, "\"" k "\":\"[^\"]*\"")) return substr($0, RSTART+length(k)+4, RLENGTH-length(k)-5); return "" }
    /^[[:space:]]*\{/ { at=fld("matched-at"); if (at=="") at=fld("host")
      printf "[%s] [%s] [%s] %s\n", fld("template-id"), fld("type"), fld("severity"), at }' "$1" > "$2"
}

# httpx -json -> the text layout the report/TUI read + a url/tech/webserver TSV.
httpx_json_to_txt() {   # $1 jsonl, $2 out txt, $3 out tsv
  if have python3; then
    python3 -I - "$1" "$2" "$3" <<'PYEOF' && return 0
import sys, json
src, txt, tsv = sys.argv[1:4]
seen = set()
with open(src, errors="replace") as f, open(txt, "w") as t, open(tsv, "w") as v:
    for line in f:
        try: o = json.loads(line)
        except Exception: continue
        url = o.get("url") or ""
        if not url or url in seen: continue
        seen.add(url)
        clean = lambda x: str(x).replace("[", "(").replace("]", ")").replace("\n", " ").replace("\t", " ").strip()
        tech = [clean(x) for x in (o.get("tech") or []) if x]
        t.write("%s [%s] [%s] [%s]\n" % (url, o.get("status_code", o.get("status-code", "")), clean(o.get("title") or ""), ",".join(tech)))
        v.write("%s\t%s\t%s\n" % (url, ",".join(tech), clean(o.get("webserver") or "")))
PYEOF
  fi
  # no python3: awk on the flat JSON fields we need.
  awk '
    function fld(k,   r) { if (match($0, "\"" k "\":\"[^\"]*\"")) return substr($0, RSTART+length(k)+4, RLENGTH-length(k)-5); return "" }
    function num(k) { if (match($0, "\"" k "\":[0-9]+")) return substr($0, RSTART+length(k)+3, RLENGTH-length(k)-3); return "" }
    { u=fld("url"); if (u=="" || seen[u]++) next
      te=""; if (match($0, /"tech":\[[^]]*\]/)) { te=substr($0, RSTART+8, RLENGTH-9); gsub(/"/, "", te) }
      printf "%s [%s] [%s] [%s]\n", u, num("status_code"), fld("title"), te > txt
      printf "%s\t%s\t%s\n", u, te, fld("webserver") > tsv }' txt="$2" tsv="$3" "$1"
}

# --- RFC1918 / public-scope guard -------------------------------------------
# Private, loopback, link-local or CGNAT (100.64/10, v4.16) IPv4? ($1 = dotted-quad).
is_private_ip() {
  case "$1" in
    10.*|127.*|192.168.*|169.254.*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
    *) return 1 ;;
  esac
}
# Private IPv6 (ULA fc00::/7, link-local fe80::/10, loopback ::1)? (v4.16)
is_private_ip6() {
  local t; t="$(printf '%s' "$1" | tr 'A-Z' 'a-z' | sed 's/^\[//; s/\]$//; s/%.*$//')"
  case "$t" in
    ::1|fc*|fd*|fe8*|fe9*|fea*|feb*) return 0 ;;
    *) return 1 ;;
  esac
}
# Print the lowest and highest IPv4 a scope token covers (one per line), or
# nothing if it isn't a literal IPv4 form. Handles a.b.c.d, a.b.c.d/m (network
# AND broadcast, so 10.0.0.0/7 is caught spilling into public 11/8) and nmap
# octet ranges/wildcards (10.0.0.1-50, 192.168.1,3.*, 10.0-255.0.1). (v4.16)
_guard_endpoints() {
  local t="$1" ip bits n m lo hi o
  case "$t" in
    */*) ip="${t%/*}"; bits="${t#*/}"
         case "$bits" in ''|*[!0-9]*) return 0 ;; esac
         [ "$bits" -le 32 ] || return 0
         n="$(ip_to_int "$ip")" || return 0
         if [ "$bits" -eq 0 ]; then lo=0; hi=4294967295
         else m=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF )); lo=$(( n & m )); hi=$(( lo | (~m & 0xFFFFFFFF) )); fi
         printf '%d.%d.%d.%d\n' $(( lo>>24&255 )) $(( lo>>16&255 )) $(( lo>>8&255 )) $(( lo&255 ))
         printf '%d.%d.%d.%d\n' $(( hi>>24&255 )) $(( hi>>16&255 )) $(( hi>>8&255 )) $(( hi&255 ))
         return 0 ;;
  esac
  case "$t" in ""|*[!0-9.,*-]*) return 0 ;; esac
  local lo_s="" hi_s="" k=0 octs parts mn mx part a1 b1
  IFS=. read -r -a octs <<< "$t"     # read -a: no glob expansion of a "*" octet
  for o in "${octs[@]}"; do
    k=$((k+1))
    case "$o" in
      '*') lo_s="$lo_s.0"; hi_s="$hi_s.255" ;;
      *) mn=999; mx=-1
         IFS=, read -r -a parts <<< "$o"
         for part in "${parts[@]}"; do
           case "$part" in
             *-*) a1="${part%-*}"; b1="${part#*-}"; [ -n "$a1" ] || a1=0; [ -n "$b1" ] || b1=255 ;;
             *) a1="$part"; b1="$part" ;;
           esac
           case "$a1$b1" in ''|*[!0-9]*) return 0 ;; esac
           [ "$a1" -lt "$mn" ] && mn="$a1"; [ "$b1" -gt "$mx" ] && mx="$b1"
         done
         [ "$mx" -ge 0 ] && [ "$mx" -le 255 ] || return 0
         lo_s="$lo_s.$mn"; hi_s="$hi_s.$mx" ;;
    esac
  done
  [ "$k" -eq 4 ] || return 0
  printf '%s\n%s\n' "${lo_s#.}" "${hi_s#.}"
}
# Is a scope token PUBLIC (any covered IPv4 endpoint non-private, or a global
# IPv6 literal)? Hostnames are NOT flagged (we don't resolve DNS here).
target_is_public() {
  local t="$1" e any=1
  case "$t" in *:*) is_private_ip6 "${t%%/*}" && return 1 || return 0 ;; esac
  for e in $(_guard_endpoints "$t"); do any=0; is_private_ip "$e" || return 0; done
  return 1
}
# Is a scope token PRIVATE (any covered endpoint private/CGNAT, or a ULA /
# link-local IPv6 literal)? Used by the external profile.
target_is_private() {
  local t="$1" e
  case "$t" in *:*) is_private_ip6 "${t%%/*}"; return $? ;; esac
  for e in $(_guard_endpoints "$t"); do is_private_ip "$e" && return 0; done
  return 1
}
# scope_guard <source-label>: reads scope tokens (one per line) on stdin and
# dies if any falls outside what the active profile expects, unless the
# matching --allow-* flag was given. Used for --targets/positional scope AND
# (v4.16) for the addresses in an -i XML, which used to skip the guard.
scope_guard() {
  local src="$1" kind="public" on=1 bad="" tok nbad=0 ntok=0 nunv=0 unverified=""
  # v4.16.1: the guard's verdict is also written to <summary>/scope_guard.txt
  # (the TUI shows it up front): line 1 "ok|off|refused <TAB> source <TAB> detail",
  # then one refused token per line.
  local sgf="${SUMMARY_DIR:+$SUMMARY_DIR/scope_guard.txt}"
  if [ "$PROFILE" = "external" ]; then kind="private"; [ "$ALLOW_PRIVATE" -eq 1 ] && on=0
  else [ "$ALLOW_PUBLIC" -eq 1 ] && on=0; fi
  if [ "$on" -eq 0 ]; then
    cat >/dev/null
    info "Scope guard: off for $src ($([ "$kind" = private ] && echo --allow-private || echo --allow-public))."
    [ -n "$sgf" ] && printf 'off\t%s\t%s\n' "$src" "$([ "$kind" = private ] && echo --allow-private || echo --allow-public)" >> "$sgf"
    return 0
  fi
  local allbad=""
  while IFS= read -r tok || [ -n "$tok" ]; do
    tok="${tok%%#*}"; tok="$(printf '%s' "$tok" | tr -d '[:space:]')"
    [ -n "$tok" ] || continue
    ntok=$((ntok+1))
    # Literal IPv4 (incl. CIDR/range) OR an IPv6 literal (any token containing a
    # colon): classify directly via target_is_*, which handle both forms. A
    # hostname has no literal IPv4 endpoints and no colon, so it drops to the
    # else branch to be resolved (A+AAAA) and classified by its addresses.
    # Without the literal branch a hostname slipped through as "fits" (#1); the
    # colon test keeps IPv6 literals out of the resolver path, where a
    # resolver that does not echo literals (host/dig vs getent) would have
    # wrongly treated a private IPv6 literal as "unresolved, kept".
    if [ -n "$(_guard_endpoints "$tok")" ] || [ "${tok#*:}" != "$tok" ]; then
      if [ "$kind" = "private" ]; then target_is_private "$tok" || continue
      else target_is_public "$tok" || continue; fi
    else
      local addrs a wrong=0
      addrs="$(resolve_a "$tok"; resolve_aaaa "$tok")"
      if [ -z "$addrs" ]; then
        # DNS failed: cannot verify. The scanners share this resolver, so an
        # unresolvable host is not reachable by them either — warn and track it
        # as unverified rather than claiming it fits or blocking the run.
        nunv=$((nunv+1)); [ "$nunv" -le 20 ] && unverified="$unverified $tok"
        continue
      fi
      # Wrong profile if ANY resolved address is on the wrong side (mirrors the
      # "any endpoint" semantics of target_is_public/target_is_private).
      for a in $addrs; do
        case "$a" in
          *:*) if [ "$kind" = "private" ]; then is_private_ip6 "$a" && { wrong=1; break; }
               else is_private_ip6 "$a" || { wrong=1; break; }; fi ;;
          *)   if [ "$kind" = "private" ]; then is_private_ip "$a" && { wrong=1; break; }
               else is_private_ip "$a" || { wrong=1; break; }; fi ;;
        esac
      done
      [ "$wrong" -eq 1 ] || continue
    fi
    nbad=$((nbad+1)); [ "$nbad" -le 20 ] && bad="$bad $tok"
    [ "$nbad" -le 500 ] && allbad="$allbad$tok"$'\n'
  done
  [ "$nunv" -gt 20 ] && unverified="$unverified … (+$((nunv-20)) more)"
  [ "$nbad" -gt 20 ] && bad="$bad … (+$((nbad-20)) more)"
  if [ -z "$bad" ]; then
    if [ "$nunv" -gt 0 ]; then
      info "Scope guard: $ntok target(s) checked ($src) — all resolved fit the $PROFILE profile; $nunv hostname(s) could not be resolved (unverified):$unverified"
      warn "Scope guard: $nunv hostname(s) could not be resolved and were NOT scope-verified — confirm they belong in scope.$unverified"
      [ -n "$sgf" ] && printf 'ok\t%s\t%s target(s) checked, all resolved fit the %s profile, %s unverified (unresolved)\n' "$src" "$ntok" "$PROFILE" "$nunv" >> "$sgf"
    else
      info "Scope guard: $ntok target(s) checked ($src) — all fit the $PROFILE profile."
      [ -n "$sgf" ] && printf 'ok\t%s\t%s target(s) checked, all fit the %s profile\n' "$src" "$ntok" "$PROFILE" >> "$sgf"
    fi
    return 0
  fi
  if [ -n "$sgf" ]; then
    { printf 'refused\t%s\t%s of %s target(s) are %s on the %s profile (override: %s)\n' "$src" "$nbad" "$ntok" \
        "$([ "$kind" = private ] && echo private || echo public)" "$PROFILE" "$([ "$kind" = private ] && echo --allow-private || echo --allow-public)"
      printf '%s' "$allbad"; } >> "$sgf"
  fi
  alert scope "Scope guard refused $nbad $([ "$kind" = private ] && echo private || echo public) target(s) from $src:$bad"
  if [ "$kind" = "private" ]; then
    err "Private (RFC1918/CGNAT/ULA) target(s) in an EXTERNAL-profile scope ($src):$bad"
    err "Scanning private IPs over the internet usually means a scope mistake."
    die "Refusing. Re-run with --allow-private if authorized, or use --profile internal."
  else
    err "Public (non-RFC1918) target(s) in an INTERNAL-profile scope ($src):$bad"
    err "This profile is intended for AUTHORIZED INTERNAL engagements."
    die "Refusing. Re-run with --allow-public (or --profile external) if authorized."
  fi
}

imported_scope_addresses() {
  python3 -I - "$1" <<'PYEOF'
import ipaddress
import sys
import xml.etree.ElementTree as ET

try:
    root = ET.parse(sys.argv[1]).getroot()
    if root.tag != "nmaprun":
        raise ValueError("Expected an nmaprun XML document.")
    addresses = set()
    for node in root.findall("host/address"):
        family = node.get("addrtype")
        if family in ("ipv4", "ipv6"):
            address = ipaddress.ip_address(node.get("addr", ""))
            if family != f"ipv{address.version}":
                raise ValueError("An imported host address does not match its declared IP version.")
            addresses.add(str(address))
except (OSError, ValueError, ET.ParseError) as error:
    sys.exit(str(error))
if not addresses:
    sys.exit(1)
print(*sorted(addresses), sep="\n")
PYEOF
}

# ---- target ownership (v4.18) ------------------------------------------------
# owner_tokens: print "label<TAB>low-ip<TAB>high-ip" for every scope token, so
# ownership.py can look each one up. Literal IPs/CIDRs/octet ranges use their
# lowest and highest address; an IPv6 literal is itself; a hostname becomes one
# line per address it resolves to (A + AAAA). Unresolvable names are skipped
# (the scope guard already warns about them). Reads tokens on stdin.
owner_tokens() {
  local tok ends lo hi a
  while IFS= read -r tok || [ -n "$tok" ]; do
    tok="${tok%%#*}"; tok="$(printf '%s' "$tok" | tr -d '[:space:]')"
    [ -n "$tok" ] || continue
    ends="$(_guard_endpoints "$tok")"
    if [ -n "$ends" ]; then
      lo="$(printf '%s\n' "$ends" | sed -n 1p)"; hi="$(printf '%s\n' "$ends" | sed -n 2p)"
      printf '%s\t%s\t%s\n' "$tok" "$lo" "${hi:-$lo}"
    elif [ "${tok#*:}" != "$tok" ]; then
      printf '%s\t%s\t%s\n' "$tok" "${tok%%/*}" "${tok%%/*}"
    else
      for a in $(resolve_a "$tok"; resolve_aaaa "$tok"); do
        printf '%s\t%s\t%s\n' "$tok" "$a" "$a"
      done
    fi
  done
}

run_owner_check_stage() {
  hdr "Stage O — target ownership (registry lookup)"
  if ! stage_should_run owner-check "$OWNER_TSV"; then
    owner_check_summary; return 0
  fi
  local helper="$SCRIPT_DIR/ownership.py" toks="$SUMMARY_DIR/ownership_targets.tsv" res
  if [ ! -r "$helper" ]; then
    stage_note owner-check missing-tool "ownership.py not found beside the engine"; warn "Ownership check: $helper not found — skipped (copy ownership.py next to r3conforg3.sh)."
    alert missing "Ownership check skipped: ownership.py not found."; return 0
  fi
  {
    if [ "$USE_NMAP" -eq 1 ]; then
      if [ -n "$TARGETS_FILE" ] && [ -f "$TARGETS_FILE" ]; then cat "$TARGETS_FILE"; echo; fi
      for _tok in "${POSITIONAL[@]:-}"; do printf '%s\n' "$_tok"; done
    else
      imported_scope_addresses "$INPUT_XML" 2>/dev/null
    fi
  } | owner_tokens > "$toks"
  if [ ! -s "$toks" ]; then
    info "Ownership check: no target addresses to look up."; : > "$OWNER_TSV"; mark_done owner-check; return 0
  fi
  info "Ownership check: looking up $(count "$toks") target address(es) in the regional registries (RDAP${WHOIS_BIN:+, whois fallback}; max $OWNER_MAX lookups). The targets are not contacted."
  [ -n "$OWNER_NAMES" ] || info "Ownership check: no --owner given — owners are listed but not compared with the client."
  logline "=== START [$(ts)] ownership check (RDAP/whois registry lookups, no target traffic)"
  res="$(python3 -I "$helper" lookup "$toks" "$OWNER_TSV" --owner "$OWNER_NAMES" --max "$OWNER_MAX" \
           --cache "$SUMMARY_DIR" --timeout 10 --whois "${WHOIS_BIN:-}" 2>>"${RUN_LOG:-/dev/null}")" || {
    warn "Ownership check failed to run (see run.log) — target ownership not verified."
    alert fallback "Ownership check failed to run — target ownership not verified."; return 0; }
  logline "ownership check: $res"
  mark_done owner-check
  owner_check_summary
}

# owner_check_summary: print the result, raise alerts, and enforce strict mode.
owner_check_summary() {
  [ -s "$OWNER_TSV" ] || return 0
  local n_client n_prov n_other n_unch n_fail n_skip line
  _oc_count() { awk -F'\t' -v c="$1" 'NR>1 && $3==c' "$OWNER_TSV" | wc -l | tr -d ' '; }
  n_client="$(_oc_count client)"; n_prov="$(_oc_count provider)"; n_other="$(_oc_count other)"
  n_unch="$(_oc_count unchecked)"; n_fail="$(_oc_count failed)"; n_skip="$(_oc_count skipped)"
  ok "Ownership check: client $n_client · provider (CDN/cloud/hosting) $n_prov · other organisation $n_other · not compared $n_unch · lookup failed $n_fail · not checked $n_skip  → $OWNER_TSV"
  if [ "$n_other" -gt 0 ]; then
    warn "Ownership check: $n_other target address(es) are registered to another organisation — confirm authorization or remove them from scope:"
    awk -F'\t' 'NR>1 && $3=="other" {printf "      %s (%s) → %s%s\n", $1, $2, ($6!=""?$6:$5), ($8!=""?" ["$8"]":"")}' "$OWNER_TSV" | head -10 >&2
    alert scope "Ownership: $n_other target address(es) registered to another organisation (see ownership.tsv)."
  fi
  if [ "$n_prov" -gt 0 ]; then
    warn "Ownership check: $n_prov target address(es) are in CDN/cloud/hosting provider space — confirm the client controls them:"
    awk -F'\t' 'NR>1 && $3=="provider" {printf "      %s (%s) → %s\n", $1, $2, $4}' "$OWNER_TSV" | head -10 >&2
    alert scope "Ownership: $n_prov target address(es) in CDN/cloud/hosting provider space (see ownership.tsv)."
  fi
  [ "$n_fail" -gt 0 ] && warn "Ownership check: $n_fail lookup(s) failed — those owners are not verified."
  [ "$n_skip" -gt 0 ] && warn "Ownership check: $n_skip address(es) not checked (over --owner-max $OWNER_MAX)."
  if [ "$OWNER_CHECK" = strict ] && [ $(( n_other + n_fail + n_skip )) -gt 0 ]; then
    err "Ownership check (strict): $((n_other + n_fail + n_skip)) target address(es) are not confirmed as registered to \"$OWNER_NAMES\"."
    err "Fix the scope, add the right registered name to --owner, or use --owner-check on to continue with warnings."
    die "Refusing to scan (--owner-check strict). Details: $OWNER_TSV"
  fi
  return 0
}

# --- engagement run log ------------------------------------------------------
RUN_LOG=""
logline() { [ -n "$RUN_LOG" ] && printf '%s\n' "$*" >> "$RUN_LOG"; return 0; }
# Verbose debug trace (v4.8): everything that helps troubleshoot and fine-tune —
# full commands, start/end, exit codes, stage transitions, counts, and decisions
# (why a host was classified/skipped/deduped, budget cutoffs). ALWAYS written to
# debug.log in the summary dir (no flag); stdout and the TUI stay clean. No-op
# only until DEBUG_LOG is set (very early startup, before the summary dir).
dbg() { [ -n "${DEBUG_LOG:-}" ] && printf '%s [DBG] %s\n' "$(ts)" "$*" >> "$DEBUG_LOG" 2>/dev/null; return 0; }
# Hard wall-clock cap for a single subprocess (v4.9.1). A hung katana /
# trufflehog / anything must never stall the whole run, so every long-running
# external tool is run under a deadline: coreutils `timeout`/`gtimeout` when
# present (clean TERM, then KILL after a 10s grace), else a pure-bash watchdog
# that TERMs then KILLs the child. Exit 124 == the deadline fired. 0 = no cap.
HAVE_TIMEOUT=""
detect_timeout() { if have timeout; then HAVE_TIMEOUT="timeout"; elif have gtimeout; then HAVE_TIMEOUT="gtimeout"; fi; }
_run_dl() {   # $1 = seconds (0=none), $2 = logfile, rest = command
  local secs="$1" lf="$2"; shift 2
  if [ "${secs:-0}" -le 0 ]; then "$@" >>"$lf" 2>&1 </dev/null; return $?; fi
  if [ -n "$HAVE_TIMEOUT" ]; then "$HAVE_TIMEOUT" -k 10 "${secs}s" "$@" >>"$lf" 2>&1 </dev/null; return $?; fi
  # bash fallback: background the command, watchdog kills it past the deadline.
  ( "$@" >>"$lf" 2>&1 </dev/null ) & local cpid=$! n=0 m
  while kill -0 "$cpid" 2>/dev/null; do
    sleep 1; n=$((n+1))
    if [ "$n" -ge "$secs" ]; then
      kill -TERM "$cpid" 2>/dev/null; m=0
      while kill -0 "$cpid" 2>/dev/null && [ "$m" -lt 10 ]; do sleep 1; m=$((m+1)); done
      kill -KILL "$cpid" 2>/dev/null; wait "$cpid" 2>/dev/null; return 124
    fi
  done
  wait "$cpid" 2>/dev/null; return $?
}
# ---- Audit trail (always on, no flag) ----------------------------------
# A machine-parseable record of EVERY external tool command the engine runs,
# for SOC deconfliction. One TSV line per command in activity.log (same folder
# as debug.log). Columns:
#   start_iso  end_iso  duration_s  src_ip  stage  target  exit  command
# Always written. stdout/TUI stay clean. Resume-safe (append; header only when
# the file is new). No-op until ACTIVITY_LOG is set (early startup). The source
# IP is the configured address of the selected interface, or "unknown".
ACTIVITY_LOG=""
SRC_IP="unknown"
interface_source_ip() {
  local name="$1" addresses
  case "$(uname -s)" in
    Linux)
      addresses=$(ip -o address show dev "$name" 2>/dev/null) || return 1
      addresses=$(printf '%s\n' "$addresses" | awk '{print $3, $4}') ;;
    Darwin)
      addresses=$(/sbin/ifconfig "$name" 2>/dev/null) || return 1 ;;
    *) return 1 ;;
  esac
  printf '%s\n' "$addresses" | awk '
    $1 == "inet" && !ipv4 { ipv4 = $2 }
    $1 == "inet6" && !ipv6 { ipv6 = $2 }
    $1 == "inet6" && !global6 && $2 !~ /^fe[89ab][[:xdigit:]]:/ { global6 = $2 }
    END {
      address = ipv4 ? ipv4 : (global6 ? global6 : ipv6)
      sub(/[\/%].*$/, "", address)
      if (address == "") exit 1
      print address
    }'
}
physical_interfaces() {
  local device name
  case "$(uname -s)" in
    Linux)
      for device in /sys/class/net/*/device; do
        [ -e "$device" ] || continue
        name=${device%/device}
        printf '%s\n' "${name##*/}"
      done ;;
    Darwin)
      # Ethernet and Wi-Fi devices have en* BSD names in the hardware registry.
      /usr/sbin/ioreg -r -c IOEthernetInterface -d 1 -w 0 | awk -F '"' '
        $2 == "BSD Name" && $4 ~ /^en[0-9]+$/ && !seen[$4]++ { print $4 }' ;;
  esac
}
select_scanner_source() {
  local name address
  if [ -n "$SCAN_INTERFACE" ]; then
    address=$(interface_source_ip "$SCAN_INTERFACE") || return 1
    SRC_IP="$address"
    return 0
  fi
  while IFS= read -r name; do
    address=$(interface_source_ip "$name") || continue
    case "$address" in fe[89ab][[:xdigit:]]:*) continue ;; esac
    SCAN_INTERFACE="$name"
    SRC_IP="$address"
    return 0
  done < <(physical_interfaces)
  return 1
}
AUDIT_TARGET=""   # optional one-shot override of the target field (consumed per call)
iso() { date +%Y-%m-%dT%H:%M:%S%z 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ; }
_audit_clean() { printf '%s' "$1" | tr '\t\r\n' '   '; }
# Best-effort target(s) from a command's argv: the value after a known input
# flag, else the first URL/IP token, else "-".
_audit_target() {
  local prev="" a
  for a in "$@"; do
    case "$prev" in -u|--url|-l|-list|-f|-iL|-iX|-d|-target) printf '%s' "$a"; return 0 ;; esac
    prev="$a"
  done
  for a in "$@"; do
    case "$a" in
      http://*|https://*) printf '%s' "$a"; return 0 ;;
      [0-9]*.[0-9]*.[0-9]*.[0-9]*) printf '%s' "$a"; return 0 ;;
    esac
  done
  printf '%s' "-"
}
# audit <stage> <start_iso> <end_iso> <duration_s> <exit> <target> <command...>
audit() {
  [ -n "$ACTIVITY_LOG" ] || return 0
  local stage="$1" st="$2" en="$3" dur="$4" rc="$5" tgt="$6"; shift 6
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$st" "$en" "$dur" "$SRC_IP" "$(_audit_clean "$stage")" "$(_audit_clean "$tgt")" "$rc" "$(_audit_clean "$*")" \
    >> "$ACTIVITY_LOG" 2>/dev/null
  return 0
}
# Run a command, recording its line + start/end/exit in run.log; tool output to
# $2 (a per-stage log) or, if empty, into run.log itself. Set EXEC_DEADLINE
# (seconds) before the call to hard-cap it; it is consumed (reset to 0) each run.
# v4.16.1 alerts: fallbacks, skipped checks (missing tool), and budget/timeout
# cut-offs. They used to reach only the console scrollback and debug.log; now
# each one is also one TSV line in <summary>/alerts.log (iso <TAB> kind <TAB>
# message), which the TUI shows live and the end-of-run summary counts. kind =
# fallback | missing | budget | timeout | scope. Nothing is printed to stdout
# (the console already got the matching warn line).
ALERTS_LOG=""
alert() {   # $1 kind, rest = message
  local k="$1"; shift
  dbg "ALERT [$k] $*"
  [ -n "$ALERTS_LOG" ] && printf '%s\t%s\t%s\n' "$(iso)" "$k" "$(_audit_clean "$*")" >> "$ALERTS_LOG" 2>/dev/null
  return 0
}
EXEC_DEADLINE=0
exec_logged() {   # $1 = label, $2 = stage-log (may be ""), rest = command
  local label="$1" slog="$2"; shift 2
  local start end rc t0 t1 dl="${EXEC_DEADLINE:-0}"; EXEC_DEADLINE=0
  local atgt="${AUDIT_TARGET:-}"; AUDIT_TARGET=""; [ -n "$atgt" ] || atgt="$(_audit_target "$@")"
  local siso eiso; siso="$(iso)"
  start="$(ts)"; logline ""; logline "=== START [$start] $label"; logline "CMD: $*"
  dbg "cmd START: $label${dl:+ (deadline ${dl}s)}"; dbg "  argv: $*"; t0=$SECONDS
  _run_dl "$dl" "${slog:-$RUN_LOG}" "$@"; rc=$?
  t1=$SECONDS; eiso="$(iso)"
  audit "${label%% *}" "$siso" "$eiso" "$((t1 - t0))" "$rc" "$atgt" "$@"
  end="$(ts)"; logline "=== END   [$end] $label exit=$rc"
  if [ "$rc" = 124 ] && [ "$dl" -gt 0 ]; then
    warn "$label hit its ${dl}s hard timeout and was killed; partial output kept."
    alert timeout "$label hit its ${dl}s hard timeout and was killed; partial output kept."
    logline "TIMEOUT: $label killed after ${dl}s"; dbg "cmd TIMEOUT: $label killed after ${dl}s"
  fi
  dbg "cmd END:   $label exit=$rc elapsed=$((t1 - t0))s log=${slog:-$RUN_LOG}"
  return $rc
}
# Run nuclei under a stall watchdog. nuclei -stats prints its progress line to
# stderr every few seconds EVEN WHEN IT IS STUCK, so the log keeps growing and
# the run looks alive; the watchdog watches the request COUNTER instead. With
# -jsonl the stats line is JSON ({"requests":"N","total":"M",...}); without it
# it's text ("Requests: N/M (P%)"). Both are understood. If N doesn't move for NUC_STALL_MIN minutes, or the run passes
# NUC_MAX_MIN minutes, nuclei is stopped (TERM, then KILL) and the findings it
# already wrote are kept. Same run.log bookkeeping as exec_logged.
NW_PID=""
nuclei_watched() {   # $1 = label, $2 = stderr/stdout log, rest = command
  local label="$1" slog="$2"; shift 2
  # --exclude: every nuclei run gets -eh, so a redirect or a hostname that
  # resolves to a do-not-touch IP is never scanned either.
  if [ "${EXCL_N:-0}" -gt 0 ] && [ -s "${EXCL_HOSTS:-}" ]; then set -- "$@" -eh "$EXCL_HOSTS"; fi
  # NW_MAX_MIN lets a caller (e.g. crawl-to-nuclei) impose a tighter wall-clock
  # cap than the global --nuclei-max-time for this one run; consumed each call.
  local maxmin="${NW_MAX_MIN:-$NUC_MAX_MIN}"; NW_MAX_MIN=""
  local atgt="${AUDIT_TARGET:-}"; AUDIT_TARGET=""; [ -n "$atgt" ] || atgt="$(_audit_target "$@")"
  local siso eiso; siso="$(iso)"
  local rc last="" cur reason="" t0=$SECONDS lastchg=$SECONDS n
  logline ""; logline "=== START [$(ts)] $label"; logline "CMD: $*"
  dbg "nuclei START: $label"; dbg "  argv: $*"
  "$@" >>"$slog" 2>&1 </dev/null &
  NW_PID=$!
  # A background job ignores Ctrl-C in a script, so pass INT/TERM/HUP on.
  trap 'kill -TERM "$NW_PID" 2>/dev/null; exit 130' INT TERM HUP
  while kill -0 "$NW_PID" 2>/dev/null; do
    sleep 2
    cur="$(tail -c 4000 "$slog" 2>/dev/null | tr '\r' '\n' \
           | sed -n -e 's/.*"requests":"\{0,1\}\([0-9][0-9]*\).*/\1/p' \
                    -e 's/.*Requests: \([0-9][0-9]*\)\/.*/\1/p' | tail -1)"
    if [ -n "$cur" ] && [ "$cur" != "$last" ]; then last="$cur"; lastchg=$SECONDS; fi
    if [ "$NUC_STALL_MIN" -gt 0 ] && [ $(( SECONDS - lastchg )) -ge $(( NUC_STALL_MIN * 60 )) ]; then
      reason="no progress for ${NUC_STALL_MIN}m (request counter stuck at ${last:-0})"
    fi
    if [ "$maxmin" -gt 0 ] && [ $(( SECONDS - t0 )) -ge $(( maxmin * 60 )) ]; then
      reason="reached wall-clock budget ${maxmin}m"
    fi
    if [ -n "$reason" ]; then
      warn "nuclei watchdog: $reason; stopping nuclei. Findings so far are kept."
      alert "$(case "$reason" in *budget*) echo budget ;; *) echo timeout ;; esac)" "nuclei watchdog ($label): $reason; findings so far kept."
      warn "  Last progress line: $(tail -c 4000 "$slog" 2>/dev/null | tr '\r' '\n' | grep -E 'Requests:|"requests":' | tail -1)"
      logline "WATCHDOG: $reason"
      kill -TERM "$NW_PID" 2>/dev/null; n=0
      while kill -0 "$NW_PID" 2>/dev/null && [ $n -lt 10 ]; do sleep 1; n=$((n+1)); done
      kill -KILL "$NW_PID" 2>/dev/null
      break
    fi
  done
  wait "$NW_PID" 2>/dev/null; rc=$?
  trap - INT TERM HUP
  [ -n "$reason" ] && rc=124
  eiso="$(iso)"; audit "${label%% *}" "$siso" "$eiso" "$((SECONDS - t0))" "$rc" "$atgt" "$@"
  logline "=== END   [$(ts)] $label exit=$rc"
  dbg "nuclei END:   $label exit=$rc elapsed=$((SECONDS - t0))s${reason:+ watchdog=$reason}"
  NW_PID=""
  return $rc
}
# First line of a tool's version banner (or n/a).
tool_ver() {   # the "version" line (else the first x.y line), colour codes and "[INF]" stripped
  local b="$1" o v; shift; [ -n "$b" ] || { echo "n/a"; return 0; }
  o="$("$b" "$@" 2>&1 </dev/null | sed "s/$(printf '\033')\[[0-9;]*m//g")"
  v="$(printf '%s\n' "$o" | grep -i 'version' | head -1)"
  [ -n "$v" ] || v="$(printf '%s\n' "$o" | grep -E '[0-9]+\.[0-9]+' | head -1)"
  v="$(printf '%s' "$v" | sed 's/^\[[A-Z]*\] *//')"
  echo "${v:-unknown}"
}

# v4.16: the nuclei-templates release, recorded next to the engine version so a
# run is reproducible (findings depend on the template set as much as on the
# engine). `nuclei -tv` first; else the templates-config JSON nuclei keeps.
nuclei_templates_ver() {
  [ -n "${NUCLEI_BIN:-}" ] || { echo "n/a"; return 0; }
  local o v cfg
  o="$("$NUCLEI_BIN" -tv -duc 2>&1 </dev/null | sed "s/$(printf '\033')\[[0-9;]*m//g")"
  v="$(printf '%s\n' "$o" | grep -i 'templates.*version' | head -1 | sed 's/^\[[A-Z]*\] *//')"
  if [ -z "$v" ]; then
    for cfg in "${XDG_CONFIG_HOME:-$HOME/.config}/nuclei/.templates-config.json" "$(resolve_home 2>/dev/null)/.config/nuclei/.templates-config.json"; do
      [ -f "$cfg" ] || continue
      v="$(grep -oE '"nuclei-templates-version"[[:space:]]*:[[:space:]]*"[^"]+"' "$cfg" 2>/dev/null | head -1 | sed -E 's/.*"([^"]+)"$/\1/')"
      [ -n "$v" ] && { v="nuclei-templates $v"; break; }
    done
  fi
  echo "${v:-unknown (run: nuclei -ut)}"
}

# Headless browser for gowitness (Chrome/Chromium). CHROME_PATH wins; else the
# usual binary names on PATH, then well-known install locations. Prints the path.
find_chrome() {
  local c
  if [ -n "${CHROME_PATH:-}" ]; then [ -x "$CHROME_PATH" ] && { printf '%s' "$CHROME_PATH"; return 0; }; return 1; fi
  for c in chromium chromium-browser google-chrome google-chrome-stable chrome chromium-freeworld; do
    command -v "$c" >/dev/null 2>&1 && { command -v "$c"; return 0; }
  done
  for c in /snap/bin/chromium /usr/lib/chromium/chromium /usr/lib/chromium-browser/chromium-browser \
           /opt/google/chrome/chrome /usr/bin/chromium /usr/bin/chromium-browser \
           "/Applications/Chromium.app/Contents/MacOS/Chromium" \
           "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"; do
    [ -x "$c" ] && { printf '%s' "$c"; return 0; }
  done
  return 1
}

# Install Chromium with the system package manager (apt / dnf / yum / zypper /
# pacman / brew). Returns non-zero if nothing could install it.
install_chrome() {
  local SUDO="" p
  [ "$(id -u 2>/dev/null)" != "0" ] && have sudo && SUDO="sudo"
  if have apt-get; then
    $SUDO apt-get update -y >/dev/null 2>&1 || true
    # Kali/Debian: "chromium"; Ubuntu: "chromium-browser" (a snap wrapper).
    for p in chromium chromium-browser; do
      info "Installing $p (apt install -y $p)…"
      DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y "$p" && find_chrome >/dev/null && return 0
    done
  elif have dnf;    then $SUDO dnf install -y chromium    && find_chrome >/dev/null && return 0
  elif have yum;    then $SUDO yum install -y chromium    && find_chrome >/dev/null && return 0
  elif have zypper; then $SUDO zypper --non-interactive install chromium && find_chrome >/dev/null && return 0
  elif have pacman; then $SUDO pacman -S --noconfirm chromium && find_chrome >/dev/null && return 0
  elif have brew;   then brew install --cask chromium && find_chrome >/dev/null && return 0
  fi
  return 1
}

# Pinned scanner versions for a REPRODUCIBLE --install-deps. Each go-install'd
# tool resolves to a known-good tag instead of a floating @latest: nuclei, httpx,
# gowitness and tlsx are the versions proven on a v4.16.1 run; subfinder/dnsx are
# the stable releases at that time; katana/naabu are pinned one minor back from
# tip (conservative). assetfinder stays @latest — its only tag (v0.1.1) predates
# Go modules and @<tag> fails to build. Override one tool with
# R3_PIN_<NAME>=vX.Y.Z (e.g. R3_PIN_NAABU=v2.8.0), or float everything with
# --no-pin (PIN_VERSIONS=0). NOT covered here: nuclei-templates (nuclei -ut),
# system nmap/chromium, and trufflehog (pinned + SHA256-verified via
# TRUFFLEHOG_VERSION). Pins only apply on a FRESH install — a tool already on
# PATH is never reinstalled or downgraded.
go_pin() {
  local t="$1" def envk
  if [ "${PIN_VERSIONS:-1}" -eq 0 ]; then printf 'latest'; return 0; fi
  envk="R3_PIN_$(printf '%s' "$t" | tr '[:lower:]-' '[:upper:]_')"
  if [ -n "${!envk:-}" ]; then printf '%s' "${!envk}"; return 0; fi
  case "$t" in
    nuclei)      def="v3.11.1" ;;
    httpx)       def="v1.12.0" ;;
    gowitness)   def="v3.2.2"  ;;
    tlsx)        def="v1.4.0"  ;;
    subfinder)   def="v2.17.0" ;;
    dnsx)        def="v1.3.1"  ;;
    katana)      def="v1.8.0"  ;;
    naabu)       def="v2.7.0"  ;;
    assetfinder) def="latest"  ;;   # only release (v0.1.1) predates go modules
    *)           def="latest"  ;;
  esac
  printf '%s' "$def"
}

install_deps() {
  hdr "Dependency setup (--install-deps)"

  # Pick sudo only when not already root.
  local SUDO=""
  if [ "$(id -u 2>/dev/null)" != "0" ]; then
    if have sudo; then SUDO="sudo"; else
      warn "Not root and 'sudo' not found; apt steps may fail. Re-run as root or install sudo."
    fi
  fi

  # Detect the system package manager up front — used for python3, the venv
  # module, and the internal-check tools. PKGINSTALL installs a package;
  # PKGUPDATE refreshes indices (apt only, best-effort).
  local PKG="" PKGINSTALL="" PKGUPDATE=""
  if   have apt-get; then PKG="apt";    PKGINSTALL="$SUDO apt-get install -y"; PKGUPDATE="$SUDO apt-get update -y"
  elif have dnf;     then PKG="dnf";    PKGINSTALL="$SUDO dnf install -y"
  elif have yum;     then PKG="yum";    PKGINSTALL="$SUDO yum install -y"
  elif have pacman;  then PKG="pacman"; PKGINSTALL="$SUDO pacman -S --noconfirm"
  elif have brew;    then PKG="brew";   PKGINSTALL="brew install"
  fi
  [ -n "$PKGUPDATE" ] && { $PKGUPDATE >/dev/null 2>&1 || warn "package index update failed (continuing)."; }
  # try_pkg <human-name> <bin-to-check> <apt> <dnf/yum> <pacman> <brew>
  try_pkg() {
    local nm="$1" bin="$2" ap="$3" dn="$4" pc="$5" br="$6" pkg=""
    if have "$bin"; then ok "$nm already present ($(command -v "$bin"))."; return 0; fi
    case "$PKG" in
      apt) pkg="$ap" ;; dnf|yum) pkg="$dn" ;; pacman) pkg="$pc" ;; brew) pkg="$br" ;;
      "") warn "$nm: no supported package manager found — install it manually, then re-run."; return 1 ;;
    esac
    [ -n "$pkg" ] || { warn "$nm: no known package for $PKG — install it manually."; return 1; }
    info "Installing $nm ($PKGINSTALL $pkg)…"
    if $PKGINSTALL $pkg >/dev/null 2>&1 && have "$bin"; then ok "$nm installed ($(command -v "$bin"))."; return 0
    else warn "$nm install failed via $PKG (install it manually: $pkg). The matching check will auto-skip."; return 1; fi
  }
  # Make `python3 -m venv` usable: on Debian/Kali the venv module is a separate
  # package (python3-venv / python3-full); elsewhere it ships with python3.
  # Returns 0 once `python3 -m venv` works. Installs then re-checks.
  ensure_venv_module() {
    have python3 || return 1
    python3 -m venv --help >/dev/null 2>&1 && return 0
    case "$PKG" in
      apt) info "Installing the python3 venv module (python3-venv / python3-full)…"
           $PKGINSTALL python3-venv >/dev/null 2>&1 || true
           $PKGINSTALL python3-full >/dev/null 2>&1 || true ;;
      dnf|yum) $PKGINSTALL python3 >/dev/null 2>&1 || true ;;
      pacman|brew) : ;;   # venv ships with the python package
      *) : ;;
    esac
    python3 -m venv --help >/dev/null 2>&1
  }

  # -1) python3 — a HARD requirement. The canonical findings.json model, the
  #     report, and all nmap/httpx/JSON parsing depend on it. Install it FIRST;
  #     if it genuinely can't be installed, say so loudly (don't pretend it's ok).
  if have python3; then
    ok "python3 already present ($(python3 --version 2>&1))."
  else
    try_pkg "python3 (REQUIRED)" python3 python3 python3 python python || true
    if have python3; then
      ok "python3 installed ($(python3 --version 2>&1))."
    else
      warn "python3 could NOT be installed, and R3conForg3 REQUIRES it: the canonical"
      warn "findings.json model, the HTML/MD report, and nmap/httpx/JSON parsing all"
      warn "need python3. The tool will run badly degraded until it is installed."
      warn "Install it manually with your package manager (e.g. apt install -y python3),"
      warn "then re-run --install-deps."
    fi
  fi

  # 0) nmap (via apt — it's a system package, not a Go tool).
  if ! have nmap; then
    if have apt-get; then
      info "Installing nmap (apt install -y nmap)…"
      $SUDO apt-get update -y >/dev/null 2>&1 || warn "apt-get update failed (continuing)."
      $SUDO apt-get install -y nmap && ok "nmap installed." || warn "nmap install failed (install it manually: apt install nmap)."
    else
      warn "No 'apt-get' — install nmap with your package manager (e.g. dnf/yum/brew install nmap)."
    fi
  else
    ok "nmap already present ($(command -v nmap))."
  fi

  # Optional: grant nmap cap_net_raw so SYN (-sS), OS detection (-O) and a full
  # UDP sweep work WITHOUT root (mirrors what we do for naabu). Opt-in only,
  # because nmap is usually a shared system binary.
  if have nmap; then
    if [ "$SETCAP_NMAP" -eq 1 ]; then
      local _nm _nsc="" _ngc=""
      _nm="$(readlink -f "$(command -v nmap)" 2>/dev/null || command -v nmap)"
      _nsc="$(command -v setcap 2>/dev/null || { [ -x /usr/sbin/setcap ] && echo /usr/sbin/setcap; } || { [ -x /sbin/setcap ] && echo /sbin/setcap; } || true)"
      _ngc="$(command -v getcap 2>/dev/null || { [ -x /usr/sbin/getcap ] && echo /usr/sbin/getcap; } || { [ -x /sbin/getcap ] && echo /sbin/getcap; } || true)"
      if [ "$PKG" = brew ]; then
        info "nmap: SYN/-O/UDP on macOS require raw-socket privileges (setcap is Linux-only); run the scan with sudo instead."
      elif [ -n "$_ngc" ] && "$_ngc" "$_nm" 2>/dev/null | grep -q cap_net_raw; then
        ok "nmap already has cap_net_raw ($_nm) — SYN/-O/UDP work without root."
      elif [ -n "$_nsc" ]; then
        if $SUDO "$_nsc" cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$_nm" 2>/dev/null; then
          ok "nmap: set cap_net_raw,cap_net_admin,cap_net_bind_service+eip on $_nm — SYN/-O/UDP work without root."
          warn "nmap: $_nm is usually a SHARED system binary; any local user can now send raw packets with it, and an 'apt upgrade' of nmap DROPS the capability (re-run --install-deps --setcap-nmap after an update)."
        else
          warn "nmap: setcap failed on $_nm (filesystem without xattrs, or no sudo). SYN/-O/UDP still need root."
        fi
      else
        warn "nmap: setcap not found (install libcap2-bin / libcap). Cannot grant the capability; SYN/-O/UDP still need root."
      fi
    else
      info "nmap: SYN (-sS), OS detection (-O) and full UDP need root. Run scans with sudo, or re-run with --install-deps --setcap-nmap to let non-root nmap do them (shared-binary caveats apply)."
    fi
  fi

  # 1) Go toolchain (via apt). Bail clearly on non-apt systems.
  if ! have go; then
    if have apt-get; then
      info "Installing Go toolchain (apt install -y golang-go)…"
      $SUDO apt-get update -y  >/dev/null 2>&1 || warn "apt-get update failed (continuing)."
      if $SUDO apt-get install -y golang-go; then
        ok "Go installed."
      else
        warn "Failed to install golang-go via apt. Install Go manually: https://go.dev/dl/"
      fi
    else
      warn "No 'apt-get' on this system — cannot auto-install Go."
      warn "Install Go yourself (https://go.dev/dl/), then re-run with --install-deps, or install httpx/nuclei manually."
      return 0
    fi
  else
    ok "Go already present ($(go version 2>/dev/null))."
  fi

  if ! have go; then
    warn "Go is still unavailable; skipping httpx/nuclei/gowitness install."
    return 0
  fi

  # 2) ProjectDiscovery tools via `go install`.
  if ! have nuclei; then
    local _v; _v="$(go_pin nuclei)"
    info "Installing nuclei (go install -v …/nuclei/v3/cmd/nuclei@$_v)…"
    go install -v "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@$_v" \
      && ok "nuclei installed ($_v)." || warn "nuclei install failed."
  else
    ok "nuclei already present ($(command -v nuclei))."
  fi

  # httpx: only count it "present" if it's the REAL ProjectDiscovery httpx.
  # A Python `httpx` on PATH (e.g. /usr/bin/httpx) must NOT short-circuit this.
  local pdh; pdh="$(find_pd_httpx || true)"
  if [ -n "$pdh" ]; then
    ok "httpx already present (ProjectDiscovery): $pdh"
  else
    local _v; _v="$(go_pin httpx)"
    if have httpx; then
      warn "An 'httpx' is on PATH ($(command -v httpx)) but it is NOT ProjectDiscovery"
      warn "httpx (looks like the Python client). Installing PD httpx into the Go bin dir…"
    else
      info "Installing httpx (go install -v …/httpx/cmd/httpx@$_v)…"
    fi
    go install -v "github.com/projectdiscovery/httpx/cmd/httpx@$_v" \
      && ok "httpx installed ($_v)." || warn "httpx install failed."
  fi

  # gowitness (SensePost) — web screenshots.
  if ! have gowitness; then
    local _v; _v="$(go_pin gowitness)"
    info "Installing gowitness (go install github.com/sensepost/gowitness@$_v)…"
    go install "github.com/sensepost/gowitness@$_v" \
      && ok "gowitness installed ($_v)." || warn "gowitness install failed."
  else
    ok "gowitness already present ($(command -v gowitness))."
  fi

  # Chromium — gowitness drives it headless to take the screenshots.
  local chp; chp="$(find_chrome || true)"
  if [ -n "$chp" ]; then
    ok "Chrome/Chromium already present ($chp)."
  elif install_chrome; then
    ok "Chromium installed ($(find_chrome))."
  else
    warn "Could not install Chromium automatically. gowitness will be skipped until one is installed"
    warn "(e.g. apt install chromium, or set CHROME_PATH=/path/to/chrome)."
  fi

  # tlsx — TLS version / cipher / certificate checks (v4.5).
  if ! have tlsx; then
    local _v; _v="$(go_pin tlsx)"
    info "Installing tlsx (go install -v …/tlsx/cmd/tlsx@$_v)…"
    go install -v "github.com/projectdiscovery/tlsx/cmd/tlsx@$_v" \
      && ok "tlsx installed ($_v)." || warn "tlsx install failed (TLS checks will be skipped; header checks still run)."
  else
    ok "tlsx already present ($(command -v tlsx))."
  fi

  # katana — JavaScript/endpoint crawler for the JS & secret sweep (v4.8).
  if ! have katana; then
    local _v; _v="$(go_pin katana)"
    info "Installing katana (go install -v …/katana/cmd/katana@$_v)…"
    go install -v "github.com/projectdiscovery/katana/cmd/katana@$_v" \
      && ok "katana installed ($_v)." || warn "katana install failed (the JS sweep + --crawl-to-nuclei will be skipped)."
  else
    ok "katana already present ($(command -v katana))."
  fi

  # trufflehog — secret scanner for the JS sweep (v4.8). It cannot be
  # `go install`ed (its module uses replace directives), so fetch a PINNED
  # release tarball and verify its SHA256 against hashes stored in this script
  # before extracting. Never pipe a remote install script into a shell.
  # To upgrade: bump TRUFFLEHOG_VERSION and replace the four hashes with the
  # matching lines from trufflehog_<ver>_checksums.txt on the release page.
  if ! have trufflehog; then
    local GBT; GBT="$(go_bin_dir)"; mkdir -p "$GBT" 2>/dev/null
    local TH_VER="${TRUFFLEHOG_VERSION:-3.100.1}" th_os="" th_arch="" th_sha="" th_tmp="" th_got="" th_ok=0
    case "$(uname -s)" in Linux) th_os=linux ;; Darwin) th_os=darwin ;; esac
    case "$(uname -m)" in x86_64|amd64) th_arch=amd64 ;; arm64|aarch64) th_arch=arm64 ;; esac
    if [ "$TH_VER" = "3.100.1" ]; then
      case "$th_os/$th_arch" in
        linux/amd64)  th_sha=b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69 ;;
        linux/arm64)  th_sha=017b4f2124199c164579caff85c07839be1c79f6e5908b0f1dd3bccc775c6452 ;;
        darwin/amd64) th_sha=928cb350c72861077e1e05cca1570513418c54ad22a4fd61141f9fc97634c62f ;;
        darwin/arm64) th_sha=baf7600403c029adcaabbc7efd262c5e26b7c654fb88d7334eb56682aaa2f000 ;;
      esac
    fi
    local th_file="trufflehog_${TH_VER}_${th_os}_${th_arch}.tar.gz"
    info "Installing trufflehog v$TH_VER (pinned release, SHA256-verified -> $GBT)…"
    if [ -z "$th_sha" ]; then
      warn "No pinned SHA256 for trufflehog v$TH_VER on ${th_os:-?}/${th_arch:-?}; not installing an unverified binary."
    elif ! have curl; then
      warn "curl is missing; cannot download trufflehog."
    elif th_tmp="$(mktemp -d "${TMPDIR:-/tmp}/r3-trufflehog.XXXXXX")"; then
      if curl -sSfL -o "$th_tmp/$th_file" \
           "https://github.com/trufflesecurity/trufflehog/releases/download/v$TH_VER/$th_file" 2>/dev/null; then
        if have sha256sum; then th_got="$(sha256sum "$th_tmp/$th_file" | awk '{print $1}')"
        elif have shasum; then th_got="$(shasum -a 256 "$th_tmp/$th_file" | awk '{print $1}')"; fi
        if [ -z "$th_got" ]; then
          warn "No sha256sum/shasum available; refusing to install an unverified trufflehog."
        elif [ "$th_got" != "$th_sha" ]; then
          err "trufflehog checksum MISMATCH (expected $th_sha, got $th_got); not installing."
        elif tar -xzf "$th_tmp/$th_file" -C "$th_tmp" trufflehog 2>/dev/null \
             && install -m 0755 "$th_tmp/trufflehog" "$GBT/trufflehog" 2>/dev/null; then
          th_ok=1
        fi
      fi
      rm -rf "$th_tmp"
    fi
    if [ "$th_ok" -eq 1 ] && [ -x "$GBT/trufflehog" ]; then
      ok "trufflehog v$TH_VER installed ($GBT/trufflehog, checksum verified)."
    else
      warn "trufflehog auto-install failed (often a proxy blocking GitHub downloads)."
      warn "Install it manually from https://github.com/trufflesecurity/trufflehog/releases"
      warn "(download $th_file, check it against the release checksums, extract 'trufflehog' into $GBT), then re-run."
      warn "The JS sweep will still crawl for endpoints; only the secret scan needs trufflehog."
    fi
  else
    ok "trufflehog already present ($(command -v trufflehog))."
  fi

  # Passive subdomain discovery (external profile): subfinder + assetfinder for
  # enumeration, dnsx for bulk A-record resolution. All optional at scan time.
  if ! have subfinder; then
    local _v; _v="$(go_pin subfinder)"
    info "Installing subfinder (go install …/subfinder/v2/cmd/subfinder@$_v)…"
    go install -v "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@$_v" \
      && ok "subfinder installed ($_v)." || warn "subfinder install failed."
  else
    ok "subfinder already present ($(command -v subfinder))."
  fi
  if ! have assetfinder; then
    local _v; _v="$(go_pin assetfinder)"
    info "Installing assetfinder (go install github.com/tomnomnom/assetfinder@$_v)…"
    go install "github.com/tomnomnom/assetfinder@$_v" \
      && ok "assetfinder installed ($_v)." || warn "assetfinder install failed."
  else
    ok "assetfinder already present ($(command -v assetfinder))."
  fi
  if ! have dnsx; then
    local _v; _v="$(go_pin dnsx)"
    info "Installing dnsx (go install …/dnsx/cmd/dnsx@$_v)…"
    go install -v "github.com/projectdiscovery/dnsx/cmd/dnsx@$_v" \
      && ok "dnsx installed ($_v)." || warn "dnsx install failed (A-record resolution will fall back to getent/host)."
  else
    ok "dnsx already present ($(command -v dnsx))."
  fi

  # naabu — phase-2 port discovery engine (v4.14). It links libpcap through cgo,
  # so the build needs libpcap headers and a C compiler; it then gets
  # cap_net_raw(+cap_net_admin) so SYN scans can work without root.
  case "$PKG" in
    apt)     $PKGINSTALL libpcap-dev gcc libcap2-bin >/dev/null 2>&1 || warn "libpcap-dev/gcc/libcap2-bin install failed (naabu build may fail)." ;;
    dnf|yum) $PKGINSTALL libpcap-devel gcc libcap >/dev/null 2>&1 || warn "libpcap-devel/gcc/libcap install failed (naabu build may fail)." ;;
    pacman)  $PKGINSTALL libpcap gcc libcap >/dev/null 2>&1 || warn "libpcap/gcc/libcap install failed (naabu build may fail)." ;;
    brew)    $PKGINSTALL libpcap >/dev/null 2>&1 || true ;;
    *)       warn "No supported package manager: install libpcap headers + gcc yourself for naabu." ;;
  esac
  if ! have naabu; then
    local _v; _v="$(go_pin naabu)"
    info "Installing naabu (CGO_ENABLED=1 go install -v …/naabu/v2/cmd/naabu@$_v; needs libpcap headers)…"
    CGO_ENABLED=1 go install -v "github.com/projectdiscovery/naabu/v2/cmd/naabu@$_v" \
      && ok "naabu installed ($_v)." || warn "naabu install failed. Check libpcap-dev and gcc."
  else
    ok "naabu already present ($(command -v naabu))."
  fi
  if have naabu; then
    local _nb _sc="" _gc=""
    _nb="$(readlink -f "$(command -v naabu)" 2>/dev/null || command -v naabu)"
    _sc="$(command -v setcap 2>/dev/null || { [ -x /usr/sbin/setcap ] && echo /usr/sbin/setcap; } || { [ -x /sbin/setcap ] && echo /sbin/setcap; } || true)"
    _gc="$(command -v getcap 2>/dev/null || { [ -x /usr/sbin/getcap ] && echo /usr/sbin/getcap; } || { [ -x /sbin/getcap ] && echo /sbin/getcap; } || true)"
    if [ "$PKG" = brew ]; then
      info "naabu: SYN scans on macOS require raw-socket privileges."
    elif [ -n "$_gc" ] && "$_gc" "$_nb" 2>/dev/null | grep -q cap_net_raw; then
      ok "naabu already has cap_net_raw ($_nb) — SYN scans work without root."
    elif [ -n "$_sc" ]; then
      if $SUDO "$_sc" cap_net_raw,cap_net_admin+eip "$_nb" 2>/dev/null; then
        ok "naabu: set cap_net_raw,cap_net_admin+eip on $_nb — SYN scans work without root."
        warn "naabu: any local user who can execute $_nb can now send raw packets. Keep it in a user-only directory; re-run --install-deps after updating naabu (an update drops the capability)."
      else
        warn "naabu: setcap failed on $_nb (filesystem without xattrs, or no sudo). SYN scans need raw-socket privileges."
      fi
    else
      warn "naabu: setcap not found (install libcap2-bin / libcap). SYN scans need raw-socket privileges."
    fi
  fi

  # 3b) Internal-infrastructure check tools (v4.12). All optional at scan time
  # (each check skips cleanly if its tool is missing), but --install-deps makes a
  # real effort to install AND configure them. The package manager (PKG/
  # PKGINSTALL) and try_pkg were set up at the top of this function. netexec
  # (Python) is isolated via pipx or a dedicated venv — never system pip (see
  # resolve_nxc_bin / the netexec block below).
  # onesixtyone — fast SNMP community guesser (read-only).
  try_pkg "onesixtyone" onesixtyone onesixtyone onesixtyone onesixtyone onesixtyone || true
  # net-snmp client utils — provides snmpget (SNMP fallback) and snmpwalk.
  try_pkg "snmp utils (snmpget)" snmpget snmp net-snmp-utils net-snmp net-snmp || true
  # ldap client utils — provides ldapsearch (LDAP anonymous-bind check).
  try_pkg "ldap utils (ldapsearch)" ldapsearch ldap-utils openldap-clients openldap openldap || true
  # dig — DNS & email hygiene + AXFR + takeover checks (v4.13).
  try_pkg "dns utils (dig)" dig dnsutils bind-utils bind-tools bind || true
  # whois — fallback for the target-ownership check when RDAP fails (v4.18).
  try_pkg "whois" whois whois whois whois whois || true
  # curl — used by the service checks (Docker/k8s/etcd/Elasticsearch) and the
  # cloud-bucket checks (v4.13). Almost always present; install if not.
  try_pkg "curl" curl curl curl curl curl || true
  # showmount — NFS export enumeration fallback (else nmap nfs-showmount NSE).
  try_pkg "nfs client (showmount)" showmount nfs-common nfs-utils nfs-utils nfs-utils || true
  # netexec (nxc) — SMB signing / null-session checks. The ONLY Python tool the
  # engine installs, so it is ALWAYS isolated: a system package where one exists,
  # else pipx (own venv per app), else an explicit venv under $R3_VENV_DIR. We
  # NEVER run system/global pip (avoids PEP 668 and leaves the host Python alone).
  if resolve_nxc_bin >/dev/null 2>&1; then
    ok "netexec/nxc already present ($(resolve_nxc_bin))."
  else
    local nxc_ok=0
    # (a) real system package (Kali / newer Debian) — isolated by the distro.
    if [ "$PKG" = apt ] && $PKGINSTALL netexec >/dev/null 2>&1 && resolve_nxc_bin >/dev/null 2>&1; then
      ok "netexec installed via apt ($(resolve_nxc_bin))."; nxc_ok=1
    fi
    # (b) pipx — isolation by design (dedicated venv per application). Preferred.
    if [ "$nxc_ok" -eq 0 ] && have pipx; then
      info "Installing netexec in an isolated environment (pipx install netexec)…"
      pipx install netexec >/dev/null 2>&1 || true
      pipx ensurepath >/dev/null 2>&1 || true
      if resolve_nxc_bin >/dev/null 2>&1; then ok "netexec installed via pipx (isolated venv): $(resolve_nxc_bin)."; nxc_ok=1; fi
    fi
    # (c) explicit virtualenv under $R3_VENV_DIR — pip runs INSIDE the venv only,
    #     never the system interpreter. If the venv module is missing we install
    #     it (python3-venv / python3-full on Debian) and retry, rather than just
    #     warning. ensurepip guarantees pip exists inside the venv. A symlink into
    #     the Go bin dir (already on PATH) exposes it; resolve_nxc_bin also finds
    #     the venv path directly, so PATH is not relied on.
    if [ "$nxc_ok" -eq 0 ] && have python3; then
      if ensure_venv_module; then
        info "Installing netexec in a dedicated virtualenv ($R3_VENV_DIR)…"
        mkdir -p "$(dirname "$R3_VENV_DIR")" 2>/dev/null
        if python3 -m venv "$R3_VENV_DIR" >/dev/null 2>&1; then
          "$R3_VENV_DIR/bin/python" -m ensurepip --upgrade >/dev/null 2>&1 || true
          if [ -x "$R3_VENV_DIR/bin/pip" ] \
             && "$R3_VENV_DIR/bin/pip" install --upgrade pip >/dev/null 2>&1 \
             && "$R3_VENV_DIR/bin/pip" install netexec >/dev/null 2>&1 \
             && { [ -x "$R3_VENV_DIR/bin/nxc" ] || [ -x "$R3_VENV_DIR/bin/netexec" ]; }; then
            local _gb; _gb="$(go_bin_dir)"; mkdir -p "$_gb" 2>/dev/null
            [ -x "$R3_VENV_DIR/bin/nxc" ] && ln -sf "$R3_VENV_DIR/bin/nxc" "$_gb/nxc" 2>/dev/null || true
            ok "netexec installed in an isolated virtualenv: $R3_VENV_DIR/bin/nxc (symlinked into $_gb)."; nxc_ok=1
          else
            warn "netexec venv install failed (often a proxy blocking PyPI, or pip missing inside the venv). Retry manually:"
            warn "    python3 -m venv $R3_VENV_DIR && $R3_VENV_DIR/bin/pip install netexec"
          fi
        else
          warn "Could not create a virtualenv at $R3_VENV_DIR even after installing the venv module."
        fi
      else
        warn "python3 venv module unavailable and could not be installed (tried python3-venv / python3-full)."
        warn "Install it manually, then re-run --install-deps, so netexec can be isolated."
      fi
    fi
    [ "$nxc_ok" -eq 0 ] && { warn "netexec (nxc) could not be installed automatically."; warn "Install it manually — 'pipx install netexec' (isolated), 'apt install netexec' on Kali, or into a venv ($R3_VENV_DIR). The engine never uses system pip; the SMB signing/null-session checks auto-skip without nxc."; }
  fi
  # nmap NSE scripts the UDP/net stages rely on (ship with nmap by default).
  if have nmap; then
    local nse_missing=""
    for s in ipmi-cipher-zero ipmi-version ntp-monlist smb-protocols; do
      nmap --script-help "$s" >/dev/null 2>&1 || nse_missing="$nse_missing $s"
    done
    if [ -n "$nse_missing" ]; then
      warn "nmap NSE script(s) not found:$nse_missing — run '$SUDO nmap --script-updatedb' or reinstall nmap with its scripts. The affected UDP/net checks auto-skip."
    else
      ok "nmap NSE scripts present (ipmi-cipher-zero, ipmi-version, ntp-monlist, smb-protocols)."
    fi
  fi

  # 3) Make the Go bin dir(s) usable now and nudge the user to persist it.
  ensure_go_bin_on_path
  local GB PROF; GB="$(go_bin_dir)"; PROF="$(user_profile)"
  warn "Go bin dir in use: $GB (added to PATH for this run; home: $USER_HOME)."
  warn "Make it permanent — add to $PROF:"
  warn "    echo 'export PATH=\"$GB:\$PATH\"' >> $PROF"

  # Re-resolve httpx after install and confirm it's PD httpx in the Go bin dir.
  pdh="$(find_pd_httpx || true)"
  if [ -n "$pdh" ]; then
    ok "PD httpx resolved to: $pdh"
  else
    warn "PD httpx still not found after install — check 'go install' output above."
  fi

  # Web-depth stage tools (optional; --content-scan / --cms-scan skip cleanly without them).
  # feroxbuster — content discovery. Kali/Debian: apt; macOS: brew.
  try_pkg "feroxbuster" feroxbuster feroxbuster "" "" feroxbuster \
    || warn "feroxbuster: install it manually (Kali: apt install feroxbuster; else a release from github.com/epi052/feroxbuster, or 'cargo install feroxbuster')."
  # Default content wordlist: dirb's common.txt (see content_wordlist() for the
  # layouts probed — Kali's package uses /usr/share/dirb/wordlists/).
  if [ -n "$(content_wordlist)" ]; then
    ok "Content wordlist present (dirb / SecLists common.txt)."
  elif [ "$PKG" = apt ]; then
    info "Installing dirb for its default content wordlist ($PKGINSTALL dirb)…"
    if $PKGINSTALL dirb >/dev/null 2>&1 && [ -n "$(content_wordlist)" ]; then ok "Content wordlist installed ($(content_wordlist))."
    else warn "dirb wordlist not installed — pass --content-wordlist <file>, or install dirb or seclists."; fi
  else
    warn "No default content wordlist on this OS — pass --content-wordlist <file> (e.g. SecLists' Discovery/Web-Content/common.txt)."
  fi
  # WPScan — WordPress deep scan. Kali: apt; macOS: the WPScan Homebrew tap.
  try_pkg "wpscan" wpscan wpscan "" "" wpscanteam/tap/wpscan \
    || warn "wpscan: install it manually (Kali: apt install wpscan; macOS: brew install wpscanteam/tap/wpscan; else 'gem install wpscan')."
  # droopescan — Drupal enumeration. A Python tool, so (like netexec) it is only
  # ever installed ISOLATED via pipx, never with system pip.
  if have droopescan || [ -x "$USER_HOME/.local/bin/droopescan" ]; then
    ok "droopescan already present ($(command -v droopescan 2>/dev/null || echo "$USER_HOME/.local/bin/droopescan"))."
  elif have pipx; then
    info "Installing droopescan in an isolated environment (pipx install droopescan)…"
    pipx install droopescan >/dev/null 2>&1 || true
    if have droopescan || [ -x "$USER_HOME/.local/bin/droopescan" ]; then ok "droopescan installed via pipx (isolated venv)."
    else warn "droopescan install via pipx failed — Drupal sites fall back to nuclei's drupal templates."; fi
  else
    warn "droopescan needs pipx for an isolated install (never system pip): install pipx, then 'pipx install droopescan'. Drupal sites fall back to nuclei's drupal templates."
  fi

  # Report what we ended up with (httpx reflects the REAL PD-httpx check).
  info "After setup: python3(REQUIRED)=$(have python3 && echo yes || echo NO)  nmap=$(have nmap && echo yes || echo NO)  naabu=$(have naabu && echo yes || echo 'NO (phase 2 uses nmap)')  httpx=$([ -n "$pdh" ] && echo yes || echo NO)  nuclei=$(have nuclei && echo yes || echo NO)  gowitness=$(have gowitness && echo yes || echo NO)  chromium=$(find_chrome >/dev/null && echo yes || echo NO)  tlsx=$(have tlsx && echo yes || echo NO)"
  info "Internal-check tools: nxc=$(resolve_nxc_bin >/dev/null 2>&1 && echo "yes ($(resolve_nxc_bin))" || echo NO)  onesixtyone=$(have onesixtyone && echo yes || echo NO)  snmpget=$(have snmpget && echo yes || echo NO)  ldapsearch=$(have ldapsearch && echo yes || echo NO)"
  info "Web-depth tools: feroxbuster=$(have feroxbuster && echo yes || echo NO)  wordlist=$([ -n "$(content_wordlist)" ] && echo yes || echo NO)  wpscan=$(have wpscan && echo yes || echo NO)  droopescan=$({ have droopescan || [ -x "$USER_HOME/.local/bin/droopescan" ]; } && echo yes || echo NO)  (feroxbuster: --content-scan on; wpscan/droopescan: CMS scan, on by default)"
  info "Service/DNS/bucket-check tools: dig=$(have dig && echo yes || echo NO)  curl=$(have curl && echo yes || echo NO)  showmount=$(have showmount && echo yes || echo NO)  (nmap NSE covers MySQL/MSSQL/Redis/Mongo/FTP/VNC/RDP/SSH)"
  # python3 is REQUIRED — call it out separately from the optional tools.
  if ! have python3; then
    warn "REQUIRED dependency python3 is still MISSING — reporting, findings.json and parsing will not work properly. Install python3 and re-run --install-deps."
  fi
  if have python3 && have nmap && [ -n "$pdh" ] && have nuclei && have gowitness && find_chrome >/dev/null; then
    ok "All dependencies available."
  else
    warn "Some tools are still missing; stages for missing tools will be skipped (python3 is required, not optional)."
  fi
}

# ----------------------------------------------------------------------------
# nmap stage (Stage 0): host discovery -> top-ports -> targeted deep scan.
# Produces the deep-scan XML consumed by the parse stage. Uses these globals
# (set from flags before this is called): NMAP_BIN, NMAP_DIR, NMAP_SCANTYPE,
# NMAP_PRIV, NMAP_PN, TCP_ALL, NMAP_SCRIPTS, NMAP_OS, DRY_RUN, timing/rate knobs,
# DISC_PS/DISC_PA, TARGETS_FILE, POSITIONAL. Sets INPUT_XML_ABS, or die()s.
# ----------------------------------------------------------------------------
# Common nmap options shared by all phases (timing/rate/retry/host-group knobs).
nmap_common_opts() {
  printf '%s\n' -n "$NMAP_TIMING" --max-retries "$NMAP_MAX_RETRIES"
  [ -n "$NMAP_MIN_RATE" ]      && printf '%s\n' --min-rate "$NMAP_MIN_RATE"
  [ -n "$NMAP_MAX_RATE" ]      && printf '%s\n' --max-rate "$NMAP_MAX_RATE"
  [ -n "$NMAP_HOST_TIMEOUT" ]  && printf '%s\n' --host-timeout "$NMAP_HOST_TIMEOUT"
  [ -n "$NMAP_MIN_HOSTGROUP" ] && printf '%s\n' --min-hostgroup "$NMAP_MIN_HOSTGROUP"
  # Periodic "About NN% done; ETC" lines in each phase's .log, so a long phase
  # visibly progresses (the TUI's Process view shows them). 0 = off.
  [ "$NMAP_STATS_EVERY" != "0" ] && printf '%s\n' --stats-every "$NMAP_STATS_EVERY"
  # --exclude (v4.5): nmap never touches the do-not-touch IPs/CIDRs.
  [ "${EXCL_N:-0}" -gt 0 ] && [ -s "${EXCL_NMAP:-}" ] && printf '%s\n' --excludefile "$EXCL_NMAP"
  return 0
}

# Pretty-print an argv array as a copy-pasteable command line.
show_cmd() { printf '      %s' "$1"; shift; printf ' %s' "$@"; printf '\n'; }

# ----------------------------------------------------------------------------
# v4.14 — phase 2 on naabu. naabu only discovers open TCP ports; its JSON is
# converted into the SAME ports.gnmap / ports.xml / open_pairs.txt nmap phase 2
# writes, so phase 3 and everything downstream cannot tell the difference.
# ----------------------------------------------------------------------------
# Phase-2 input list for naabu: the live hosts (phase 1 ran) or the raw scope
# (targets file + positional, comments stripped). Literal excluded entries are
# dropped here too (naabu also gets -exclude-file for CIDR overlaps).
naabu_build_input() {   # $1 = out file, $2 = live-hosts file or "" for raw scope
  local out="$1" live="$2" t
  : > "$out.raw" || return 1
  if [ -n "$live" ]; then cat "$live" >> "$out.raw" || return 1
  else
    if [ -n "$TARGETS_FILE" ] && [ -f "$TARGETS_FILE" ]; then
      while IFS= read -r t || [ -n "$t" ]; do
        t="${t%%#*}"; t="$(printf '%s' "$t" | tr -d '[:space:]')"; [ -n "$t" ] && printf '%s\n' "$t"
      done < "$TARGETS_FILE" >> "$out.raw"
    fi
    for t in "${POSITIONAL[@]:-}"; do [ -n "$t" ] && printf '%s\n' "$t"; done >> "$out.raw"
  fi
  : > "$out" || return 1
  while IFS= read -r t; do
    [ -n "$t" ] || continue
    if [ "${EXCL_N:-0}" -gt 0 ] && is_excluded "$t" 2>/dev/null; then dbg "naabu input: dropped excluded $t"; continue; fi
    printf '%s\n' "$t" >> "$out" || return 1
  done < <(awk '!seen[$0]++' "$out.raw")
  rm -f "$out.raw" 2>/dev/null
  count "$out"
}

# naabu JSON lines -> "ip:port" pairs (+ a "seen" list of every host/ip value
# that had at least one open port, used to find zero-port hosts). Accepts both
# the current {"host","ip","port":N} shape and older/odd ones (port as string or
# {"Port":N}). Excluded hosts are filtered out (belt and braces).
naabu_json_to_pairs() {   # $1 = pairs out, $2 = seen out, rest = json files
  local pout="$1" sout="$2"; shift 2
  python3 -I - "$pout" "$sout" "$@" <<'PYEOF'
import sys, json, re
pout, sout, files = sys.argv[1], sys.argv[2], sys.argv[3:]
pairs, seen = set(), set()
for f in files:
    try: fh = open(f, encoding="utf-8", errors="replace")
    except OSError: continue
    with fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"): continue
            try: r = json.loads(line)
            except ValueError: continue
            ip = str(r.get("ip") or r.get("host") or "").strip()
            host = str(r.get("host") or "").strip()
            port = r.get("port")
            if isinstance(port, dict): port = port.get("Port") or port.get("port")
            try: port = int(str(port).strip())
            except (TypeError, ValueError): continue
            proto = str(r.get("protocol") or "tcp").lower()
            if not ip or proto not in ("tcp", "") or not (0 < port < 65536): continue
            pairs.add((ip, port)); seen.add(ip)
            if host: seen.add(host)
def key(p):
    ip, port = p
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)$", ip)
    return ((0, tuple(int(x) for x in m.groups())) if m else (1, ip), port)
with open(pout, "w") as o:
    for ip, port in sorted(pairs, key=key): o.write("%s:%d\n" % (ip, port))
with open(sout, "w") as o:
    for h in sorted(seen): o.write(h + "\n")
PYEOF
}

# Expand an input list (IPs / CIDRs / hostnames) to single hosts, capped.
# Hostnames pass through as-is (naabu output carries the original host name).
naabu_expand_hosts() {   # $1 = in, $2 = out, $3 = cap
  python3 -I - "$1" "$2" "${3:-65536}" <<'PYEOF'
import sys, ipaddress
src, dst, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
out, n = [], 0
for t in open(src, encoding="utf-8", errors="replace"):
    t = t.strip()
    if not t: continue
    try:
        net = ipaddress.ip_network(t, strict=False)
        hosts = [net.network_address] if net.num_addresses == 1 else net.hosts()
        for h in hosts:
            out.append(str(h)); n += 1
            if n > cap: sys.exit(3)
    except ValueError:
        out.append(t); n += 1
        if n > cap: sys.exit(3)
open(dst, "w").write("\n".join(out) + ("\n" if out else ""))
PYEOF
}

# Write ports.gnmap + ports.xml (nmap phase-2 shapes) from open_pairs.txt.
# $4 = live-hosts file (hosts known up with no open ports are listed as up, as
# nmap would) or "". The gnmap ends with the "# Nmap done" line nmap_finished()
# and the TUI look for; a comment line says naabu produced it.
naabu_write_nmap_files() {   # $1 = pairs, $2 = out prefix (…/ports), $3 = cmd text, $4 = live file
  python3 -I - "$1" "$2" "$3" "${4:-}" "$VERSION" <<'PYEOF'
import sys, time, re
from xml.sax.saxutils import quoteattr
pairs_f, pre, cmd, live_f, ver = sys.argv[1:6]
hosts = {}
order = []
for line in open(pairs_f, encoding="utf-8", errors="replace"):
    line = line.strip()
    if not line or ":" not in line: continue
    h, p = line.rsplit(":", 1)
    try: p = int(p)
    except ValueError: continue
    if h not in hosts: hosts[h] = set(); order.append(h)
    hosts[h].add(p)
up_only = []
if live_f:
    try:
        for h in open(live_f, encoding="utf-8", errors="replace"):
            h = h.strip()
            if h and h not in hosts and h not in up_only: up_only.append(h)
    except OSError: pass
now = time.time()
stamp = time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(now))
with open(pre + ".gnmap", "w") as g:
    g.write("# R3conForg3 v%s phase 2 — open TCP ports discovered by naabu (nmap gnmap layout) as: %s\n" % (ver, cmd))
    for h in order + up_only:
        g.write("Host: %s ()\tStatus: Up\n" % h)
        ps = sorted(hosts.get(h, ()))
        if ps:
            g.write("Host: %s ()\tPorts: %s\n" % (h, ", ".join("%d/open/tcp//////" % p for p in ps)))
    n = len(order) + len(up_only)
    g.write("# Nmap done at %s -- %d IP addresses (%d hosts up) scanned by naabu (phase 2)\n" % (stamp, n, n))
def addrtype(h):
    return "ipv6" if ":" in h else ("ipv4" if re.match(r"^\d+\.\d+\.\d+\.\d+$", h) else "ipv4")
with open(pre + ".xml", "w") as x:
    x.write('<?xml version="1.0" encoding="UTF-8"?>\n')
    x.write('<!-- R3conForg3 v%s: phase-2 port discovery by naabu, written in nmap XML layout -->\n' % ver)
    x.write('<nmaprun scanner="naabu" args=%s start="%d" version="r3conforg3-%s" xmloutputversion="1.05">\n' % (quoteattr(cmd), int(now), ver))
    for h in order + up_only:
        x.write('<host><status state="up" reason="naabu"/><address addr=%s addrtype="%s"/>' % (quoteattr(h), addrtype(h)))
        ps = sorted(hosts.get(h, ()))
        x.write('<ports>')
        for p in ps:
            x.write('<port protocol="tcp" portid="%d"><state state="open" reason="syn-ack" reason_ttl="0"/></port>' % p)
        x.write('</ports></host>\n')
    n = len(order) + len(up_only)
    x.write('<runstats><finished time="%d" timestr=%s exit="success"/><hosts up="%d" down="0" total="%d"/></runstats>\n</nmaprun>\n'
            % (int(now), quoteattr(stamp), n, n))
PYEOF
}

# Phase 2 via naabu. Returns 0 when naabu completed (even with 0 open ports) and
# ports.gnmap/ports.xml were written; 1 when naabu failed. Records the engine
# used in phase2_engine.txt (TUI + report notes).
run_phase2_naabu() {   # $1 = input list, $2 = ports -oA prefix, $3 = live file or ""
  local in="$1" pre="$2" live="$3"
  local json="$NMAP_DIR/phase2_naabu.json" rjson="$NMAP_DIR/phase2_naabu_recheck.json"
  local log="$NMAP_DIR/ports.log" rc
  local pspec=(); if [ "$TCP_ALL" -eq 1 ]; then pspec=( -p - ); else pspec=( -top-ports 1000 ); fi
  local source_args=( -interface "$SCAN_INTERFACE" -source-ip "$SRC_IP" )
  local base=( "$NAABU_BIN" "${pspec[@]}" -retries "$NAABU_RETRIES" -silent -json -duc "${source_args[@]}" )
  [ "${EXCL_N:-0}" -gt 0 ] && [ -s "${EXCL_NMAP:-}" ] && base+=( -exclude-file "$EXCL_NMAP" )
  info "naabu: requesting SYN scan (-s s), $NAABU_RATE pps, retries $NAABU_RETRIES."
  dbg "naabu phase2: scan-type=s rate=$NAABU_RATE retries=$NAABU_RETRIES input=$in ($(count "$in") entries)"
  rm -f "$json" "$rjson" 2>/dev/null
  local cmd=( "${base[@]}" -list "$in" -s s -rate "$NAABU_RATE" -o "$json" )
  show_cmd "${cmd[@]}"
  exec_logged "naabu phase2 port-scan" "$log" "${cmd[@]}"; rc=$?
  if [ "$rc" -ne 0 ]; then
    warn "naabu exited $rc (see $log)."
    dbg "naabu phase2 FAILED rc=$rc"
    return 1
  fi
  [ -f "$json" ] || : > "$json"   # naabu writes no file when nothing is open
  local pairs="$NMAP_DIR/open_pairs.txt" seen="$NMAP_DIR/phase2_seen.txt"
  naabu_json_to_pairs "$pairs" "$seen" "$json" || { warn "naabu output could not be converted (python3 error)."; return 1; }
  ok "naabu: $(count "$pairs") open host:port pair(s) on the first pass."

  # Recheck pass: hosts that came back with ZERO open ports get one slower pass
  # (half rate, one more retry) to recover ports lost to packet loss. auto = only
  # when phase 1 confirmed the hosts are up; under -Pn a "zero-port host" is
  # usually just an empty address, so re-probing it would double the noise.
  local do_rc=0
  case "$NAABU_RECHECK" in on) do_rc=1 ;; off) do_rc=0 ;; auto) [ -n "$live" ] && do_rc=1 ;; esac
  if [ "$do_rc" -eq 1 ]; then
    local zero="$NMAP_DIR/phase2_zero_hosts.txt" exp="$NMAP_DIR/phase2_input_hosts.txt"
    if naabu_expand_hosts "$in" "$exp" 65536; then
      grep -vxF -f "$seen" "$exp" > "$zero" 2>/dev/null || : > "$zero"
      local nz; nz=$(count "$zero")
      if [ "$nz" -gt 0 ]; then
        local rrate=$(( NAABU_RATE / 2 )); [ "$rrate" -lt 100 ] && rrate=100
        info "naabu: recheck pass on $nz host(s) with no open ports ($rrate pps, retries $((NAABU_RETRIES + 1)))…"
        local rcmd=( "$NAABU_BIN" "${pspec[@]}" -retries "$((NAABU_RETRIES + 1))" -silent -json -duc "${source_args[@]}" )
        [ "${EXCL_N:-0}" -gt 0 ] && [ -s "${EXCL_NMAP:-}" ] && rcmd+=( -exclude-file "$EXCL_NMAP" )
        rcmd+=( -list "$zero" -s s -rate "$rrate" -o "$rjson" )
        show_cmd "${rcmd[@]}"
        if exec_logged "naabu phase2 recheck" "$log" "${rcmd[@]}"; then
          [ -f "$rjson" ] || : > "$rjson"
          local before; before=$(count "$pairs")
          naabu_json_to_pairs "$pairs" "$seen" "$json" "$rjson" || true
          ok "naabu: recheck recovered $(( $(count "$pairs") - before )) more open host:port pair(s)."
        else
          warn "naabu recheck pass failed (first-pass results kept)."
        fi
      else
        dbg "naabu recheck: every input host had open ports, nothing to recheck"
      fi
    else
      warn "naabu recheck skipped: scope expands to more than 65536 addresses."
    alert budget "naabu zero-port recheck skipped: scope expands to more than 65536 addresses."
    fi
  else
    dbg "naabu recheck: off (mode=$NAABU_RECHECK, live-list=$([ -n "$live" ] && echo yes || echo no))"
  fi

  naabu_write_nmap_files "$pairs" "$pre" "${cmd[*]}" "$live" || { warn "could not write the phase-2 gnmap/xml from naabu output."; return 1; }
  # Naabu can switch to CONNECT internally when raw sockets are unavailable.
  printf 'naabu SYN requested\n' > "$NMAP_DIR/phase2_engine.txt"
  return 0
}

# UDP port spec: --top-ports N, or (when extra ports must be added, e.g. 623 on
# external) an explicit -p U:<top-N from nmap-services by frequency + extras>.
# nmap's --top-ports reads the same nmap-services frequencies, so the list is
# identical to what --top-ports N would scan. No nmap-services file found ->
# plain --top-ports N, and the extras are run as a tiny second sweep.
nmap_services_file() {
  local d f; d="$(dirname "$(readlink -f "${NMAP_BIN:-/usr/bin/nmap}" 2>/dev/null || echo /usr/bin/nmap)")"
  for f in "${NMAPDIR:-}/nmap-services" "$d/../share/nmap/nmap-services" /usr/share/nmap/nmap-services /usr/local/share/nmap/nmap-services /opt/homebrew/share/nmap/nmap-services; do
    [ -s "$f" ] && { printf '%s\n' "$f"; return 0; }
  done
  return 1
}
UDP_EXTRA_SWEEP=""     # set by udp_port_spec when extras couldn't be folded in
udp_port_spec() {   # prints one arg per line for nmap
  UDP_EXTRA_SWEEP=""
  if [ -z "$UDP_ADD_PORTS" ]; then printf '%s\n' --top-ports "$UDP_TOP"; return 0; fi
  local svc list
  if svc="$(nmap_services_file)"; then
    list="$(awk -v n="$UDP_TOP" '$2 ~ /\/udp$/ { split($2,a,"/"); print $3, a[1] }' "$svc" 2>/dev/null \
      | sort -k1,1gr -k2,2n | awk '!s[$2]++' | head -n "$UDP_TOP" | awk '{print $2}')"
    if [ -n "$list" ]; then
      list="$(printf '%s\n%s\n' "$list" "$(printf '%s' "$UDP_ADD_PORTS" | tr ',' '\n')" | awk 'NF && !s[$1]++' | sort -n | paste -sd, -)"
      printf '%s\n' -p "U:$list"; return 0
    fi
  fi
  UDP_EXTRA_SWEEP="$UDP_ADD_PORTS"
  printf '%s\n' --top-ports "$UDP_TOP"
}

# Phase 3 grouping: hosts with IDENTICAL open-port sets share one nmap run, so
# each host is only version-scanned on its own ports (no union of every port
# on every host) without one nmap per host. Above DEEP_MAX_GROUPS distinct sets,
# the largest (max-1) groups stay exact and the rest merge into one group on the
# union of their ports. Deterministic, so resume re-uses the same groups.
# Writes $2/index.tsv (gid<TAB>nhosts<TAB>ports) and $2/g<N>.txt.
deep_make_groups() {   # $1 = open_pairs.txt, $2 = group dir
  local pairs="$1" gd="$2"
  mkdir -p "$gd" && rm -f "$gd"/g*.txt "$gd/index.tsv" 2>/dev/null
  python3 -I - "$pairs" "$gd" "$DEEP_MAX_GROUPS" <<'PYEOF'
import sys, os, re
pairs_f, gd, cap = sys.argv[1], sys.argv[2], max(1, int(sys.argv[3]))
hp = {}
for line in open(pairs_f, encoding="utf-8", errors="replace"):
    line = line.strip()
    if ":" not in line: continue
    h, p = line.rsplit(":", 1)
    try: hp.setdefault(h, set()).add(int(p))
    except ValueError: pass
def hkey(h):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)$", h)
    return (0, tuple(int(x) for x in m.groups())) if m else (1, h)
groups = {}
for h, ps in hp.items(): groups.setdefault(tuple(sorted(ps)), []).append(h)
items = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
if len(items) > cap:
    keep, rest = items[:cap - 1], items[cap - 1:]
    up, hs = set(), []
    for ps, h in rest: up.update(ps); hs.extend(h)
    items = keep + [(tuple(sorted(up)), hs)]
with open(os.path.join(gd, "index.tsv"), "w") as ix:
    for i, (ps, hs) in enumerate(items, 1):
        with open(os.path.join(gd, "g%d.txt" % i), "w") as f:
            for h in sorted(hs, key=hkey): f.write(h + "\n")
        ix.write("%d\t%d\t%s\n" % (i, len(hs), ",".join(map(str, ps))))
print(len(items))
PYEOF
}

# Merge the per-group deep scans into deep.xml / deep.gnmap / deep.nmap — the
# single phase-3 output everything downstream already reads. The gnmap only
# gets its "# Nmap done" line when every group finished (resume/TUI rely on it).
deep_merge_groups() {   # $1 = group dir, $2 = out prefix (…/deep), $3 = all-finished 0|1
  python3 -I - "$1" "$2" "$3" <<'PYEOF'
import sys, os, xml.etree.ElementTree as ET
gd, pre, alldone = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
gids = []
for line in open(os.path.join(gd, "index.tsv")):
    f = line.rstrip("\n").split("\t")
    if f and f[0].isdigit(): gids.append(int(f[0]))
base = None; hosts = []; up = down = 0; last_finished = None
for g in gids:
    x = os.path.join(os.path.dirname(pre), "deep_g%d.xml" % g)
    try: root = ET.parse(x).getroot()
    except (OSError, ET.ParseError): continue
    if base is None: base = root
    for h in root.findall("host"): hosts.append(h)
    rs = root.find("runstats")
    if rs is not None:
        hh = rs.find("hosts")
        if hh is not None:
            up += int(hh.get("up", 0) or 0); down += int(hh.get("down", 0) or 0)
        fin = rs.find("finished")
        if fin is not None: last_finished = fin
# v4.17.1: a host the deep scan lost (its group failed, or nmap gave up on it
# under --host-timeout, which leaves a <host timedout="true"> with no ports)
# keeps the open ports phase 2 found, from ports.xml, instead of vanishing from
# every later stage. Those ports carry no service/version data, and the hosts
# are listed in deep_fallback_hosts.txt so the run log and report can say so.
def _addr(h):
    return next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
def _has_ports(h):
    return h.find("ports/port") is not None
fb = []
try:
    pr = ET.parse(os.path.join(os.path.dirname(pre), "ports.xml")).getroot()
except (OSError, ET.ParseError):
    pr = None
if pr is not None:
    have = {_addr(h) for h in hosts if _has_ports(h)}
    for ph in pr.findall("host"):
        a = _addr(ph)
        if not a or a in have or ph.find("ports/port/state[@state='open']") is None: continue
        hosts = [h for h in hosts if _addr(h) != a]
        hosts.append(ph); fb.append(a)
    if base is None and fb:
        base = pr
with open(os.path.join(os.path.dirname(pre), "deep_fallback_hosts.txt"), "w") as fh:
    for a in fb: fh.write(a + "\n")
if base is not None:
    for h in base.findall("host"): base.remove(h)
    rs = base.find("runstats")
    idx = list(base).index(rs) if rs is not None else len(base)
    for i, h in enumerate(hosts): base.insert(idx + i, h)
    if rs is not None:
        if last_finished is not None:
            old = rs.find("finished")
            if old is not None: rs.remove(old)
            rs.insert(0, last_finished)
        hh = rs.find("hosts")
        if hh is not None:
            hh.set("up", str(up)); hh.set("down", str(down)); hh.set("total", str(up + down))
    base.set("args", (base.get("args", "") + " [R3conForg3: merged from %d phase-3 port-set group(s)]" % len(gids)).strip())
    ET.ElementTree(base).write(pre + ".xml", encoding="utf-8", xml_declaration=True)
done_line = None
with open(pre + ".gnmap", "w") as out:
    out.write("# R3conForg3 phase 3 — merged from %d port-set group(s)\n" % len(gids))
    for g in gids:
        try:
            for line in open(os.path.join(os.path.dirname(pre), "deep_g%d.gnmap" % g), errors="replace"):
                if line.startswith("# Nmap done"): done_line = line
                elif not line.startswith("#"): out.write(line)
        except OSError: pass
    if alldone and done_line: out.write(done_line)
with open(pre + ".nmap", "w") as out:
    for g in gids:
        try: out.write(open(os.path.join(os.path.dirname(pre), "deep_g%d.nmap" % g), errors="replace").read())
        except OSError: pass
sys.exit(0 if base is not None else 2)
PYEOF
}

run_nmap_stage() {
  hdr "Stage 0 — nmap (discovery -> top-ports -> deep)"

  # Resume: skip nmap only if it FINISHED (marker), or, for a pre-4.4 run,
  # if its XML exists. Interrupted phases are re-run phase by phase below.
  if [ "$DRY_RUN" -ne 1 ] && stage_forced nmap; then clear_done nmap; clear_done summary
  elif [ "$DRY_RUN" -ne 1 ]; then
    if is_done nmap || { [ "$LEGACY_RESUME" -eq 1 ] && [ -s "$NMAP_DIR/deep.xml" ]; }; then
      RUN_STAGE="Stage 0 — TCP port discovery"
      info "nmap: existing deep-scan output found, skipping (use --force nmap to redo)."
      if [ -s "$NMAP_DIR/ports.xml" ] && [ -f "$NMAP_DIR/open_pairs.txt" ] && [ ! -s "$NMAP_DIR/open_pairs.txt" ]; then
        INPUT_XML_ABS="$(cd "$NMAP_DIR" 2>/dev/null && pwd)/ports.xml"
      elif [ -s "$NMAP_DIR/deep.xml" ]; then INPUT_XML_ABS="$(cd "$NMAP_DIR" 2>/dev/null && pwd)/deep.xml"
      else INPUT_XML_ABS="$(cd "$NMAP_DIR" 2>/dev/null && pwd)/ports.xml"; fi
      return 0
    elif [ "$LEGACY_RESUME" -eq 1 ] && [ -s "$NMAP_DIR/ports.xml" ]; then
      RUN_STAGE="Stage 0 — TCP port discovery"
      info "nmap: existing port-scan output found, skipping (use --force nmap to redo)."
      INPUT_XML_ABS="$(cd "$NMAP_DIR" 2>/dev/null && pwd)/ports.xml"; return 0
    fi
    clear_done summary
  fi

  # Genuine nmap run (we did not resume-skip above): snapshot the scan-time
  # nmap privilege/scan type and the stage on/off map for the report's coverage
  # panel, so a later report-only rebuild reflects THIS scan, not its own run.
  persist_coverage "nmap_priv=$NMAP_PRIV" "nmap_priv_src=$NMAP_PRIV_SRC" \
    "nmap_scantype=$NMAP_SCANTYPE" "feat=$(feat_string)" "stage_origin=$STAGE_ORIGIN" "mode=$MODE"

  # Scope guard — profile-aware. Hostnames are NOT resolved (no DNS lookups),
  # so only literal IPv4 (optionally /mask) is ever flagged.
  #   internal: refuse PUBLIC (non-RFC1918) targets unless --allow-public.
  #   external: refuse PRIVATE (RFC1918/loopback/link-local) targets unless
  #             --allow-private (private over the internet usually = scope slip).
  {
    if [ -n "$TARGETS_FILE" ] && [ -f "$TARGETS_FILE" ]; then cat "$TARGETS_FILE"; echo; fi
    for _tok in "${POSITIONAL[@]:-}"; do printf '%s\n' "$_tok"; done
  } | scope_guard "scope" || die "Scope validation failed before network discovery."

  local NB="${NMAP_BIN:-nmap}"
  # Shared opts as an array.
  local common=(); local line
  while IFS= read -r line; do common+=("$line"); done < <(nmap_common_opts)

  # Scope args (targets file and/or positional CIDRs/IPs/hosts).
  local scope=()
  [ -n "$TARGETS_FILE" ] && scope+=( -iL "$TARGETS_FILE" )
  [ "${#POSITIONAL[@]}" -gt 0 ] && scope+=( "${POSITIONAL[@]}" )

  # Port spec for phase 2.
  local portspec=(); if [ "$TCP_ALL" -eq 1 ]; then portspec=( -p- ); else portspec=( --top-ports 1000 ); fi

  # Deep-scan extras.
  local deepextra=(); [ "$NMAP_SCRIPTS" -eq 1 ] && deepextra+=( -sC )
  if [ "$NMAP_OS" -eq 1 ]; then
    if [ "$NMAP_PRIV" -eq 1 ]; then deepextra+=( -O ); fi
  fi

  local disco_oA="$NMAP_DIR/discovery" ports_oA="$NMAP_DIR/ports" deep_oA="$NMAP_DIR/deep"
  local live="$NMAP_DIR/live_hosts.txt" hostsopen="$NMAP_DIR/hosts_open.txt" pairs="$NMAP_DIR/open_pairs.txt"

  # Build the three command arrays.
  local disco_cmd=( "$NB" -sn "${common[@]}" -PE -PP -PS"$DISC_PS" -PA"$DISC_PA" )
  [ "${#scope[@]}" -gt 0 ] && disco_cmd+=( "${scope[@]}" )
  disco_cmd+=( -oA "$disco_oA" )

  # Phase 2 targets: live-hosts list if discovery ran, else the raw scope (+ -Pn).
  local ports_cmd=( "$NB" "$NMAP_SCANTYPE" -Pn "${portspec[@]}" "${common[@]}" )
  if [ "$NMAP_PN" -eq 1 ]; then
    [ "${#scope[@]}" -gt 0 ] && ports_cmd+=( "${scope[@]}" )
  else
    ports_cmd+=( -iL "$live" )
  fi
  ports_cmd+=( -oA "$ports_oA" )

  # Phase 3 (templated; -p and -iL filled from phase-2 results at runtime).
  local deep_cmd=( "$NB" "$NMAP_SCANTYPE" -sV --version-intensity "$NMAP_VER_INTENSITY" -Pn )
  [ "${#deepextra[@]}" -gt 0 ] && deep_cmd+=( "${deepextra[@]}" )
  deep_cmd+=( "${common[@]}" )

  if [ "$NMAP_PRIV" -eq 0 ]; then
    warn "No raw-socket privileges (not root, and nmap lacks cap_net_raw): using TCP connect scan (-sT) instead of SYN (-sS)."
    alert fallback "nmap: no raw-socket privileges — TCP connect scan (-sT) instead of SYN (-sS); OS detection off."
    [ "$NMAP_OS" -eq 1 ] && warn "No raw-socket privileges: OS detection (-O) disabled."
    warn "For SYN scans and -O, run with sudo, or grant the capability once: --install-deps --setcap-nmap."
  fi

  # ---- dry run: print the three command templates and stop --------------------
  if [ "$DRY_RUN" -eq 1 ]; then
    info "DRY RUN — commands only, nothing is scanned:"
    if [ "$NMAP_PN" -eq 1 ]; then
      if [ "$PROFILE" = "external" ]; then
        warn "Phase 1 host discovery SKIPPED (external profile): -Pn, raw targets go straight to port discovery."
      else
        warn "Phase 1 discovery SKIPPED (--pn): all targets treated as up (-Pn)."
      fi
    else
      printf '  Phase 1 (host discovery):\n'; show_cmd "${disco_cmd[@]}"
    fi
    if [ "$PORT_ENGINE" = "naabu" ] && [ -n "$NAABU_BIN" ]; then
      printf '  Phase 2 (port scan%s, naabu SYN requested):\n' \
        "$([ "$TCP_ALL" -eq 1 ] && echo ', all 65535' || echo ', top 1000')"
      show_cmd "$NAABU_BIN" $([ "$TCP_ALL" -eq 1 ] && echo '-p -' || echo '-top-ports 1000') -retries "$NAABU_RETRIES" -silent -json -duc \
        -interface "$SCAN_INTERFACE" -source-ip "$SRC_IP" \
        $([ "$EXCL_N" -gt 0 ] && echo "-exclude-file $EXCL_NMAP") -list "$NMAP_DIR/phase2_targets.txt" \
        -s s -rate "$NAABU_RATE" -o "$NMAP_DIR/phase2_naabu.json"
      case "$NAABU_RECHECK" in
        on)   printf '    (recheck: hosts with 0 open ports get a 2nd pass at half rate, retries %s)\n' "$((NAABU_RETRIES + 1))" ;;
        auto) if [ "$NMAP_PN" -eq 1 ]; then printf '    (recheck: off — -Pn, hosts not confirmed up; --naabu-recheck on to force)\n'
              else printf '    (recheck: hosts phase 1 saw up but with 0 open ports get a 2nd pass at half rate, retries %s)\n' "$((NAABU_RETRIES + 1))"; fi ;;
        off)  printf '    (recheck: off)\n' ;;
      esac
    elif [ "$PORT_ENGINE" = naabu ]; then
      printf '  Phase 2 (port scan): Naabu binary unavailable.\n'
    else
      printf '  Phase 2 (port scan%s, nmap):\n' "$([ "$TCP_ALL" -eq 1 ] && echo ', all 65535' || echo ', top 1000')"
      show_cmd "${ports_cmd[@]}"
    fi
    printf '  Phase 3 (deep service scan — hosts grouped by identical open-port set, one nmap run per group, max %s groups):\n' "$DEEP_MAX_GROUPS"
    local _nse_show=()
    if [ "$NMAP_NSE" -eq 1 ]; then
      _nse_show=( --script 'smb-os-discovery,smb2-security-mode,smb-security-mode,nbstat,smb-protocols' )
      printf '    (SMB discovery NSE added automatically IF 139/445 are open:)\n'
    else
      printf '    (SMB NSE disabled for this run)\n'
    fi
    show_cmd "${deep_cmd[@]}" ${_nse_show[@]+"${_nse_show[@]}"} -p '<group_ports>' -iL "$NMAP_DIR/deep_groups/g<N>.txt" -oA "$NMAP_DIR/deep_g<N>"
    printf '    (groups merged into %s.xml/.gnmap/.nmap; SMB NSE only on groups with 139/445)\n' "$deep_oA"
    printf '  httpx:  %s, -rate-limit %s (plus -silent %s -status-code -title -tech-detect -web-server -irh -json -duc)\n' \
      "$([ "$HTTPX_PORTS" = all ] && echo 'every open port except nmap-identified non-HTTP services' || echo "the --web-ports set only")" "$HTTPX_RL" "$HTTPX_REDIR"
    local _dl_show="-etags fuzz,fuzzing,dos,intrusive,bruteforce,brute-force,oast"
    if [ "$DEFAULT_LOGIN" -ne 1 ] || { [ "$DEFAULT_LOGIN" -eq 1 ] && [ "$DL_SCAN" -eq 1 ]; }; then _dl_show="$_dl_show,default-login"; fi
    printf '  nuclei: scope %s (web = http,ssl on httpx-live URLs) -s %s %s -ni -dast=false -duc -nc -rl %s -c %s -bs %s  (default-login %s, stall-stop %sm)\n' \
      "$NUC_SCOPE" "$NUC_SEV" "$_dl_show" "$NUC_RL" "$NUC_C" "$NUC_BS" "$([ "$DEFAULT_LOGIN" -eq 1 ] && echo ON || echo OFF)" "$NUC_STALL_MIN"
    printf '          tech-aware templates %s · re-check critical/high %s · version-only matches flagged for manual check\n' \
      "$([ "$NUC_TECH" -eq 1 ] && [ "$NUC_AUTO" -ne 1 ] && echo ON || echo OFF)" "$([ "$NUC_VERIFY" -eq 1 ] && echo ON || echo OFF)"
    if [ "$DEFAULT_LOGIN" -eq 1 ] && [ "$DL_SCAN" -eq 1 ]; then
      printf '  dl-scan: dedicated default-login stage on httpx-fingerprinted admin panels only (per-host, -spm, -mhe %s, max %s panels); handled here, removed from the blanket nuclei pass\n' \
        "$DL_MHE" "$DL_MAX"
    else
      printf '  dl-scan: OFF (panel-scoped default-login stage not run; --dl-scan on to enable)\n'
    fi
    if [ "$JS_SCAN" -eq 1 ]; then
      printf '  js-scan: katana crawl (depth %s, <=%s pages/site, -c %s -rl %s, budget %s) on fingerprint-clustered live sites; trufflehog %s; vendor bundles %s\n' \
        "$JS_DEPTH" "$JS_MAX_PAGES" "$JS_CONC" "$JS_RL" "$([ "$JS_BUDGET_MIN" -gt 0 ] && echo "${JS_BUDGET_MIN}m" || echo none)" \
        "$([ "$JS_VERIFY" -eq 1 ] && echo 'LIVE-verify ON' || echo 'no live verify')" "$([ "$JS_VENDOR_SKIP" -eq 1 ] && echo skipped || echo scanned)"
      printf '           anti-hang: per-host kill %s · <=%s JS files/host · trufflehog kill %s · app/appliance/parked/unknown classify (appliance+parked skip crawl+DAST)\n' \
        "$([ "$JS_HOST_TIMEOUT" -gt 0 ] && echo "${JS_HOST_TIMEOUT}s" || echo 'budget-slice')" \
        "$([ "$JS_MAX_FILES_HOST" -gt 0 ] && echo "$JS_MAX_FILES_HOST" || echo 'unltd')" \
        "$([ "$JS_TRUFFLEHOG_TIMEOUT" -gt 0 ] && echo "${JS_TRUFFLEHOG_TIMEOUT}s" || echo none)"
    else
      printf '  js-scan: OFF (JavaScript & secret sweep not run; --js-scan on to enable)\n'
    fi
    if [ "$CRAWL_TO_NUCLEI" -eq 1 ]; then
      printf '  crawl-to-nuclei: ON — app hosts only, <=%s endpoints total / <=%s per host -> nuclei -dast (dos/intrusive/brute-force/destructive/oast excluded); wall-clock %s + stall-stop %sm\n' \
        "$CRAWL_NUC_MAX" "$([ "$CRAWL_NUC_PER_HOST" -gt 0 ] && echo "$CRAWL_NUC_PER_HOST" || echo 'unltd')" \
        "$([ "$CRAWL_NUC_BUDGET_MIN" -gt 0 ] && echo "${CRAWL_NUC_BUDGET_MIN}m" || echo none)" "$NUC_STALL_MIN"
    else
      printf '  crawl-to-nuclei: OFF (--crawl-to-nuclei on to feed crawled endpoints into nuclei DAST)\n'
    fi
    if [ "$UDP_SCAN" -eq 1 ]; then
      printf '  udp-scan: ON (%s) — nmap -sU %s --open%s on hosts with open TCP ports; read-only follow-ups: SNMP %s (%s), IPMI cipher-zero/version, NTP monlist, TFTP exposure; per-host timeout %s\n' \
        "$PROFILE" "$(udp_port_spec | paste -sd' ' -)$([ -n "$UDP_ADD_PORTS" ] && ! nmap_services_file >/dev/null && echo " (+ separate sweep of $UDP_ADD_PORTS)")" "$([ -n "$UDP_MAX_RATE" ] && echo " --max-rate $UDP_MAX_RATE")" \
        "$([ "$SNMP_PUBLIC_ONLY" -eq 1 ] && echo "'public' only" || echo 'default community list')" \
        "$([ -n "${ONESIXTYONE_BIN:-}" ] && echo onesixtyone || { [ -n "${SNMPGET_BIN:-}" ] && echo snmpget || echo 'no SNMP tool — skips'; })" \
        "$([ "$UDP_HOST_TIMEOUT" -gt 0 ] && echo "${UDP_HOST_TIMEOUT}s" || echo "nmap's own")"
    else
      printf '  udp-scan: OFF (--no-udp-scan)\n'
    fi
    if [ "$NET_CHECKS" -eq 1 ]; then
      printf '  net-checks: ON (internal) — read-only SMB (signing-not-required/relay via nxc %s, SMBv1 via nmap NSE, null/guest session via nxc) + LDAP anonymous-bind via ldapsearch %s; per-host timeout %s\n' \
        "$([ -n "${NXC_BIN:-}" ] && echo present || echo 'MISSING — SMB nxc checks skip')" \
        "$([ -n "${LDAPSEARCH_BIN:-}" ] && echo present || echo 'MISSING — LDAP check skips')" \
        "$([ "$NET_HOST_TIMEOUT" -gt 0 ] && echo "${NET_HOST_TIMEOUT}s" || echo none)"
    else
      printf '  net-checks: OFF (%s)\n' "$([ "$PROFILE" = external ] && echo 'internal-only' || echo '--no-net-checks')"
    fi
    if [ "$SVC_CHECKS" -eq 1 ]; then
      printf '  svc-checks: ON (both profiles) — read-only unauth checks on open ports (MySQL/MSSQL/Redis/Mongo/ES/NFS/FTP/VNC/RDP/Docker/k8s/kubelet/etcd/SSH); nmap NSE %s, curl %s; per-check timeout %s\n' \
        "$([ -n "${NMAP_BIN:-}" ] && echo present || echo 'MISSING — NSE checks skip')" \
        "$([ -n "${CURL_BIN:-}" ] && echo present || echo 'MISSING — HTTP checks skip')" \
        "$([ "$SVC_HOST_TIMEOUT" -gt 0 ] && echo "${SVC_HOST_TIMEOUT}s" || echo none)"
    else
      printf '  svc-checks: OFF (--svc-checks on to enable)\n'
    fi
    if [ "$PROFILE" = "external" ] && [ "${#DOMAINS[@]}" -gt 0 ]; then
      if [ "$DNS_CHECKS" -eq 1 ]; then
        printf '  dns-checks: ON (external+--domains) — SPF/DMARC/DKIM, AXFR per NS, dangling-CNAME takeover; dig %s\n' \
          "$([ -n "${DIG_BIN:-}" ] && echo present || echo 'MISSING — DNS checks skip')"
      else printf '  dns-checks: OFF (--dns-checks on to enable)\n'; fi
      if [ "$BUCKET_CHECKS" -eq 1 ]; then
        printf '  bucket-checks: ON (external+--domains) — unauth S3/Azure/GCS candidate buckets (<=%s names), read/list only, every finding marked verify-ownership; curl %s\n' \
          "$BUCKET_MAX" "$([ -n "${CURL_BIN:-}" ] && echo present || echo 'MISSING — bucket checks skip')"
      else printf '  bucket-checks: OFF (--bucket-checks on to enable)\n'; fi
    else
      printf '  dns-checks / bucket-checks: external profile + --domains only (inactive this run)\n'
    fi
    if [ "$CONTENT_SCAN" -eq 1 ]; then
      printf '  content-scan: ON — feroxbuster, wordlist %s, ext %s, depth %s, %s req/s/dir, %sm/host, <=%s hosts; feroxbuster %s\n' \
        "${CONTENT_WORDLIST:-dirb common.txt (default)}" "$CONTENT_EXT" "$CONTENT_DEPTH" \
        "${CONTENT_RATE:-$([ "$PROFILE" = external ] && echo 20 || echo 100)}" \
        "${CONTENT_TIME_MIN:-$([ "$PROFILE" = external ] && echo 10 || echo 15)}" "$CONTENT_MAX_HOSTS" \
        "$([ -n "${FEROXBUSTER_BIN:-}" ] && echo present || echo 'MISSING — content scan skips')"
    else printf '  content-scan: OFF (--content-scan on to enable)\n'; fi
    if [ "$CMS_SCAN" -eq 1 ]; then
      printf '  cms-scan: ON — <=%s CMS site(s), WPScan %s (%s detection), droopescan %s\n' "$CMS_MAX" \
        "$([ -n "${WPSCAN_BIN:-}" ] && echo present || echo MISSING)" "$([ "$CMS_AGGRESSIVE" -eq 1 ] && echo mixed || echo passive)" \
        "$([ -n "${DROOPESCAN_BIN:-}" ] && echo present || echo MISSING)"
    else printf '  cms-scan: OFF (--cms-scan off given)\n'; fi
    printf '  debug:   verbose debug.log always written -> %s\n' "$DEBUG_LOG"
    if [ "$SKIP_TLS" -eq 1 ]; then printf '  tls:    SKIPPED (--skip-tls)\n'
    else printf '  tls:    tlsx -tv -cipher -ve -ex -ss -mm -un -c %s%s -timeout 5 -retry 1%s on https URLs + SSL/TLS ports, plus a version-only -sm ztls pass (SSL 3.0); header checks from the httpx response headers (no extra requests; skipped when a redirect ends on another host)\n' \
      "$TLSX_C" "${TLSX_DELAY:+ -delay $TLSX_DELAY}" "$([ "$TLS_CIPHERS" -eq 1 ] && echo ' -ce -ct insecure,weak -cec 5')"; fi
    if [ "$EXCL_N" -gt 0 ]; then
      printf '  exclude: %s do-not-touch entr(ies): nmap --excludefile %s, httpx %s, nuclei -eh %s, every list filtered\n' "$EXCL_N" "$EXCL_NMAP" "$HTTPX_REDIR" "$EXCL_HOSTS"
    fi
    printf '  report: report.html/.md (exec summary + evidence), findings.json, evidence/, exports/ (CSV + XLSX), activity.log (SOC audit trail)%s\n' "$([ "$NO_DIFF" -eq 1 ] && echo ', no run diff' || echo ", diff vs ${DIFF_TS:-the previous run}")"
    exit 0
  fi

  # ---- real run ---------------------------------------------------------------
  [ -n "$NMAP_BIN" ] || die "nmap not found on PATH. Install it (apt install nmap) or re-run with --install-deps."
  mkdir -p "$NMAP_DIR" || die "Cannot create nmap dir: $NMAP_DIR"
  info "Using nmap: $NMAP_BIN  (scan type: $NMAP_SCANTYPE)"

  # Phase 1 — host discovery.
  RUN_STAGE="Stage 0 — host discovery"
  if [ "$NMAP_PN" -eq 1 ]; then
    if [ "$PROFILE" = "external" ]; then
      info "Phase 1 — host discovery SKIPPED (external profile); -Pn, raw targets go straight to port discovery."
    else
      info "Phase 1 — host discovery SKIPPED (--pn); treating all targets as up."
    fi
  elif is_done nmap.discovery && [ -s "$live" ]; then
    info "Phase 1 — host discovery already finished in this run; reusing $(count "$live") live host(s)."
  else
    info "Phase 1 — host discovery…"
    show_cmd "${disco_cmd[@]}"
    exec_logged "nmap phase1 discovery" "$NMAP_DIR/discovery.log" "${disco_cmd[@]}" \
      || warn "nmap discovery exited non-zero (see discovery.log)."
    awk '/Status: Up/{print $2}' "$disco_oA.gnmap" 2>/dev/null | sort -u > "$live" || : > "$live"
    nmap_finished "$disco_oA.gnmap" && mark_done nmap.discovery
    local nlive; nlive=$(count "$live")
    if [ "$nlive" -eq 0 ]; then
      if scan_xml_completed "$disco_oA.xml" no-live-hosts; then
        finish_without_targets "Host discovery completed with zero live hosts. Later assessment stages did not run."
      fi
      die "Host discovery produced no live hosts and scan completion could not be verified."
    fi
    ok "Phase 1 — $nlive live host(s) -> $live"
  fi

  # Phase 2 — port scan. Both engines produce ports.gnmap/ports.xml.
  RUN_STAGE="Stage 0 — TCP port discovery"
  if is_done nmap.ports && [ -s "$ports_oA.gnmap" ]; then
    info "Phase 2 — port scan already finished in this run; reusing $ports_oA.gnmap ($(cat "$NMAP_DIR/phase2_engine.txt" 2>/dev/null || echo nmap))."
  else
    if [ "$PORT_ENGINE" = "naabu" ]; then
      [ -n "$NAABU_BIN" ] || die "TCP port discovery requires Naabu, but the binary was not found."
      info "Phase 2 — $([ "$TCP_ALL" -eq 1 ] && echo 'all 65535 TCP ports' || echo 'top 1000 TCP ports') with naabu…"
      local p2in="$NMAP_DIR/phase2_targets.txt" p2live=""
      [ "$NMAP_PN" -eq 1 ] || p2live="$live"
      local nin; nin="$(naabu_build_input "$p2in" "$p2live")" || die "TCP port discovery could not prepare its target list."
      dbg "phase2 naabu input: $nin entr(ies) from $([ -n "$p2live" ] && echo 'phase-1 live hosts' || echo 'raw scope (-Pn)')"
      if [ "$nin" -eq 0 ]; then
        finish_without_targets "No eligible TCP port discovery targets remained after scope filtering. Later assessment stages did not run."
      elif run_phase2_naabu "$p2in" "$ports_oA" "$p2live"; then
        mark_done nmap.ports
      else
        die "Naabu SYN port discovery failed. See $NMAP_DIR/ports.log."
      fi
    else
      info "Phase 2 — $([ "$TCP_ALL" -eq 1 ] && echo 'all 65535 TCP ports' || echo 'top 1000 TCP ports') with nmap…"
      show_cmd "${ports_cmd[@]}"
      exec_logged "nmap phase2 port-scan" "$NMAP_DIR/ports.log" "${ports_cmd[@]}" \
        || warn "nmap port scan exited non-zero (see ports.log)."
      printf 'nmap %s\n' "$([ "$NMAP_SCANTYPE" = -sS ] && echo SYN || echo CONNECT)" > "$NMAP_DIR/phase2_engine.txt"
      nmap_finished "$ports_oA.gnmap" && mark_done nmap.ports
    fi
  fi
  # Extract open host:port pairs from the gnmap output.
  awk -F'\t' '
    /\tPorts:/ {
      split($1,h," "); host=h[2]
      for (i=1;i<=NF;i++) if ($i ~ /^Ports:/) {
        s=$i; sub(/^Ports: /,"",s); n=split(s,a,", ")
        for (j=1;j<=n;j++){ split(a[j],p,"/"); if (p[2]=="open") print host":"p[1] }
      }
    }' "$ports_oA.gnmap" 2>/dev/null | sort -u > "$pairs" || : > "$pairs"
  local npairs; npairs=$(count "$pairs")
  if [ "$npairs" -eq 0 ]; then
    warn "Phase 2 — no open ports found. Using the port-scan XML as the pipeline input."
    : > "$hostsopen" || die "Could not update the list of hosts with open ports."
    is_done nmap.ports && mark_done nmap
    INPUT_XML_ABS="$(cd "$NMAP_DIR" 2>/dev/null && pwd)/ports.xml"
    return 0
  fi
  sed -E 's/:[0-9]+$//' "$pairs" | sort -u > "$hostsopen"
  ok "Phase 2 — $npairs open host:port pair(s); $(count "$hostsopen") host(s) with open ports."

  # Phase 3 — deep service/version scan. Hosts are grouped by IDENTICAL open-
  # port set and each group gets one nmap run on exactly its ports (-Pn: phase 2
  # already proved the hosts up). Safe SMB/NetBIOS discovery NSE is added only
  # to groups where 139/445 are open (and NSE isn't disabled).
  RUN_STAGE="Stage 0 — deep service scan"
  local gdir="$NMAP_DIR/deep_groups" ngroups
  ngroups="$(deep_make_groups "$pairs" "$gdir")"
  case "$ngroups" in ''|*[!0-9]*|0) die "Phase 3 — could not group the phase-2 hosts (python3 error)." ;; esac
  info "Phase 3 — deep service scan: $(count "$hostsopen") host(s) in $ngroups group(s) by identical open-port set…"
  local smb_note=0 all_ok=1 gid gnh gports
  while IFS=$'\t' read -r gid gnh gports; do
    [ -n "$gid" ] || continue
    local g_oA="$NMAP_DIR/deep_g$gid" gcmd=( "${deep_cmd[@]}" )
    case ",$gports," in
      *,139,*|*,445,*)
        if [ "$NMAP_NSE" -eq 1 ]; then
          [ "$smb_note" -eq 0 ] && info "SMB/NetBIOS open — adding safe discovery NSE (smb-os-discovery, smb2/smb-security-mode, nbstat, smb-protocols) to the groups that have 139/445."
          smb_note=1
          gcmd+=( --script "smb-os-discovery,smb2-security-mode,smb-security-mode,nbstat,smb-protocols" )
        else
          [ "$smb_note" -eq 0 ] && info "SMB/NetBIOS open but NSE disabled (--no-nse); skipping SMB discovery scripts."
          smb_note=1
        fi ;;
    esac
    if is_done "nmap.deep.g$gid" && nmap_finished "$g_oA.gnmap"; then
      info "  deep group $gid/$ngroups already finished in this run ($gnh host(s)); reusing."
      continue
    fi
    gcmd+=( -p "$gports" -iL "$gdir/g$gid.txt" -oA "$g_oA" )
    info "  deep group $gid/$ngroups: $gnh host(s), port(s) $( [ "${#gports}" -gt 60 ] && echo "${gports:0:57}..." || echo "$gports")"
    show_cmd "${gcmd[@]}"
    local glab="$gports"; [ "${#glab}" -gt 60 ] && glab="${glab:0:57}..."
    exec_logged "nmap phase3 deep g$gid/$ngroups ($glab)" "$NMAP_DIR/deep.log" "${gcmd[@]}" \
      || warn "nmap deep scan group $gid exited non-zero (see deep.log)."
    if nmap_finished "$g_oA.gnmap"; then mark_done "nmap.deep.g$gid"; else all_ok=0; fi
  done < "$gdir/index.tsv"
  if deep_merge_groups "$gdir" "$deep_oA" "$all_ok" && [ -f "$deep_oA.xml" ]; then
    if [ -s "$NMAP_DIR/deep_fallback_hosts.txt" ]; then
      warn "Phase 3 — $(count "$NMAP_DIR/deep_fallback_hosts.txt") host(s) got no service-scan result (timed out or group failed); kept their phase-2 open ports without service/version data (see deep_fallback_hosts.txt)."
      alert fallback "Deep scan lost $(count "$NMAP_DIR/deep_fallback_hosts.txt") host(s) (host-timeout or failed group): their phase-2 open ports were kept without service/version data."
    fi
    [ "$all_ok" -eq 1 ] && nmap_finished "$deep_oA.gnmap" && mark_done nmap
    ok "Phase 3 — deep scan XML -> $deep_oA.xml ($ngroups group(s) merged)"
    INPUT_XML_ABS="$(cd "$NMAP_DIR" 2>/dev/null && pwd)/deep.xml"
  else
    warn "Deep scan produced no XML; falling back to the port-scan XML."
    alert fallback "Deep scan (-sV) produced no XML — parsed the port-scan XML instead (no service versions)."
    INPUT_XML_ABS="$(cd "$NMAP_DIR" 2>/dev/null && pwd)/ports.xml"
  fi
}

# ----------------------------------------------------------------------------
# Passive subdomain discovery (Stage S) + in-scope subdomain web scan (Stage SW)
# External profile + --domains only. Enumerate passively (subfinder/assetfinder,
# NO brute-force), resolve A records, keep only subdomains whose A record is
# within the authorized scope, scan ONLY those (out-of-scope ones are reported
# but never touched). Globals used are all set before these are called.
# ----------------------------------------------------------------------------
# Resolve a name's IPv4 A records with the pure shell (dnsx fallback). IPv4 only.
resolve_a() {
  local n="$1"
  [ -n "$n" ] || return 0
  if have getent; then
    getent ahostsv4 "$n" 2>/dev/null | awk '{print $1}' \
      | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u
  elif have host; then
    host -t A "$n" 2>/dev/null | awk '/has address/{print $NF}' \
      | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u
  elif have dig; then
    dig +short A "$n" 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u
  fi
}

# Resolve AAAA (IPv6) records for a hostname, one address per line. Same
# resolver preference as resolve_a. Used by the scope guard to classify a
# hostname by all of its addresses, not just IPv4.
resolve_aaaa() {
  local n="$1"
  [ -n "$n" ] || return 0
  if have getent; then
    getent ahostsv6 "$n" 2>/dev/null | awk '{print $1}' | grep -E ':' | sort -u
  elif have host; then
    host -t AAAA "$n" 2>/dev/null | awk '/has IPv6 address/{print $NF}' | grep -E ':' | sort -u
  elif have dig; then
    dig +short AAAA "$n" 2>/dev/null | grep -E ':' | sort -u
  fi
}

# Read dnsx JSONL on stdin and emit one normalized hostname/address pair per A record.
dnsx_a_records() {
  python3 -I -c '
import ipaddress
import json
import re
import sys

for line in sys.stdin:
    try:
        record = json.loads(line)
    except ValueError:
        continue
    if not isinstance(record, dict):
        continue
    host, addresses = record.get("host"), record.get("a")
    if not isinstance(host, str) or not isinstance(addresses, list):
        continue
    host = host.lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        continue
    for value in addresses:
        if isinstance(value, str):
            try:
                address = ipaddress.IPv4Address(value)
            except ValueError:
                continue
            print(host, address)
'
}

# Dotted-quad -> 32-bit unsigned integer. Validates 4 octets, each 0..255.
# Prints the integer and returns 0; prints nothing and returns 1 on bad input.
ip_to_int() {
  local ip="$1" a b c d o IFS=.
  set -- $ip
  [ $# -eq 4 ] || return 1
  a="$1"; b="$2"; c="$3"; d="$4"
  for o in "$a" "$b" "$c" "$d"; do
    case "$o" in ''|*[!0-9]*) return 1 ;; esac
    [ "$o" -le 255 ] || return 1
  done
  printf '%s' "$(( (a<<24)+(b<<16)+(c<<8)+d ))"
}

# Is IPv4 $1 inside CIDR/host $2 (a.b.c.d[/m])? No DNS — literal IPv4 only.
ip_in_cidr() {
  local ip="$1" cidr="$2" net bits ipint netint mask
  case "$cidr" in */*) net="${cidr%/*}"; bits="${cidr#*/}" ;; *) net="$cidr"; bits=32 ;; esac
  case "$bits" in ''|*[!0-9]*) return 1 ;; esac
  [ "$bits" -ge 0 ] && [ "$bits" -le 32 ] || return 1
  ipint="$(ip_to_int "$ip")"  || return 1
  netint="$(ip_to_int "$net")" || return 1
  [ "$bits" -eq 0 ] && return 0
  mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
  [ $(( ipint & mask )) -eq $(( netint & mask )) ]
}

# Add one engagement-scope token to the authorized IP set (AUTH_CIDRS[]):
#   literal IPv4 -> /32, literal CIDR -> as-is, anything else -> FQDN, resolved.
_add_scope_token() {
  local t="${1%%#*}"; t="$(printf '%s' "$t" | tr -d '[:space:]')"
  [ -n "$t" ] || return 0
  case "$t" in
    *[!0-9./]*) local rip; for rip in $(resolve_a "$t"); do AUTH_CIDRS+=("$rip/32"); done ;;
    */*)        AUTH_CIDRS+=("$t") ;;
    *)          AUTH_CIDRS+=("$t/32") ;;
  esac
}

# ----------------------------------------------------------------------------
# --exclude (v4.5): do-not-touch IPs / CIDRs / hostnames, enforced at every
# stage. EXCL_LIST is the normalized list (one entry per line: a.b.c.d,
# a.b.c.d/m, host.name, or *.domain / .domain for a whole subdomain tree).
# EXCL_NMAP holds the IP/CIDR entries only (nmap --excludefile), EXCL_HOSTS the
# IP/CIDR/plain-hostname ones (nuclei -eh). CIDR math is plain arithmetic
# (no bitwise ops) so it works in every awk, including macOS's.
# ----------------------------------------------------------------------------
EXCL_N=0
EXCL_AWK='
function ip2n(s,   a, k, i) { k = split(s, a, "."); if (k != 4) return -1
  for (i = 1; i <= 4; i++) if (a[i] !~ /^[0-9]+$/ || a[i] + 0 > 255) return -1
  return ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4] }
function hostof(s) { sub(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, "", s); sub(/[\/?#].*$/, "", s)
  sub(/^.*@/, "", s); if (s ~ /^\[/) { sub(/^\[/, "", s); sub(/\].*$/, "", s); return tolower(s) }
  sub(/:[0-9]*$/, "", s); sub(/\.$/, "", s); return tolower(s) }
function excluded(h,   n, i, L) { if (h == "") return 0; if (h in nm) return 1
  n = ip2n(h); if (n >= 0) { for (i = 1; i <= nc; i++) if (n >= lo[i] && n <= hi[i]) return 1; return 0 }
  for (i = 1; i <= ns; i++) { L = length(sf[i]); if (h == substr(sf[i], 2) || (length(h) > L && substr(h, length(h) - L + 1) == sf[i])) return 1 }
  return 0 }
FNR == NR { e = tolower($1); if (e == "") next
  if (e ~ /^[0-9.]+(\/[0-9]+)?$/) { k = split(e, p, "/"); n = ip2n(p[1]); if (n < 0) next
    m = (k > 1 ? p[2] + 0 : 32); if (m > 32) next; b = 2 ^ (32 - m)
    nc++; lo[nc] = int(n / b) * b; hi[nc] = lo[nc] + b - 1 }
  else if (e ~ /^\*?\./) { sub(/^\*/, "", e); sf[++ns] = e }
  else nm[e] = 1
  next }'

# Normalize --exclude <file> into $PARSE_DIR. Strips CRLF/BOM, comments and
# blanks; rejects junk; resolves hostname entries to their A records too (so a
# do-not-touch host named by DNS is also protected when scanned by IP).
prepare_excludes() {
  EXCL_LIST="$PARSE_DIR/exclude.txt"; EXCL_NMAP="$PARSE_DIR/exclude_nmap.txt"; EXCL_HOSTS="$PARSE_DIR/exclude_hosts.txt"
  : > "$EXCL_LIST"
  local line t bad=0 rip nres=0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%%#*}"; t="$(printf '%s' "$line" | LC_ALL=C sed -e 's/^\xEF\xBB\xBF//' | tr -d '[:space:]' | tr 'A-Z' 'a-z')"
    [ -n "$t" ] || continue
    case "$t" in
      *[!0-9./]*)
        case "$t" in
          *[!a-z0-9.*-]*|*..*|*\**\**|?*\**) warn "--exclude: ignoring invalid entry: $t"; bad=$((bad+1)); continue ;;
        esac
        printf '%s\n' "$t" >> "$EXCL_LIST"
        case "$t" in \**|.*) : ;; *)
          for rip in $(resolve_a "$t" 2>/dev/null); do printf '%s\n' "$rip" >> "$EXCL_LIST"; nres=$((nres+1)); done ;;
        esac ;;
      *)
        local _ip="${t%/*}" _m=32
        case "$t" in */*) _m="${t#*/}" ;; esac
        if ! ip_to_int "$_ip" >/dev/null || case "$_m" in ''|*[!0-9]*) true ;; *) [ "$_m" -gt 32 ] ;; esac; then
          warn "--exclude: ignoring invalid entry: $t"; bad=$((bad+1)); continue
        fi
        printf '%s\n' "$t" >> "$EXCL_LIST" ;;
    esac
  done < "$EXCLUDE_FILE"
  sort -u -o "$EXCL_LIST" "$EXCL_LIST"
  grep -E '^[0-9.]+(/[0-9]+)?$' "$EXCL_LIST" > "$EXCL_NMAP" 2>/dev/null || : > "$EXCL_NMAP"
  grep -vE '^(\*|\.)' "$EXCL_LIST" > "$EXCL_HOSTS" 2>/dev/null || : > "$EXCL_HOSTS"
  EXCL_N=$(grep -c . "$EXCL_LIST" 2>/dev/null); EXCL_N=${EXCL_N:-0}
  if [ "$EXCL_N" -eq 0 ]; then
    warn "--exclude file has no usable entries: $EXCLUDE_FILE (nothing will be excluded)."
  else
    ok "Exclusions: $EXCL_N do-not-touch entr(ies) from $EXCLUDE_FILE -> $EXCL_LIST$([ "$nres" -gt 0 ] && echo " ($nres IP(s) from resolving hostnames)")"
    [ "$bad" -gt 0 ] && warn "--exclude: $bad invalid line(s) ignored."
  fi
  return 0
}

# excl_filter <in> <out> [field]: copy <in> to <out> minus lines whose host
# (field N, default 1; URL, host:port or bare host) is excluded. Prints the
# number of lines dropped. A no-op copy when no exclusions are active.
excl_filter() {
  local in="$1" out="$2" fld="${3:-1}" tmp
  if [ "$EXCL_N" -eq 0 ] || [ ! -s "$in" ]; then
    [ "$in" = "$out" ] || { cat "$in" > "$out" 2>/dev/null || : > "$out"; }
    printf '0'; return 0
  fi
  tmp="$out.excl.$$"
  awk -F'\t' -v fld="$fld" "$EXCL_AWK"'
    { split($fld, q, " "); if (excluded(hostof(q[1]))) { d++; next } print }
    END { printf "%d", d + 0 > "/dev/stderr" }' "$EXCL_LIST" "$in" > "$tmp" 2> "$tmp.n"
  mv -f "$tmp" "$out"; cat "$tmp.n" 2>/dev/null; rm -f "$tmp.n"
}

# is_excluded <host-or-ip>: 0 if it matches an exclusion.
is_excluded() {
  [ "$EXCL_N" -gt 0 ] || return 1
  printf '%s\n' "$1" | awk "$EXCL_AWK"' { if (excluded(hostof($1))) f = 1 } END { exit f ? 0 : 1 }' "$EXCL_LIST" -
}

run_subs_stage() {
  hdr "Stage S — passive subdomain enumeration"
  mkdir -p "$SUBS_DIR" || die "Cannot create subdomain dir: $SUBS_DIR"

  # Resume: reuse a prior subdomain classification unless forced.
  if ! stage_forced subs && [ -s "$SUBS_SUMMARY" ] && [ -f "$SUBS_INSCOPE_HOSTS" ]; then
    info "subs: existing output found, skipping (use --force subs to redo)."
    if [ "$EXCL_N" -gt 0 ] && [ -s "$SUBS_INSCOPE" ]; then
      # Exclusions may be new on this resume: re-apply them to the in-scope set.
      local _n _ips _ip _hit _dropped=0
      : > "$SUBS_INSCOPE.tmp"
      while IFS="$(printf '\t')" read -r _n _ips; do
        _hit=""; is_excluded "$_n" && _hit=1
        for _ip in $(printf '%s' "$_ips" | tr ',' ' '); do [ -z "$_hit" ] && is_excluded "$_ip" && _hit=1; done
        if [ -n "$_hit" ]; then printf '%s\t%s\texcluded (--exclude)\n' "$_n" "$_ips" >> "$SUBS_OUTSCOPE"; _dropped=$((_dropped+1))
        else printf '%s\t%s\n' "$_n" "$_ips" >> "$SUBS_INSCOPE.tmp"; fi
      done < "$SUBS_INSCOPE"
      mv -f "$SUBS_INSCOPE.tmp" "$SUBS_INSCOPE"
      awk -F'\t' 'NF{print $1}' "$SUBS_INSCOPE" | sort -u > "$SUBS_INSCOPE_HOSTS"
      [ "$_dropped" -gt 0 ] && warn "subs: $_dropped in-scope subdomain(s) now on the --exclude list; they will not be web-scanned."
    fi
    return 0
  fi

  if [ -z "$SUBFINDER_BIN" ] && [ -z "$ASSETFINDER_BIN" ]; then
    stage_note subs missing-tool "subfinder and assetfinder not installed"; warn "subs: neither subfinder nor assetfinder found — skipping passive subdomain discovery."
    warn "subs: install them with: $0 --install-deps"
    : > "$SUBS_ALL"; : > "$SUBS_INSCOPE_HOSTS"; : > "$SUBS_INSCOPE"
    : > "$SUBS_SCOPE_MATCHES"; : > "$SUBS_OUTSCOPE"; : > "$SUBS_UNRESOLVED"
    { echo "Passive subdomain discovery — $CLIENT_SAFE ($RUN_TS)"
      echo "SKIPPED: no enumerator (subfinder/assetfinder) available."; } > "$SUBS_SUMMARY"
    return 0
  fi

  info "subs: seed domain(s): ${DOMAINS[*]}"
  info "subs: enumerators — subfinder=$([ -n "$SUBFINDER_BIN" ] && echo yes || echo no), assetfinder=$([ -n "$ASSETFINDER_BIN" ] && echo yes || echo no) (passive only, NO brute-force)"

  # 1) Enumerate (passive) per seed domain -> raw.txt.
  : > "$SUBS_DIR/raw.txt"; : > "$SUBS_DIR/subfinder.err"; : > "$SUBS_DIR/assetfinder.err"
  local d rc
  for d in "${DOMAINS[@]}"; do
    if [ -n "$SUBFINDER_BIN" ]; then
      info "subs: subfinder enumerating $d"
      local _as="$(iso)" _t0=$SECONDS
      logline ""; logline "=== START [$(ts)] subfinder $d"; logline "CMD: $SUBFINDER_BIN -silent -all -d $d"
      "$SUBFINDER_BIN" -silent -all -d "$d" 2>>"$SUBS_DIR/subfinder.err" >> "$SUBS_DIR/raw.txt" </dev/null; rc=$?
      audit "subfinder" "$_as" "$(iso)" "$((SECONDS-_t0))" "$rc" "$d" "$SUBFINDER_BIN" -silent -all -d "$d"
      logline "=== END   [$(ts)] subfinder $d exit=$rc"
    fi
    if [ -n "$ASSETFINDER_BIN" ]; then
      info "subs: assetfinder enumerating $d"
      local _aa="$(iso)" _t0a=$SECONDS
      logline ""; logline "=== START [$(ts)] assetfinder $d"; logline "CMD: $ASSETFINDER_BIN --subs-only $d"
      "$ASSETFINDER_BIN" --subs-only "$d" 2>>"$SUBS_DIR/assetfinder.err" >> "$SUBS_DIR/raw.txt" </dev/null; rc=$?
      audit "assetfinder" "$_aa" "$(iso)" "$((SECONDS-_t0a))" "$rc" "$d" "$ASSETFINDER_BIN" --subs-only "$d"
      logline "=== END   [$(ts)] assetfinder $d exit=$rc"
    fi
  done

  # 2) Normalize and keep only names at/under a seed domain.
  : > "$SUBS_ALL"
  if [ -s "$SUBS_DIR/raw.txt" ]; then
    tr 'A-Z' 'a-z' < "$SUBS_DIR/raw.txt" | tr -d '\r' | sed 's/\.$//' \
      | awk 'NF' | sort -u > "$SUBS_DIR/norm.txt"
    local name
    while IFS= read -r name; do
      case "$name" in ''|*[!a-z0-9.-]*) continue ;; esac
      for d in "${DOMAINS[@]}"; do
        case "$name" in "$d"|*".$d") printf '%s\n' "$name" >> "$SUBS_ALL"; break ;; esac
      done
    done < "$SUBS_DIR/norm.txt"
    sort -u -o "$SUBS_ALL" "$SUBS_ALL"
  fi
  local n_all; n_all=$(count "$SUBS_ALL")
  ok "subs: identified $n_all subdomain(s) under the seed domain(s) -> $SUBS_ALL"

  # 3) Wildcard-DNS detection: random nonce names that resolve reveal wildcard
  #    answer IPs; names resolving ONLY to those are treated as noise.
  WILDCARD_IPS=""
  for d in "${DOMAINS[@]}"; do
    local nonce ip
    for nonce in "zzqx9k7w3v-wildtest.$d" "qp4m2zz8x1-wildtest.$d"; do
      for ip in $(resolve_a "$nonce"); do
        case " $WILDCARD_IPS " in *" $ip "*) : ;; *) WILDCARD_IPS="${WILDCARD_IPS:+$WILDCARD_IPS }$ip" ;; esac
      done
    done
  done
  [ -n "$WILDCARD_IPS" ] && warn "subs: wildcard DNS detected (answers: $WILDCARD_IPS) — names resolving only to these are dropped as unresolved."

  # 4) Resolve A records (dnsx preferred, pure-shell fallback) -> "name ip".
  local resolver="getent/host/dig"
  : > "$SUBS_RESOLVED"
  if [ "$n_all" -gt 0 ]; then
    info "subs: resolving A records for $n_all name(s)…"
    if [ -n "$DNSX_BIN" ] && have python3; then
      resolver="dnsx"
      : > "$SUBS_DIR/dnsx.err"
      local _ad="$(iso)" _t0d=$SECONDS
      local dns_cmd=( "$DNSX_BIN" -l "$SUBS_ALL" -a -json -silent -no-color )
      logline ""; logline "=== START [$(ts)] dnsx resolve"; logline "CMD: ${dns_cmd[*]}"
      "${dns_cmd[@]}" 2>>"$SUBS_DIR/dnsx.err" </dev/null \
        | dnsx_a_records 2>>"$SUBS_DIR/dnsx.err" \
        | sort -u > "$SUBS_RESOLVED"
      local dns_status=( "${PIPESTATUS[@]}" )
      audit "dnsx" "$_ad" "$(iso)" "$((SECONDS-_t0d))" "${dns_status[0]}" "$SUBS_ALL" "${dns_cmd[@]}"
      logline "=== END   [$(ts)] dnsx resolve exit=${dns_status[0]}"
      if [ "${dns_status[0]}" -ne 0 ] || [ "${dns_status[1]}" -ne 0 ] || [ "${dns_status[2]}" -ne 0 ]; then
        warn "subs: DNS resolution or output processing failed. Results may be incomplete. See $SUBS_DIR/dnsx.err."
      fi
    else
      info "subs: resolving with the system resolver (getent/host/dig)."
      local name ip
      while IFS= read -r name; do
        for ip in $(resolve_a "$name"); do printf '%s %s\n' "$name" "$ip"; done
      done < "$SUBS_ALL" | sort -u > "$SUBS_RESOLVED"
    fi
  fi

  # 5) Build the authorized IP set from the engagement scope (literals + any
  #    FQDN scope targets' resolved IPs). No scope -> nothing can match (safe).
  AUTH_CIDRS=()
  if [ -n "$TARGETS_FILE" ] && [ -f "$TARGETS_FILE" ]; then
    local _tl; while IFS= read -r _tl; do _add_scope_token "$_tl"; done < "$TARGETS_FILE"
  fi
  local _pt; for _pt in "${POSITIONAL[@]:-}"; do [ -n "$_pt" ] && _add_scope_token "$_pt"; done
  if [ "${#AUTH_CIDRS[@]}" -eq 0 ]; then
    warn "subs: no literal IP/CIDR/FQDN scope provided — no subdomain can match scope; all will be reported out-of-scope and none web-scanned."
  fi

  # 6) Classify each identified subdomain by its resolved A record(s).
  : > "$SUBS_INSCOPE"; : > "$SUBS_SCOPE_MATCHES"; : > "$SUBS_OUTSCOPE"; : > "$SUBS_UNRESOLVED"
  local n_in=0 n_out=0 n_unres=0 n_excl=0
  if [ "$n_all" -gt 0 ]; then
    local name ips real_ips ip c matched
    while IFS= read -r name; do
      ips="$(awk -v n="$name" '$1==n{print $2}' "$SUBS_RESOLVED" | sort -u)"
      if [ -z "$ips" ]; then
        printf '%s\n' "$name" >> "$SUBS_UNRESOLVED"; n_unres=$((n_unres+1)); continue
      fi
      real_ips=""
      for ip in $ips; do
        case " $WILDCARD_IPS " in *" $ip "*) : ;; *) real_ips="${real_ips:+$real_ips }$ip" ;; esac
      done
      if [ -z "$real_ips" ]; then
        printf '%s\twildcard\n' "$name" >> "$SUBS_UNRESOLVED"; n_unres=$((n_unres+1)); continue
      fi
      # --exclude wins over scope: a do-not-touch name, or ANY resolved IP on
      # the do-not-touch list, keeps the subdomain out of every web scan.
      if [ "$EXCL_N" -gt 0 ]; then
        local _xhit=""
        if is_excluded "$name"; then _xhit="$name"
        else for ip in $real_ips; do is_excluded "$ip" && { _xhit="$ip"; break; }; done; fi
        if [ -n "$_xhit" ]; then
          printf '%s\t%s\texcluded (%s on the --exclude list)\n' "$name" "$(printf '%s' "$real_ips" | tr ' ' ',')" "$_xhit" >> "$SUBS_OUTSCOPE"
          n_out=$((n_out+1)); n_excl=$((n_excl+1)); continue
        fi
      fi
      matched=""
      for ip in $real_ips; do
        for c in "${AUTH_CIDRS[@]:-}"; do
          [ -n "$c" ] || continue
          if ip_in_cidr "$ip" "$c"; then
            matched="${matched:+$matched,}$ip"
            break
          fi
        done
      done
      if [ -n "$matched" ]; then
        printf '%s\t%s\n' "$name" "$(printf '%s' "$real_ips" | tr ' ' ',')" >> "$SUBS_INSCOPE";  n_in=$((n_in+1))
        printf '%s\t%s\n' "$name" "$matched" >> "$SUBS_SCOPE_MATCHES"
      else
        printf '%s\t%s\n' "$name" "$(printf '%s' "$real_ips" | tr ' ' ',')" >> "$SUBS_OUTSCOPE"; n_out=$((n_out+1))
      fi
    done < "$SUBS_ALL"
  fi
  awk -F'\t' 'NF{print $1}' "$SUBS_INSCOPE" 2>/dev/null | sort -u > "$SUBS_INSCOPE_HOSTS"

  # 7) The human-readable summary MrPogi asked for.
  {
    echo "Passive subdomain discovery — $CLIENT_SAFE"
    echo "run:           $RUN_TS"
    echo "generated:     $(ts)"
    echo "seed domains:  ${DOMAINS[*]}"
    echo "enumerators:   subfinder=$([ -n "$SUBFINDER_BIN" ] && echo on || echo off), assetfinder=$([ -n "$ASSETFINDER_BIN" ] && echo on || echo off) (passive, no brute-force)"
    echo "resolver:      $resolver"
    [ -n "$WILDCARD_IPS" ] && echo "wildcard DNS:  $WILDCARD_IPS (names resolving only to these treated as unresolved)"
    echo
    echo "identified subdomains:    $n_all"
    echo "matched target IPv4 scope: $n_in"
    echo "out of scope (reported):  $n_out$([ "$n_excl" -gt 0 ] && echo " (incl. $n_excl on the --exclude list)")"
    echo "unresolved / wildcard:    $n_unres"
    echo
    echo "=== IN-SCOPE subdomains at enumeration time ==="
    echo "Subdomain | DNS IPv4 answers (after wildcard filtering) | IPv4 answers matching target scope"
    if [ "$n_in" -gt 0 ]; then
      paste "$SUBS_INSCOPE" "$SUBS_SCOPE_MATCHES" |
        awk -F '\t' '{print $1 " | " $2 " | " $4}'
    else echo "(none)"; fi
    echo
    echo "=== OUT-OF-SCOPE subdomains (resolved outside authorized scope — NOT scanned) ==="
    if [ "$n_out" -gt 0 ]; then sed 's/\t/  ->  /; s/\t/  /' "$SUBS_OUTSCOPE"; else echo "(none)"; fi
    echo
    echo "=== UNRESOLVED / WILDCARD subdomains (no usable A record — NOT scanned) ==="
    if [ "$n_unres" -gt 0 ]; then cat "$SUBS_UNRESOLVED"; else echo "(none)"; fi
  } > "$SUBS_SUMMARY"

  ok "subs: in-scope $n_in / out-of-scope $n_out / unresolved $n_unres$([ "$n_excl" -gt 0 ] && echo " ($n_excl excluded)")"
  ok "subs: complete — summary -> $SUBS_SUMMARY"
}

# Stage SW — web scan (httpx/gowitness/nuclei) of ONLY the in-scope subdomains,
# into SEPARATE *_subs outputs so they never mix with the nmap-derived results.
run_subs_web_stage() {
  hdr "Stage SW — in-scope subdomain web scan"
  local nhost; nhost=$(count "$SUBS_INSCOPE_HOSTS")
  if [ "$nhost" -eq 0 ]; then
    stage_note subs-web no-input "no in-scope subdomains found"; warn "subs-web: no in-scope subdomains to scan — skipping."
    return 0
  fi
  # Resume gate: a finished subdomain web scan is skipped on --resume (it used to
  # re-run httpx/gowitness/nuclei every time). --force subs-web redoes it, and so
  # does --force subs (re-discovered subdomains need a fresh web scan).
  if stage_forced subs; then
    clear_done subs-web; dbg "resume: subs forced -> subs-web re-runs"
  elif ! stage_should_run subs-web "$HTTPX_SUBS_JSON"; then
    ok "subs-web (resumed): reusing $(count "${HTTPX_SUBS_URLS:-}") live subdomain URL(s) and $(count "${NUCLEI_SUBS_TXT:-}") nuclei finding line(s)."
    return 0
  fi
  info "subs-web: $nhost in-scope subdomain(s) -> separate web-scan outputs."
  mkdir -p "$HTTPX_DIR" "$NUC_DIR" 2>/dev/null || true
  local subs_nuclei_input="$SUBS_INSCOPE_HOSTS" subs_ok=1
  # v4.16: probe each in-scope subdomain on every port the port scan found open
  # on ITS IP(s) (from the httpx probe list), not just the default 80/443. A
  # bare name keeps httpx's default 80/443 probing; name:port adds the rest.
  local subs_probe="$SUBS_DIR/in_scope_probe.txt"
  cp "$SUBS_INSCOPE_HOSTS" "$subs_probe" 2>/dev/null || : > "$subs_probe"
  if [ -s "$SUBS_INSCOPE" ] && [ -s "${TARGETS_PROBE:-}" ]; then
    awk -F'\t' 'FNR==NR { hp=$0; p=hp; sub(/^.*:/, "", p); h=hp; sub(/:[0-9]+$/, "", h)
                         if (h ~ /^[0-9.]+$/ && p != "80" && p != "443") ports[h] = ports[h] " " p; next }
      { n=split($2, ip, ","); for (i=1;i<=n;i++) if (ip[i] in ports) { k=split(substr(ports[ip[i]], 2), q, " "); for (j=1;j<=k;j++) print $1 ":" q[j] } }' \
      "$TARGETS_PROBE" "$SUBS_INSCOPE" | sort -u >> "$subs_probe"
    sort -u -o "$subs_probe" "$subs_probe"
    [ "$EXCL_N" -gt 0 ] && excl_filter "$subs_probe" "$subs_probe" >/dev/null
    local _extra_sp=$(( $(count "$subs_probe") - nhost ))
    [ "$_extra_sp" -gt 0 ] && info "subs-web: +$_extra_sp subdomain:port target(s) on non-default ports open on their IP(s)."
  fi
  if [ ! -s "$subs_probe" ]; then
    info "subs-web: no eligible probe targets — skipping."
    mark_done subs-web; return 0
  fi

  # httpx over the in-scope subdomains.
  if [ "$SKIP_HTTPX" -eq 1 ]; then
    warn "subs-web: httpx skipped (--skip-httpx)."
  elif [ -z "$HTTPX_BIN" ] || ! httpx_is_pd "$HTTPX_BIN"; then
    stage_note subs-web missing-tool "httpx not installed"; warn "subs-web: ProjectDiscovery httpx unavailable — skipping subdomain httpx."
  else
    info "subs-httpx: probing $nhost in-scope subdomain(s)…"
    : > "$HTTPX_DIR/httpx_subs.err"
    rm -f "$HTTPX_SUBS_JSON"
    local httpx_subs_cmd=( "$HTTPX_BIN" -l "$subs_probe" -silent "$HTTPX_REDIR"
      -status-code -title -tech-detect -web-server -irh -duc -no-color -timeout 7 -retries 1
      -rate-limit "$HTTPX_RL" -json -o "$HTTPX_SUBS_JSON" )
    exec_logged "httpx subdomain probe ($nhost targets)" "$HTTPX_DIR/httpx_subs.err" "${httpx_subs_cmd[@]}" \
      || { subs_ok=0; warn "subs-httpx: exited non-zero (see $HTTPX_DIR/httpx_subs.err)."; }
    rm -f "$HTTPX_SUBS_OUT"
    [ -s "$HTTPX_SUBS_JSON" ] && httpx_json_to_txt "$HTTPX_SUBS_JSON" "$HTTPX_SUBS_OUT" "$HTTPX_DIR/httpx_subs_tech.tsv"
    if [ -s "$HTTPX_SUBS_OUT" ]; then
      awk '{print $1}' "$HTTPX_SUBS_OUT" | sed 's/\x1b\[[0-9;]*m//g' | grep -E '^https?://' | sort -u > "$HTTPX_SUBS_URLS"
    else : > "$HTTPX_SUBS_URLS"; fi
    [ "$EXCL_N" -gt 0 ] && excl_filter "$HTTPX_SUBS_URLS" "$HTTPX_SUBS_URLS" >/dev/null
    local nlive; nlive=$(count "$HTTPX_SUBS_URLS")
    ok "subs-httpx: $nlive live web service(s) -> $HTTPX_SUBS_OUT"
    if [ "$nlive" -eq 0 ]; then
      stage_note subs-web no-input "no live web services on the in-scope subdomains"; info "subs-web: no live URLs from httpx — skipping screenshots and Nuclei."
      [ "$subs_ok" -eq 1 ] && mark_done subs-web; return 0
    fi
    subs_nuclei_input="$HTTPX_SUBS_URLS"
  fi

  # gowitness screenshots of the in-scope subdomains (own subfolder + DB).
  if [ "$SKIP_GOWITNESS" -eq 1 ]; then
    warn "subs-web: gowitness skipped (--skip-gowitness)."
  elif [ -z "$GOWITNESS_BIN" ]; then
    stage_note subs-web partial "subdomain screenshots skipped: gowitness not installed"; warn "subs-web: gowitness unavailable — skipping subdomain screenshots."
  elif [ -z "$CHROME_BIN" ]; then
    stage_note subs-web partial "subdomain screenshots skipped: no Chrome/Chromium"; warn "subs-web: no Chrome/Chromium for gowitness — skipping subdomain screenshots."
  else
    local gw_subs_dir="$GW_DIR/subs" gw_in="$HTTPX_SUBS_URLS"
    [ -s "$gw_in" ] || gw_in="$SUBS_INSCOPE_HOSTS"
    # gowitness runs inside $gw_subs_dir, so its input must be an absolute path
    # (a relative one made every subdomain screenshot run fail with "file not found").
    gw_in="$(cd "$(dirname "$gw_in")" 2>/dev/null && pwd)/$(basename "$gw_in")"
    mkdir -p "$gw_subs_dir" 2>/dev/null || true
    info "subs-gowitness: screenshotting in-scope subdomains (headless browser)…"
    : > "$gw_subs_dir/gowitness.err"
    local _ag="$(iso)" _t0g=$SECONDS _grc=0
    logline ""; logline "=== START [$(ts)] gowitness subs scan"
    logline "CMD: (cd $gw_subs_dir && $GOWITNESS_BIN scan file -f $gw_in --write-db)"
    if ( cd "$gw_subs_dir" && "$GOWITNESS_BIN" scan file -f "$gw_in" --write-db ${GW_CHROME[@]+"${GW_CHROME[@]}"} </dev/null ) \
          >"$gw_subs_dir/gowitness.log" 2>>"$gw_subs_dir/gowitness.err"; then
      logline "=== END   [$(ts)] gowitness subs scan exit=0"
      local shots; shots=$(find "$gw_subs_dir" -type f \( -name '*.jpeg' -o -name '*.png' \) 2>/dev/null | wc -l | tr -d ' ')
      ok "subs-gowitness: ${shots:-0} screenshot(s) -> $gw_subs_dir"
    else
      _grc=$?
      logline "=== END   [$(ts)] gowitness subs scan exit=nonzero"
      warn "subs-gowitness: exited non-zero (see $gw_subs_dir/gowitness.err)."
    fi
    audit "gowitness" "$_ag" "$(iso)" "$((SECONDS-_t0g))" "$_grc" "$gw_in" "$GOWITNESS_BIN" scan file -f "$gw_in" --write-db
  fi

  # nuclei over the in-scope subdomains (same SAFE profile as the main stage).
  if [ "$SKIP_NUCLEI" -eq 1 ]; then
    warn "subs-web: nuclei skipped (--skip-nuclei)."
  elif [ -z "$NUCLEI_BIN" ]; then
    stage_note subs-web partial "subdomain nuclei skipped: nuclei not installed"; warn "subs-web: nuclei unavailable — skipping subdomain nuclei."
  else
    local nin; nin=$(count "$subs_nuclei_input")
    if [ "$nin" -eq 0 ]; then
      warn "subs-nuclei: no targets — skipping."
    else
      local etags="fuzz,fuzzing,dos,intrusive,bruteforce,brute-force,oast" dls="OFF"
      # v4.17.1: same rule as the main pass. With --dl-scan on (the default),
      # default-login belongs to the panel-scoped stage only, so this blanket
      # pass must NOT send login attempts to every subdomain. Blanket
      # default-login here only when the user chose --dl-scan off.
      if [ "$DEFAULT_LOGIN" -eq 1 ] && [ "$DL_SCAN" -ne 1 ]; then dls="ON (blanket)"
      else etags="$etags,default-login"; [ "$DEFAULT_LOGIN" -eq 1 ] && dls="excluded (panel-scoped stage covers main-scope panels only)"; fi
      info "subs-nuclei: scanning $nin in-scope subdomain target(s) (default-login $dls)…"
      : > "$NUC_DIR/nuclei_subs.err"
      local nuclei_subs_cmd=( "$NUCLEI_BIN" -l "$subs_nuclei_input"
        -type http,tcp,ssl,dns -s "$NUC_SEV"
        -etags "$etags" -ni -dast=false
        -rl "$NUC_RL" -c "$NUC_C" -bs "$NUC_BS"
        -timeout "$NUC_TIMEOUT" -retries "$NUC_RETRIES" -mhe "$NUC_MHE" -stats -duc -nc
        -irr -jsonl -o "$NUCLEI_SUBS_JSON" )
      nuclei_watched "nuclei subdomains ($nin targets)" "$NUC_DIR/nuclei_subs.err" "${nuclei_subs_cmd[@]}" \
        || { subs_ok=0; warn "subs-nuclei: exited non-zero (see $NUC_DIR/nuclei_subs.err)."; }
      nuc_jsonl_to_txt "$NUCLEI_SUBS_JSON" "$NUCLEI_SUBS_TXT"
      local f; f=$(count "$NUCLEI_SUBS_TXT")
      ok "subs-nuclei: $f finding line(s) -> $NUCLEI_SUBS_TXT (JSONL: $NUCLEI_SUBS_JSON)"
      # v4.17.1: subdomain findings get the same critical/high re-check and
      # version-only flag as the main ones (nuclei_subs_review.jsonl).
      if [ -s "$NUCLEI_SUBS_JSON" ]; then
        nuclei_verify "$NUCLEI_SUBS_JSON" _subs
        nuclei_review "$NUCLEI_SUBS_JSON" _subs
      fi
    fi
  fi
  # Only clean httpx + nuclei passes count as finished; a failed/interrupted one
  # re-runs on --resume (same rule as the main nuclei stage).
  if [ "$subs_ok" -eq 1 ]; then mark_done subs-web
  else warn "subs-web: httpx or nuclei did not finish cleanly — this stage will re-run on --resume."; fi
}

# ----------------------------------------------------------------------------
# Defaults (override with flags)
# ----------------------------------------------------------------------------
INPUT_XML=""
OUT_DIR="recon_out"
# Ports treated as "web" and sent to httpx. All open ports still go to nuclei.
WEB_PORTS="80,443,8080,8443,8000,8008,8081,8088,8090,8180,8443,8888,9000,9090,9443,3000,5000,7001,7002,10000,2375,4443,5601,9200,9443"
# nuclei tuning (profile-controlled; internal values shown, see apply_profile)
NUC_RL=50          # requests per second
NUC_C=10           # template concurrency
NUC_BS=10          # host bulk size
NUC_TIMEOUT=7
NUC_RETRIES=1
NUC_MHE=10         # max host errors before skipping a host
NUC_STALL_MIN=20   # --nuclei-stall: stop nuclei if its request counter is stuck this long (0=off)
NUC_MAX_MIN=0      # --nuclei-max-time: hard cap on one nuclei run, minutes (0=none)
NUC_SCOPE="web"    # --nuclei-scope web|split|all (see the Stage 4 notes)
NUC_AUTO=0         # --nuclei-auto: nuclei -as (pick templates by detected tech)
NUC_TECH=1         # --nuclei-tech on|off: CVE / CMS templates only for the tech httpx saw (v4.4)
NUC_TECH_MAXG=10   # max nuclei runs (tech groups) in the web pass
NUC_VERIFY=1       # --nuclei-verify on|off: re-run critical/high findings once to confirm (v4.4)
EXCLUDE_FILE=""    # --exclude <file>: do-not-touch IPs/CIDRs/hostnames, enforced at every stage (v4.5)
HTTPX_PORTS="all"  # --httpx-ports all|web: probe every open port (minus known non-HTTP services) or only --web-ports
NUC_SEV="low,medium,high,critical"   # --nuclei-severity (info is off by default; add it back with --nuclei-severity info,low,medium,high,critical)
DEFAULT_LOGIN=1    # include nuclei default-login templates (profile-controlled)
DL_SCAN=1          # --dl-scan: dedicated admin-panel default-login stage (profile: ON on both)
DL_MHE=5           # --dl-max-host-errors: per-host error cap for the default-login stage (low on purpose)
DL_MAX=200         # --dl-max-panels: safety cap on how many fingerprinted panels the stage will touch
# JS & secrets sweep (v4.8, --js-scan). Crawls live in-scope sites with katana,
# fetches/deduplicates JS, parses source maps, and scans with trufflehog.
JS_SCAN=1          # --js-scan: on by default in both profiles
JS_DEPTH=2         # --js-depth: katana crawl depth (shallow on purpose)
JS_BUDGET_MIN=45   # --js-budget: whole-stage time budget in minutes (0=unbounded); degrades gracefully, keeps partial
JS_MAX_PAGES=300   # katana -mdp: max pages per representative site
JS_MAX_SITES=0     # --js-max-sites: cap representative sites crawled (0=all clusters)
JS_CONC=10         # katana -c: concurrent fetchers (profile: internal 10, external 4; --js-concurrency)
JS_RL=120          # katana -rl: requests/sec (profile-controlled)
JS_VERIFY=0        # --js-verify: let trufflehog LIVE-verify secrets (touches third parties; off by default)
JS_VENDOR_SKIP=1   # --no-js-vendor-skip turns this off: skip known CDN/vendor library bundles
# Anti-hang guards (v4.9.1) — nothing in the sweep may stall the run or chase a
# crawler trap forever. Sensible defaults; rarely need tuning.
JS_HOST_TIMEOUT=300    # --js-host-timeout: hard per-host katana kill, seconds (0=only the budget slice). A hung crawl is TERM/KILLed and partial output kept.
JS_MAX_FILES_HOST=40   # --js-max-files-per-host: cap unique JS files fetched/scanned per host (0=unlimited) — bounds a trap that mints endless script URLs
JS_TRUFFLEHOG_TIMEOUT=600  # --js-trufflehog-timeout: hard kill for the trufflehog scan, seconds (0=none)
# Feed crawled endpoints/params into nuclei (v4.8, --crawl-to-nuclei). OFF by default.
CRAWL_TO_NUCLEI=0  # --crawl-to-nuclei on|off
CRAWL_NUC_MAX=1500 # --crawl-nuclei-max: cap endpoints fed to nuclei (bounds runtime; profile-controlled)
CRAWL_NUC_PER_HOST=300 # --crawl-nuclei-per-host: cap endpoints per host fed to nuclei (0=unlimited) — one giant host can't eat the whole budget
CRAWL_NUC_BUDGET_MIN=30 # --crawl-nuclei-budget: wall-clock cap on the crawl-to-nuclei stage, minutes (0=unbounded); partial findings kept
# Internal-network enumeration (v4.12, INTERNAL profile only; read-only, no
# exploitation/relay/brute-force). Both ON internal, OFF external (profile).
UDP_SCAN=1             # ON on BOTH profiles (v4.15); --no-udp-scan turns it off. nmap UDP + read-only SNMP/IPMI/NTP/TFTP follow-ups
UDP_TOP=50             # --udp-top-ports: nmap -sU --top-ports N (both profiles 50; external also always adds 623/IPMI)
UDP_HOST_TIMEOUT=180   # --udp-host-timeout: hard per-host kill, seconds (both profiles 180; 0=nmap's own)
UDP_MAX_RATE=""        # nmap -sU --max-rate (profile: internal none, external 100 pps)
UDP_ADD_PORTS=""       # UDP ports always added on top of the top-N set (external: 623/IPMI); resolved by udp_port_spec
SNMP_PUBLIC_ONLY=0     # external: SNMP tries ONLY 'public' (unless --snmp-community-file is given)
NET_CHECKS=1           # internal only; --no-net-checks turns it off. SMB signing / SMBv1 / null-session / LDAP-anon-bind (read-only)
NET_HOST_TIMEOUT=60    # --net-host-timeout: hard per-host kill for each net-check tool, seconds (0=none)
SNMP_COMMUNITY_FILE="${SNMP_COMMUNITY_FILE:-}"  # optional path to a community wordlist for onesixtyone; else a built-in default list is used
NXC_BIN="${NXC_BIN:-}"             # netexec/crackmapexec (nxc)
ONESIXTYONE_BIN="${ONESIXTYONE_BIN:-}"
SNMPGET_BIN="${SNMPGET_BIN:-}"
LDAPSEARCH_BIN="${LDAPSEARCH_BIN:-}"
# v4.13 — three new read-only check groups (all feed findings.json, audit-logged):
SVC_CHECKS=1           # --svc-checks on|off: unauthenticated service checks (item 2), BOTH profiles, port-triggered
SVC_HOST_TIMEOUT=60    # --svc-host-timeout: hard per-check kill, seconds (0=none)
DNS_CHECKS=1           # --dns-checks on|off: DNS/email hygiene + subdomain takeover (item 4), EXTERNAL + --domains only
BUCKET_CHECKS=1        # --bucket-checks on|off: cloud storage exposure (item 5), EXTERNAL + --domains only
# Web-depth stages (OFF by default on both profiles — opt in per engagement).
CONTENT_SCAN=0         # --content-scan on|off: feroxbuster content discovery (unlinked paths)
CONTENT_WORDLIST=""    # --content-wordlist <file>; default dirb common.txt (see content_wordlist())
CONTENT_EXT="php,asp,aspx,jsp,txt,bak,old,zip,config"   # --content-ext <csv>
CONTENT_DEPTH=2        # --content-depth N: feroxbuster recursion depth
CONTENT_RATE=""        # --content-rate N: requests/s per directory (profile: internal 100, external 20)
CONTENT_TIME_MIN=""    # --content-time N: per-host time limit, minutes (profile: internal 15, external 10)
CONTENT_MAX_HOSTS=50   # --content-max-hosts N: cap on hosts brute-forced
CONTENT_MAX_FIND=25    # per-host cap on content-discovery findings (all hits are still listed as leads)
# v4.18 target-ownership check: who each public in-scope IP is registered to
# (RDAP via the IANA bootstrap, whois fallback). Registries only — no packet
# reaches the targets. Flags CDN/cloud/hosting space and other organisations.
OWNER_CHECK=""         # --owner-check on|off|strict (profile: external on, internal off)
OWNER_NAMES=""         # --owner "Org A,Org B": the client's registered organisation name(s)
OWNER_MAX=100          # --owner-max N: cap on registry lookups per run
WHOIS_BIN="${WHOIS_BIN:-}"
CMS_SCAN=1             # --cms-scan on|off: WPScan / droopescan on httpx-fingerprinted CMS sites (ON by default; no-op when no CMS is found)
CMS_MAX=20             # --cms-max-sites N: cap on CMS sites scanned
CMS_AGGRESSIVE=0       # --cms-aggressive: WPScan mixed (path-probing) detection of vulnerable plugins/themes — loud
CMS_TIME_MIN=""        # per-site time limit, minutes (profile: internal 20, external 15)
FEROXBUSTER_BIN="${FEROXBUSTER_BIN:-}"
WPSCAN_BIN="${WPSCAN_BIN:-}"
DROOPESCAN_BIN="${DROOPESCAN_BIN:-}"
BUCKET_MAX=120         # --bucket-max: cap on candidate bucket names generated
DIG_BIN="${DIG_BIN:-}"             # dnsutils/bind-utils (dig) — DNS checks
CURL_BIN="${CURL_BIN:-}"           # curl — Docker/k8s/etcd/Elasticsearch + bucket checks
SHOWMOUNT_BIN="${SHOWMOUNT_BIN:-}" # nfs-common (showmount) — NFS exports fallback
# A verbose debug.log (commands, timings, exit codes, counts, decisions) is
# ALWAYS written to the summary folder (no flag) — stdout and the TUI stay clean.
# httpx tuning (profile-controlled).
HTTPX_RL=100       # httpx -rate-limit (req/s)
CLIENT=""                 # -c/--client (REQUIRED) — prefixes every output folder
SCAN_INTERFACE=""         # --interface <name> — otherwise select a physical interface
# v4.10 report branding / templating (all optional; sane defaults when unset).
ENGAGEMENT=""             # --engagement: report title / engagement name (default: client)
CLIENT_DISPLAY=""         # --client-name: client display name on the cover (default: client)
ASSESSOR=""               # --assessor: assessor / firm name on the cover
SCOPE_SUMMARY=""          # --scope-summary: one-line human scope description for the cover
REPORT_CONFIG=""          # --report-config: key=value file supplying any of the above (flags win)
METHODOLOGY_NOTE=""       # optional extra methodology paragraph (config only)
SKIP_HTTPX=0
SKIP_GOWITNESS=0
SKIP_NUCLEI=0
SKIP_TLS=0                # --skip-tls (v4.5)
TLS_CIPHERS=0             # --tls-ciphers: tlsx cipher enumeration (opt-in, slow)
TLSX_C=25                 # tlsx concurrency (profile: internal 25, external 10)
TLSX_DELAY=""             # tlsx -delay per connection (profile: external 200ms)
TLS_PORTS="443,465,636,853,989,990,992,993,994,995,2083,2087,3269,4443,5061,5671,5986,6697,8443,8883,9443,10443"
DIFF_TS=""                # --diff <ts>: compare with this earlier run (default: newest earlier)
NO_DIFF=0                 # --no-diff
INSTALL_DEPS=0
PIN_VERSIONS=1           # --no-pin -> install scanners at @latest instead of the pinned, reproducible set (see go_pin)
SETCAP_NMAP=0             # --setcap-nmap -> give nmap cap_net_raw at --install-deps (SYN/-O/UDP without root)
TEMPLATE_MAX_AGE_DAYS=14  # --template-max-age -> warn if nuclei templates older than N days (0=off)
GO_BIN_OVERRIDE=""        # --go-bin <dir>
# Exact binaries; env overrides honoured (e.g. HTTPX_BIN=/root/go/bin/httpx).
HTTPX_BIN="${HTTPX_BIN:-}"
NUCLEI_BIN="${NUCLEI_BIN:-}"
GOWITNESS_BIN="${GOWITNESS_BIN:-}"
NMAP_BIN="${NMAP_BIN:-}"
TLSX_BIN="${TLSX_BIN:-}"
# JS crawl + secret scan tools (v4.8, --js-scan / --crawl-to-nuclei).
KATANA_BIN="${KATANA_BIN:-}"
TRUFFLEHOG_BIN="${TRUFFLEHOG_BIN:-}"
# Passive subdomain-discovery tools (external profile + --domains only).
SUBFINDER_BIN="${SUBFINDER_BIN:-}"
ASSETFINDER_BIN="${ASSETFINDER_BIN:-}"
DNSX_BIN="${DNSX_BIN:-}"

# ---- passive subdomain discovery (external profile only) --------------------
# --domains <csv> (repeatable; comma- and space-separated both accepted).
# Enumeration seeds are EXACTLY these domains — scope FQDNs are never seeds and
# no apex is derived. Using --domains with --profile internal is a hard error.
DOMAINS=()                # collected seed domains
SUBS_ENABLED=0            # computed after parse: external AND DOMAINS non-empty

# Split a raw --domains value (comma- and/or space-separated) into clean seed
# domains: lowercase, strip scheme + any path, strip leading/trailing dots,
# reject anything that isn't a plausible domain. Appends to DOMAINS[].
add_domains() {
  local raw="$1" tok
  raw="$(printf '%s' "$raw" | tr ',' ' ')"
  for tok in $raw; do
    tok="$(printf '%s' "$tok" | tr 'A-Z' 'a-z')"
    tok="${tok#http://}"; tok="${tok#https://}"; tok="${tok%%/*}"
    tok="${tok#.}"; tok="${tok%.}"
    [ -n "$tok" ] || continue
    case "$tok" in
      *[!a-z0-9.-]*|*..*|.*|-*|*.) warn "Ignoring invalid --domains entry: $tok"; continue ;;
      *.*) DOMAINS+=("$tok") ;;
      *) warn "Ignoring --domains entry without a dot (not a domain): $tok" ;;
    esac
  done
}

# ---- nmap (Stage 0) inputs & tuning -----------------------------------------
TARGETS_FILE=""           # --targets <file>  (one IP/CIDR/host per line, -iL)
POSITIONAL=()             # bare CIDRs/IPs/hostnames on the command line
NMAP_PN=0                 # --pn   -> skip host discovery, treat all as up (-Pn)
TCP_ALL=0                 # --tcp-all -> phase 2 scans all 65535 ports (-p-)
NMAP_SCRIPTS=0            # --scripts -> add default NSE scripts (-sC) to deep scan
NMAP_OS=0                 # --os      -> OS detection (-O) in deep scan (root only)
DRY_RUN=0                 # --dry-run -> print the nmap command lines and exit
# Tuning knobs (safe internal-network defaults; all overridable).
NMAP_TIMING="-T4"         # --timing <0-5>  overall timing template
NMAP_MIN_RATE=""          # --min-rate <n>  floor packets/sec (empty = let -T pace)
NMAP_MAX_RATE=""          # --max-rate <n>  ceiling packets/sec
NMAP_MAX_RETRIES="2"      # --max-retries   probe retransmissions (2 = accurate+brisk)
NMAP_HOST_TIMEOUT=""      # --host-timeout  give up on a slow host (e.g. 30m)
NMAP_MIN_HOSTGROUP=""     # --min-hostgroup parallel host batch size
NMAP_VER_INTENSITY="7"    # -sV --version-intensity (0..9; 7 = nmap default)
NMAP_STATS_EVERY="30s"    # --nmap-stats <t>: progress line interval in the phase logs (0=off)
# TCP SYN / ACK probe ports for host discovery (common internal services).
DISC_PS="21,22,23,25,80,110,135,139,443,445,993,995,1723,3306,3389,5900,8080"
DISC_PA="80,443,3389"
NMAP_NSE=1                # safe SMB discovery NSE when 139/445 open; --no-nse off
# ---- v4.14: phase 2 port-discovery engine (naabu) ---------------------------
# Phase 1 (nmap -sn) and phase 3 (nmap -sV) stay on nmap; UDP stays on nmap.
PORT_ENGINE="naabu"       # --port-engine naabu|nmap
NAABU_BIN="${NAABU_BIN:-}"
NAABU_RATE=""             # --naabu-rate <pps>  (profile: internal 2000, external 500)
NAABU_RETRIES=2           # --naabu-retries <n> probe retries per port
NAABU_RECHECK="auto"      # --naabu-recheck auto|on|off: 2nd, slower pass on hosts with 0 open ports
                          #   auto = only when phase 1 confirmed the hosts are up (not under -Pn)
DEEP_MAX_GROUPS=32        # --deep-max-groups <n>: cap on phase-3 nmap runs (hosts grouped by port set)
SET_NAABU_RATE=0
# ---- engagement profile -----------------------------------------------------
# --profile internal (default) | external. Sets a coherent bundle of defaults
# across nmap/httpx/nuclei/scope-guard. ANY explicit flag overrides the profile
# (tracked via the SET_* booleans below, so apply_profile only fills what the
# user didn't set). The top-of-file values above are the INTERNAL defaults.
PROFILE="internal"
# Per-knob "user set this explicitly" flags — apply_profile skips any that are 1.
SET_TIMING=0; SET_PN=0; SET_RETRIES=0; SET_HOSTTO=0; SET_NSE=0
SET_NUC_RL=0; SET_NUC_C=0; SET_NUC_BS=0; SET_HTTPX_RL=0; SET_DEFLOGIN=0
SET_DLSCAN=0
SET_JS_RL=0; SET_JS_CONC=0; SET_CRAWL_MAX=0

# ---- run control ------------------------------------------------------------
RESUME=0                  # --resume -> reuse the most recent run folders for client
FORCE_STAGES=""           # --force [stage] -> "all" or space list of stage names
ALLOW_PUBLIC=0            # --allow-public  -> permit public (non-RFC1918) targets
ALLOW_PRIVATE=0           # --allow-private -> permit private (RFC1918) targets (external profile)
SKIP_SUMMARY=0            # --skip-summary -> don't build the consolidated report
NVD_CVES=0
# Capture the exact command line for the engagement run log.
RAW_ARGV=("$@")
# v4.17: run mode + engagement config file (see the "Config files and modes"
# block just before the argument parser).
MODE="standard"           # --mode quick|standard|thorough|stealth (stage bundle on top of the profile)
MODE_SRC="default"        # default | config | command line
CONFIG_FILE=""            # --config <file> or a bare *.conf first argument
CONTENT_SCAN_SET=0        # 1 when --content-scan was given explicitly (flag or config)
SHOW_PLAN=0               # --show-plan: print the resolved settings / stage plan and exit
START_PWD="$PWD"

# ----------------------------------------------------------------------------
# apply_profile — fill profile-controlled defaults for knobs the user did NOT
# set explicitly. Called once after arg parsing. Internal = current behavior.
# ----------------------------------------------------------------------------
apply_profile() {
  case "$PROFILE" in
    internal)
      # Trusted, low-latency LAN: brisk and thorough. (Top-of-file defaults
      # already ARE the internal values; set only the toggles for clarity.)
      [ "$SET_TIMING"   -eq 1 ] || NMAP_TIMING="-T4"
      [ "$SET_PN"       -eq 1 ] || NMAP_PN=0
      [ "$SET_RETRIES"  -eq 1 ] || NMAP_MAX_RETRIES="2"
      [ "$SET_HOSTTO"   -eq 1 ] || NMAP_HOST_TIMEOUT=""
      [ "$SET_NSE"      -eq 1 ] || NMAP_NSE=1
      [ "$SET_NUC_RL"   -eq 1 ] || NUC_RL=50
      [ "$SET_NUC_C"    -eq 1 ] || NUC_C=10
      [ "$SET_NUC_BS"   -eq 1 ] || NUC_BS=10
      [ "$SET_HTTPX_RL" -eq 1 ] || HTTPX_RL=100
      [ "$SET_DEFLOGIN" -eq 1 ] || DEFAULT_LOGIN=1
      [ "$SET_DLSCAN"   -eq 1 ] || DL_SCAN=1
      [ "$SET_JS_RL"    -eq 1 ] || JS_RL=120
      [ "$SET_JS_CONC"  -eq 1 ] || JS_CONC=10         # brisk crawl on a trusted LAN
      [ "$SET_CRAWL_MAX" -eq 1 ] || CRAWL_NUC_MAX=1500
      UDP_MAX_RATE=""; UDP_ADD_PORTS=""; SNMP_PUBLIC_ONLY=0  # full follow-ups on a trusted LAN
      [ "$SET_NAABU_RATE" -eq 1 ] || NAABU_RATE=2000
      TLSX_C=25; TLSX_DELAY=""
      [ -n "$OWNER_CHECK" ] || OWNER_CHECK=off          # private ranges have no public registry record
      ;;
    external)
      # Internet-facing: quieter, slower, resilient to loss; private targets are
      # treated as likely scope mistakes; SMB enrichment and default-login off.
      [ "$SET_TIMING"   -eq 1 ] || NMAP_TIMING="-T3"
      # Host discovery never fits external testing: public hosts commonly drop
      # ICMP, so a discovery sweep would wrongly mark live hosts down. -Pn is
      # ENFORCED here (Phase 1 is skipped; raw targets feed port discovery) —
      # this is not overridable, so warn if --discovery was passed.
      if [ "$NMAP_PN" -ne 1 ]; then
        [ "$SET_PN" -eq 1 ] && warn "--discovery ignored under --profile external: external hosts commonly drop ICMP, so -Pn (no host-discovery sweep) is enforced."
        NMAP_PN=1
      fi
      [ "$SET_RETRIES"  -eq 1 ] || NMAP_MAX_RETRIES="3"
      [ "$SET_HOSTTO"   -eq 1 ] || NMAP_HOST_TIMEOUT="15m"
      [ "$SET_NSE"      -eq 1 ] || NMAP_NSE=0        # SMB rarely external + noisy
      [ "$SET_NUC_RL"   -eq 1 ] || NUC_RL=25
      [ "$SET_NUC_C"    -eq 1 ] || NUC_C=8
      [ "$SET_NUC_BS"   -eq 1 ] || NUC_BS=5
      [ "$SET_HTTPX_RL" -eq 1 ] || HTTPX_RL=50
      [ "$SET_DEFLOGIN" -eq 1 ] || DEFAULT_LOGIN=1   # ON on both profiles; real logins carry lockout risk (--no-default-login to disable)
      [ "$SET_DLSCAN"   -eq 1 ] || DL_SCAN=1          # panel-scoped default-login ON on both profiles (--no-dl-scan to disable)
      [ "$SET_JS_RL"    -eq 1 ] || JS_RL=40           # gentler crawl rate externally (vs 120 internal) — easier on WAFs/rate-limiters
      [ "$SET_JS_CONC"  -eq 1 ] || JS_CONC=4          # lower concurrency externally (vs 10 internal)
      [ "$SET_CRAWL_MAX" -eq 1 ] || CRAWL_NUC_MAX=600 # smaller endpoint budget externally
      # UDP is ON externally too (v4.15): exposed SNMP/IPMI/NTP/IKE are common
      # external findings. Same top 50 as internal (v4.15.1) plus 623/IPMI if
      # nmap's list lacks it, but gentler: 100 pps cap, and SNMP tries only
      # 'public' — a guess list against a client edge can read as login attempts.
      # 180s/host (as internal): 50 ports at 100 pps under ICMP rate-limiting
      # needs it; 120s risked cutting hosts off mid-sweep.
      UDP_ADD_PORTS="623"
      UDP_MAX_RATE=100
      [ -n "${SNMP_COMMUNITY_FILE:-}" ] && SNMP_PUBLIC_ONLY=0 || SNMP_PUBLIC_ONLY=1
      NET_CHECKS=0                                     # internal-only, always: SMB/LDAP are AD/LAN checks
      [ "$SET_NAABU_RATE" -eq 1 ] || NAABU_RATE=500    # phase-2 naabu pps: gentle over the internet (IDS/rate-limits, upstream loss)
      TLSX_C=10; TLSX_DELAY="200ms"                   # gentle TLS handshakes
      [ -n "$OWNER_CHECK" ] || OWNER_CHECK=on           # v4.18: who owns each target IP (registry lookup only)
      ;;
    *) die "Unknown --profile '$PROFILE' (expected: internal | external)." ;;
  esac
}

usage() {
  cat <<EOF
R3conForg3 (r3conforg3.sh) v${VERSION} — nmap+naabu -> httpx -> gowitness -> nuclei -> TLS -> report

Usage:
  $0 -c <client> --targets <file> [options]
  $0 -c <client> <cidr|ip|host> [more...] [opts]
  $0 -c <client> -i <nmap.xml> [options]
  $0 <engagement.conf> [options]          (settings from a config file)

Config files and modes (v4.17):
  <file>.conf / --config <file>
                         Engagement config: "key = value" lines, key = a long flag
                         name without the dashes (client = acme, profile = external,
                         targets = ips.txt, domains = acme.com, acme.net,
                         target = 10.0.0.0/24, content-scan = on, tcp-all = on).
                         Read as data, never executed. Unknown keys stop the run.
                         Relative file paths are taken from the config's folder.
                         Run control (resume, force, dry-run, install-deps) is
                         command-line only. Template: engagement.conf.example.
  --mode <name>          quick | standard (default) | thorough | stealth. A stage
                         bundle on top of --profile, which still sets the rates:
                           quick     no JS sweep, UDP, default-login or CMS scan;
                                     nuclei medium+.
                           standard  the normal full run (same as no --mode).
                           thorough  all 65535 TCP, nmap -sC, UDP top 100, JS depth
                                     3, nuclei web + non-web, TLS cipher list, NVD
                                     lookups; ASKS before content discovery.
                           stealth   naabu 200 pps, -T2, nuclei 10 req/s, httpx 20,
                                     gentler TLS; no JS sweep, UDP, logins, CMS,
                                     service, net, DNS or bucket checks.
                         No mode raises a profile's rate limits, and no mode turns
                         on crawl-to-nuclei (DAST). Precedence: command-line flags
                         > config file > mode > profile defaults.
  --show-plan            Print the resolved profile, mode and stage on/off plan for
                         this command, then exit. Nothing is scanned.
  Every run saves its settings to <client>_summary_<ts>/run.conf. Resume with:
                           $0 <...>/run.conf --resume [--force <stage>]
  Off switches for mode bundles: --no-tcp-all, --no-scripts, --no-tls-ciphers,
  --no-nvd-cves, --udp-scan on|off, --net-checks on|off.

Required:
  -c, --client <name>    Client/engagement name. Prefixes every output folder
                         (sanitized for safe folder names). REQUIRED.
  Scope (one of):
    --targets <file>     File of IPs/CIDRs/hostnames (one per line) -> nmap -iL
                         Hostnames are also web-probed BY NAME on every open
                         port of their IP (right vhost/SNI), not only by IP.
    <positional args>    Bare CIDRs/IPs/hostnames (may combine with --targets)
    -i, --input <file>   Existing nmap XML (-oX). If given, the nmap stage is
                         SKIPPED and this XML feeds the parse stage directly.
                         Its addresses still go through the profile scope
                         guard, and its "user" hostnames are probed by name.
  --interface <name>     Naabu interface and source address. By default, uses
                         the first physical interface with a local IP address.
  --exclude <file>       Do-not-touch list: IPs, CIDRs and hostnames (one per
                         line, # comments; *.domain or .domain = that domain and
                         every subdomain). Enforced at EVERY stage: nmap
                         --excludefile, all target/URL lists filtered, httpx
                         follows same-host redirects only, nuclei -eh on every
                         run, gowitness/TLS checks get filtered lists, and
                         subdomains resolving to an excluded IP are never
                         scanned. Hostname entries are also resolved, and their
                         IPs excluded too. Alias: --exclude-file.

Engagement profile:
  --profile <name>       internal (default) | external. Sets a coherent bundle
                         of nmap/httpx/nuclei/scope-guard defaults. ANY explicit
                         flag below overrides its profile default.
    --internal / --external   Shorthand for --profile internal / external.
  --domains <csv>        EXTERNAL ONLY. Passive subdomain discovery seeds (e.g.
                         --domains acme.com,acme.net). Accepts multiple domains,
                         comma- and/or space-separated; repeatable. When given on
                         the external profile it AUTO-RUNS passive enumeration
                         (subfinder + assetfinder, no brute-force), resolves A
                         records, and keeps only subdomains whose A record falls
                         within the authorized scope — those are web-scanned
                         (httpx/gowitness/nuclei) into separate *_subs outputs.
                         Out-of-scope and unresolved names are reported, never
                         scanned. Seeds are EXACTLY these domains (scope FQDNs are
                         never seeds). Using --domains with --profile internal is
                         a HARD ERROR. (Requires subfinder/assetfinder; dnsx used
                         for resolution if present, else getent/host/dig.)
    --domains-file <f>   Read seed domains from a file (one per line; # comments).
  internal: trusted LAN — expects RFC1918 (refuses public unless --allow-public);
            host discovery on, -T4, max-retries 2, SMB-NSE on, default-login ON,
            naabu 2000 pps, nuclei rl=50 c=10 bs=10, httpx rl=100.
  external: internet-facing — expects public IPs (refuses RFC1918 unless
            --allow-private); NO host-discovery phase — -Pn is ENFORCED (public
            hosts commonly drop ICMP), so Stage 0 is just 2 phases: port
            discovery on the raw targets -> deep scan. -T3, max-retries 3, host-timeout
            15m, SMB-NSE off, default-login ON, naabu 500 pps, nuclei rl=25 c=8 bs=5, httpx
            rl=50. (The guard never resolves hostnames; both.)
  Scope guard (both): literal IPv4, CIDRs (network AND broadcast), nmap ranges
            (10.0.0.1-50, 192.168.1.*), IPv6 literals (fc00::/7, fe80::/10 =
            private) and CGNAT 100.64/10 (= private); --targets, positional
            args and -i XML addresses are all checked.

nmap stage (Stage 0 — only when scanning from targets, not with -i):
  Three tuned phases, each written to <client>_nmap_<ts>/:
    1 discovery   nmap host sweep (-sn: ICMP echo+timestamp, TCP SYN/ACK probes)
    2 ports       naabu top 1000 TCP ports on live hosts (all 65535 with
                  --tcp-all). Requests SYN for every pass. Written as
                  ports.gnmap/ports.xml in nmap layout. The stage stops if
                  Naabu is missing or the primary pass fails.
    3 deep        nmap -sV -Pn on only the discovered open ports. Hosts with an
                  identical open-port set share one nmap run; the group outputs
                  are merged into deep.xml, the parse input.
  UDP (the UDP stage, both profiles) is always nmap; naabu only does TCP.
      --port-engine <e>  Phase-2 engine: naabu (default) | nmap
      --naabu-rate <pps> naabu packets/sec (profile: internal 2000, external 500)
      --naabu-retries <n> naabu retries per port (default 2)
      --naabu-recheck <m> auto|on|off — 2nd naabu pass (half rate, +1 retry) on
                         hosts with 0 open ports. auto (default) = only when
                         phase 1 confirmed the hosts up; under -Pn (external,
                         --pn) it is off, because a silent address is usually
                         empty and re-probing it doubles the noise.
      --deep-max-groups <n> Cap on phase-3 nmap runs (default 32). Past the cap
                         the smallest port-set groups merge into one group
                         scanned on the union of their ports.
      --pn               Skip host discovery; treat all targets as up (-Pn)
      --discovery        Force host discovery ON (internal profile only; IGNORED
                         under --profile external, where -Pn is enforced)
      --tcp-all          Phase 2 scans all 65535 TCP ports (-p-) not top-1000
      --scripts          Add default NSE scripts (-sC) to the deep scan
      --os               OS detection (-O) in the deep scan (needs root or --setcap-nmap)
      --timing <0-5>     nmap timing template (profile: internal 4, external 3)
      --min-rate <n>     Floor packets/sec (speeds large scopes)
      --max-rate <n>     Ceiling packets/sec
      --max-retries <n>  Probe retransmissions (profile: internal 2, external 3)
      --host-timeout <t> Give up on a slow host (e.g. 30m; external default 15m)
      --min-hostgroup <n> Parallel host batch size
      --nmap-stats <t>   Progress line ("About NN% done; ETC") in each phase
                         log every <t> (default 30s; 0 = off)
      --nse / --no-nse   Force the safe SMB discovery NSE on / off (auto when
                         139/445 open; on for internal, off for external)
      --allow-public     Permit public (non-RFC1918) targets (internal guard)
      --allow-private    Permit private (RFC1918/CGNAT/ULA) targets (external guard)
      --dry-run          Print the three nmap command lines and exit (no scan)
  NOTE: SYN (-sS), -O and a full UDP sweep need raw-socket privileges — root, OR
        cap_net_raw on the nmap binary (grant once with --install-deps --setcap-nmap).
        Without either, nmap falls back to a TCP connect scan (-sT) and skips -O,
        and says so. Naabu already gets the capability at --install-deps, so it
        does SYN in both profiles without root.
  NSE: when SMB/NetBIOS (139/445) is open, the deep scan adds SAFE discovery
       scripts only (smb-os-discovery, smb2/smb-security-mode, nbstat,
       smb-protocols) — no brute/vuln/intrusive. Disable with --no-nse.

Options:
  -o, --output <dir>     Base output directory (default: ${OUT_DIR}).
                         Each tool writes to its own timestamped subfolder:
                           <client>_nmap_<ts>/       discovery/ports/deep (-oA)
                           <client>_parse_<ts>/      targets_all/web
                           <client>_httpx_<ts>/      live web services
                           <client>_gowitness_<ts>/  screenshots + SQLite DB
                           <client>_nuclei_<ts>/     findings (txt + JSONL)
                           <client>_tls_<ts>/        TLS + header checks
                           <client>_summary_<ts>/    report, diff, exports/
      --httpx-ports <m>  Which open ports httpx probes (default: all):
                           all  every open port EXCEPT those nmap identified as
                                a non-HTTP service (ssh, smb, ldap, rdp, dbs …),
                                so web apps on odd ports are not missed
                           web  only the --web-ports list (pre-4.4 behaviour)
      --web-ports <csv>  The common web-port set (used by --httpx-ports web,
                         and to split web/non-web targets for nuclei)
      --rl <n>           nuclei rate limit, req/s (profile: internal 50, external 25)
      --conc <n>         nuclei template concurrency (profile: internal 10, external 8)
      --bulk <n>         nuclei host bulk size (profile: internal 10, external 5)
      --nuclei-stall <m> Stop nuclei if its request counter hasn't moved for
                         <m> minutes; findings so far are kept (default 20,
                         0 = never)
      --nuclei-max-time <m> Hard cap on a nuclei run in minutes (default: none)
      --nuclei-scope <s> What nuclei scans (default: web):
                           web    only the web services httpx confirmed live
                                  (-type http,ssl). The efficient standard.
                           split  web pass as above, PLUS network templates
                                  (-type tcp,ssl,dns) on the NON-web open ports
                                  (SMB/LDAP/DBs …)
                           all    pre-4.3 behaviour: every template type against
                                  URLs + every open host:port (very slow on
                                  big scopes: http templates hit 445/389/88…)
      --nuclei-tech <on|off> Tech-aware templates (default on). The web pass
                         is split into groups of sites with the same tech
                         (from httpx); each group runs every non-CVE template,
                         but CVE templates only for its detected tech (CISA-KEV
                         CVEs, tag kev/vkev, always run on every group), and no
                         WordPress/Joomla/Drupal/Magento templates unless that
                         CMS was seen. Sites with no detected tech get the
                         full set. Each group is resumable on its own.
      --nuclei-verify <on|off> Re-run each critical/high finding once more
                         (same template, same target, longer timeout) and mark
                         it confirmed or not reproduced (default on).
                         --no-verify = off. Findings that only match a version
                         number are always flagged "needs manual check".
      --nuclei-auto      Add nuclei -as: choose templates from the technologies
                         detected on each site (faster, narrower coverage)
      --nuclei-severity <list> nuclei severities (default low,medium,high,critical;
                         add info with info,low,medium,high,critical)
      --httpx-rl <n>     httpx rate limit, req/s (profile: internal 100, external 50)
      --default-login    Force nuclei default-login templates ON (real logins;
                         CAN lock out accounts). Default: ON on both profiles.
      --no-default-login Force nuclei default-login templates OFF.
      --dl-scan on|off   Dedicated admin-panel default-login stage. When on,
                         default-login runs ONLY against admin panels httpx
                         actually fingerprinted (Tomcat, Jenkins, iLO, GitLab,
                         …), one nuclei run per host, stop-at-first-match, and
                         is removed from the blanket nuclei pass so it is never
                         a mass login sweep. Needs default-login templates
                         enabled. Default: ON on both profiles.
      --no-dl-scan       Same as --dl-scan off.
      --dl-max-panels N  Cap how many fingerprinted panels the stage touches
                         (default 200). Beyond the cap only the first N run.
      --dl-max-host-errors N  Give up on a panel after N connection errors
                         (nuclei -mhe; default 5).
      --js-scan on|off   JavaScript & secret sweep (v4.8): crawl live in-scope
                         sites with katana, fetch & dedupe their JS, parse
                         exposed source maps, and scan with trufflehog for
                         leaked credentials. Sites are clustered by app
                         fingerprint (one representative crawled per cluster,
                         findings mapped to all), auth/admin/API first, within
                         a time budget. Read-only (no fuzzing), same-origin only.
                         ON by default on BOTH profiles (external uses gentler
                         crawl rates — see --js-rate-limit/--js-concurrency).
      --no-js-scan       Disable the JS/secret sweep entirely (same as --js-scan
                         off): no katana crawl, no trufflehog. Use it for a
                         stealthy or tightly-scoped job where the crawl's traffic
                         is unwanted. Overrides the profile default on both.
      --js-depth N       katana crawl depth (default 2; shallow on purpose).
      --js-budget N      Whole-stage time budget in MINUTES (default 45; 0 =
                         unbounded). Degrades gracefully, keeping partial results.
      --js-max-sites N   Cap representative sites crawled (0 = all clusters).
      --js-max-pages N   Max pages crawled per site (katana -mdp; default 300).
      --js-rate-limit N  katana requests/sec (profile: internal 120, external 40).
      --js-concurrency N katana concurrent fetchers (profile: internal 10,
                         external 4) — lower = gentler on WAFs/rate-limiters.
      --js-verify        Let trufflehog LIVE-verify candidate secrets against
                         the third-party APIs (confirms real vs stale, but makes
                         outbound requests to those providers). Off by default.
      --no-js-vendor-skip  Also scan known CDN/vendor library bundles (jQuery,
                         Bootstrap, analytics …); they are skipped by default.
      --js-host-timeout N  Hard per-host katana kill, seconds (default 300; 0 =
                         only the --js-budget slice). A hung crawl / crawler trap
                         is TERM/KILLed and the sweep moves on with partials.
      --js-max-files-per-host N  Cap unique JS files fetched & scanned per host
                         (default 40; 0 = unlimited) — bounds a trap that mints
                         endless script URLs.
      --js-trufflehog-timeout N  Hard kill for the trufflehog scan, seconds
                         (default 600; 0 = none). Partial hits are kept.
      --crawl-to-nuclei on|off  Feed the endpoints/parameters the JS crawl found
                         into nuclei, with DAST/fuzzing templates ON, so admin
                         paths, API routes and query params get tested — not just
                         the httpx front-door URLs. dos/intrusive/brute-force/
                         destructive/out-of-band stay excluded; --exclude is
                         honoured. OFF by default. Needs --js-scan to have run.
                         DAST runs on app-classified hosts only.
      --crawl-nuclei-max N  Cap TOTAL endpoints fed to nuclei (params-first;
                         default internal 1500, external 600) to bound runtime.
      --crawl-nuclei-per-host N  Cap endpoints PER HOST fed to nuclei (default
                         300; 0 = unlimited) — one busy host can't eat the budget.
      --crawl-nuclei-budget N  Wall-clock cap on the crawl-to-nuclei stage,
                         minutes (default 30; 0 = unbounded). On cutoff nuclei is
                         stopped and the findings so far are kept.
  UDP stage — ON by default on BOTH profiles (v4.15): nmap -sU on hosts with
                         open TCP ports, then read-only follow-ups on what's
                         open — SNMP community (onesixtyone/snmpget), IPMI
                         Cipher-0 auth bypass + version (nmap NSE), NTP monlist
                         (nmap NSE), TFTP exposure. No writes, no brute force,
                         no file transfer. Each positive -> findings.json.
                         internal: --top-ports 50, 180s/host, default community list.
                         external: the same top 50 + 623 (IPMI) if not in it,
                                   --max-rate 100, 180s/host, SNMP 'public' only.
      --no-udp-scan      Turn the UDP stage off (either profile).
      --udp-top-ports N  UDP ports to probe (nmap's top N, default 50; on
                         external 623 is still added).
      --udp-host-timeout N  Per-host nmap --host-timeout for the UDP sweep and
                         follow-ups, seconds (0 = nmap's own).
  net-checks — INTERNAL profile only, ON by default there (v4.12): read-only
                         SMB signing-not-required / NTLM-relay candidate (nxc
                         --gen-relay-list), SMBv1 (deep-scan NSE result reused,
                         nmap only for hosts without one), SMB null AND guest
                         session (medium only if a share other than IPC$ is
                         readable; login-only = info), LDAP anonymous bind
                         (ldapsearch rootDSE). No writes, no spraying. Never run
                         on external (exposed 445/389 is flagged by svc-checks).
      --no-net-checks    Turn net-checks off (internal; no-op on external).
      --net-host-timeout N  Per-host hard timeout for each SMB/LDAP check,
                         seconds (default 60; 0 = none).
      --snmp-community-file <f>  Community-string list for the SNMP check
                         (default: internal a small built-in list of published
                         defaults; external 'public' only). Given, it is used on
                         both profiles.
      --svc-checks on|off  Unauthenticated service checks (v4.13), BOTH profiles,
                         ON by default. Triggered only by ports nmap already found
                         open. One READ-ONLY check per service, at most one
                         anonymous/empty-credential attempt, no brute force, no
                         writes: MySQL/MSSQL empty password, Redis/MongoDB no-auth,
                         Elasticsearch open, NFS exports, anonymous FTP, VNC
                         no-auth, RDP without NLA, Docker API, Kubernetes anonymous
                         API, kubelet, etcd, and SSH weak algorithms. External uses
                         gentler nmap timing. Each positive becomes a finding.
      --no-svc-checks    Same as --svc-checks off.
      --svc-host-timeout N  Per-check hard timeout, seconds (default 60; 0 = none).
      --dns-checks on|off  DNS & email hygiene + subdomain takeover (v4.13),
                         EXTERNAL profile only, ON whenever --domains is passed
                         (skips cleanly without it). Read-only DNS lookups: SPF
                         missing/weak/+all, DMARC missing or p=none, DKIM on common
                         selectors, AXFR zone transfer per authoritative NS, and
                         dangling CNAMEs to claimable third-party services
                         (confirmed with nuclei takeover templates when available).
      --no-dns-checks    Same as --dns-checks off.
      --bucket-checks on|off  Cloud storage exposure (v4.13), EXTERNAL profile
                         only, ON whenever --domains is passed. Builds candidate
                         bucket names from the client/domains + common suffixes and
                         makes UNAUTHENTICATED read/list-only checks against AWS S3,
                         Azure Blob and GCS, classifying each public-listable /
                         exists-private / not-found. No download, no writes. EVERY
                         bucket finding is marked "verify ownership before
                         reporting" (a matching name may belong to a third party).
      --no-bucket-checks Same as --bucket-checks off.
      --bucket-max N     Cap on candidate bucket names generated (default 120).
      --owner-check on|off|strict  Target-ownership check (v4.18; ON external,
                         off internal). Before any packet is sent, each public
                         target IP (and each IP a hostname target resolves to)
                         is looked up in the regional registries (RDAP, whois
                         fallback) — the targets are never contacted. Flags
                         CDN/cloud/hosting space and IPs registered to another
                         organisation; results go to the report. strict stops
                         the run if an IP is registered to someone other than
                         --owner, or its owner can't be looked up.
      --owner "NAME[,NAME]"  The client's registered organisation name(s), e.g.
                         "Acme Ltd,ACME-NET" (case/punctuation ignored).
                         Without it the check lists owners but can't compare.
      --owner-max N      Cap on registry lookups per run (default 100; one
                         lookup covers a whole registered block).
      --content-scan on|off  Content discovery (OFF by default, both profiles):
                         feroxbuster brute-forces unlinked paths on live in-scope
                         web hosts (appliance/parked hosts skipped, one host per
                         identical-fingerprint cluster). Rate-limited per profile,
                         per-host time limit, recursion cap, wildcard/soft-404
                         filtering, --exclude honoured. Notable 200s (.git, config,
                         backups, debug) become unverified findings; all hits are
                         report leads; page-like hits feed --crawl-to-nuclei.
      --content-wordlist F  Wordlist (default dirb common.txt under
                         /usr/share/wordlists/dirb/ or /usr/share/dirb/wordlists/,
                         falling back to SecLists' copy of common.txt).
      --content-ext LIST Extensions appended to each word (default
                         php,asp,aspx,jsp,txt,bak,old,zip,config).
      --content-depth N  Recursion depth (default 2).
      --content-rate N   Requests/s per directory (profile: internal 100, external 20).
      --content-time N   Per-host time limit in minutes (profile: internal 15, external 10).
      --content-max-hosts N  Cap on hosts brute-forced (default 50).
      --cms-scan on|off  CMS deep scan (ON by default, both profiles; runs only
                         when httpx fingerprints a CMS). Sites httpx
                         fingerprinted as WordPress run WPScan (core/plugins/themes/
                         users), Drupal runs droopescan. Joomla stays with nuclei's
                         joomla templates. WPScan vulnerability data needs a free
                         API token: WPSCAN_API_TOKEN in a private (chmod 600)
                         key.config, or the WPSCAN_API_TOKEN environment variable.
                         The token is passed through a private option file, never
                         on the command line. No password attacks.
      --cms-max-sites N  Cap on CMS sites scanned (default 20, WordPress first).
      --cms-aggressive   WPScan "mixed" detection: also probe paths of known-
                         vulnerable plugins/themes (thousands of requests; loud).
      --skip-httpx       Skip the httpx stage (feed all open targets to nuclei)
      --skip-gowitness   Skip the gowitness screenshot stage
      --skip-nuclei      Skip the nuclei stage (just build target lists)
      --skip-summary     Skip building the consolidated client report
      --nvd-cves         Look up saved versioned CPEs online during reporting
                         (off by default). Uses optional NVD_API_KEY credentials
                         from a private key.config beside the scripts first.
      --skip-tls         Skip the TLS & security-header checks
      --tls-ciphers      Also enumerate insecure/weak cipher suites per TLS
                         port (tlsx -ce; ~30s and dozens of handshakes per
                         port, so opt-in). Default: protocol versions, the
                         negotiated cipher and the certificate only.
      --diff <ts>        Compare with this earlier run of the same client
                         (its YYYYMMDD_HHMMSS). Default: the newest earlier run.
                         The diff is now keyed on a stable per-finding
                         fingerprint (rule + host + path/param-names), so it
                         shows New / Still observed / No longer observed across runs.
      --no-diff          Don't compare with an earlier run.

  Report branding / templating (all optional; sane defaults when unset):
      --engagement <s>   Report title / engagement name (default: the client).
      --client-name <s>  Client display name on the cover (default: the client).
      --assessor <s>     Assessor / firm name shown on the cover.
      --scope-summary <s> One-line human scope description for the cover.
      --report-config <f> key=value file supplying any of the above (plus
                         methodology_note). Explicit flags win over the file.
                         Keys: engagement, client_name, assessor,
                         scope_summary, methodology_note (# comments allowed).
                         The report always includes an auto-generated executive
                         summary (posture + top risks), a per-finding evidence
                         bundle (evidence/<id>.txt + screenshots), a canonical
                         findings.json, and a methodology appendix.
      --resume           Continue the most recent run for this client: skip
                         every step that FINISHED (nmap phases, httpx, gowitness,
                         each nuclei group/pass, verification, report). A step
                         that was interrupted mid-way is re-run, not trusted.
      --force [stage]    Redo everything, or just one stage: nmap | httpx |
                         gowitness | nuclei | subs | subs-web | tls |
                         owner-check | summary
                         (repeatable; subs also redoes subs-web)
      --install-deps     Install missing tools, then run (alias: --setup).
      --setcap-nmap      With --install-deps: grant nmap cap_net_raw so SYN (-sS),
                         OS detection (-O) and full UDP work WITHOUT root. nmap is
                         usually a shared system binary, so any local user could
                         then raw-scan with it, and an nmap apt-upgrade drops the
                         capability (re-run to re-apply). Opt-in; off by default.
      --no-pin           With --install-deps: install the Go-based scanners at
                         @latest instead of the pinned, reproducible version set.
                         By default each scanner (nuclei/httpx/gowitness/tlsx/
                         katana/subfinder/dnsx/naabu) installs at a known-good tag;
                         override one with R3_PIN_<NAME>=vX.Y.Z (e.g.
                         R3_PIN_NAABU=v2.8.0). assetfinder is always @latest (its
                         only release predates Go modules). Pins apply only to a
                         FRESH install — a tool already on PATH is left as-is.
      --template-max-age N  Warn if the nuclei-templates set is older than N days
                         (default 14; 0 disables). Run 'nuclei -ut' to refresh.
                         Installs **python3 FIRST (required)** via the detected
                         package manager — the report, findings.json and all
                         parsing need it; if it can't be installed you're told
                         loudly. Then nmap via apt, Go via apt, then httpx +
                         nuclei + gowitness + tlsx + katana via 'go install',
                         trufflehog from a pinned, SHA256-verified release
                         tarball, and Chromium for gowitness (apt chromium /
                         chromium-browser, or dnf, yum, zypper, pacman, brew).
                         Also installs and configures the internal-check tools
                         (v4.12): netexec (nxc) — the only Python tool, always
                         ISOLATED via pipx or a dedicated venv (R3_VENV_DIR),
                         never system pip; if the venv module is missing it is
                         installed (python3-venv / python3-full) and the venv is
                         retried — plus onesixtyone, net-snmp (snmpget),
                         ldap-utils (ldapsearch), and confirms the nmap NSE
                         scripts the UDP/net stages use. Can be used alone (no
                         scope) to set up. A normal scan never installs anything;
                         at scan time a missing OPTIONAL tool makes only its own
                         check skip (with a logged note).
      --go-bin <dir>     Extra Go bin dir to search first for the tools
                         (on top of \$GOBIN, \$(go env GOPATH)/bin, and the
                         detected user's ~/go/bin — all auto-added to PATH at
                         startup; home is detected, not assumed to be /root).
  -h, --help             Show this help

Binary overrides (env or PATH/Go bin dirs are used by default):
  NMAP_BIN=<path>        Use this exact nmap
  NAABU_BIN=<path>       Use this exact naabu (phase-2 port engine)
  HTTPX_BIN=<path>       Use this exact httpx     (e.g. /root/go/bin/httpx)
  NUCLEI_BIN=<path>      Use this exact nuclei    (e.g. /root/go/bin/nuclei)
  GOWITNESS_BIN=<path>   Use this exact gowitness (e.g. /root/go/bin/gowitness)
  TLSX_BIN=<path>        Use this exact tlsx      (e.g. /root/go/bin/tlsx)
  KATANA_BIN=<path>      Use this exact katana    (e.g. /root/go/bin/katana)
  TRUFFLEHOG_BIN=<path>  Use this exact trufflehog
  NXC_BIN=<path>         Use this exact netexec/nxc (SMB signing/null-session checks).
                         Else resolved from the pipx/venv install (never system pip).
  R3_VENV_DIR=<dir>      Where --install-deps puts netexec's dedicated virtualenv
                         when pipx is absent (default ~/.r3conforg3/venv)
  ONESIXTYONE_BIN=<path> Use this exact onesixtyone (SNMP community check)
  SNMPGET_BIN=<path>     Use this exact snmpget     (SNMP check fallback)
  LDAPSEARCH_BIN=<path>  Use this exact ldapsearch  (LDAP anonymous-bind check)
  CHROME_PATH=<path>     Browser gowitness uses (default: chromium, chromium-browser,
                         google-chrome … on PATH). None found = gowitness skipped.

NVD credentials (used only with --nvd-cves):
  Copy key.config.example to key.config beside the scripts, set permissions
  with chmod 600 key.config, and uncomment NVD_API_KEY= before adding the key.
  R3CONFORG3_KEY_CONFIG=<path>  Use another private config file.
  NVD_API_KEY                  Fallback if the file has no usable key.

SAFETY: scope must be authorized. nuclei always runs a safe profile:
  low..critical severities by default (info opt-in); http,tcp,ssl,dns; fuzzing/dos/intrusive/
  brute-force/oast EXCLUDED; no out-of-band (-ni); DAST off (-dast=false).
  default-login: ON on both profiles (override with --no-default-login /
  --default-login). With --dl-scan on (the default on both profiles)
  it is a dedicated panel-scoped stage — only tech httpx fingerprinted, one
  nuclei run per host, stop-at-first-match — not part of the blanket pass.
  NOTE: default-login attempts real logins and CAN LOCK OUT accounts where a
  lockout policy is in effect — the risk is higher on internet-facing auth,
  which is why external disables it by default. Confirm before enabling.
  gowitness drives a headless browser against each web service (loads the page,
  runs its JS, saves a screenshot) — expect connections from this host to every
  web target. Authorized scope only.
  TLS & header checks are passive: one TLS handshake per protocol version per
  port (tlsx), and the response headers httpx already fetched (no extra HTTP
  requests). They use the profile's concurrency (internal 25, external 10).
  JS & secret sweep (--js-scan; v4.8): katana crawls live in-scope sites and
  fetches their JavaScript; trufflehog scans it for leaked secrets. It is
  READ-ONLY (no fuzzing) and same-origin only, but the crawl DOES generate
  normal HTTP traffic to the targets. Secrets are NOT live-verified unless
  --js-verify is given (that makes outbound requests to the credential
  providers). ON by default on BOTH profiles; external crawls at a gentler rate
  (40 req/s, concurrency 4 vs internal 120 / 10). Disable with --no-js-scan for
  a stealthy or tightly-scoped job.
  crawl-to-nuclei (--crawl-to-nuclei; v4.8, OFF by default): feeds crawled
  endpoints into nuclei with DAST/fuzzing templates ENABLED. This sends crafted
  requests to those endpoints — dos/intrusive/brute-force/destructive/oast stay
  excluded and --exclude is honoured, but enable it only on authorized scope.
  UDP stage (both profiles, v4.15) + net-checks (internal only): READ-ONLY
  enumeration. UDP: a top-ports sweep with SNMP-community / IPMI-cipher-zero /
  NTP-monlist / TFTP-exposure follow-ups; external is gentler (top 50 + 623,
  100 pps, SNMP 'public' only). net-checks: SMB-signing / SMBv1 / null-session /
  LDAP-anon posture. No writes, no password spraying, no brute force, no file
  transfer. Off switches: --no-udp-scan, --no-net-checks. Missing optional tools
  make only their own check skip.

What runs by default, per profile (any flag above overrides):
  Stage                         internal   external
  nmap / httpx / gowitness        on         on       (host discovery off on external: -Pn enforced)
  JS & secret sweep (--js-scan)   ON         ON       (passive/read-only; external crawls gentler: 40 req/s, conc 4)
  default-login (--dl-scan)       ON         ON       (real logins; lockout risk higher externally — --no-default-login to disable)
  nuclei (safe profile)           on         on       (no fuzz/dos/intrusive/brute-force/oob ever)
  crawl-to-nuclei / DAST          OFF        OFF      <- OPT-IN. You MUST pass --crawl-to-nuclei on.
  UDP scan + follow-ups           ON         ON       (read-only SNMP/IPMI/NTP/TFTP; external: top 50+623, 100 pps, SNMP 'public' only)
  SMB/LDAP net-checks             ON         never    (internal-only; read-only signing/SMBv1/null/anon-bind)
  TLS & header checks             on         on
  So: a normal run does NOT fuzz. DAST only happens if you explicitly ask for it.
  The JS sweep is passive but generates crawl traffic; --no-js-scan turns it off.

EXAMPLES:
  # 0) First time only — install the scanners (httpx, nuclei, gowitness, tlsx,
  #    katana, trufflehog) + Chromium, then update nuclei templates.
  $0 --install-deps && nuclei -ut

  # 1) Plain INTERNAL scan (the common case; safe defaults, no fuzzing).
  #    JS sweep + default-login ON, DAST OFF.
  $0 -c acme --interface en0 --targets scope.txt

  #    …or pass targets straight on the command line:
  $0 -c acme --interface en0 10.0.0.0/24 10.1.2.5 intranet.acme.local

  # 2) EXTERNAL scan (quieter/slower; JS sweep ON but gentle, default-login ON).
  $0 -c acme --interface en0 --external --targets public_ips.txt
  #    With passive subdomain discovery for owned domains:
  $0 -c acme --interface en0 --external --domains acme.com,acme.net --targets public_ips.txt

  # 3) Turn ON the optional DAST pass (crawl-to-nuclei). Needs the JS sweep to
  #    run (on by default internally). Sends crafted requests — authorized only.
  $0 -c acme --interface en0 --targets scope.txt --crawl-to-nuclei on

  # 4) Re-use existing nmap XML (skip the nmap stage entirely).
  $0 -c acme --interface en0 -i acme_nmap.xml

  # 5) RESUME the latest run for a client (skips already-finished stages).
  $0 -c acme --interface en0 --targets scope.txt --resume
  #    Force a full redo, or redo one stage:
  $0 -c acme --interface en0 --targets scope.txt --force          # everything
  $0 -c acme --interface en0 --targets scope.txt --force nuclei   # just the nuclei stage

  # 6) Honour a do-not-touch list at EVERY stage (fragile hosts, out-of-scope).
  $0 -c acme --interface en0 --targets scope.txt --exclude donottouch.txt

  # 7) Tame a huge/slow environment (all optional — sane defaults already apply):
  $0 -c acme --interface en0 --targets scope.txt --js-budget 20 --crawl-nuclei-budget 15

  # 8) Hand-in-quality report: brand the cover and add a methodology note.
  $0 -c acme --interface en0 --targets scope.txt \
     --engagement "Acme Q4 External Pentest" --client-name "Acme Corporation" \
     --assessor "Your Firm" \
     --scope-summary "Public /24 and acme.com subdomains"
  #    …or keep it in a reusable file (flags still override individual keys):
  $0 -c acme --interface en0 --targets scope.txt --report-config acme.cfg

Each new run writes its stage folders under <out>/<client>_<timestamp>/. The consolidated
report.html/.md, the canonical findings.json, the per-finding evidence/ bundle,
CSV/XLSX exports, the run diff, debug.log and activity.log (always-on SOC audit
trail: every command with timestamp, source IP, target and exit code) are in
<client>_summary_<ts>/.

Run 'nuclei -ut' once before your first run to update templates.
EOF
}

# ----------------------------------------------------------------------------
# v4.17: Config files and modes
# ----------------------------------------------------------------------------
# An engagement config file holds "key = value" lines, where key is a long flag
# name without the dashes (profile = external, targets = ips.txt). The file is
# READ AS DATA, never sourced or eval'd: each known key is turned into the
# matching flag, unknown keys stop the run, and run-control flags (resume,
# force, dry-run, install-deps, ...) are refused — they belong on the command
# line. Relative file paths are taken from the config file's own folder.
#
# --mode picks a stage bundle on top of the profile. It is expanded into the
# same flags a user could type, placed FIRST, so the order of precedence is:
#   command-line flags  >  config file  >  --mode bundle  >  --profile defaults
# (later flags win in the parser; the profile only fills knobs nobody set).
#
# Value-taking keys (passed as "--key value").
CFG_VALUES=" client engagement client-name assessor scope-summary report-config input output targets interface domains domains-file profile mode web-ports rl conc bulk nuclei-stall nuclei-max-time nmap-stats nuclei-tech nuclei-verify exclude httpx-ports nuclei-scope nuclei-severity httpx-rl dl-scan dl-max-host-errors dl-max-panels js-scan js-depth js-budget js-max-sites js-max-pages js-rate-limit js-concurrency js-host-timeout js-max-files-per-host js-trufflehog-timeout crawl-to-nuclei crawl-nuclei-max crawl-nuclei-per-host crawl-nuclei-budget udp-scan net-checks udp-top-ports udp-host-timeout net-host-timeout snmp-community-file svc-checks svc-host-timeout dns-checks bucket-checks content-scan content-wordlist content-ext content-depth content-rate content-time content-max-hosts cms-scan cms-max-sites owner-check owner owner-max bucket-max port-engine naabu-rate naabu-retries naabu-recheck deep-max-groups timing min-rate max-rate max-retries host-timeout min-hostgroup diff template-max-age go-bin "
# Keys whose value is a file to read: a relative path is resolved against the
# config file's folder (command-line paths stay relative to where you run it).
CFG_PATHS=" input targets exclude domains-file snmp-community-file content-wordlist report-config "
# Run-control flags: never accepted from a config file.
CFG_DENY=" config force resume dry-run install-deps setup setcap-nmap no-pin help show-plan expand-config from-config "
# on/off keys: key:<flag for on>:<flag for off> (an empty flag = nothing to pass).
CFG_BOOLS="default-login:--default-login:--no-default-login
nse:--nse:--no-nse
pn:--pn:--discovery
tcp-all:--tcp-all:--no-tcp-all
scripts:--scripts:--no-scripts
os:--os:
tls-ciphers:--tls-ciphers:--no-tls-ciphers
nvd-cves:--nvd-cves:--no-nvd-cves
nuclei-auto:--nuclei-auto:
js-verify:--js-verify:
js-vendor-skip::--no-js-vendor-skip
cms-aggressive:--cms-aggressive:
allow-public:--allow-public:
allow-private:--allow-private:
skip-httpx:--skip-httpx:
skip-gowitness:--skip-gowitness:
skip-nuclei:--skip-nuclei:
skip-tls:--skip-tls:
skip-summary:--skip-summary:
no-diff:--no-diff:"

cfg_trim() { local s="$1"; s="${s#"${s%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"; printf '%s' "$s"; }
cfg_has() { case "$2" in *" $1 "*) return 0 ;; esac; return 1; }   # cfg_has <word> <" list ">
# cfg_bool_entry <key> -> prints "onflag:offflag"; rc 1 if <key> is not an on/off key.
cfg_bool_entry() {
  local line
  while IFS= read -r line; do
    [ "${line%%:*}" = "$1" ] && { printf '%s\n' "${line#*:}"; return 0; }
  done <<EOF
$CFG_BOOLS
EOF
  return 1
}
# cfg_flag_to_bool <--flag> -> prints "key = on|off"; rc 1 if not an on/off flag.
cfg_flag_to_bool() {
  local line k rest on off
  while IFS= read -r line; do
    k="${line%%:*}"; rest="${line#*:}"; on="${rest%%:*}"; off="${rest#*:}"
    if [ -n "$on" ] && [ "$1" = "$on" ]; then printf '%s = on\n' "$k"; return 0; fi
    if [ -n "$off" ] && [ "$1" = "$off" ]; then printf '%s = off\n' "$k"; return 0; fi
  done <<EOF
$CFG_BOOLS
EOF
  return 1
}
cfg_abs() {   # cfg_abs <path> <base dir>
  # shellcheck disable=SC2088  # matching a literal "~/" prefix on purpose
  case "$1" in
    "~/"*) printf '%s/%s' "$HOME" "${1#\~/}" ;;
    /*)    printf '%s' "$1" ;;
    *)     printf '%s/%s' "$2" "$1" ;;
  esac
}

# cfg_load <file>: append the file's settings, as flags, to CFG_ARGS (targets
# to CFG_TARGETS). Dies with the file name and line number on any bad line.
CFG_ARGS=(); CFG_TARGETS=()
cfg_load() {
  local f="$1" dir n=0 line k v b on off lv t
  local _ts=()
  [ -f "$f" ] && [ -r "$f" ] || die "Config file not found or unreadable: $f"
  dir="$(cd "$(dirname -- "$f")" && pwd)" || die "Cannot resolve the folder of config file: $f"
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n+1))
    line="${line%$'\r'}"
    [ "$n" -eq 1 ] && line="${line#$'\xef\xbb\xbf'}"     # tolerate a UTF-8 BOM
    line="$(cfg_trim "$line")"
    case "$line" in ''|'#'*|';'*|'['*) continue ;; esac
    case "$line" in *=*) ;; *) die "$f line $n: expected 'key = value', got: $line" ;; esac
    k="$(cfg_trim "${line%%=*}")"; v="$(cfg_trim "${line#*=}")"
    case "$v" in *[[:space:]]'#'*) v="$(cfg_trim "${v%%[[:space:]]#*}")" ;; esac   # trailing "  # comment"
    case "$v" in
      \"*\") v="${v#\"}"; v="${v%\"}" ;;
      \'*\') v="${v#\'}"; v="${v%\'}" ;;
    esac
    k="$(printf '%s' "$k" | tr 'A-Z_' 'a-z-')"; k="${k#--}"
    case "$k" in exclude-file) k=exclude ;; client-name|client) : ;; esac
    [ -n "$k" ] || die "$f line $n: missing key before '='."
    if cfg_has "$k" "$CFG_DENY"; then
      die "$f line $n: '$k' can't be set in a config file — pass --$k on the command line."
    fi
    if [ "$k" = target ]; then
      [ -n "$v" ] || die "$f line $n: 'target' needs a value (an IP, CIDR or hostname)."
      IFS=', ' read -r -a _ts <<< "$v"
      for t in ${_ts[@]+"${_ts[@]}"}; do [ -n "$t" ] && CFG_TARGETS+=("$t"); done
      continue
    fi
    if b="$(cfg_bool_entry "$k")"; then
      on="${b%%:*}"; off="${b#*:}"
      lv="$(printf '%s' "$v" | tr 'A-Z' 'a-z')"
      case "$lv" in
        on|yes|true|1)  if [ -n "$on" ];  then CFG_ARGS+=("$on");  fi ;;
        off|no|false|0) if [ -n "$off" ]; then CFG_ARGS+=("$off"); fi ;;
        *) die "$f line $n: '$k' must be on or off (got: $v)" ;;
      esac
      continue
    fi
    if cfg_has "$k" "$CFG_VALUES"; then
      [ -n "$v" ] || die "$f line $n: '$k' needs a value."
      if cfg_has "$k" "$CFG_PATHS"; then v="$(cfg_abs "$v" "$dir")"
      elif [ "$k" = output ]; then v="$(cfg_abs "$v" "$START_PWD")"
      fi
      CFG_ARGS+=("--$k" "$v")
      continue
    fi
    die "$f line $n: unknown setting '$k'. Use a long flag name without the dashes (for example: profile = external). See 'Config files and modes' in docs/usage.md."
  done < "$f"
}

# mode_args <mode>: the flag bundle for a mode, into MODE_ARGS. These are
# ordinary flags, so anything typed on the command line or set in the config
# overrides them. Rates are only ever LOWERED by a mode (stealth); no mode
# raises a profile's rate limits. No mode turns on crawl-to-nuclei (DAST):
# that is always your own explicit --crawl-to-nuclei on. thorough's content
# discovery is asked for separately (see the confirm step after parsing).
MODE_ARGS=()
# shellcheck disable=SC2054  # medium,high,critical is one comma-separated value
mode_args() {
  case "$1" in
    quick)    MODE_ARGS=(--js-scan off --udp-scan off --no-default-login --dl-scan off --cms-scan off
                         --nuclei-severity medium,high,critical) ;;
    standard) MODE_ARGS=() ;;
    thorough) MODE_ARGS=(--tcp-all --scripts --udp-top-ports 100 --js-depth 3 --nuclei-scope split
                         --tls-ciphers --nvd-cves) ;;
    stealth)  MODE_ARGS=(--naabu-rate 200 --timing 2 --rl 10 --httpx-rl 20
                         --js-scan off --udp-scan off --no-default-login --dl-scan off --cms-scan off
                         --svc-checks off --net-checks off --dns-checks off --bucket-checks off) ;;
    *) die "--mode must be quick, standard, thorough or stealth (got: ${1:-<missing>})" ;;
  esac
}

# Pre-pass: pull out --config / a bare *.conf first argument, load it, find the
# mode (last --mode wins: command line over config), then rebuild "$@" as
#   <mode bundle> <config flags> <config targets> <command-line args>
EXPAND_ONLY=0
_cli=()
if [ $# -gt 0 ]; then
  case "$1" in
    -*) : ;;
    *.conf|*.cfg) if [ -f "$1" ]; then CONFIG_FILE="$1"; shift; fi ;;
  esac
fi
while [ $# -gt 0 ]; do
  case "$1" in
    --config)
      case "${2:-}" in ''|-*) die "--config needs a file." ;; esac
      [ -z "$CONFIG_FILE" ] || die "Only one config file per run (got $CONFIG_FILE and $2)."
      CONFIG_FILE="$2"; shift 2 ;;
    --expand-config) EXPAND_ONLY=1; shift ;;        # internal (used by the TUI)
    --from-config)   # internal: a config the TUI already expanded, up to --end-config
      CONFIG_LABEL="${2:-}"; shift 2
      while [ $# -gt 0 ] && [ "$1" != --end-config ]; do CFG_ARGS+=("$1"); shift; done
      [ $# -gt 0 ] && shift ;;
    *) _cli+=("$1"); shift ;;
  esac
done
[ -n "$CONFIG_FILE" ] && cfg_load "$CONFIG_FILE"
[ -n "$CONFIG_FILE" ] && CONFIG_LABEL="$(cfg_abs "$CONFIG_FILE" "$START_PWD")"
CONFIG_LABEL="${CONFIG_LABEL:-}"

if [ "$EXPAND_ONLY" -eq 1 ]; then
  # Print the expanded arguments, NUL-separated, for the TUI; it then starts
  # the engine with them (so both read the config through this one parser).
  if [ -n "$CONFIG_LABEL" ]; then
    printf '%s\0%s\0' --from-config "$CONFIG_LABEL"
    for _t in ${CFG_ARGS[@]+"${CFG_ARGS[@]}"} ${CFG_TARGETS[@]+"${CFG_TARGETS[@]}"}; do printf '%s\0' "$_t"; done
    printf '%s\0' --end-config
  fi
  for _t in ${_cli[@]+"${_cli[@]}"}; do printf '%s\0' "$_t"; done
  exit 0
fi

_all=( ${CFG_ARGS[@]+"${CFG_ARGS[@]}"} ${_cli[@]+"${_cli[@]}"} )
_i=0
while [ "$_i" -lt "${#_all[@]}" ]; do
  if [ "${_all[$_i]}" = "--mode" ]; then
    MODE="${_all[$((_i+1))]:-}"
    if [ "$_i" -lt "${#CFG_ARGS[@]}" ]; then MODE_SRC="config"; else MODE_SRC="command line"; fi
  fi
  _i=$((_i+1))
done
mode_args "$MODE"
MODE_N=${#MODE_ARGS[@]}
set -- ${MODE_ARGS[@]+"${MODE_ARGS[@]}"} ${CFG_ARGS[@]+"${CFG_ARGS[@]}"} ${CFG_TARGETS[@]+"${CFG_TARGETS[@]}"} ${_cli[@]+"${_cli[@]}"}
unset _all _i _t

# SAVE_ARGS records every user setting the parser accepts (not the mode bundle),
# one entry per flag ("--flag" or "--flag<US>value"), for <summary>/run.conf.
SAVE_ARGS=(); TOK_POS=0; US=$'\x1f'
# v4.21: which setting turned each stage on/off ("stage=source: flag;" …), for
# the report's coverage reasons. Source: "mode <name>", "config file", "command line".
STAGE_ORIGIN=""

# ----------------------------------------------------------------------------
# Parse args
# ----------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  argument="$1"
  argument_value="${2:-}"
  argument_count=$#
  case "$1" in
    -c|--client)    CLIENT="${2:-}"; shift 2 ;;
    --engagement)     ENGAGEMENT="${2:-}"; shift 2 ;;
    --client-name)    CLIENT_DISPLAY="${2:-}"; shift 2 ;;
    --assessor)       ASSESSOR="${2:-}"; shift 2 ;;
    --scope-summary)  SCOPE_SUMMARY="${2:-}"; shift 2 ;;
    --report-config)  REPORT_CONFIG="${2:-}"; shift 2 ;;
    -i|--input)     INPUT_XML="${2:-}"; shift 2 ;;
    -o|--output)    OUT_DIR="${2:-}"; shift 2 ;;
    --targets)      TARGETS_FILE="${2:-}"; shift 2 ;;
    --interface)    case "${2:-}" in ''|-*) die "--interface requires an interface name." ;; esac
                    SCAN_INTERFACE="$2"; shift 2 ;;
    --domains)
      case "${2:-}" in ''|-*) die "--domains requires a domain list." ;; esac
      shift                                  # drop the flag itself
      _spec="${1:-}"; [ $# -gt 0 ] && shift
      # Tolerate "x.com, y.com" (a space after the comma splits argv into
      # separate tokens): keep absorbing the next token while the spec so far
      # ends with a comma, or the next token begins with one.
      while [ $# -gt 0 ]; do
        case "$1" in -*) break ;; esac
        case "$_spec" in *,) _spec="$_spec$1"; shift; continue ;; esac
        case "$1" in     ,*) _spec="$_spec$1"; shift; continue ;; esac
        break
      done
      add_domains "$_spec" ;;
    --domains-file)
      [ -n "${2:-}" ] && [ -f "$2" ] || die "--domains-file not found: ${2:-<missing>}"
      while IFS= read -r _dl; do _dl="${_dl%%#*}"; add_domains "$_dl"; done < "$2"
      shift 2 ;;
    --profile)      PROFILE="${2:-}"; shift 2 ;;
    --mode)         case "${2:-}" in quick|standard|thorough|stealth) MODE="$2" ;; *) die "--mode must be quick, standard, thorough or stealth" ;; esac; shift 2 ;;
    --show-plan)    SHOW_PLAN=1; shift ;;
    --internal)     PROFILE="internal"; shift ;;
    --external)     PROFILE="external"; shift ;;
    --web-ports)    WEB_PORTS="${2:-}"; shift 2 ;;
    --rl)           NUC_RL="${2:-}"; SET_NUC_RL=1; shift 2 ;;
    --conc)         NUC_C="${2:-}"; SET_NUC_C=1; shift 2 ;;
    --bulk)         NUC_BS="${2:-}"; SET_NUC_BS=1; shift 2 ;;
    --nuclei-stall)    case "${2:-}" in ''|*[!0-9]*) die "--nuclei-stall needs minutes (0 = off)" ;; esac
                       NUC_STALL_MIN="$2"; shift 2 ;;
    --nuclei-max-time) case "${2:-}" in ''|*[!0-9]*) die "--nuclei-max-time needs minutes (0 = none)" ;; esac
                       NUC_MAX_MIN="$2"; shift 2 ;;
    --nmap-stats)   NMAP_STATS_EVERY="${2:-30s}"; shift 2 ;;
    --nuclei-auto)  NUC_AUTO=1; shift ;;
    --nuclei-tech)  case "${2:-}" in on) NUC_TECH=1 ;; off) NUC_TECH=0 ;; *) die "--nuclei-tech must be on or off" ;; esac; shift 2 ;;
    --nuclei-verify) case "${2:-}" in on) NUC_VERIFY=1 ;; off) NUC_VERIFY=0 ;; *) die "--nuclei-verify must be on or off" ;; esac; shift 2 ;;
    --no-verify)    NUC_VERIFY=0; shift ;;
    --exclude|--exclude-file)
                    [ -n "${2:-}" ] && [ -f "$2" ] || die "--exclude file not found: ${2:-<missing>}"
                    EXCLUDE_FILE="$2"; shift 2 ;;
    --httpx-ports)  case "${2:-}" in all|web) HTTPX_PORTS="$2" ;; *) die "--httpx-ports must be all or web" ;; esac; shift 2 ;;
    --nuclei-scope) case "${2:-}" in split|web|all) NUC_SCOPE="$2" ;; *) die "--nuclei-scope must be split, web or all" ;; esac
                    shift 2 ;;
    --nuclei-severity) NUC_SEV="${2:-}"; [ -n "$NUC_SEV" ] || die "--nuclei-severity needs a list"; shift 2 ;;
    --httpx-rl)     HTTPX_RL="${2:-}"; SET_HTTPX_RL=1; shift 2 ;;
    --default-login)    DEFAULT_LOGIN=1; SET_DEFLOGIN=1; shift ;;
    --no-default-login) DEFAULT_LOGIN=0; SET_DEFLOGIN=1; shift ;;
    --dl-scan)      case "${2:-}" in on) DL_SCAN=1 ;; off) DL_SCAN=0 ;; *) die "--dl-scan must be on or off" ;; esac; SET_DLSCAN=1; shift 2 ;;
    --no-dl-scan)   DL_SCAN=0; SET_DLSCAN=1; shift ;;
    --dl-max-host-errors) case "${2:-}" in ''|*[!0-9]*) die "--dl-max-host-errors needs a number" ;; esac; DL_MHE="$2"; shift 2 ;;
    --dl-max-panels)      case "${2:-}" in ''|*[!0-9]*) die "--dl-max-panels needs a number" ;; esac; DL_MAX="$2"; shift 2 ;;
    --js-scan)      case "${2:-}" in on) JS_SCAN=1 ;; off) JS_SCAN=0 ;; *) die "--js-scan must be on or off" ;; esac; shift 2 ;;
    --no-js-scan)   JS_SCAN=0; shift ;;
    --js-depth)     case "${2:-}" in ''|*[!0-9]*) die "--js-depth needs a number" ;; esac; JS_DEPTH="$2"; shift 2 ;;
    --js-budget)    case "${2:-}" in ''|*[!0-9]*) die "--js-budget needs minutes (a number)" ;; esac; JS_BUDGET_MIN="$2"; shift 2 ;;
    --js-max-sites) case "${2:-}" in ''|*[!0-9]*) die "--js-max-sites needs a number" ;; esac; JS_MAX_SITES="$2"; shift 2 ;;
    --js-max-pages) case "${2:-}" in ''|*[!0-9]*) die "--js-max-pages needs a number" ;; esac; JS_MAX_PAGES="$2"; shift 2 ;;
    --js-rate-limit) case "${2:-}" in ''|*[!0-9]*) die "--js-rate-limit needs a number" ;; esac; JS_RL="$2"; SET_JS_RL=1; shift 2 ;;
    --js-concurrency) case "${2:-}" in ''|*[!0-9]*) die "--js-concurrency needs a number" ;; esac; JS_CONC="$2"; SET_JS_CONC=1; shift 2 ;;
    --js-verify)    JS_VERIFY=1; shift ;;
    --no-js-vendor-skip) JS_VENDOR_SKIP=0; shift ;;
    --js-host-timeout) case "${2:-}" in ''|*[!0-9]*) die "--js-host-timeout needs seconds (a number)" ;; esac; JS_HOST_TIMEOUT="$2"; shift 2 ;;
    --js-max-files-per-host) case "${2:-}" in ''|*[!0-9]*) die "--js-max-files-per-host needs a number" ;; esac; JS_MAX_FILES_HOST="$2"; shift 2 ;;
    --js-trufflehog-timeout) case "${2:-}" in ''|*[!0-9]*) die "--js-trufflehog-timeout needs seconds (a number)" ;; esac; JS_TRUFFLEHOG_TIMEOUT="$2"; shift 2 ;;
    --crawl-to-nuclei) case "${2:-}" in on) CRAWL_TO_NUCLEI=1 ;; off) CRAWL_TO_NUCLEI=0 ;; *) die "--crawl-to-nuclei must be on or off" ;; esac; shift 2 ;;
    --crawl-nuclei-max) case "${2:-}" in ''|*[!0-9]*) die "--crawl-nuclei-max needs a number" ;; esac; CRAWL_NUC_MAX="$2"; SET_CRAWL_MAX=1; shift 2 ;;
    --crawl-nuclei-per-host) case "${2:-}" in ''|*[!0-9]*) die "--crawl-nuclei-per-host needs a number" ;; esac; CRAWL_NUC_PER_HOST="$2"; shift 2 ;;
    --crawl-nuclei-budget) case "${2:-}" in ''|*[!0-9]*) die "--crawl-nuclei-budget needs minutes (a number)" ;; esac; CRAWL_NUC_BUDGET_MIN="$2"; shift 2 ;;
    --udp-scan|--net-checks)
                    # v4.17: on|off form (needed so a --mode bundle can be undone). The bare
                    # pre-v4.15 opt-in form is still refused with the old explanation.
                    case "${2:-}" in
                      on|off) _v=1; [ "$2" = off ] && _v=0
                              if [ "$1" = --udp-scan ]; then UDP_SCAN=$_v; else NET_CHECKS=$_v; fi; shift 2 ;;
                      *) die "$1 was removed in v4.15: UDP and net-checks run by default (net-checks internal only). Use --no-udp-scan / --no-net-checks (or $1 on|off)." ;;
                    esac ;;
    --no-udp-scan)  UDP_SCAN=0; shift ;;
    --udp-top-ports) case "${2:-}" in ''|*[!0-9]*) die "--udp-top-ports needs a number" ;; esac; UDP_TOP="$2"; shift 2 ;;
    --udp-host-timeout) case "${2:-}" in ''|*[!0-9]*) die "--udp-host-timeout needs seconds (a number)" ;; esac; UDP_HOST_TIMEOUT="$2"; shift 2 ;;
    --no-net-checks) NET_CHECKS=0; shift ;;
    --net-host-timeout) case "${2:-}" in ''|*[!0-9]*) die "--net-host-timeout needs seconds (a number)" ;; esac; NET_HOST_TIMEOUT="$2"; shift 2 ;;
    --snmp-community-file) SNMP_COMMUNITY_FILE="${2:-}"; shift 2 ;;
    --svc-checks) case "${2:-}" in on) SVC_CHECKS=1 ;; off) SVC_CHECKS=0 ;; *) die "--svc-checks must be on or off" ;; esac; shift 2 ;;
    --no-svc-checks) SVC_CHECKS=0; shift ;;
    --svc-host-timeout) case "${2:-}" in ''|*[!0-9]*) die "--svc-host-timeout needs seconds (a number)" ;; esac; SVC_HOST_TIMEOUT="$2"; shift 2 ;;
    --dns-checks) case "${2:-}" in on) DNS_CHECKS=1 ;; off) DNS_CHECKS=0 ;; *) die "--dns-checks must be on or off" ;; esac; shift 2 ;;
    --no-dns-checks) DNS_CHECKS=0; shift ;;
    --bucket-checks) case "${2:-}" in on) BUCKET_CHECKS=1 ;; off) BUCKET_CHECKS=0 ;; *) die "--bucket-checks must be on or off" ;; esac; shift 2 ;;
    --no-bucket-checks) BUCKET_CHECKS=0; shift ;;
    --content-scan) case "${2:-}" in on) CONTENT_SCAN=1 ;; off) CONTENT_SCAN=0 ;; *) die "--content-scan must be on or off" ;; esac; CONTENT_SCAN_SET=1; shift 2 ;;
    --content-wordlist) [ -n "${2:-}" ] || die "--content-wordlist needs a file"; CONTENT_WORDLIST="$2"; shift 2 ;;
    --content-ext)  case "${2:-}" in ''|*[!A-Za-z0-9.,_-]*) die "--content-ext needs a comma-separated list like php,txt,bak" ;; esac; CONTENT_EXT="$2"; shift 2 ;;
    --content-depth) case "${2:-}" in ''|*[!0-9]*) die "--content-depth needs a number" ;; esac; CONTENT_DEPTH="$2"; shift 2 ;;
    --content-rate) case "${2:-}" in ''|*[!0-9]*|0) die "--content-rate needs a positive number" ;; esac; CONTENT_RATE="$2"; shift 2 ;;
    --content-time) case "${2:-}" in ''|*[!0-9]*|0) die "--content-time needs a positive number of minutes" ;; esac; CONTENT_TIME_MIN="$2"; shift 2 ;;
    --content-max-hosts) case "${2:-}" in ''|*[!0-9]*) die "--content-max-hosts needs a number" ;; esac; CONTENT_MAX_HOSTS="$2"; shift 2 ;;
    --owner-check)  case "${2:-}" in on|off|strict) OWNER_CHECK="$2" ;; *) die "--owner-check must be on, off or strict" ;; esac; shift 2 ;;
    --owner)        OWNER_NAMES="${2:-}"; [ -n "$OWNER_NAMES" ] || die "--owner needs the client's organisation name(s), comma-separated"; shift 2 ;;
    --owner-max)    case "${2:-}" in ''|*[!0-9]*) die "--owner-max needs a number" ;; esac; OWNER_MAX="$2"; shift 2 ;;
    --cms-scan)     case "${2:-}" in on) CMS_SCAN=1 ;; off) CMS_SCAN=0 ;; *) die "--cms-scan must be on or off" ;; esac; shift 2 ;;
    --cms-max-sites) case "${2:-}" in ''|*[!0-9]*) die "--cms-max-sites needs a number" ;; esac; CMS_MAX="$2"; shift 2 ;;
    --cms-aggressive) CMS_AGGRESSIVE=1; shift ;;
    --bucket-max) case "${2:-}" in ''|*[!0-9]*) die "--bucket-max needs a number" ;; esac; BUCKET_MAX="$2"; shift 2 ;;
    --pn)           NMAP_PN=1; SET_PN=1; shift ;;
    --discovery)    NMAP_PN=0; SET_PN=1; shift ;;
    --tcp-all)      TCP_ALL=1; shift ;;
    --no-tcp-all)   TCP_ALL=0; shift ;;
    --port-engine)  case "${2:-}" in naabu|nmap) PORT_ENGINE="$2" ;; *) die "--port-engine must be naabu or nmap" ;; esac; shift 2 ;;
    --naabu-rate)   case "${2:-}" in ''|*[!0-9]*|0) die "--naabu-rate needs packets/sec (>0)" ;; esac; NAABU_RATE="$2"; SET_NAABU_RATE=1; shift 2 ;;
    --naabu-retries) case "${2:-}" in ''|*[!0-9]*) die "--naabu-retries needs a number" ;; esac; NAABU_RETRIES="$2"; shift 2 ;;
    --naabu-recheck) case "${2:-}" in auto|on|off) NAABU_RECHECK="$2" ;; *) die "--naabu-recheck must be auto, on or off" ;; esac; shift 2 ;;
    --deep-max-groups) case "${2:-}" in ''|*[!0-9]*|0) die "--deep-max-groups needs a number (>0)" ;; esac; DEEP_MAX_GROUPS="$2"; shift 2 ;;
    --scripts)      NMAP_SCRIPTS=1; shift ;;
    --no-scripts)   NMAP_SCRIPTS=0; shift ;;
    --os)           NMAP_OS=1; shift ;;
    --nse)          NMAP_NSE=1; SET_NSE=1; shift ;;
    --no-nse)       NMAP_NSE=0; SET_NSE=1; shift ;;
    --allow-public)  ALLOW_PUBLIC=1; shift ;;
    --allow-private) ALLOW_PRIVATE=1; shift ;;
    --resume)       RESUME=1; shift ;;
    --skip-summary) SKIP_SUMMARY=1; shift ;;
    --nvd-cves)      NVD_CVES=1; shift ;;
    --no-nvd-cves)   NVD_CVES=0; shift ;;
    --force)
      case "${2:-}" in
        nmap|parse|httpx|gowitness|nuclei|subs|subs-web|tls|content-scan|cms-scan|owner-check|summary|all)
          FORCE_STAGES="$FORCE_STAGES ${2}"; shift 2 ;;
        *) FORCE_STAGES="all"; shift ;;
      esac ;;
    --dry-run)      DRY_RUN=1; shift ;;
    --timing)       NMAP_TIMING="-T${2:-4}"; SET_TIMING=1; shift 2 ;;
    --min-rate)     NMAP_MIN_RATE="${2:-}"; shift 2 ;;
    --max-rate)     NMAP_MAX_RATE="${2:-}"; shift 2 ;;
    --max-retries)  NMAP_MAX_RETRIES="${2:-}"; SET_RETRIES=1; shift 2 ;;
    --host-timeout) NMAP_HOST_TIMEOUT="${2:-}"; SET_HOSTTO=1; shift 2 ;;
    --min-hostgroup) NMAP_MIN_HOSTGROUP="${2:-}"; shift 2 ;;
    --skip-httpx)     SKIP_HTTPX=1; shift ;;
    --skip-gowitness) SKIP_GOWITNESS=1; shift ;;
    --skip-nuclei)    SKIP_NUCLEI=1; shift ;;
    --skip-tls)       SKIP_TLS=1; shift ;;
    --tls-ciphers)    TLS_CIPHERS=1; shift ;;
    --no-tls-ciphers) TLS_CIPHERS=0; shift ;;
    --diff)         case "${2:-}" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]_[0-9][0-9][0-9][0-9][0-9][0-9]) DIFF_TS="$2" ;; *) die "--diff needs a run timestamp like 20260101_120000" ;; esac; shift 2 ;;
    --no-diff)      NO_DIFF=1; shift ;;
    --install-deps|--setup) INSTALL_DEPS=1; shift ;;
    --setcap-nmap)  SETCAP_NMAP=1; shift ;;
    --no-pin)       PIN_VERSIONS=0; shift ;;
    --template-max-age) case "${2:-}" in ''|*[!0-9]*) die "--template-max-age needs a number (days; 0=off)" ;; esac; TEMPLATE_MAX_AGE_DAYS="$2"; shift 2 ;;
    --go-bin)       GO_BIN_OVERRIDE="${2:-}"; shift 2 ;;
    -h|--help)      usage; exit 0 ;;
    --)             shift; while [ $# -gt 0 ]; do POSITIONAL+=("$1"); shift; done ;;
    -*)             err "Unknown argument: $1"; usage; exit 1 ;;
    *)              POSITIONAL+=("$1"); shift ;;   # bare target (CIDR/IP/host)
  esac
  [ "$#" -lt "$argument_count" ] || die "$argument requires a value."
  _consumed=$((argument_count - $#))
  if [ "$_consumed" -eq 2 ] && [ "$argument" != -- ]; then
    case "$argument_value" in --*|-c|-i|-o|-h) die "$argument requires a value before $argument_value." ;; esac
  fi
  # Remember user settings (not the --mode bundle) for <summary>/run.conf.
  # Domains and bare targets are saved from DOMAINS / POSITIONAL instead.
  if [ "$TOK_POS" -ge "$MODE_N" ]; then
    case "$argument" in
      --domains|--domains-file|--) : ;;
      -*) if [ "$_consumed" -eq 2 ]; then SAVE_ARGS+=("$argument$US$argument_value"); else SAVE_ARGS+=("$argument"); fi ;;
    esac
  fi
  case "$argument" in
    --skip-httpx) _sk="httpx" ;; --skip-gowitness) _sk="gowitness" ;; --skip-nuclei) _sk="nuclei" ;; --skip-tls) _sk="tls" ;;
    --default-login|--no-default-login|--dl-scan) _sk="default-login" ;; --js-scan) _sk="js-sweep" ;;
    --crawl-to-nuclei) _sk="crawl-nuclei" ;; --udp-scan) _sk="udp-scan" ;; --net-checks) _sk="net-checks" ;;
    --svc-checks) _sk="svc-checks" ;; --dns-checks) _sk="dns-checks" ;; --bucket-checks) _sk="bucket-checks" ;;
    --content-scan) _sk="content-scan" ;; --cms-scan) _sk="cms-scan" ;; --owner-check) _sk="owner-check" ;;
    *) _sk="" ;;
  esac
  if [ -n "$_sk" ]; then
    if [ "$TOK_POS" -lt "$MODE_N" ]; then _so="mode $MODE"
    elif [ "$TOK_POS" -lt $((MODE_N + ${#CFG_ARGS[@]})) ]; then _so="config file"
    else _so="command line"; fi
    _sf="$argument"; [ "$_consumed" -eq 2 ] && _sf="$argument $argument_value"
    STAGE_ORIGIN="$STAGE_ORIGIN$_sk=$_so: $_sf;"
  fi
  TOK_POS=$((TOK_POS + _consumed))
done

# Fill profile-controlled defaults for any knob the user didn't set explicitly.
# (Dies on an unknown --profile.) Internal keeps current behavior.
apply_profile
if [ "$OWNER_CHECK" = strict ] && [ -z "$OWNER_NAMES" ]; then
  die "--owner-check strict needs --owner \"<client organisation name>\" to compare each registration against."
fi
# stealth: gentler TLS handshakes too (tlsx is profile-set, not a flag). Only
# ever lowers: the external profile's 200ms delay is kept, never shortened.
if [ "$MODE" = stealth ]; then
  [ "$TLSX_C" -gt 5 ] && TLSX_C=5
  [ -n "$TLSX_DELAY" ] || TLSX_DELAY="200ms"
fi

# Passive subdomain discovery: external profile + --domains only.
#   - --domains with the INTERNAL profile is a HARD ERROR (not ignored).
#   - It runs automatically when --domains is given on the external profile.
#   - Seeds are EXACTLY the --domains values (scope FQDNs are never seeds).
if [ "${#DOMAINS[@]}" -gt 0 ]; then
  if [ "$PROFILE" = "internal" ]; then
    die "--domains is only valid with --profile external (passive subdomain discovery is disabled for internal engagements). Re-run with --external, or drop --domains."
  fi
  # De-duplicate the seed list while preserving order.
  _seen=""; _uniq=()
  for _d in "${DOMAINS[@]}"; do
    case " $_seen " in *" $_d "*) : ;; *) _uniq+=("$_d"); _seen="$_seen $_d" ;; esac
  done
  DOMAINS=("${_uniq[@]}")
  SUBS_ENABLED=1
fi

# --show-plan: print what this command would run, then exit (no scanning).
if [ "$SHOW_PLAN" -eq 1 ]; then
  _on() { if [ "$1" -eq 1 ]; then printf 'ON '; else printf 'off'; fi; }
  _ext=0; [ "$PROFILE" = external ] && _ext=1
  echo "R3conForg3 v${VERSION} — plan (nothing is scanned)"
  echo "  profile : $PROFILE"
  echo "  mode    : $MODE ($MODE_SRC)"
  echo "  config  : ${CONFIG_LABEL:-none}"
  echo "  client  : ${CLIENT:-<missing --client>}"
  echo "  scope   : ${TARGETS_FILE:+--targets $TARGETS_FILE }${INPUT_XML:+-i $INPUT_XML }${POSITIONAL[*]:-}"
  [ "${#DOMAINS[@]}" -gt 0 ] && echo "  domains : ${DOMAINS[*]}"
  echo "  stages:"
  printf '    %s  subdomain discovery (subfinder/assetfinder/dnsx)%s\n' "$(_on "${SUBS_ENABLED:-0}")" "$([ "${SUBS_ENABLED:-0}" -eq 1 ] || echo ' — external + --domains only')"
  _oc=0; [ "$OWNER_CHECK" != off ] && _oc=1
  printf '    %s  target ownership check (registry lookup%s%s)\n' "$(_on $_oc)" \
    "$([ -n "$OWNER_NAMES" ] && printf ', owner: %s' "$OWNER_NAMES")" "$([ "$OWNER_CHECK" = strict ] && echo ', strict: stops on a mismatch')"
  _hd=0; [ "$NMAP_PN" -eq 0 ] && _hd=1
  printf '    %s  host discovery (nmap -sn)%s\n' "$(_on $_hd)" "$([ $_hd -eq 1 ] || echo ' — -Pn')"
  printf '    ON   port scan (%s): %s, %s pps\n' "$PORT_ENGINE" "$([ "$TCP_ALL" -eq 1 ] && echo 'all 65535 TCP' || echo 'top 1000 TCP')" "${NAABU_RATE:-?}"
  printf '    ON   service scan (nmap -sV %s%s)\n' "$NMAP_TIMING" "$([ "$NMAP_SCRIPTS" -eq 1 ] && echo ' -sC')"
  printf '    %s  UDP scan + SNMP/IPMI/NTP/TFTP (top %s)\n' "$(_on "$UDP_SCAN")" "$UDP_TOP"
  _nc=0; [ "$_ext" -eq 0 ] && [ "$NET_CHECKS" -eq 1 ] && _nc=1
  printf '    %s  SMB/LDAP net-checks%s\n' "$(_on $_nc)" "$([ "$_ext" -eq 1 ] && echo ' — internal only')"
  printf '    %s  unauthenticated service checks\n' "$(_on "$SVC_CHECKS")"
  printf '    %s  httpx (rate %s)\n' "$(_on $((1 - SKIP_HTTPX)))" "$HTTPX_RL"
  printf '    %s  gowitness screenshots\n' "$(_on $((1 - SKIP_GOWITNESS)))"
  printf '    %s  JS secret sweep (katana + trufflehog, depth %s)\n' "$(_on "$JS_SCAN")" "$JS_DEPTH"
  printf '    %s  default-login (panels %s, nuclei templates %s)\n' "$(_on $(( DL_SCAN | DEFAULT_LOGIN )))" "$([ "$DL_SCAN" -eq 1 ] && echo on || echo off)" "$([ "$DEFAULT_LOGIN" -eq 1 ] && echo on || echo off)"
  printf '    %s  nuclei (severity %s, scope %s, rate %s)\n' "$(_on $((1 - SKIP_NUCLEI)))" "$NUC_SEV" "$NUC_SCOPE" "$NUC_RL"
  printf '    %s  CMS deep scan (WPScan/droopescan)\n' "$(_on "$CMS_SCAN")"
  if [ "$MODE" = thorough ] && [ "$CONTENT_SCAN_SET" -eq 0 ]; then
    echo "    ASK  content discovery (feroxbuster) — thorough mode asks before it starts"
  else
    printf '    %s  content discovery (feroxbuster)\n' "$(_on "$CONTENT_SCAN")"
  fi
  printf '    %s  crawl-to-nuclei DAST (never part of a mode)\n' "$(_on "$CRAWL_TO_NUCLEI")"
  printf '    %s  TLS checks (tlsx c=%s%s, cipher list %s)\n' "$(_on $((1 - SKIP_TLS)))" "$TLSX_C" "${TLSX_DELAY:+ delay $TLSX_DELAY}" "$([ "$TLS_CIPHERS" -eq 1 ] && echo on || echo off)"
  _dn=0; _bk=0
  [ "${SUBS_ENABLED:-0}" -eq 1 ] && { _dn=$DNS_CHECKS; _bk=$BUCKET_CHECKS; }
  printf '    %s  DNS/email + takeover checks%s\n' "$(_on $_dn)" "$([ "${SUBS_ENABLED:-0}" -eq 1 ] || echo ' — external + --domains only')"
  printf '    %s  cloud bucket checks%s\n' "$(_on $_bk)" "$([ "${SUBS_ENABLED:-0}" -eq 1 ] || echo ' — external + --domains only')"
  printf '    %s  NVD CVE lookups\n' "$(_on "$NVD_CVES")"
  printf '    %s  referenced-host leads (offline, from saved JS / headers; never scanned)\n' "$(_on $((1 - SKIP_SUMMARY)))"
  printf '    %s  report\n' "$(_on $((1 - SKIP_SUMMARY)))"
  exit 0
fi

# Make prior `go install` bin dirs visible, so detection finds PD tools (nuclei,
# httpx) even when the user hasn't added ~/go/bin (or /root/go/bin) to PATH.
ensure_go_bin_on_path

# Scope present? (an existing XML, a targets file, or positional targets)
has_scope() { [ -n "$INPUT_XML" ] || [ -n "$TARGETS_FILE" ] || [ "${#POSITIONAL[@]}" -gt 0 ]; }

# Dependency setup, if requested. Runs before input validation so the flag can
# be used on its own: `r3conforg3.sh --install-deps`.
if [ "$INSTALL_DEPS" -eq 1 ]; then
  install_deps
  has_scope || { info "Setup complete (no scope given, nothing to scan)."; exit 0; }
fi

# --client is REQUIRED for a scan.
[ -n "$CLIENT" ] || { usage; die "Missing required --client <name>."; }
# Sanitize for safe folder names: keep [A-Za-z0-9._-], collapse the rest to '_'.
CLIENT_SAFE="$(printf '%s' "$CLIENT" | tr -c 'A-Za-z0-9._-' '_' | sed 's/_\{2,\}/_/g; s/^_//; s/_$//')"
[ -n "$CLIENT_SAFE" ] || CLIENT_SAFE="client"

# v4.10 report templating: load --report-config (key=value), then apply defaults.
# Precedence: explicit flag > config file > sane default. Keys (case-insensitive,
# '=' or ':'): engagement, client_name/client, assessor,
# scope_summary, methodology_note. Unknown keys are ignored (with a debug note).
if [ -n "$REPORT_CONFIG" ]; then
  if [ ! -f "$REPORT_CONFIG" ]; then
    warn "--report-config: file not found: $REPORT_CONFIG (continuing with defaults)."
  else
    while IFS= read -r _cfline || [ -n "$_cfline" ]; do
      case "$_cfline" in ''|'#'*) continue ;; esac
      _cfk="${_cfline%%[=:]*}"; _cfv="${_cfline#*[=:]}"
      [ "$_cfk" = "$_cfline" ] && continue   # no separator on this line
      # trim surrounding whitespace and optional quotes
      _cfk="$(printf '%s' "$_cfk" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | tr 'A-Z' 'a-z')"
      _cfv="$(printf '%s' "$_cfv" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; s/^"\(.*\)"$/\1/; s/^'\''\(.*\)'\''$/\1/')"
      case "$_cfk" in
        engagement)                 [ -n "$ENGAGEMENT" ]      || ENGAGEMENT="$_cfv" ;;
        client_name|client|clientname) [ -n "$CLIENT_DISPLAY" ] || CLIENT_DISPLAY="$_cfv" ;;
        assessor|firm|tester)       [ -n "$ASSESSOR" ]        || ASSESSOR="$_cfv" ;;
        scope_summary|scope)        [ -n "$SCOPE_SUMMARY" ]   || SCOPE_SUMMARY="$_cfv" ;;
        methodology_note|methodology) [ -n "$METHODOLOGY_NOTE" ] || METHODOLOGY_NOTE="$_cfv" ;;
        *) : ;;   # ignored
      esac
    done < "$REPORT_CONFIG"
  fi
fi
# Engagement and display names fall back to the client name.
[ -n "$ENGAGEMENT" ]      || ENGAGEMENT="$CLIENT"
[ -n "$CLIENT_DISPLAY" ]  || CLIENT_DISPLAY="$CLIENT"

# Scope mode: -i XML skips nmap; otherwise we need targets and run the nmap stage.
USE_NMAP=1
if [ -n "$INPUT_XML" ]; then
  USE_NMAP=0
  [ -f "$INPUT_XML" ] || die "Input XML not found: $INPUT_XML"
else
  has_scope || { usage; die "No scope. Give -i <xml>, or --targets <file> and/or CIDRs/IPs/hosts."; }
  [ -z "$TARGETS_FILE" ] || [ -f "$TARGETS_FILE" ] || die "--targets file not found: $TARGETS_FILE"
fi

# Strip trailing slash(es) so paths don't come out as "dir//file".
OUT_DIR="${OUT_DIR%/}"
[ -n "$OUT_DIR" ] || OUT_DIR="."
mkdir -p "$OUT_DIR" || die "Cannot create output dir: $OUT_DIR"

# thorough mode: content discovery (feroxbuster directory brute-force) is asked
# for, not assumed — unless --content-scan on|off was given (flag or config).
# The answer is saved to run.conf, so --resume with it never asks again.
if [ "$MODE" = thorough ] && [ "$CONTENT_SCAN_SET" -eq 0 ] && [ "$DRY_RUN" -eq 0 ]; then
  if [ -t 0 ] && [ -t 2 ]; then
    printf '%s[?]%s thorough mode includes content discovery (feroxbuster): a directory brute-force,\n    thousands of requests per web host, clearly visible in the client'"'"'s logs.\n    Run it in this scan? [y/N] ' "$C_BLD" "$C_RST" >&2
    _ans=""; read -r _ans || _ans=""
    case "$_ans" in
      y|Y|yes|YES|Yes) CONTENT_SCAN=1; info "Content discovery: ON (confirmed)."
                       STAGE_ORIGIN="${STAGE_ORIGIN}content-scan=thorough mode: confirmed at the prompt;" ;;
      *)               CONTENT_SCAN=0; info "Content discovery: off (not confirmed)."
                       STAGE_ORIGIN="${STAGE_ORIGIN}content-scan=thorough mode: not confirmed at the prompt;" ;;
    esac
  else
    CONTENT_SCAN=0
    STAGE_ORIGIN="${STAGE_ORIGIN}content-scan=thorough mode: no terminal to ask (add --content-scan on);"
    warn "thorough mode: content discovery NOT started — no terminal to confirm it (e.g. under the TUI). Add --content-scan on (or 'content-scan = on' in the config) to include it."
  fi
  SAVE_ARGS+=("--content-scan$US$([ "$CONTENT_SCAN" -eq 1 ] && echo on || echo off)")
  CONTENT_SCAN_SET=1
fi

# Run timestamp. With --resume, reuse the most recent prior run for this client
# (so stages can skip work already done); otherwise start a fresh timestamp.
RUN_TS=""
RUN_DIR=""
if [ "$RESUME" -eq 1 ]; then
  for candidate in "$OUT_DIR/${CLIENT_SAFE}_"*; do
    [ -d "$candidate" ] || continue
    name="${candidate##*/}"
    name="${name#"${CLIENT_SAFE}_"}"
    case "$name" in
      summary_*|parse_*|nmap_*|httpx_*|gowitness_*|nuclei_*|subs_*|tls_*|js_*|udp_*|net_*|svc_*|dns_*|bucket_*)
        candidate_ts="${name#*_}"; candidate_dir="$OUT_DIR" ;;
      *) candidate_ts="$name"; candidate_dir="$candidate" ;;
    esac
    [[ "$candidate_ts" =~ ^[0-9]{8}_[0-9]{6}$ ]] || continue
    if [[ "$candidate_ts" > "$RUN_TS" ]] || { [ "$candidate_ts" = "$RUN_TS" ] && [ "$candidate_dir" != "$OUT_DIR" ]; }; then
      RUN_TS="$candidate_ts"
      RUN_DIR="$candidate_dir"
    fi
  done
  if [ -n "$RUN_TS" ]; then info "Resuming run $RUN_TS for $CLIENT_SAFE."
  else warn "--resume: no prior run found for $CLIENT_SAFE; starting fresh."; fi
fi
if [ -z "$RUN_TS" ]; then
  # Claim the directory before writing anything so concurrent runs stay separate.
  for attempt in 1 2 3 4 5; do
    RUN_TS="$(date +%Y%m%d_%H%M%S)" || die "Cannot get the run timestamp."
    RUN_DIR="$OUT_DIR/${CLIENT_SAFE}_${RUN_TS}"
    if [ ! -e "$OUT_DIR/${CLIENT_SAFE}_summary_${RUN_TS}" ] && mkdir -- "$RUN_DIR" 2>/dev/null; then break; fi
    if [ "$attempt" -eq 5 ] || { [ ! -e "$RUN_DIR" ] && [ ! -e "$OUT_DIR/${CLIENT_SAFE}_summary_${RUN_TS}" ]; }; then
      die "Cannot create a unique run directory: $RUN_DIR"
    fi
    sleep 1
  done
fi

NMAP_DIR="$RUN_DIR/${CLIENT_SAFE}_nmap_${RUN_TS}"
PARSE_DIR="$RUN_DIR/${CLIENT_SAFE}_parse_${RUN_TS}"
HTTPX_DIR="$RUN_DIR/${CLIENT_SAFE}_httpx_${RUN_TS}"
GW_DIR="$RUN_DIR/${CLIENT_SAFE}_gowitness_${RUN_TS}"
NUC_DIR="$RUN_DIR/${CLIENT_SAFE}_nuclei_${RUN_TS}"
SUBS_DIR="$RUN_DIR/${CLIENT_SAFE}_subs_${RUN_TS}"
TLS_DIR="$RUN_DIR/${CLIENT_SAFE}_tls_${RUN_TS}"
JS_DIR="$RUN_DIR/${CLIENT_SAFE}_js_${RUN_TS}"
UDP_DIR="$RUN_DIR/${CLIENT_SAFE}_udp_${RUN_TS}"
NET_DIR="$RUN_DIR/${CLIENT_SAFE}_net_${RUN_TS}"
SVC_DIR="$RUN_DIR/${CLIENT_SAFE}_svc_${RUN_TS}"
DNS_DIR="$RUN_DIR/${CLIENT_SAFE}_dns_${RUN_TS}"
BUCKET_DIR="$RUN_DIR/${CLIENT_SAFE}_bucket_${RUN_TS}"
CONTENT_DIR="$RUN_DIR/${CLIENT_SAFE}_content_${RUN_TS}"
CMS_DIR="$RUN_DIR/${CLIENT_SAFE}_cms_${RUN_TS}"
SUMMARY_DIR="$RUN_DIR/${CLIENT_SAFE}_summary_${RUN_TS}"
mkdir -p "$PARSE_DIR" "$SUMMARY_DIR" || die "Cannot create output dirs."

# v4.17: save this run's settings as <summary>/run.conf, a config file that
# re-runs or resumes the same scan:  r3conforg3.sh <summary>/run.conf --resume
# Holds settings only (no secrets: API keys stay in key.config). Paths are made
# absolute. A resumed run keeps the original file.
write_run_conf() {
  local out="$1" e flag val k line t
  {
    echo "# r3conforg3 run settings — written by v${VERSION} at $(date '+%Y-%m-%d %H:%M:%S')"
    echo "# Re-run or resume this scan with:"
    echo "#   bash r3conforg3.sh $out --resume"
    echo "#   bash r3conforg3.sh $out --resume --force nuclei"
    echo "client = $CLIENT"
    echo "profile = $PROFILE"
    echo "mode = $MODE"
    for e in ${SAVE_ARGS[@]+"${SAVE_ARGS[@]}"}; do
      case "$e" in *"$US"*) flag="${e%%"$US"*}"; val="${e#*"$US"}" ;; *) flag="$e"; val="" ;; esac
      case "$flag" in
        -c|--client|--profile|--internal|--external|--mode) continue ;;
        -i) flag=--input ;; -o) flag=--output ;; --exclude-file) flag=--exclude ;;
      esac
      k="${flag#--}"
      if [ -n "$val" ] && cfg_has "$k" "$CFG_VALUES"; then
        if cfg_has "$k" "$CFG_PATHS" || [ "$k" = output ]; then val="$(cfg_abs "$val" "$START_PWD")"; fi
        echo "$k = $val"
      elif [ -z "$val" ] && line="$(cfg_flag_to_bool "$flag")"; then
        echo "$line"
      fi   # anything else (resume, force, dry-run, ...) is run control: not saved
    done
    if [ "${#DOMAINS[@]}" -gt 0 ]; then
      line=""; for t in "${DOMAINS[@]}"; do line="${line:+$line, }$t"; done
      echo "domains = $line"
    fi
    for t in ${POSITIONAL[@]+"${POSITIONAL[@]}"}; do echo "target = $t"; done
  } > "$out"
}
RUN_CONF="$SUMMARY_DIR/run.conf"
if [ "$RESUME" -eq 0 ] || [ ! -f "$RUN_CONF" ]; then
  write_run_conf "$RUN_CONF" 2>/dev/null || warn "Could not write $RUN_CONF"
fi
DONE_DIR="$SUMMARY_DIR/.done"
if [ "$RESUME" -eq 1 ] && [ ! -d "$DONE_DIR" ] && [ -s "$SUMMARY_DIR/run.log" ]; then
  LEGACY_RESUME=1
  warn "--resume: this run was made by an older version (no step markers); finished stages are detected by their output files."
fi

# Parse outputs live in the shared parse dir so later stages always find them.
TARGETS_ALL="$PARSE_DIR/targets_all.txt"
TARGETS_WEB="$PARSE_DIR/targets_web.txt"
NUCLEI_INPUT_FILE="$PARSE_DIR/nuclei_input.txt"
# Per-tool outputs.
HTTPX_OUT="$HTTPX_DIR/httpx.txt"
HTTPX_URLS="$HTTPX_DIR/httpx_urls.txt"
HTTPX_JSON="$HTTPX_DIR/httpx.jsonl"
HTTPX_TECH="$HTTPX_DIR/httpx_tech.tsv"
NUCLEI_TXT="$NUC_DIR/nuclei.txt"
NUCLEI_JSON="$NUC_DIR/nuclei.jsonl"
# Default-login stage (v4.7): admin-panel-scoped default-login findings.
NUCLEI_DL_JSON="$NUC_DIR/nuclei_dl.jsonl"
NUCLEI_DL_TXT="$NUC_DIR/nuclei_dl.txt"
DL_PANELS="$NUC_DIR/dl_panels.tsv"
# JS & secrets sweep (v4.8).
JS_CRAWL_DIR="$JS_DIR/crawl"
JS_FILES_DIR="$JS_DIR/jsfiles"
JS_CLUSTERS="$JS_DIR/clusters.tsv"
JS_ENDPOINTS="$JS_DIR/endpoints.txt"
OWNER_TSV="$SUMMARY_DIR/ownership.tsv"     # v4.18 target-ownership results
HOST_LEADS_TSV="$SUMMARY_DIR/host_leads.tsv"   # v4.19 referenced hosts not in scope
JS_URLS_TSV="$JS_DIR/jsurls.tsv"
JS_FILEMAP="$JS_DIR/filemap.tsv"
JS_TH_JSON="$JS_DIR/trufflehog.json"
JS_SECRETS_JSON="$JS_DIR/js_secrets.jsonl"
JS_SECRETS_TXT="$JS_DIR/js_secrets.txt"
# Host classifier (v4.9): app / appliance / parked / unknown per representative.
JS_BODIES_DIR="$JS_DIR/bodies"                 # fetched root HTML per representative
JS_BODYMAP="$JS_DIR/bodymap.tsv"               # rep-url <TAB> body-file
JS_CLASSIFY="$JS_DIR/classify.tsv"             # rep-url <TAB> class <TAB> reason (pre-crawl)
JS_HOSTCLASS="$JS_DIR/hostclass.tsv"           # rep-url <TAB> class <TAB> reason (post-crawl, refined)
JS_PARKED_JSON="$JS_DIR/parked.jsonl"          # low-sev "default web server page" findings
JS_PARKED_TXT="$JS_DIR/parked.txt"
JS_APP_ENDPOINTS="$JS_DIR/app_endpoints.txt"   # endpoints on app-classed hosts only (for crawl-to-nuclei)
# Crawl-to-nuclei (v4.8, feature B): nuclei findings over crawled endpoints.
NUCLEI_CRAWL_JSON="$NUC_DIR/nuclei_crawl.jsonl"
NUCLEI_CRAWL_TXT="$NUC_DIR/nuclei_crawl.txt"
NUCLEI_UDP_JSON="$NUC_DIR/nuclei_udp.jsonl"     # UDP-service findings (v4.12), facts.py reads it
NUCLEI_NET_JSON="$NUC_DIR/nuclei_netcheck.jsonl"  # internal net-check findings (v4.12; renamed v4.16.1 — nuclei_net.jsonl is the nuclei "net" pass under --nuclei-scope split)
NUCLEI_SVC_JSON="$NUC_DIR/nuclei_svc.jsonl"     # unauthenticated service-check findings (v4.13)
NUCLEI_DNS_JSON="$NUC_DIR/nuclei_dns.jsonl"     # DNS/email + takeover findings (v4.13)
NUCLEI_BUCKET_JSON="$NUC_DIR/nuclei_bucket.jsonl" # cloud-bucket exposure findings (v4.13)
NUCLEI_CONTENT_JSON="$NUC_DIR/nuclei_content.jsonl" # content-discovery findings (notable paths)
NUCLEI_CMS_JSON="$NUC_DIR/nuclei_cms.jsonl"         # CMS deep-scan findings (WPScan / droopescan)
CONTENT_HITS="$CONTENT_DIR/content_hits.tsv"        # url<TAB>status<TAB>length<TAB>words<TAB>category (report leads)
CONTENT_DAST="$CONTENT_DIR/content_dast.txt"        # page-like hits on app hosts -> crawl-to-nuclei
CMS_INVENTORY="$CMS_DIR/cms_inventory.tsv"          # url<TAB>cms<TAB>version<TAB>components<TAB>users<TAB>notes
# Debug log (v4.8): always written to the summary dir, no flag.
DEBUG_LOG="$SUMMARY_DIR/debug.log"
# Subdomain-discovery artifacts (external profile + --domains only).
SUBS_ALL="$SUBS_DIR/all_subdomains.txt"       # merged, deduped (identified)
SUBS_RESOLVED="$SUBS_DIR/resolved.txt"        # "subdomain ip" (A records)
SUBS_INSCOPE="$SUBS_DIR/in_scope.txt"         # "subdomain ip" within authorized scope
SUBS_SCOPE_MATCHES="$SUBS_DIR/scope_matches.tsv" # subdomain<TAB>IPv4 answers that matched scope
SUBS_OUTSCOPE="$SUBS_DIR/out_of_scope.txt"    # "subdomain ip" outside scope
SUBS_UNRESOLVED="$SUBS_DIR/unresolved.txt"    # no A record (or wildcard-only)
SUBS_INSCOPE_HOSTS="$SUBS_DIR/in_scope_hosts.txt"  # bare in-scope subdomain names
SUBS_SUMMARY="$SUBS_DIR/subdomains_summary.txt"    # the human report MrPogi asked for
# In-scope-subdomain web-scan outputs (kept SEPARATE from the IP-based ones).
HTTPX_SUBS_OUT="$HTTPX_DIR/httpx_subs.txt"
HTTPX_SUBS_URLS="$HTTPX_DIR/httpx_subs_urls.txt"
NUCLEI_SUBS_TXT="$NUC_DIR/nuclei_subs.txt"
NUCLEI_SUBS_JSON="$NUC_DIR/nuclei_subs.jsonl"
HTTPX_SUBS_JSON="$HTTPX_DIR/httpx_subs.jsonl"
# TLS & header checks (v4.5).
TLSX_JSON="$TLS_DIR/tlsx.jsonl"
TLSX_ZTLS_JSON="$TLS_DIR/tlsx_ztls.jsonl"   # v4.17.1: ztls version-only pass (SSL 3.0 detection)
CHECKS_JSON="$TLS_DIR/checks.jsonl"
CHECKS_TSV="$TLS_DIR/checks.tsv"
# Engagement artifacts (in the summary folder).
RUN_LOG="$SUMMARY_DIR/run.log"
REPORT_MD="$SUMMARY_DIR/report.md"
REPORT_HTML="$SUMMARY_DIR/report.html"
# Directory the engine lives in — its helper modules (facts.py, report.py,
# stage_reports.py, js_secrets.py) and assets/ are deployed here beside it.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd 2>/dev/null)" || SCRIPT_DIR="$(dirname -- "${BASH_SOURCE[0]}")"
REPORT_LOGO_SOURCE="$SCRIPT_DIR/assets/r3conforg3-logo.png"

detect_timeout   # pick coreutils timeout/gtimeout for hard subprocess deadlines
ACTIVITY_LOG="$SUMMARY_DIR/activity.log"
ALERTS_LOG="$SUMMARY_DIR/alerts.log"; touch "$ALERTS_LOG" 2>/dev/null || ALERTS_LOG=""
ALERTS_START=$(count "$ALERTS_LOG")   # alerts.log appends across --resume; count this run's lines only
: > "$SUMMARY_DIR/scope_guard.txt" 2>/dev/null || true   # rewritten by this run's guard (empty = guard not re-run, e.g. resumed nmap)
printf '%s==== R3conForg3 v%s — recon pipeline · authorized testing only ====%s\n' "$C_BLD" "$VERSION" "$C_RST"
# The TUI uses Base as the parent of the stage folders.
info "Client: $CLIENT_SAFE   Run: $RUN_TS   Base: $RUN_DIR"
# v4.16.1: one machine-readable context line (the TUI shows it; harmless on a
# plain console). port_engine is the REQUESTED engine; the one actually used is
# written to <nmap>/phase2_engine.txt once phase 2 has run.
[ -n "${R3CONFORG3_TRACE:-}" ] && { set +x; exec 9>&-; } 2>/dev/null

# Targets file: report its size, and strip Windows CRLF / BOM (nmap -iL would
# otherwise see "10.0.0.0/24\r" as a bad host).
if [ -n "$TARGETS_FILE" ] && [ -f "$TARGETS_FILE" ]; then
  if LC_ALL=C grep -q "$(printf '\r')" "$TARGETS_FILE" 2>/dev/null || [ "$(head -c3 "$TARGETS_FILE" | od -An -tx1 | tr -d ' ')" = "efbbbf" ]; then
    LC_ALL=C sed -e '1s/^\xEF\xBB\xBF//' -e 's/\r$//' "$TARGETS_FILE" > "$PARSE_DIR/targets_input.txt" \
      && { warn "Targets file had Windows line endings (CRLF) or a BOM; using a cleaned copy: $PARSE_DIR/targets_input.txt"; TARGETS_FILE="$PARSE_DIR/targets_input.txt"; }
  fi
  info "Targets file: $TARGETS_FILE ($(grep -cvE '^[[:space:]]*(#|$)' "$TARGETS_FILE" 2>/dev/null || echo 0) entr(ies))"
fi

# --exclude: normalize the do-not-touch list before any stage runs.
EXCL_LIST=""; EXCL_NMAP=""; EXCL_HOSTS=""
[ -n "$EXCLUDE_FILE" ] && prepare_excludes
# With exclusions, httpx follows same-host redirects only, so a redirect can
# never carry a probe to a do-not-touch host.
HTTPX_REDIR="-follow-redirects"; [ "$EXCL_N" -gt 0 ] && HTTPX_REDIR="-follow-host-redirects"

# Announce the active engagement profile prominently.
PROFILE_UC="$(printf '%s' "$PROFILE" | tr '[:lower:]' '[:upper:]')"
printf '%s==== PROFILE: %s ENGAGEMENT ====%s\n' "$C_BLD" "$PROFILE_UC" "$C_RST"
case "$MODE" in
  quick)    _mdesc="first look: no JS sweep, UDP, default-login or CMS scan; nuclei medium+" ;;
  standard) _mdesc="the full default run" ;;
  thorough) _mdesc="all 65535 TCP, nmap -sC, UDP top 100, deeper JS crawl, nuclei web + non-web, TLS cipher list, NVD lookups" ;;
  stealth)  _mdesc="low rates (naabu 200 pps, -T2, nuclei 10 req/s, httpx 20); no JS sweep, UDP, logins, CMS or service/DNS/bucket checks" ;;
esac
info "Mode: $MODE ($MODE_SRC) — $_mdesc."
[ -n "$CONFIG_LABEL" ] && info "Config: $CONFIG_LABEL"
[ "$MODE" != standard ] && info "Preview any combination without scanning: add --show-plan."
if [ "$PROFILE" = "external" ]; then
  info "External profile: expects PUBLIC targets (private refused unless --allow-private); NO host-discovery phase, -Pn enforced, -T3, more retries, SMB-NSE off, default-login on (real logins — lockout risk; --no-default-login to disable), gentler nuclei/httpx rates."
else
  info "Internal profile: expects RFC1918 targets (public refused unless --allow-public); host discovery on, -T4, SMB-NSE on, default-login on, brisk rates."
fi

# Resolve the exact nmap/httpx/nuclei/gowitness binaries now that PATH includes
# the Go bin dirs. Env/flag overrides win; otherwise first match. Empty=missing.
HTTPX_BIN="$(resolve_httpx_bin || true)"
NUCLEI_BIN="$(resolve_bin "$NUCLEI_BIN" nuclei || true)"
GOWITNESS_BIN="$(resolve_bin "$GOWITNESS_BIN" gowitness || true)"
CHROME_BIN="$(find_chrome || true)"
# Pass the browser to gowitness explicitly when this gowitness supports it.
GW_CHROME=()
if [ -n "$GOWITNESS_BIN" ] && [ -n "$CHROME_BIN" ] && "$GOWITNESS_BIN" scan --help 2>&1 </dev/null | grep -q -- '--chrome-path'; then
  GW_CHROME=( --chrome-path "$CHROME_BIN" )
fi
NMAP_BIN="$(resolve_bin "$NMAP_BIN" nmap || true)"
NAABU_BIN="$(resolve_bin "$NAABU_BIN" naabu || true)"   # v4.14 phase-2 port engine
# Subdomain-discovery binaries (only used when SUBS_ENABLED).
SUBFINDER_BIN="$(resolve_bin "$SUBFINDER_BIN" subfinder || true)"
ASSETFINDER_BIN="$(resolve_bin "$ASSETFINDER_BIN" assetfinder || true)"
DNSX_BIN="$(resolve_bin "$DNSX_BIN" dnsx || true)"
TLSX_BIN="$(resolve_bin "$TLSX_BIN" tlsx || true)"
KATANA_BIN="$(resolve_bin "$KATANA_BIN" katana || true)"
TRUFFLEHOG_BIN="$(resolve_bin "$TRUFFLEHOG_BIN" trufflehog || true)"
# Internal-check binaries (v4.12; all optional — the relevant check skips if missing).
# netexec ships as `nxc` (and older `netexec`/`crackmapexec`); snmpget from net-snmp.
NXC_BIN="$(resolve_nxc_bin || true)"    # venv/pipx-aware (Python tool kept isolated)
# v4.13 optional tools (each relevant check auto-skips if its tool is missing).
DIG_BIN="$(resolve_bin "$DIG_BIN" dig || true)"
WHOIS_BIN="$(resolve_bin "$WHOIS_BIN" whois || true)"   # v4.18 ownership-check fallback
CURL_BIN="$(resolve_bin "$CURL_BIN" curl || true)"
SHOWMOUNT_BIN="$(resolve_bin "$SHOWMOUNT_BIN" showmount || true)"
ONESIXTYONE_BIN="$(resolve_bin "$ONESIXTYONE_BIN" onesixtyone || true)"
SNMPGET_BIN="$(resolve_bin "$SNMPGET_BIN" snmpget || true)"
LDAPSEARCH_BIN="$(resolve_bin "$LDAPSEARCH_BIN" ldapsearch || true)"
# Web-depth stage tools (optional; each stage skips cleanly when its tool is missing).
FEROXBUSTER_BIN="$(resolve_bin "$FEROXBUSTER_BIN" feroxbuster || true)"
WPSCAN_BIN="$(resolve_bin "$WPSCAN_BIN" wpscan || true)"
DROOPESCAN_BIN="$(resolve_bin "$DROOPESCAN_BIN" droopescan || true)"
[ -z "$DROOPESCAN_BIN" ] && [ -x "$USER_HOME/.local/bin/droopescan" ] && DROOPESCAN_BIN="$USER_HOME/.local/bin/droopescan"   # pipx

# ---- engagement run-log header ---------------------------------------------
{
  echo "==============================================================="
  echo "R3conForg3 (r3conforg3.sh) v${VERSION} — engagement run log"
  echo "client:    $CLIENT_SAFE"
  echo "profile:   $PROFILE"
  echo "mode:      $MODE ($MODE_SRC)"
  echo "config:    ${CONFIG_LABEL:-none}"
  echo "settings:  $RUN_CONF"
  echo "run:       $RUN_TS"
  echo "started:   $(ts)"
  echo "operator:  $(id -un 2>/dev/null) (uid $(id -u 2>/dev/null)) on $(hostname 2>/dev/null)"
  echo "command:   $0 ${RAW_ARGV[*]:-}"
  echo "base dir:  $OUT_DIR"
  echo "run dir:   $RUN_DIR"
  if [ "$USE_NMAP" -eq 1 ]; then
    echo "scope:     ${TARGETS_FILE:+--targets $TARGETS_FILE }${POSITIONAL[*]:-}"
  else
    echo "scope:     -i $INPUT_XML (nmap skipped)"
  fi
  echo "--- effective profile settings ($PROFILE) ---"
  echo "nmap:      timing=$NMAP_TIMING  -Pn=$([ "$NMAP_PN" -eq 1 ] && echo yes || echo no)  max-retries=$NMAP_MAX_RETRIES  host-timeout=${NMAP_HOST_TIMEOUT:-none}  SMB-NSE=$([ "$NMAP_NSE" -eq 1 ] && echo on || echo off)"
  echo "httpx:     rate-limit=$HTTPX_RL  redirects=$HTTPX_REDIR"
  echo "tls:       $([ "$SKIP_TLS" -eq 1 ] && echo skipped || echo "tlsx c=$TLSX_C${TLSX_DELAY:+ delay=$TLSX_DELAY} cipher-enum=$([ "$TLS_CIPHERS" -eq 1 ] && echo on || echo off)")"
  echo "exclude:   $([ "$EXCL_N" -gt 0 ] && echo "$EXCL_N entr(ies) from $EXCLUDE_FILE" || echo none)"
  echo "nuclei:    rl=$NUC_RL  c=$NUC_C  bs=$NUC_BS  default-login=$([ "$DEFAULT_LOGIN" -eq 1 ] && echo on || echo off)  scope=$NUC_SCOPE  auto-tech=$NUC_AUTO  severity=$NUC_SEV  stall-stop=${NUC_STALL_MIN}m  max-time=$([ "$NUC_MAX_MIN" -gt 0 ] && echo "${NUC_MAX_MIN}m" || echo none)"
  echo "guard:     $([ "$PROFILE" = external ] && echo "refuse private unless --allow-private (allow-private=$ALLOW_PRIVATE)" || echo "refuse public unless --allow-public (allow-public=$ALLOW_PUBLIC)")"
  echo "--- tool versions ---"
  echo "nmap:      $(tool_ver "$NMAP_BIN" --version)"
  echo "naabu:     $([ -n "$NAABU_BIN" ] && tool_ver "$NAABU_BIN" -version || echo 'n/a')"
  echo "httpx:     $(tool_ver "$HTTPX_BIN" -version)"
  echo "nuclei:    $(tool_ver "$NUCLEI_BIN" -version)"
  echo "templates: $(nuclei_templates_ver)"
  echo "gowitness: $(tool_ver "$GOWITNESS_BIN" version)"
  echo "chromium:  $(tool_ver "$CHROME_BIN" --version)"
  echo "tlsx:      $(tool_ver "$TLSX_BIN" -version)"
  echo "katana:    $([ -n "$KATANA_BIN" ] && tool_ver "$KATANA_BIN" -version || echo 'n/a (--js-scan needs it)')"
  echo "trufflehog:$([ -n "$TRUFFLEHOG_BIN" ] && tool_ver "$TRUFFLEHOG_BIN" --version || echo 'n/a (secret scan needs it)')"
  echo "nxc:       $([ -n "$NXC_BIN" ] && tool_ver "$NXC_BIN" --version || echo 'n/a (SMB signing/null-session checks need it)')"
  echo "onesixty..:$([ -n "$ONESIXTYONE_BIN" ] && echo "$ONESIXTYONE_BIN" || echo 'n/a (SNMP community check falls back to snmpget)')"
  echo "snmpget:   $([ -n "$SNMPGET_BIN" ] && echo "$SNMPGET_BIN" || echo 'n/a (SNMP community check needs onesixtyone or snmpget)')"
  echo "ldapsearch:$([ -n "$LDAPSEARCH_BIN" ] && echo "$LDAPSEARCH_BIN" || echo 'n/a (LDAP anon-bind check needs it)')"
  echo "dig:       $([ -n "$DIG_BIN" ] && echo "$DIG_BIN" || echo 'n/a (DNS/email + takeover checks need it)')"
  echo "curl:      $([ -n "$CURL_BIN" ] && echo "$CURL_BIN" || echo 'n/a (Docker/k8s/etcd/ES + bucket checks need it)')"
  echo "showmount: $([ -n "$SHOWMOUNT_BIN" ] && echo "$SHOWMOUNT_BIN" || echo 'n/a (NFS falls back to nmap NSE)')"
  echo "==============================================================="
} >> "$RUN_LOG" 2>&1 || true

# Does the nmap binary carry cap_net_raw (so SYN/-O/full-UDP work without root)?
nmap_has_caps() {
  local nb="${1:-}" gc
  [ -n "$nb" ] || return 1
  nb="$(readlink -f "$nb" 2>/dev/null || printf '%s' "$nb")"
  gc="$(command -v getcap 2>/dev/null || { [ -x /usr/sbin/getcap ] && echo /usr/sbin/getcap; } || { [ -x /sbin/getcap ] && echo /sbin/getcap; } || true)"
  [ -n "$gc" ] || return 1
  "$gc" "$nb" 2>/dev/null | grep -q cap_net_raw
}

# Stage on/off map for the report's coverage panel, as a "k=v;k=v" string.
# Single source of truth: used both for the persisted coverage snapshot (at
# scan time) and for the REPORT_FEAT env passed to the report writer.
feat_string() {
  printf '%s' \
"httpx=$([ "$SKIP_HTTPX" -eq 1 ] && echo off || echo on);gowitness=$([ "$SKIP_GOWITNESS" -eq 1 ] && echo off || echo on);nuclei=$([ "$SKIP_NUCLEI" -eq 1 ] && echo off || echo on);default-login=$([ "$DEFAULT_LOGIN" -eq 1 ] && echo on || echo off);js-sweep=$([ "$JS_SCAN" -eq 1 ] && echo on || echo off);crawl-nuclei=$([ "$CRAWL_TO_NUCLEI" -eq 1 ] && echo on || echo off);udp-scan=$([ "$UDP_SCAN" -eq 1 ] && echo on || echo off);net-checks=$([ "$NET_CHECKS" -eq 1 ] && echo on || echo off);svc-checks=$([ "$SVC_CHECKS" -eq 1 ] && echo on || echo off);dns-checks=$([ "$DNS_CHECKS" -eq 1 ] && [ "$PROFILE" = external ] && [ "${#DOMAINS[@]}" -gt 0 ] && echo on || echo off);bucket-checks=$([ "$BUCKET_CHECKS" -eq 1 ] && [ "$PROFILE" = external ] && [ "${#DOMAINS[@]}" -gt 0 ] && echo on || echo off);tls=$([ "$SKIP_TLS" -eq 1 ] && echo off || echo on);subdomains=$([ "$SUBS_ENABLED" = "1" ] && echo on || echo off);content-scan=$([ "$CONTENT_SCAN" -eq 1 ] && echo on || echo off);cms-scan=$([ "$CMS_SCAN" -eq 1 ] && echo on || echo off);owner-check=$OWNER_CHECK"
}

# Persist scan-time coverage facts to summary/coverage.json so a later
# report-only rebuild (--resume --force summary) reproduces the ORIGINAL
# scan's coverage panel — nmap privilege/scan type, nuclei template freshness
# and the stage on/off map — instead of the regenerating run's environment and
# flags. Called only from inside genuine stage execution (past each stage's
# resume guard), so a report-only rebuild runs no stage body, never calls this,
# and the file stays faithful to the scan. Merges the given key=value pairs.
persist_coverage() {
  [ -n "${SUMMARY_DIR:-}" ] || return 0
  [ "$#" -gt 0 ] || return 0
  mkdir -p "$SUMMARY_DIR" 2>/dev/null || return 0
  COVERAGE_JSON="$SUMMARY_DIR/coverage.json" python3 -I - "$@" <<'PYEOF' 2>>"${RUN_LOG:-/dev/null}" || true
import json, os, sys
p = os.environ["COVERAGE_JSON"]
try:
    d = json.load(open(p))
    if not isinstance(d, dict): d = {}
except Exception:
    d = {}
for kv in sys.argv[1:]:
    if "=" not in kv: continue
    k, v = kv.split("=", 1)
    d[k] = v
json.dump(d, open(p, "w"), indent=1)
PYEOF
  return 0
}

# Warn once if the nuclei-templates set is older than TEMPLATE_MAX_AGE_DAYS
# (0 = off). Uses the mtime of nuclei's .templates-config.json, which
# `nuclei -ut` rewrites. Template freshness is the biggest lever on nuclei
# accuracy, so a stale set silently misses recent detections.
# Report-facing template freshness state (consumed by the coverage panel in
# the final report). TEMPLATE_AGE_STATE: ""=not checked, missing, stale, ok.
TEMPLATE_AGE_DAYS=""
TEMPLATE_AGE_STATE=""
nuclei_template_age_check() {
  [ "${TEMPLATE_MAX_AGE_DAYS:-0}" -gt 0 ] || return 0
  [ -n "${NUCLEI_BIN:-}" ] || return 0
  local cfg="" c mt now age
  for c in "${XDG_CONFIG_HOME:-$HOME/.config}/nuclei/.templates-config.json" "$(resolve_home 2>/dev/null)/.config/nuclei/.templates-config.json"; do
    [ -f "$c" ] && { cfg="$c"; break; }
  done
  if [ -z "$cfg" ]; then
    TEMPLATE_AGE_STATE="missing"
    warn "nuclei templates: none found (no .templates-config.json) — run 'nuclei -ut' before scanning or findings will be empty/stale."
    alert staleness "nuclei templates not found; run 'nuclei -ut'."
    return 0
  fi
  mt="$(stat -c %Y "$cfg" 2>/dev/null || stat -f %m "$cfg" 2>/dev/null || echo "")"
  [ -n "$mt" ] || return 0
  now="$(date +%s)"; age=$(( (now - mt) / 86400 )); TEMPLATE_AGE_DAYS="$age"
  if [ "$age" -gt "$TEMPLATE_MAX_AGE_DAYS" ]; then
    TEMPLATE_AGE_STATE="stale"
    warn "nuclei templates look stale: last updated ${age}d ago (> ${TEMPLATE_MAX_AGE_DAYS}d). Run 'nuclei -ut' for current detections (--template-max-age 0 to silence)."
    alert staleness "nuclei templates ${age}d old (> ${TEMPLATE_MAX_AGE_DAYS}d) — may miss recent CVEs; run 'nuclei -ut'."
  else
    TEMPLATE_AGE_STATE="ok"
    dbg "nuclei templates: ${age}d old (threshold ${TEMPLATE_MAX_AGE_DAYS}d) — ok"
  fi
}

# Privilege affects nmap scan type: SYN (-sS), OS detection (-O) and a full UDP
# sweep need raw sockets — either root, or cap_net_raw on the nmap binary
# (see --setcap-nmap). Without either, nmap falls back to a TCP connect scan.
if [ "$(id -u 2>/dev/null)" = "0" ]; then
  NMAP_SCANTYPE="-sS"; NMAP_PRIV=1; NMAP_PRIV_SRC="root"
elif nmap_has_caps "$NMAP_BIN"; then
  NMAP_SCANTYPE="-sS"; NMAP_PRIV=1; NMAP_PRIV_SRC="capabilities"
else
  NMAP_SCANTYPE="-sT"; NMAP_PRIV=0; NMAP_PRIV_SRC="none"
fi

prepare_report_logo() {
  REPORT_HAS_LOGO=0
  local source="$REPORT_LOGO_SOURCE"
  local dest="$SUMMARY_DIR/report-logo.png" tmp
  [ -f "$source" ] || return 0
  if [ "$source" -ef "$dest" ]; then
    REPORT_HAS_LOGO=1
    return 0
  fi
  if [ ! -d "$dest" ] && tmp="$(mktemp -d "$SUMMARY_DIR/.report-logo.XXXXXX")"; then
    if cp -- "$source" "$tmp/logo" && mv -f -- "$tmp/logo" "$dest"; then
      rmdir -- "$tmp"
      REPORT_HAS_LOGO=1
      return 0
    fi
    rm -f -- "$tmp/logo"
    rmdir -- "$tmp"
  fi
  warn "Could not copy the logo into the report folder: $source"
}

write_early_run_report() {
  local code="$1" status="Failed" stage="$RUN_STAGE" script_dir
  local reason="${RUN_STOP_REASON:-Pipeline exited with status $code.}"
  trap - EXIT
  if [ -z "${RUN_STOP_REASON:-}" ] && [ "$code" -eq 0 ]; then return 0; fi
  if [ "$code" -eq 0 ]; then status="Completed · no targets"
  elif [ "$code" -ge 128 ]; then status="Interrupted"; fi
  logline "=== END [$(ts)] $status · $stage · $reason"
  clear_done summary
  if [ "$SKIP_SUMMARY" -eq 1 ]; then return "$code"; fi
  if ! have python3; then
    warn "python3 unavailable; see $RUN_LOG for the run outcome."
    if [ "$code" -eq 0 ]; then return 1; fi
    return "$code"
  fi
  script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || return 1
  local options=(--profile "$PROFILE" --link-final-report)
  if [ "$USE_NMAP" -eq 0 ]; then options+=(--skip-nmap)
  elif [ "$NMAP_PN" -eq 1 ]; then options+=(--skip-discovery); fi
  if [ -n "$RUN_EVIDENCE_XML" ]; then options+=(--input-xml "$RUN_EVIDENCE_XML"); fi
  hdr "Stage 5 — early run report"
  prepare_report_logo
  if REPORT_HAS_LOGO="$REPORT_HAS_LOGO" python3 -I "$script_dir/stage_reports.py" "$SUMMARY_DIR" "${options[@]}" \
      --early-exit "$status" "$stage" "$code" "$reason" 2>>"$RUN_LOG"; then
    ok "Report written -> $REPORT_MD"
    ok "Report written -> $REPORT_HTML"
  else
    warn "Early run report could not be completed; see $RUN_LOG."
    if [ "$code" -eq 0 ]; then return 1; fi
  fi
  return "$code"
}

RUN_STAGE="Pipeline setup"
RUN_STOP_REASON=""
RUN_EVIDENCE_XML=""
trap 'write_early_run_report "$?"; exit "$?"' EXIT

SCANNER_SOURCE="$SUMMARY_DIR/scanner-source.tsv"
REPORT_SOURCE_CHANGED=0
if [ "$DRY_RUN" -eq 1 ] && [ "$USE_NMAP" -eq 0 ]; then
  info "Dry run: existing XML selected. No assessment stages ran."
  exit 0
fi
if ! select_scanner_source; then
  if [ -n "$SCAN_INTERFACE" ]; then
    source_error="Could not read a local IP address for interface $SCAN_INTERFACE."
  else
    source_error="No physical interface with a usable local IP address was found. Pass --interface <name> to select one."
  fi
  if [ "$USE_NMAP" -eq 1 ] && [ "$PORT_ENGINE" = naabu ] && [ -n "$NAABU_BIN" ]; then
    die "$source_error"
  fi
  warn "$source_error"
fi
if [ "$DRY_RUN" -ne 1 ]; then
  source_record="$(printf '%s\t%s' "$(_audit_clean "${SCAN_INTERFACE:-unknown}")" "$SRC_IP")"
  if [ "$source_record" != "$(cat "$SCANNER_SOURCE" 2>/dev/null)" ]; then
    REPORT_SOURCE_CHANGED=1
    printf '%s\n' "$source_record" > "$SCANNER_SOURCE" || die "Could not save the scanner source address."
  fi
fi
info "Scanner interface: ${SCAN_INTERFACE:-unknown} ($SRC_IP)."

# Keep audit headers stable when resuming a saved run.
if [ ! -s "$ACTIVITY_LOG" ]; then
  { printf '# R3conForg3 v%s activity log (SOC audit trail) — client=%s run=%s src_ip=%s\n' "$VERSION" "$CLIENT_SAFE" "$RUN_TS" "$SRC_IP"
    printf '# TSV columns: start_iso\tend_iso\tduration_s\tsrc_ip\tstage\ttarget\texit\tcommand\n'
  } >> "$ACTIVITY_LOG" 2>/dev/null
fi
info "Context: profile=$PROFILE mode=$MODE src_ip=$SRC_IP engagement=$(printf '%s' "${ENGAGEMENT:-$CLIENT_SAFE}" | tr ' ' '_') port_engine=$PORT_ENGINE root=$([ "$(id -u 2>/dev/null)" = 0 ] && echo yes || echo no) scan_interface=$(printf '%s' "${SCAN_INTERFACE:-unknown}" | tr '[:space:]' '_')"
[ "${SKIP_NUCLEI:-0}" -eq 1 ] || nuclei_template_age_check

# =============================================================================
#  STAGE O — target ownership (v4.18). Registry lookups only; runs before any
#  packet is sent so a scope mistake is caught before the scan starts.
# =============================================================================
if [ "$OWNER_CHECK" != off ] && [ "$DRY_RUN" -ne 1 ]; then
  run_owner_check_stage
fi

# =============================================================================
#  STAGE S — passive subdomain enumeration (external profile + --domains only)
#  Runs first so later stages can web-scan the in-scope subdomains it finds.
# =============================================================================
if [ "$SUBS_ENABLED" -eq 1 ] && [ "$DRY_RUN" -ne 1 ]; then
  run_subs_stage
fi

# =============================================================================
#  STAGE 0 — nmap (host discovery -> top-ports -> deep service scan)
#  Only runs when scanning from targets; with -i we use the given XML as-is.
# =============================================================================
if [ "$USE_NMAP" -eq 1 ]; then
  run_nmap_stage           # sets INPUT_XML_ABS to the deep-scan XML (or dies)
else
  hdr "Stage 0 — nmap (SKIPPED — using -i XML)"
  info "Using existing nmap XML: $INPUT_XML"
  INPUT_XML_ABS="$(cd "$(dirname "$INPUT_XML")" 2>/dev/null && pwd)/$(basename "$INPUT_XML")"
  [ -f "$INPUT_XML_ABS" ] || INPUT_XML_ABS="$INPUT_XML"
  # v4.16: the profile scope guard now covers -i XML too (it used to run only
  # when this tool ran nmap itself). Every ipv4/ipv6 address in the XML is checked.
  if ! { imported_scope_addresses "$INPUT_XML_ABS" 2>>"$RUN_LOG" | scope_guard "-i XML"; }; then
    if scan_xml_completed "$INPUT_XML_ABS" no-hosts; then
      RUN_EVIDENCE_XML="$INPUT_XML_ABS"
      finish_without_targets "The imported scan completed with no host records. Later assessment stages did not run."
    fi
    die "Input XML failed scope validation."
  fi
fi
# The parse stage consumes whatever XML Stage 0 settled on.
INPUT_XML="$INPUT_XML_ABS"
RUN_EVIDENCE_XML="$INPUT_XML_ABS"

# =============================================================================
#  STAGE 1 — parse nmap XML -> ip:port target list
# =============================================================================
hdr "Stage 1 — parse nmap XML"

parse_with_python() {
  # Robust parse: hosts with status=up, TCP/UDP ports with state=open.
  # -I = isolated mode so a planted module in CWD can't be imported.
  python3 -I - "$INPUT_XML" <<'PYEOF'
import sys, xml.etree.ElementTree as ET
path = sys.argv[1]
try:
    root = ET.parse(path).getroot()
except Exception as e:
    sys.stderr.write("XML parse error: %s\n" % e)
    sys.exit(3)
if root.tag != "nmaprun":
    sys.stderr.write("Expected an nmaprun XML document.\n")
    sys.exit(3)
seen = set()
out = []
invalid_ports = 0
for host in root.findall("host"):
    st = host.find("status")
    if st is not None and st.get("state") != "up":
        continue
    addr = None
    for a in host.findall("address"):
        if a.get("addrtype") in ("ipv4", "ipv6"):
            addr = a.get("addr"); break
    if not addr:
        continue
    ports = host.find("ports")
    if ports is None:
        continue
    for p in ports.findall("port"):
        state = p.find("state")
        if state is None or state.get("state") != "open":
            continue
        proto = p.get("protocol", "tcp")
        if proto not in ("tcp", "udp"):
            continue
        portid = p.get("portid", "").lstrip("0")
        if not (portid.isascii() and portid.isdigit() and len(portid) <= 5 and int(portid) < 65536):
            invalid_ports += 1
            continue
        key = (addr, portid, proto)
        if key in seen:
            continue
        seen.add(key)
        # proto implied; httpx/nuclei use host:port. IPv6 needs brackets
        # ("[2001:db8::1]:443"), otherwise the port is ambiguous (v4.16).
        out.append("%s:%s" % ("[%s]" % addr if ":" in addr else addr, portid))
for line in out:
    print(line)
if root.find("runstats/finished[@exit='error']") is not None:
    sys.exit(4)
if invalid_ports:
    sys.exit(5)
PYEOF
}

parse_with_grep() {
  # Fallback: no python3. Pull host blocks and open tcp/udp ports with sed/awk.
  # Works on the standard nmap -oX layout.
  awk '
    /<host[ >]/ { up=0; ip=""; }
    /<status .*state="up"/ { up=1 }
    match($0, /addrtype="ipv[46]" *\/?>/) {
      # extract addr="..."
      if (match($0, /addr="[^"]+"/)) {
        a=substr($0, RSTART+6, RLENGTH-7); if (ip=="") ip=a
      }
    }
    /<port / {
      if (up==1 && ip!="") {
        if (match($0, /portid="[0-9]+"/)) {
          pid=substr($0, RSTART+8, RLENGTH-9)
          # look for open state on same line
          if ($0 ~ /state="open"/) print ip":"pid
          else { pending_ip=ip; pending_pid=pid }
        }
      }
    }
    /<state / {
      if (up==1 && pending_pid!="" && $0 ~ /state="open"/) {
        print pending_ip":"pending_pid; pending_pid=""
      } else { pending_pid="" }
    }
  ' "$INPUT_XML" | sort -u
}

PARSE_ISSUE=""
if have python3; then
  info "Parsing with python3 (ElementTree)…"
  parse_rc=0
  parse_with_python > "$TARGETS_ALL" 2>"$PARSE_DIR/.parse.err" || parse_rc=$?
  if [ "$parse_rc" -eq 4 ]; then
    PARSE_ISSUE="Scan XML records unsuccessful completion. Saved observations are available for review."
  elif [ "$parse_rc" -eq 5 ]; then
    PARSE_ISSUE="Scan XML contains invalid open port records. Only valid endpoint rows were saved."
  elif [ "$parse_rc" -ne 0 ]; then
    warn "python3 parse failed ($(cat "$PARSE_DIR/.parse.err")); falling back to awk."
    alert fallback "python3 XML parse failed — awk fallback parser used."
    parse_with_grep > "$TARGETS_ALL" || warn "The fallback parser could not read the full scan file."
    PARSE_ISSUE="Scan XML could not be parsed. Any recovered endpoint rows are partial evidence."
  fi
else
  warn "python3 not found; using awk fallback parser."
  parse_with_grep > "$TARGETS_ALL" || die "XML parse failed."
fi
rm -f "$PARSE_DIR/.parse.err" 2>/dev/null || true

sort -u -o "$TARGETS_ALL" "$TARGETS_ALL" 2>/dev/null || true
# --exclude: drop do-not-touch hosts (matters most with -i XML, where nmap's
# --excludefile never ran). Every later list is built from this one.
EXCL_DROPPED=0
if [ "$EXCL_N" -gt 0 ]; then
  EXCL_DROPPED=$(excl_filter "$TARGETS_ALL" "$TARGETS_ALL")
  if [ "${EXCL_DROPPED:-0}" -gt 0 ]; then warn "Exclusions: dropped $EXCL_DROPPED open host:port target(s) on do-not-touch hosts."
  else info "Exclusions: no open target matched the do-not-touch list."; fi
fi
TOTAL=$(count "$TARGETS_ALL")
# A parse issue (invalid port row, runstats error, fallback parser) is only
# fatal when it left us with nothing usable. The python parser saves every
# valid endpoint row before signalling exit 4/5, so when TOTAL>0 we keep those
# rows and continue with a warning rather than discarding recoverable data.
if [ -n "$PARSE_ISSUE" ]; then
  if [ "$TOTAL" -gt 0 ]; then
    warn "$PARSE_ISSUE — $TOTAL usable endpoint(s) kept; continuing."
    alert fallback "XML parse issue: $PARSE_ISSUE ($TOTAL endpoint(s) kept)."
  else
    die "$PARSE_ISSUE No usable endpoints were recovered."
  fi
fi
if [ "$TOTAL" -eq 0 ]; then
  if ! scan_xml_completed "$INPUT_XML"; then
    die "No open endpoints were extracted and scan completion could not be verified."
  fi
  if [ "$EXCL_DROPPED" -gt 0 ]; then
    finish_without_targets "Exclusions removed all $EXCL_DROPPED observed open endpoints. Later assessment stages did not run."
  fi
  if [ "$USE_NMAP" -eq 1 ] && [ "${INPUT_XML##*/}" = deep.xml ] && [ -s "$NMAP_DIR/open_pairs.txt" ]; then
    die "TCP port discovery recorded $(count "$NMAP_DIR/open_pairs.txt") open endpoint(s), but the deep service scan provided no open endpoints for parsing. See the TCP port discovery stage for the earlier observations."
  fi
  finish_without_targets "The completed scan recorded no open endpoints among the ports scanned. Later assessment stages did not run."
fi
ok "Extracted $TOTAL open host:port target(s) -> $TARGETS_ALL"

# Web subset (for httpx). Build a grep alternation of the web ports.
WEB_RE=$(printf '%s' "$WEB_PORTS" | tr ',' '\n' | sed 's/[^0-9]//g' | grep . | sort -u \
          | sed 's/^/:/; s/$/$/' | paste -sd'|' -)
if [ -n "$WEB_RE" ]; then
  grep -E "($WEB_RE)" "$TARGETS_ALL" > "$TARGETS_WEB" 2>/dev/null || true
else
  : > "$TARGETS_WEB"
fi
WEBN=$(count "$TARGETS_WEB")
ok "Web-port subset: $WEBN target(s) -> $TARGETS_WEB"

# httpx probe list (v4.4). --httpx-ports all: every open port EXCEPT those
# nmap -sV positively identified as a non-HTTP service, so web apps on odd
# ports (8443, 9090, 10443, 5985 …) are found. Unknown / tcpwrapped / ssl
# ports are probed. --httpx-ports web: just the web-port subset (old way).
TARGETS_PROBE="$PARSE_DIR/targets_probe.txt"
SERVICES_TSV="$PARSE_DIR/services.tsv"
NONHTTP_SVCS="ssh ftp ftp-data telnet smtp smtps submission domain kerberos-sec kerberos kpasswd5 kpasswd msrpc epmap ncacn_http netbios-ns netbios-ssn netbios-dgm microsoft-ds ldap ldaps ldapssl globalcatLDAP globalcatLDAPssl mysql ms-sql-s ms-sql-m postgresql oracle-tns oracle ms-wbt-server rdp vnc snmp ntp imap imaps pop3 pop3s rpcbind nfs mountd nlockmgr status nfs_acl redis mongodb mongod memcache memcached rsync lpd printer sip x11 irc nntp bgp iscsi afp ajp13 msdtc mc-nmf rtsp svrloc"
# services.tsv (host:port <TAB> service <TAB> product version <TAB> tunnel):
# nmap's service names, used for the httpx probe list, the TLS check targets
# and the exports. Built from the (already exclusion-filtered) targets.
: > "$SERVICES_TSV"
if have python3; then
  python3 -I - "$INPUT_XML" > "$SERVICES_TSV" 2>/dev/null <<'PYEOF' || : > "$SERVICES_TSV"
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
for host in root.findall("host"):
    addr = None
    for a in host.findall("address"):
        if a.get("addrtype") in ("ipv4", "ipv6"):
            addr = a.get("addr"); break
    ports = host.find("ports")
    if not addr or ports is None:
        continue
    for p in ports.findall("port"):
        st = p.find("state")
        if st is None or st.get("state") != "open":
            continue
        sv = p.find("service")
        name = (sv.get("name") if sv is not None else "") or ""
        prod = " ".join(x for x in ((sv.get("product") or "", sv.get("version") or "") if sv is not None else ()) if x)
        tun = (sv.get("tunnel") if sv is not None else "") or ""
        print("%s:%s\t%s\t%s\t%s" % ("[%s]" % addr if ":" in addr else addr, p.get("portid"), name, prod, tun))
PYEOF
fi
[ "$EXCL_N" -gt 0 ] && excl_filter "$SERVICES_TSV" "$SERVICES_TSV" >/dev/null
if [ "$HTTPX_PORTS" = "web" ]; then
  cp "$TARGETS_WEB" "$TARGETS_PROBE" 2>/dev/null || : > "$TARGETS_PROBE"
  ok "httpx probe list: the $WEBN web-port target(s) (--httpx-ports web)."
else
  awk -F'\t' -v svcs="$NONHTTP_SVCS" '
    BEGIN { n=split(svcs, a, " "); for (i=1;i<=n;i++) bad[a[i]]=1 }
    FNR==NR { if (bad[$2]) skip[$1]=$2; next }
    { if ($0 in skip) { c[skip[$0]]++; ns++ } else print }
    END { for (k in c) printf "%s %d\n", k, c[k] > "/dev/stderr" }' "$SERVICES_TSV" "$TARGETS_ALL" \
    > "$TARGETS_PROBE" 2> "$PARSE_DIR/.probe_skipped" || cp "$TARGETS_ALL" "$TARGETS_PROBE"
  _skipped="$(sort -k2,2nr "$PARSE_DIR/.probe_skipped" 2>/dev/null | head -8 | awk '{printf "%s%s x%s", (NR>1?", ":""), $1, $2}')"
  rm -f "$PARSE_DIR/.probe_skipped"
  _extra=$(grep -cvxF -f "$TARGETS_WEB" "$TARGETS_PROBE" 2>/dev/null); [ -s "$TARGETS_WEB" ] || _extra=$(count "$TARGETS_PROBE")
  ok "httpx probe list: $(count "$TARGETS_PROBE") of $TOTAL open port(s), ${_extra:-0} beyond the web-port set -> $TARGETS_PROBE"
  [ -n "$_skipped" ] && info "  not probed (nmap identified a non-HTTP service): $_skipped"
fi

# v4.16: scope hostnames are probed BY NAME too. nmap/naabu work on IPs, so a
# hostname in --targets (or a "user" hostname in an -i XML) used to reach httpx
# and nuclei only as https://<ip>:443 — wrong vhost/SNI, CDN default pages and
# a meaningless cert-name check. HOSTMAP (ip <TAB> name) holds ONLY names the
# operator put in scope (never PTR names), and a name:port line is added for
# every probed ip:port of that name's IP. The ip:port line stays (the default
# vhost is tested too). Exclusions are re-applied to the added names.
HOSTMAP="$PARSE_DIR/hostmap.tsv"; : > "$HOSTMAP"
_hm_tok() {   # $1 = scope token; FQDNs only
  local t="${1%%#*}"; t="$(printf '%s' "$t" | tr -d '[:space:]' | tr 'A-Z' 'a-z')"
  case "$t" in ""|*/*|*:*) return 0 ;; *[!0-9.]*) : ;; *) return 0 ;; esac
  case "$t" in *[!a-z0-9.-]*) return 0 ;; esac
  local rip; for rip in $(resolve_a "$t"); do printf '%s\t%s\n' "$rip" "${t%.}" >> "$HOSTMAP"; done
}
if [ -n "$TARGETS_FILE" ] && [ -f "$TARGETS_FILE" ]; then
  while IFS= read -r _hl || [ -n "$_hl" ]; do _hm_tok "$_hl"; done < "$TARGETS_FILE"
fi
for _hp in "${POSITIONAL[@]:-}"; do [ -n "$_hp" ] && _hm_tok "$_hp"; done
if have python3; then
  python3 -I - "$INPUT_XML" >> "$HOSTMAP" 2>/dev/null <<'PYEOF' || true
import sys, xml.etree.ElementTree as ET
for h in ET.parse(sys.argv[1]).getroot().findall("host"):
    a = next((x.get("addr") for x in h.findall("address") if x.get("addrtype") in ("ipv4", "ipv6")), "")
    if not a: continue
    if ":" in a: a = "[%s]" % a
    for n in h.findall("hostnames/hostname"):
        if n.get("type") == "user" and n.get("name"):
            print("%s\t%s" % (a, n.get("name").lower().rstrip(".")))
PYEOF
fi
sort -u -o "$HOSTMAP" "$HOSTMAP" 2>/dev/null || true
if [ -s "$HOSTMAP" ] && [ -s "$TARGETS_PROBE" ]; then
  _vh="$PARSE_DIR/targets_probe_vhosts.txt"
  awk -F'\t' 'FNR==NR { nm[$1] = nm[$1] " " $2; next }
    { hp=$0; p=hp; sub(/^.*:/, "", p); h=hp; sub(/:[0-9]+$/, "", h)
      if (h in nm) { k=split(substr(nm[h], 2), a, " "); for (i=1;i<=k;i++) print a[i] ":" p } }' \
    "$HOSTMAP" "$TARGETS_PROBE" | sort -u > "$_vh"
  [ "$EXCL_N" -gt 0 ] && excl_filter "$_vh" "$_vh" >/dev/null
  if [ -s "$_vh" ]; then
    cat "$_vh" >> "$TARGETS_PROBE"; sort -u -o "$TARGETS_PROBE" "$TARGETS_PROBE"
    ok "httpx probe list: +$(count "$_vh") hostname:port target(s) for $(cut -f2 "$HOSTMAP" | sort -u | wc -l | tr -d ' ') in-scope hostname(s) (probed by name for the right vhost/SNI)."
    dbg "vhosts: $(count "$_vh") name:port lines from $HOSTMAP"
  fi
fi
PROBEN=$(count "$TARGETS_PROBE")

# =============================================================================
#  STAGE 2 — httpx -> live web services
# =============================================================================
HTTPX_PROBED=0

if [ "$SKIP_HTTPX" -eq 1 ]; then
  hdr "Stage 2 — httpx (SKIPPED)"
  info "HTTP probing skipped. Nuclei target selection follows the configured scope."
elif [ "$PROBEN" -eq 0 ]; then
  hdr "Stage 2 — httpx (nothing to do)"
  info "No eligible web probe targets."
elif [ -z "$HTTPX_BIN" ]; then
  hdr "Stage 2 — httpx (UNAVAILABLE)"
  stage_note httpx missing-tool "ProjectDiscovery httpx not installed"; warn "httpx not found — looked on PATH and in the Go bin dirs:"
  alert missing "httpx not found — web probing skipped."
  warn "  $(go_bin_candidates | tr '\n' ' ')"
  warn "Install it by re-running with: $0 --install-deps"
  warn "(or manually: go install github.com/projectdiscovery/httpx/cmd/httpx@latest)"
elif ! httpx_is_pd "$HTTPX_BIN"; then
  hdr "Stage 2 — httpx (WRONG BINARY)"
  warn "The httpx found ($HTTPX_BIN) is NOT ProjectDiscovery httpx — it looks"
  warn "like the Python HTTP client of the same name (a common PATH collision)."
  warn "This pipeline needs PD httpx: https://github.com/projectdiscovery/httpx"
  warn "Fix one of:"
  warn "  • install PD httpx and pin it:  HTTPX_BIN=/root/go/bin/httpx $0 ..."
  warn "  • or:  go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
  warn "        then re-run (its Go bin dir is auto-added to PATH), or use --go-bin"
  warn "  • or re-run this script with --install-deps"
  warn "Skipping web probing."
else
  hdr "Stage 2 — httpx"
  HTTPX_PROBED=1
  mkdir -p "$HTTPX_DIR" || die "Cannot create httpx dir: $HTTPX_DIR"
  if stage_should_run httpx "$HTTPX_OUT"; then
    info "Using httpx: $HTTPX_BIN"
    info "Probing $PROBEN open port(s) with httpx…"
    : > "$HTTPX_DIR/httpx.err"; rm -f "$HTTPX_OUT" "$HTTPX_JSON" "$HTTPX_TECH"
    # PD httpx: -silent clean output, follow redirects, capture status/title/
    # tech. JSON output (v4.4) so the tech list is exact; httpx.txt is built
    # from it in the same "url [status] [title] [tech]" layout as before.
    httpx_cmd=( "$HTTPX_BIN"
      -l "$TARGETS_PROBE"
      -silent
      "$HTTPX_REDIR"
      -status-code -title -tech-detect -web-server -irh -duc
      -no-color
      -timeout 7
      -retries 1
      -rate-limit "$HTTPX_RL"
      -json -o "$HTTPX_JSON" )
    # When the JS sweep is on, also capture favicon + body hash so the host
    # classifier (app/appliance/parked/unknown) and the fingerprint clustering
    # have more to work with. No extra requests beyond the favicon fetch.
    [ "$JS_SCAN" -eq 1 ] && httpx_cmd+=( -favicon -hash mmh3 )
    if exec_logged "httpx web probe ($PROBEN targets)" "$HTTPX_DIR/httpx.err" "${httpx_cmd[@]}"; then
      mark_done httpx
    else
      warn "httpx exited non-zero. First error line:"
      warn "  $(head -n1 "$HTTPX_DIR/httpx.err" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')"
      warn "Full stderr: $HTTPX_DIR/httpx.err"
    fi
  fi

  # httpx.jsonl -> httpx.txt ("url [status] [title] [tech]") + httpx_tech.tsv
  # (url <TAB> tech1,tech2 <TAB> webserver), used by the tech-aware nuclei pass.
  if [ -s "$HTTPX_JSON" ]; then
    httpx_json_to_txt "$HTTPX_JSON" "$HTTPX_OUT" "$HTTPX_TECH"
  elif [ -s "$HTTPX_OUT" ] && [ ! -s "$HTTPX_TECH" ]; then
    # pre-4.4 run (text only): best-effort tech column = 3rd [..] group.
    sed 's/\x1b\[[0-9;]*m//g' "$HTTPX_OUT" | awk '{ u=$1; n=0; s=$0; t=""
      while (match(s, /\[[^]]*\]/)) { n++; g=substr(s, RSTART+1, RLENGTH-2); if (n==3) t=g; s=substr(s, RSTART+RLENGTH) }
      print u "\t" t "\t" }' > "$HTTPX_TECH"
  fi
  # Extract a clean URL list (first whitespace-delimited field) for nuclei.
  # (Always rebuilt from httpx.txt — cheap, and needed when the run was resumed.)
  if [ -s "$HTTPX_OUT" ]; then
    awk '{print $1}' "$HTTPX_OUT" | sed 's/\x1b\[[0-9;]*m//g' | grep -E '^https?://' | sort -u > "$HTTPX_URLS"
  else
    : > "$HTTPX_URLS"
  fi
  if [ "$EXCL_N" -gt 0 ]; then
    _xd=$(excl_filter "$HTTPX_URLS" "$HTTPX_URLS"); excl_filter "$HTTPX_TECH" "$HTTPX_TECH" >/dev/null
    [ "${_xd:-0}" -gt 0 ] && warn "Exclusions: dropped $_xd httpx URL(s) on do-not-touch hosts."
  fi
  LIVEN=$(count "$HTTPX_URLS")
  if [ "$LIVEN" -eq 0 ] && [ -s "$HTTPX_DIR/httpx.err" ]; then
    stage_note httpx failed "httpx returned no live services and logged errors (see httpx.err)"; warn "httpx returned no live services and logged errors — check $HTTPX_DIR/httpx.err."
  fi
  ok "httpx found $LIVEN live web service(s) -> $HTTPX_OUT (URLs: $HTTPX_URLS)"

  # (nuclei's inputs are chosen in Stage 4 according to --nuclei-scope.)
  [ "$LIVEN" -gt 0 ] || info "No live web services from httpx; the Nuclei web pass has no URLs to scan."
fi

# =============================================================================
#  STAGE 3 — gowitness (web screenshots, straight off the nmap XML)
# =============================================================================
# gowitness v3: `gowitness scan nmap -f <nmap.xml> --write-db` reads the XML
# itself, screenshots each web service with a headless browser, and writes a
# SQLite DB (gowitness.sqlite3) + screenshots/ into the current directory —
# so we run it from inside the gowitness output folder.
if [ "$SKIP_GOWITNESS" -eq 1 ]; then
  hdr "Stage 3 — gowitness (SKIPPED)"
  warn "gowitness skipped (--skip-gowitness)."
elif { [ "$HTTPX_PROBED" -eq 1 ] && [ ! -s "$HTTPX_URLS" ]; } || [ "$PROBEN" -eq 0 ] \
     || { [ "$HTTPX_PROBED" -eq 0 ] && [ "$USE_NMAP" -eq 0 ] && [ "$EXCL_N" -gt 0 ] && [ ! -s "$TARGETS_WEB" ]; }; then
  hdr "Stage 3 — gowitness (nothing to do)"
  info "No eligible web targets for screenshots."
elif [ -z "$GOWITNESS_BIN" ]; then
  hdr "Stage 3 — gowitness (UNAVAILABLE)"
  stage_note gowitness missing-tool "gowitness not installed"; warn "gowitness not found — looked on PATH and in the Go bin dirs:"
  alert missing "gowitness not found — screenshots skipped."
  warn "  $(go_bin_candidates | tr '\n' ' ')"
  warn "Install it by re-running with: $0 --install-deps"
  warn "(or manually: go install github.com/sensepost/gowitness@latest)"
  warn "Or pin it:  GOWITNESS_BIN=/root/go/bin/gowitness $0 ..."
elif [ -z "$CHROME_BIN" ]; then
  hdr "Stage 3 — gowitness (SKIPPED)"
  stage_note gowitness missing-tool "no Chrome/Chromium for gowitness"; warn "gowitness: no Chrome/Chromium found, so no screenshots this run (the other stages are not affected)."
  alert missing "No Chrome/Chromium — gowitness screenshots skipped."
  warn "  Install it with: $0 --install-deps   (or: apt install chromium)"
  warn "  Or point at one: CHROME_PATH=/path/to/chrome $0 ..."
else
  hdr "Stage 3 — gowitness (screenshots)"
  mkdir -p "$GW_DIR" || die "Cannot create gowitness dir: $GW_DIR"
  if stage_should_run gowitness "$GW_DIR/gowitness.sqlite3"; then
    info "Using gowitness: $GOWITNESS_BIN"
    # v4.4: screenshot exactly the URLs httpx confirmed (that includes web apps
    # on odd ports, which gowitness's own nmap parsing skips); fall back to the
    # nmap XML when httpx didn't run.
    _gw_src=( nmap -f "$INPUT_XML_ABS" ); _gw_what="the nmap XML"
    if [ "$HTTPX_PROBED" -eq 1 ]; then
      _gw_src=( file -f "$(cd "$(dirname "$HTTPX_URLS")" && pwd)/$(basename "$HTTPX_URLS")" ); _gw_what="the $(count "$HTTPX_URLS") live URL(s) httpx found"
    elif [ "$EXCL_N" -gt 0 ] && [ "$USE_NMAP" -eq 0 ]; then
      # -i XML may list do-not-touch hosts and gowitness can't filter its own
      # nmap parsing, so screenshot from the filtered web-port list instead.
      cp "$TARGETS_WEB" "$GW_DIR/gw_targets.txt" 2>/dev/null || : > "$GW_DIR/gw_targets.txt"   # bare host:port: gowitness tries http and https
      _gw_src=( file -f "$(cd "$GW_DIR" && pwd)/gw_targets.txt" ); _gw_what="the $(count "$GW_DIR/gw_targets.txt") web-port target(s) left after exclusions"
    fi
    info "Screenshotting $_gw_what (headless browser)…"
    warn "gowitness loads each web page in a real browser — authorized scope only."
    : > "$GW_DIR/gowitness.err"
    _gw_as="$(iso)"; _gw_t0=$SECONDS; _gw_rc=0
    logline ""; logline "=== START [$(ts)] gowitness scan"
    logline "CMD: (cd $GW_DIR && $GOWITNESS_BIN scan ${_gw_src[*]} --write-db ${GW_CHROME[*]:-})"
    # Run from inside GW_DIR so the DB + screenshots land there.
    if ( cd "$GW_DIR" && "$GOWITNESS_BIN" scan "${_gw_src[@]}" --write-db ${GW_CHROME[@]+"${GW_CHROME[@]}"} </dev/null ) \
          >"$GW_DIR/gowitness.log" 2>>"$GW_DIR/gowitness.err"; then
      mark_done gowitness
      logline "=== END   [$(ts)] gowitness scan exit=0"
      SHOTS=$(find "$GW_DIR" -type f \( -name '*.jpeg' -o -name '*.png' \) 2>/dev/null | wc -l | tr -d ' ')
      ok "gowitness complete: ${SHOTS:-0} screenshot(s) + DB -> $GW_DIR"
    else
      _gw_rc=$?
      logline "=== END   [$(ts)] gowitness scan exit=nonzero"
      warn "gowitness exited non-zero. First error line:"
      warn "  $(head -n1 "$GW_DIR/gowitness.err" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')"
      warn "Full stderr: $GW_DIR/gowitness.err  (log: $GW_DIR/gowitness.log)"
      warn "Note: gowitness drives the browser at $CHROME_BIN; check it starts headless (e.g. missing libraries)."
    fi
    audit "gowitness" "$_gw_as" "$(iso)" "$((SECONDS-_gw_t0))" "$_gw_rc" "${_gw_what}" "$GOWITNESS_BIN" scan "${_gw_src[@]}" --write-db
  fi
fi

# -----------------------------------------------------------------------------
# v4.4 nuclei helpers: tech-aware web groups, critical/high re-check, review.
# -----------------------------------------------------------------------------
# Does this nuclei filter templates with -tc on their tags? (nuclei v3 DSL.)
# Checked once by listing templates with and without a tag condition.
NUC_TC_OK=""
nuc_tc_supported() {
  if [ -z "$NUC_TC_OK" ]; then
    local a b
    a=$("$NUCLEI_BIN" -duc -nc -silent -tl -type http -tc "contains(tags,'cve')" 2>/dev/null </dev/null | grep -c '\.yaml$' )
    b=$("$NUCLEI_BIN" -duc -nc -silent -tl -type http 2>/dev/null </dev/null | grep -c '\.yaml$' )
    if [ "${a:-0}" -gt 0 ] && [ "${a:-0}" -lt "${b:-0}" ]; then NUC_TC_OK=0; else NUC_TC_OK=1; fi
  fi
  return "$NUC_TC_OK"
}

# Web pass(es). With --nuclei-tech on (default) and httpx tech data, the live
# URLs are grouped by the tech httpx saw, and each group is one nuclei run:
#   - every non-CVE template runs (misconfig, exposures, panels, default-login …)
#   - CVE templates run only when they are tagged with one of the group's tech
#     words (-tc), e.g. a group on "apache, php, ubuntu" gets Apache/PHP CVEs,
#     not Tomcat/IIS/Exchange ones — EXCEPT CISA-KEV CVEs (tag kev/vkev), which
#     run on every group (v4.16; a proxy can hide the real product)
#   - WordPress/Joomla/Drupal/Magento templates are excluded unless that CMS
#     was detected (these families are most of the template count)
#   - sites with NO detected tech form their own group and get the full set.
# Each group is marked done on its own, so --resume continues mid-nuclei.
WEB_PASSES=""
run_web_passes() {
  WEB_PASSES=""
  if [ ! -s "$NUC_WEB_IN" ]; then
    info "nuclei [web]: no targets, skipped."
    return 0
  fi
  if [ "$NUC_TECH" -ne 1 ] || [ "$NUC_AUTO" -eq 1 ] || [ ! -s "${HTTPX_TECH:-}" ] \
     || [ "$NUC_WEB_IN" != "${HTTPX_URLS:-}" ] || ! have python3; then
    if [ "$NUC_TECH" -eq 1 ] && [ "$NUC_AUTO" -ne 1 ]; then
      info "nuclei: no httpx tech data (or no python3), so the web pass runs the full template set."
    fi
    run_nuclei_pass web "$NUC_WEB_IN" "http,ssl" ""; WEB_PASSES="web"; return 0
  fi
  local gd="$NUC_DIR/groups"
  if ! is_done nuclei.groups || [ ! -s "$gd/index.tsv" ]; then
    mkdir -p "$gd"; rm -f "$gd"/g*.txt "$gd/index.tsv" 2>/dev/null
    python3 -I - "$NUC_WEB_IN" "$HTTPX_TECH" "$gd" "$NUC_TECH_MAXG" <<'PYEOF' || { warn "nuclei: tech grouping failed; running the full set."; run_nuclei_pass web "$NUC_WEB_IN" "http,ssl" ""; WEB_PASSES="web"; return 0; }
import sys, re, os
urls_f, tech_f, gd, maxg = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
STOP = set("http https server web httpd the and for with framework library service services " \
           "frontend backend cloud platform system software edition version enterprise open source " \
           "javascript cdn font fonts awesome google analytics tag manager".split())
want = [l.strip() for l in open(urls_f, errors="replace") if l.strip()]
tech = {}
for l in open(tech_f, errors="replace"):
    p = l.rstrip("\n").split("\t")
    if p and p[0]:
        tech[p[0]] = ",".join(p[1:3])
def tokens(raw):
    out = set()
    for part in raw.lower().split(","):
        part = re.sub(r":[^,]*$", "", part)          # "Apache HTTP Server:2.4.52" -> name
        for w in re.split(r"[^a-z0-9]+", part):
            if len(w) >= 3 and not w.isdigit() and w not in STOP:
                out.add(w)
    return tuple(sorted(out))
groups = {}
for u in want:
    groups.setdefault(tokens(tech.get(u, "")), []).append(u)
full = groups.pop((), [])
order = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
room = maxg - (1 if full else 0)
if room < 1: room = 1
keep, rest = order[:room - 1], order[room - 1:]
if len(order) <= room:
    keep, rest = order, []
if rest:
    toks, us = set(), []
    for k, v in rest:
        toks.update(k); us.extend(v)
    keep.append((tuple(sorted(toks)), us))
idx = []
if full: idx.append(("", full))
idx.extend(keep)
with open(os.path.join(gd, "index.tsv"), "w") as ix:
    for i, (k, us) in enumerate(idx, 1):
        gid = "g%d" % i
        with open(os.path.join(gd, gid + ".txt"), "w") as f:
            f.write("\n".join(us) + "\n")
        ix.write("%s\t%s\t%d\n" % (gid, ",".join(k), len(us)))
PYEOF
    mark_done nuclei.groups
  fi
  local ng; ng=$(count "$gd/index.tsv")
  local tc_ok=1; nuc_tc_supported && tc_ok=0
  info "nuclei: tech-aware web pass, $(count "$NUC_WEB_IN") URL(s) in $ng group(s)$([ $tc_ok -eq 0 ] || echo ' (this nuclei has no -tc tag filter: only the CMS families are trimmed)')."
  local gid toks nu xet fam cond t
  while IFS="$(printf '\t')" read -r -u 7 gid toks nu; do
    [ -n "$gid" ] || continue
    xet=""
    for fam in wordpress joomla drupal magento; do
      case ",$toks," in *",$fam,"*) : ;;
        *) case "$fam" in wordpress) xet="${xet:+$xet,}wordpress,wp-plugin,wp-theme" ;; *) xet="${xet:+$xet,}$fam" ;; esac ;;
      esac
    done
    if [ -z "$toks" ]; then
      info "nuclei [web-$gid]: $nu URL(s) with no detected tech -> full template set"
      run_nuclei_pass "web-$gid" "$gd/$gid.txt" "http,ssl" ""
    else
      info "nuclei [web-$gid]: $nu URL(s), tech: $(printf '%s' "$toks" | sed 's/,/, /g')"
      if [ $tc_ok -eq 0 ]; then
        # v4.16: CISA-KEV CVEs run on EVERY group regardless of tech: httpx
        # often sees only the reverse proxy (nginx in front of GitLab,
        # Confluence, Citrix…), and those are exactly the CVEs not to miss.
        cond="!contains(tags,'cve') || contains(tags,'kev') || contains(tags,'vkev')"
        for t in $(printf '%s' "$toks" | tr ',' ' '); do cond="$cond || contains(tags,'$t')"; done
        run_nuclei_pass "web-$gid" "$gd/$gid.txt" "http,ssl" "$xet" -tc "$cond"
      else
        run_nuclei_pass "web-$gid" "$gd/$gid.txt" "http,ssl" "$xet"
      fi
    fi
    WEB_PASSES="$WEB_PASSES web-$gid"
  done 7< "$gd/index.tsv"
}

# Re-run every critical/high finding's template once more against the same
# target (2x timeout, 2 retries). A finding nuclei reproduces is "confirmed";
# one it doesn't is kept but marked "not reproduced" (flaky or false positive).
VERIFY_RAN=0
# $1 = findings JSONL (default the main nuclei.jsonl), $2 = file tag ("" for
# main, "_subs" for the subdomain pass). Outputs verify$2.jsonl and the
# done-marker nuclei.verify$2. v4.17.1: the marker is only reused when the
# critical/high set it re-checked is IDENTICAL to the current one (saved in
# verify$2.basis); before, a resume reused it blindly and the review then
# compared file times, which threw away a valid re-check after any re-merge.
nuclei_verify() {
  local src="${1:-$NUCLEI_JSON}" tag="${2:-}"
  VERIFY_RAN=0
  if [ "$NUC_VERIFY" -ne 1 ]; then info "nuclei verify$tag: off (--nuclei-verify off)."; return 0; fi
  if ! have python3; then warn "nuclei verify$tag: needs python3; skipped."; return 0; fi
  [ -s "$src" ] || return 0
  local vt="$NUC_DIR/verify${tag}_targets.txt" vi="$NUC_DIR/verify${tag}_ids.txt" basis="$NUC_DIR/verify${tag}.basis"
  local vout="$NUC_DIR/verify${tag}.jsonl" k n rc=0
  python3 -I - "$src" "$vt" "$vi" <<'PYEOF'
import sys, json, re
src, vt, vi = sys.argv[1:4]
ids, tg = [], []
for l in open(src, errors="replace"):
    try: o = json.loads(l)
    except Exception: continue
    sev = ((o.get("info") or {}).get("severity") or "").lower()
    if sev not in ("critical", "high"): continue
    tid = o.get("template-id") or o.get("templateID")
    t = o.get("url") or o.get("host") or o.get("matched-at") or ""
    m = re.match(r"^([a-z0-9+.-]+://[^/]+)", t)
    t = m.group(1) if m else t.split("/")[0]
    if tid and tid not in ids: ids.append(tid)
    if t and t not in tg: tg.append(t)
open(vt, "w").write("".join(x + "\n" for x in sorted(tg)))
open(vi, "w").write(",".join(sorted(ids)))
PYEOF
  n=$(count "$vt"); k=$(tr ',' '\n' < "$vi" 2>/dev/null | grep -c .)
  local cur_basis; cur_basis="$(cat "$vi" "$vt" 2>/dev/null | cksum)"
  if is_done "nuclei.verify$tag" && [ -f "$vout" ] && [ "$(cat "$basis" 2>/dev/null)" = "$cur_basis" ]; then
    ok "nuclei verify$tag: already finished for this exact critical/high set; reusing."; VERIFY_RAN=1; return 0
  fi
  clear_done "nuclei.verify$tag"; rm -f "$vout" "$basis"
  if [ "$n" -eq 0 ] || [ "${k:-0}" -eq 0 ]; then
    info "nuclei verify$tag: no critical/high findings to re-check."
    : > "$vout"; printf '%s\n' "$cur_basis" > "$basis"; mark_done "nuclei.verify$tag"; VERIFY_RAN=1; return 0
  fi
  info "nuclei verify$tag: re-running $k critical/high template(s) on $n target(s) (timeout $((NUC_TIMEOUT * 2))s, 2 retries)…"
  : > "$NUC_DIR/nuclei_verify$tag.err"
  local cmd=( "$NUCLEI_BIN" -l "$vt" -id "$(cat "$vi")" -s critical,high
    -etags "${NUC_ETAGS:-fuzz,fuzzing,dos,intrusive,bruteforce,brute-force,oast,default-login}" -ni -dast=false
    -rl "$NUC_RL" -c "$NUC_C" -bs "$NUC_BS"
    -timeout $(( NUC_TIMEOUT * 2 )) -retries 2 -mhe 50
    -stats -duc -nc
    -jsonl -o "$vout" )
  nuclei_watched "nuclei verify$tag ($k templates, $n targets)" "$NUC_DIR/nuclei_verify$tag.err" "${cmd[@]}" || rc=$?
  [ -f "$vout" ] || : > "$vout"   # nuclei may not create the file when nothing hits
  nuc_jsonl_to_txt "$vout" "$NUC_DIR/verify$tag.txt"
  if [ $rc -eq 0 ]; then
    printf '%s\n' "$cur_basis" > "$basis"; mark_done "nuclei.verify$tag"; VERIFY_RAN=1
    ok "nuclei verify$tag: $(count "$NUC_DIR/verify$tag.txt") re-check hit(s)."
  else
    warn "nuclei verify$tag exited non-zero (see $NUC_DIR/nuclei_verify$tag.err); critical/high findings stay unverified."
  fi
}

# Verdict per finding -> nuclei_review.jsonl (original + esm_* fields) and
# findings_review.tsv. Verdicts:
#   confirmed           critical/high, reproduced by the re-check
#   not reproduced      critical/high, the re-check did not hit (keep, review)
#   needs manual check  the template matched on a VERSION NUMBER only
#                       (compare_versions / version_compare in its matchers):
#                       the banner says vulnerable, nothing was exploited
#   detected            medium/low/info, single pass (not re-checked)
# $1 = findings JSONL (default nuclei.jsonl), $2 = tag ("" main / "_subs").
# Writes nuclei$2_review.jsonl + findings_review$2.tsv.
nuclei_review() {
  local src="${1:-$NUCLEI_JSON}" tag="${2:-}"
  [ -s "$src" ] || return 0
  if ! have python3; then warn "nuclei review$tag: needs python3; findings are not classified."; return 0; fi
  local rj="$NUC_DIR/nuclei${tag}_review.jsonl" rt="$NUC_DIR/findings_review${tag}.tsv"
  VERIFY_RAN="$VERIFY_RAN" TPL_HOME="$USER_HOME" python3 -I - "$src" "$NUC_DIR/verify${tag}.jsonl" \
      "$rj" "$rt" <<'PYEOF'
import sys, os, re, json
src, ver, out_j, out_t = sys.argv[1:5]
# VERIFY_RAN=1 only when nuclei_verify finished for exactly this critical/high
# set (it checks a basis hash), so no file-time comparison is needed here.
ran = os.environ.get("VERIFY_RAN") == "1" and os.path.isfile(ver)
home = os.environ.get("TPL_HOME") or os.path.expanduser("~")
VERRE = re.compile(r"compare_versions\s*\(|version_compare\s*\(")
def tid(o): return o.get("template-id") or o.get("templateID") or ""
def observation(o):
    target = o.get("matched-at") or o.get("url") or o.get("host") or ""
    return tid(o), str(target).strip(), str(o.get("matcher-name") or "").strip(), str(o.get("port") or "")
hits = set()
if ran:
    for l in open(ver, errors="replace"):
        try: o = json.loads(l)
        except Exception: continue
        if isinstance(o, dict):
            key = observation(o)
            if key[0] and key[1]:
                hits.add(key)
cache = {}
def version_only(o):
    p = o.get("template-path") or ""
    if not p or not os.path.isfile(p):
        t = o.get("template") or ""
        for base in (os.path.join(home, "nuclei-templates"), os.path.join(home, ".local", "nuclei-templates")):
            if t and os.path.isfile(os.path.join(base, t)): p = os.path.join(base, t); break
    if not p or not os.path.isfile(p): return None
    if p not in cache:
        try: cache[p] = bool(VERRE.search(open(p, errors="replace").read()))
        except Exception: cache[p] = None
    return cache[p]
cnt = {}
with open(out_j, "w") as fj, open(out_t, "w") as ft:
    ft.write("severity\tverdict\ttemplate\tname\tmatched_at\tnote\tcvss\tcve\n")
    for l in open(src, errors="replace"):
        try: o = json.loads(l)
        except Exception: continue
        if not isinstance(o, dict): continue
        info = o.get("info") or {}
        sev = (info.get("severity") or "unknown").lower()
        vo = version_only(o)
        rc = "n/a"
        if sev in ("critical", "high"):
            rc = ("reproduced" if observation(o) in hits else "not reproduced") if ran else "not run"
        if vo:
            verdict, note = "needs manual check", "matched on a version number only; confirm the version/patch level by hand"
        elif rc == "reproduced":
            verdict, note = "confirmed", "reproduced by a second run"
        elif rc == "not reproduced":
            verdict, note = "not reproduced", "did not hit again on re-check; may be flaky or a false positive"
        else:
            verdict, note = "detected", ("not re-checked" if rc == "n/a" else "re-check did not run")
        o["esm_verdict"], o["esm_recheck"], o["esm_basis"] = verdict, rc, ("version" if vo else ("unknown" if vo is None else "direct"))
        fj.write(json.dumps(o) + "\n")
        clean = lambda x: str(x).replace("\t", " ").replace("\n", " ")
        cl = info.get("classification") or {}
        cves = cl.get("cve-id") or ""
        if isinstance(cves, list): cves = ",".join(str(x) for x in cves)
        cvss = cl.get("cvss-score")
        ft.write("\t".join(clean(x) for x in (sev, verdict, tid(o), info.get("name") or "", o.get("matched-at") or o.get("host") or "", note,
                                              "" if cvss in (None, "") else cvss, cves.upper())) + "\n")
        cnt[verdict] = cnt.get(verdict, 0) + 1
PYEOF
  [ $? -eq 0 ] && ok "nuclei review$tag: $(tail -n +2 "$rt" 2>/dev/null | awk -F'\t' '{c[$2]++} END{s=""; split("confirmed|needs manual check|not reproduced|detected", o, "|"); for(i=1;i<=4;i++) if (c[o[i]]) s=s (s?", ":"") o[i] " " c[o[i]]; print (s?s:"no findings")}') -> $rt"
  return 0
}

# =============================================================================
#  JavaScript & secret sweep (v4.8) — crawl live in-scope sites with katana,
#  collect endpoints (for --crawl-to-nuclei) and JavaScript, fetch & dedupe the
#  JS globally, parse exposed source maps so the ORIGINAL source is scanned, and
#  run trufflehog to find exposed secrets. Sites are clustered by app
#  fingerprint (crawl one representative per cluster, map findings to all);
#  auth/admin/API hosts are crawled first; the whole stage honours a time
#  budget and writes per-host output as it goes. A valid/likely secret becomes a
#  report finding (verdict "confirmed (secret)" when live-verified, else
#  "secret (unverified)"). Off by default on the external profile.
# =============================================================================
# Simple HTTP GET for fetching JS / source maps (curl preferred, then wget).
# -k/--no-check-certificate: scan targets may use self-signed certs.
http_get() {   # $1 url ; prints body on stdout
  if have curl; then curl -s -k --max-time 15 -A "r3conforg3-js/1.0" "$1" 2>/dev/null
  elif have wget; then wget -q -O - --no-check-certificate --timeout=15 "$1" 2>/dev/null
  else return 1; fi
}

# Write the embedded JS/secrets helper into the run's js dir (self-contained).
_write_js_helper() {
  # Place the JS/secrets helper in the run's js dir so each run stays
  # self-contained (the exact helper code is archived with the run). The source
  # of truth is the js_secrets.py module shipped beside the engine.
  if [ -r "$SCRIPT_DIR/js_secrets.py" ]; then
    cp -f "$SCRIPT_DIR/js_secrets.py" "$JS_DIR/js_secrets.py" 2>/dev/null \
      && return 0
    warn "JS sweep: could not copy js_secrets.py into $JS_DIR."
  else
    stage_note js-secrets missing-tool "js_secrets.py not found beside the engine"; warn "JS sweep: js_secrets.py not found beside the engine ($SCRIPT_DIR) — the JS/secret sweep will be skipped."
  fi
  return 1
}

run_js_secrets_stage() {
  hdr "Stage JS — JavaScript & secret sweep"
  if [ "$JS_SCAN" -ne 1 ]; then
    info "JS sweep: off (--no-js-scan / --js-scan off; on by default on both profiles)."; return 0
  fi
  if [ -z "${KATANA_BIN:-}" ]; then
    stage_note js-secrets missing-tool "katana not installed"; warn "JS sweep: katana not found — skipped. Install with: $0 --install-deps"; alert missing "JS sweep: katana not found — skipped. Install with: $0 --install-deps"; return 0
  fi
  if ! have python3; then stage_note js-secrets missing-tool "python3 not available"; warn "JS sweep: python3 required — skipped."; return 0; fi
  mkdir -p "$JS_DIR" "$JS_CRAWL_DIR" "$JS_FILES_DIR" "$JS_BODIES_DIR" || { warn "JS sweep: cannot create $JS_DIR."; return 0; }

  if ! stage_should_run js-secrets "$JS_SECRETS_TXT"; then
    ok "JS sweep (resumed): reusing $(count "$JS_SECRETS_TXT") secret line(s) and $(count "$JS_ENDPOINTS") endpoint(s)."
    return 0
  fi
  if [ "$PROBEN" -eq 0 ] || [ ! -s "$HTTPX_URLS" ]; then
    stage_note js-secrets no-input "no live web services to crawl"; info "JS sweep: no live web URLs from httpx — nothing to crawl."
    : > "$JS_SECRETS_JSON"; : > "$JS_SECRETS_TXT"; : > "$JS_ENDPOINTS"; mark_done js-secrets; return 0
  fi
  [ -z "${TRUFFLEHOG_BIN:-}" ] && { stage_note js-secrets partial "trufflehog not installed: endpoints collected, no secret scan"; warn "JS sweep: trufflehog not found — crawling for endpoints only, no secret scan (install: $0 --install-deps)."; alert missing "trufflehog not found — JS sweep ran without the secret scan."; }

  _write_js_helper
  local reps="$JS_DIR/reps.txt"
  # 1. cluster live sites by app fingerprint + prioritise (auth/admin/API first)
  dbg "js: planning clusters from $(count "$HTTPX_URLS") live URL(s)"
  python3 -I "$JS_DIR/js_secrets.py" plan "$HTTPX_JSON" "$HTTPX_URLS" "$JS_CLUSTERS" > "$reps" 2>>"$JS_DIR/js.err" || warn "JS sweep: planning failed; crawling every live URL."
  [ -s "$reps" ] || cp -f "$HTTPX_URLS" "$reps"
  # --exclude: never crawl a do-not-touch host (katana stays same-origin, so
  # filtering the representative list is enough).
  if [ "$EXCL_N" -gt 0 ]; then excl_filter "$reps" "$reps" >/dev/null; fi
  local nrep; nrep="$(count "$reps")"
  if [ "$JS_MAX_SITES" -gt 0 ] && [ "$nrep" -gt "$JS_MAX_SITES" ]; then
    head -n "$JS_MAX_SITES" "$reps" > "$reps.cap" && mv -f "$reps.cap" "$reps"; nrep="$JS_MAX_SITES"
    stage_note js-secrets partial "capped to the first $JS_MAX_SITES site(s) (--js-max-sites)"; warn "JS sweep: capping to the first $JS_MAX_SITES representative site(s) (--js-max-sites)."; dbg "js: capped reps to $JS_MAX_SITES"; alert budget "JS sweep capped to the first $JS_MAX_SITES site(s) (--js-max-sites)."
  fi
  info "JS sweep: $nrep representative site(s) from $(count "$HTTPX_URLS") live URL(s) (clustered by app fingerprint; auth/admin/API first)."
  [ "$JS_BUDGET_MIN" -gt 0 ] && info "  time budget: ${JS_BUDGET_MIN}m (degrades gracefully, keeps partial results); depth $JS_DEPTH, <=$JS_MAX_PAGES pages/site."

  # 1b. classify every representative (app / appliance / parked / unknown) from
  #     signals already collected (httpx title/tech/server/favicon) plus a cheap
  #     root-page fetch. app+unknown get crawled; appliance+parked are ALWAYS
  #     skipped (no override flag) — crawling a device UI or a stock default page
  #     wastes the budget and adds nothing. Parked hosts still get a low-sev note.
  : > "$JS_BODYMAP"
  local _ru _rf _rh
  while IFS= read -r _ru; do
    [ -n "$_ru" ] || continue
    _rh="$(printf '%s' "$_ru" | sed 's#^[a-z]*://##; s#/.*##; s#[:/]#_#g')"
    _rf="$JS_BODIES_DIR/$_rh.html"
    http_get "$_ru" > "$_rf" 2>/dev/null || true
    [ -s "$_rf" ] && printf '%s\t%s\n' "$_ru" "$_rf" >> "$JS_BODYMAP"
  done < "$reps"
  dbg "js: fetched root page for $(count "$JS_BODYMAP") representative(s) for classification"
  local clsum=""
  clsum="$(python3 -I "$JS_DIR/js_secrets.py" classify "$HTTPX_JSON" "$JS_BODYMAP" "$JS_CLUSTERS" "$JS_CLASSIFY" 2>>"$JS_DIR/js.err")" \
    || warn "JS sweep: classification failed; treating every representative as crawlable."
  if [ ! -s "$JS_CLASSIFY" ]; then
    # fallback: no classifier output -> crawl everything, no skips
    awk '{print $0"\tunknown\tclassifier-unavailable"}' "$reps" > "$JS_CLASSIFY" 2>/dev/null || cp -f "$reps" "$JS_CLASSIFY"
  fi
  dbg "js: pre-crawl classes: ${clsum:-unknown}"
  info "JS sweep: host classes (pre-crawl) — ${clsum:-n/a}."
  # Build the crawl list = app + unknown only; log each appliance/parked skip.
  local crawl_list="$JS_DIR/crawl_list.txt"; : > "$crawl_list"
  local _cu _cc _cr
  while IFS="$(printf '\t')" read -r _cu _cc _cr; do
    [ -n "$_cu" ] || continue
    case "$_cc" in
      app|unknown) printf '%s\n' "$_cu" >> "$crawl_list" ;;
      appliance|parked)
        info "JS sweep: skipping $_cu — $_cr (JS crawl + DAST not run for ${_cc}s)."
        dbg "js: SKIP crawl $_cu — $_cr" ;;
      *) printf '%s\n' "$_cu" >> "$crawl_list" ;;  # unexpected class -> crawl
    esac
  done < "$JS_CLASSIFY"
  # Emit the low-severity "default web server page exposed" findings for parked.
  : > "$JS_PARKED_JSON"; : > "$JS_PARKED_TXT"
  python3 -I "$JS_DIR/js_secrets.py" parkedfindings "$JS_CLASSIFY" "$JS_CLUSTERS" "$JS_PARKED_JSON" "$JS_PARKED_TXT" >>"$JS_DIR/js.err" 2>&1 || true
  local nparked; nparked="$(count "$JS_PARKED_TXT")"
  [ "$nparked" -gt 0 ] && info "JS sweep: $nparked default/parked web page(s) flagged (low severity) -> report."
  local ncrawl; ncrawl="$(count "$crawl_list")"
  info "JS sweep: crawling $ncrawl representative(s) (app + unknown); appliance/parked skipped."

  # 2. crawl each representative, same-origin, within the budget; checkpoint per host
  local budget_s=$((JS_BUDGET_MIN * 60)) t0=$SECONDS done_n=0 url h per remain
  nrep="$ncrawl"
  while IFS= read -r url; do
    [ -n "$url" ] || continue
    if [ "$budget_s" -gt 0 ] && [ $((SECONDS - t0)) -ge "$budget_s" ]; then
      stage_note js-secrets partial "time budget ${JS_BUDGET_MIN}m reached after $done_n of $nrep site(s)"; warn "JS sweep: time budget ${JS_BUDGET_MIN}m reached after $done_n/$nrep site(s); keeping partial results."
      alert budget "JS sweep time budget ${JS_BUDGET_MIN}m reached after $done_n/$nrep site(s); partial results kept."
      dbg "js: budget cutoff at $done_n/$nrep sites"; break
    fi
    done_n=$((done_n + 1))
    h="$(printf '%s' "$url" | sed 's#^[a-z]*://##; s#/.*##; s#[:/]#_#g')"
    [ -s "$JS_CRAWL_DIR/$h.jsonl" ] && { dbg "js: crawl checkpoint hit for $url -> reuse"; continue; }
    info "JS crawl $done_n/$nrep — $url"
    local kcmd=( "$KATANA_BIN" -u "$url" -d "$JS_DEPTH" -jc -fs fqdn -mdp "$JS_MAX_PAGES"
      -c "$JS_CONC" -rl "$JS_RL" -timeout 10 -j -nc -silent -duc
      -ef png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,css,map
      -o "$JS_CRAWL_DIR/$h.jsonl" )
    local hostdl=0
    if [ "$budget_s" -gt 0 ]; then
      remain=$((budget_s - (SECONDS - t0))); per=$(( remain / (nrep - done_n + 1) )); [ "$per" -lt 20 ] && per=20
      kcmd+=( -ct "${per}s" ); hostdl=$((per + 30))
    fi
    # Hard per-host kill: katana can hang or chase a crawler trap past -ct, so
    # it is always run under a wall-clock deadline (the smaller of the budget
    # slice+grace and --js-host-timeout). A hung crawl is TERM/KILLed, partial
    # output kept, and the sweep moves on.
    if [ "$JS_HOST_TIMEOUT" -gt 0 ]; then
      if [ "$hostdl" -eq 0 ] || [ "$JS_HOST_TIMEOUT" -lt "$hostdl" ]; then hostdl="$JS_HOST_TIMEOUT"; fi
    fi
    dbg "js: crawl $url -ct=${per:-none} hard-deadline=${hostdl}s"
    EXEC_DEADLINE="$hostdl"
    exec_logged "katana crawl ($url)" "$JS_CRAWL_DIR/$h.err" "${kcmd[@]}" || warn "JS sweep: katana exited non-zero on $url (partial output kept)."
    dbg "js: crawled $url -> $(count "$JS_CRAWL_DIR/$h.jsonl") endpoint line(s)"
  done < "$crawl_list"

  # 3. collect deduped endpoints (for --crawl-to-nuclei) + unique JS URLs
  python3 -I "$JS_DIR/js_secrets.py" collect "$JS_CRAWL_DIR" "$JS_ENDPOINTS" "$JS_URLS_TSV" --vendor-skip "$JS_VENDOR_SKIP" --max-per-host "$JS_MAX_FILES_HOST" >>"$JS_DIR/js.err" 2>&1 || warn "JS sweep: endpoint collection failed."
  if [ "$EXCL_N" -gt 0 ]; then
    excl_filter "$JS_ENDPOINTS" "$JS_ENDPOINTS" >/dev/null 2>&1 || true
    excl_filter "$JS_URLS_TSV" "$JS_URLS_TSV" >/dev/null 2>&1 || true
  fi
  local nep njs; nep="$(count "$JS_ENDPOINTS")"; njs="$(count "$JS_URLS_TSV")"
  info "JS sweep: $nep unique endpoint(s), $njs unique JS file(s)$([ "$JS_VENDOR_SKIP" -eq 1 ] && echo " (vendor/CDN bundles skipped)")."
  dbg "js: endpoints=$nep jsfiles=$njs vendor_skip=$JS_VENDOR_SKIP"

  # 3b. refine classes with crawl evidence (unknown -> app when the host served
  #     API/JSON endpoints or >=2 first-party JS bundles), then build an app-only
  #     endpoint list so crawl-to-nuclei DAST hits app hosts ONLY (unknown,
  #     appliance and parked hosts are never fuzzed).
  local hcsum=""
  hcsum="$(python3 -I "$JS_DIR/js_secrets.py" hostclass "$JS_CLASSIFY" "$JS_CRAWL_DIR" "$JS_URLS_TSV" "$JS_HOSTCLASS" 2>>"$JS_DIR/js.err")" \
    || { cp -f "$JS_CLASSIFY" "$JS_HOSTCLASS" 2>/dev/null || true; }
  dbg "js: post-crawl classes: ${hcsum:-$clsum}"
  [ -n "$hcsum" ] && [ "$hcsum" != "$clsum" ] && info "JS sweep: host classes (post-crawl refine) — $hcsum."
  python3 -I "$JS_DIR/js_secrets.py" appendpoints "$JS_HOSTCLASS" "$JS_CLUSTERS" "$JS_ENDPOINTS" "$JS_APP_ENDPOINTS" >>"$JS_DIR/js.err" 2>&1 \
    || { cp -f "$JS_ENDPOINTS" "$JS_APP_ENDPOINTS" 2>/dev/null || true; }
  dbg "js: app-only endpoints for DAST=$(count "$JS_APP_ENDPOINTS") of $nep crawled"

  # 4. fetch each unique JS once (global content-hash dedupe); parse source maps
  : > "$JS_FILEMAP"
  local fetched=0 uniq=0 jsurl jshosts body hsh fn smap murl mbody m0
  if [ -s "$JS_URLS_TSV" ]; then
    while IFS="$(printf '\t')" read -r jsurl jshosts; do
      [ -n "$jsurl" ] || continue
      body="$(http_get "$jsurl")"; [ -n "$body" ] || { dbg "js: empty/failed fetch $jsurl"; continue; }
      fetched=$((fetched + 1))
      hsh="$(printf '%s' "$body" | sha256sum | cut -c1-16)"; fn="js_${hsh}.js"
      if [ ! -f "$JS_FILES_DIR/$fn" ]; then printf '%s' "$body" > "$JS_FILES_DIR/$fn"; uniq=$((uniq + 1)); else dbg "js: content-dup $jsurl == $fn (scan once)"; fi
      printf '%s\t%s\n' "$fn" "$jsurl" >> "$JS_FILEMAP"
      # exposed source map -> scan the original source instead of the bundle
      smap="$(printf '%s' "$body" | sed -n 's#.*sourceMappingURL=\([^ "'"'"']*\).*#\1#p' | tail -1)"
      if [ -n "$smap" ]; then
        case "$smap" in
          http*)  murl="$smap" ;;
          /*)     murl="$(printf '%s' "$jsurl" | sed 's#\(^[a-z][a-z]*://[^/]*\).*#\1#')$smap" ;;
          data:*) murl="" ;;
          *)      murl="$(printf '%s' "$jsurl" | sed 's#/[^/]*$##')/$smap" ;;
        esac
        if [ -n "$murl" ]; then
          mbody="$(http_get "$murl")"; mo="$(printf '%s' "$mbody" | head -c1)"
          if [ "$mo" = "{" ]; then
            printf '%s' "$mbody" > "$JS_DIR/.map.$hsh.json"
            python3 -I "$JS_DIR/js_secrets.py" mapparse "$JS_DIR/.map.$hsh.json" "$JS_FILES_DIR" "map_${hsh}" "$JS_FILEMAP" "$jsurl" >>"$JS_DIR/js.err" 2>&1 \
              && dbg "js: parsed source map for $jsurl" || true
            rm -f "$JS_DIR/.map.$hsh.json"
          fi
        fi
      fi
    done < "$JS_URLS_TSV"
  fi
  info "JS sweep: fetched $fetched JS reference(s) -> $uniq unique file(s) scanned (global dedupe)."
  dbg "js: fetched=$fetched unique_files=$uniq"

  # 5. trufflehog over the unique JS/original sources
  : > "$JS_TH_JSON"
  if [ -n "${TRUFFLEHOG_BIN:-}" ] && [ "$uniq" -gt 0 ]; then
    local thcmd=( "$TRUFFLEHOG_BIN" filesystem "$JS_FILES_DIR" --json --no-update
      --concurrency 4 --results=verified,unverified,unknown )
    if [ "$JS_VERIFY" -eq 1 ]; then
      warn "JS sweep: --js-verify is ON — trufflehog will make live verification requests to third parties for candidate secrets."
    else
      thcmd+=( --no-verification )
    fi
    # Hard timeout so a stuck trufflehog can't stall the run (uses coreutils
    # timeout when present; the scan set is bounded by the per-host file cap +
    # global dedupe either way). Partial JSON already emitted is kept.
    local thpre=()
    if [ "$JS_TRUFFLEHOG_TIMEOUT" -gt 0 ] && [ -n "$HAVE_TIMEOUT" ]; then
      thpre=( "$HAVE_TIMEOUT" -k 10 "${JS_TRUFFLEHOG_TIMEOUT}s" )
    fi
    dbg "js: trufflehog verify=$JS_VERIFY over $uniq file(s) timeout=${JS_TRUFFLEHOG_TIMEOUT}s${HAVE_TIMEOUT:+ via $HAVE_TIMEOUT}"
    local _th_as="$(iso)" _th_t0=$SECONDS
    "${thpre[@]}" "${thcmd[@]}" </dev/null 2>>"$JS_DIR/js.err" | grep '"DetectorName"' > "$JS_TH_JSON" || true
    local thrc=${PIPESTATUS[0]}
    audit "trufflehog" "$_th_as" "$(iso)" "$((SECONDS-_th_t0))" "$thrc" "$JS_FILES_DIR" "${thpre[@]}" "${thcmd[@]}"
    if [ "$thrc" = 124 ]; then
      warn "JS sweep: trufflehog hit its ${JS_TRUFFLEHOG_TIMEOUT}s hard timeout and was killed; using the $(count "$JS_TH_JSON") hit(s) it had already emitted."
      alert timeout "trufflehog killed at its ${JS_TRUFFLEHOG_TIMEOUT}s timeout; partial secret results kept."
      dbg "js: trufflehog TIMEOUT after ${JS_TRUFFLEHOG_TIMEOUT}s"
    fi
    dbg "js: trufflehog raw hits=$(count "$JS_TH_JSON")"
  fi

  # 6. score, drop placeholders, dedupe + attribute to all hosts, emit findings
  : > "$JS_SECRETS_JSON"; : > "$JS_SECRETS_TXT"
  if [ -s "$JS_TH_JSON" ]; then
    python3 -I "$JS_DIR/js_secrets.py" post "$JS_TH_JSON" "$JS_FILEMAP" "$JS_URLS_TSV" "$JS_CLUSTERS" "$JS_SECRETS_JSON" "$JS_SECRETS_TXT" >>"$JS_DIR/js.err" 2>&1 || warn "JS sweep: secret post-processing failed."
  fi
  local nsec; nsec="$(count "$JS_SECRETS_TXT")"
  # Final host-class tally (post-crawl), for the stage summary + TUI.
  info "JS sweep: classes — ${hcsum:-${clsum:-n/a}} (app=sweep+DAST · unknown=sweep only · appliance/parked skipped)."
  mark_done js-secrets
  if [ "$nsec" -gt 0 ]; then
    warn "JS sweep: $nsec exposed secret finding(s) -> $JS_SECRETS_TXT  (ACT ON THESE — rotate/revoke)"
  else
    ok "JS sweep: no exposed secrets in $uniq scanned JS file(s); $nep endpoint(s) catalogued -> $JS_ENDPOINTS"
  fi
}

# =============================================================================
#  Crawl-to-nuclei (v4.8, feature B) — feed the endpoints/parameters discovered
#  by the JS crawl into nuclei so admin paths, API routes and query parameters
#  get tested, not just the httpx front-door URLs. OFF by default
#  (--crawl-to-nuclei on). DAST/fuzzing templates ARE enabled here (that is the
#  point), but the hard-unsafe tags stay excluded (dos, intrusive, brute-force,
#  destructive, out-of-band) and --exclude is still honoured. The endpoint list
#  is capped (--crawl-nuclei-max, profile-controlled) to bound runtime.
# =============================================================================
run_crawl_nuclei_stage() {
  hdr "Stage CN — crawl-to-nuclei (DAST over crawled endpoints)"
  if [ "$CRAWL_TO_NUCLEI" -ne 1 ]; then
    info "crawl-to-nuclei: off (--crawl-to-nuclei on to enable; off by default)."; return 0
  fi
  if [ "$SKIP_NUCLEI" -eq 1 ] || [ -z "${NUCLEI_BIN:-}" ]; then
    stage_note crawl-nuclei missing-tool "nuclei not available"; warn "crawl-to-nuclei: nuclei unavailable/skipped — not run."; return 0
  fi
  if [ "$HTTPX_PROBED" -eq 1 ] && [ ! -s "$HTTPX_URLS" ]; then
    stage_note crawl-nuclei no-input "no live web services"; info "crawl-to-nuclei: no live web URLs from httpx — skipping."
    return 0
  fi
  mkdir -p "$NUC_DIR" || { warn "crawl-to-nuclei: cannot create $NUC_DIR."; return 0; }
  if ! stage_should_run crawl-nuclei "$NUCLEI_CRAWL_TXT"; then
    ok "crawl-to-nuclei (resumed): reusing $(count "$NUCLEI_CRAWL_TXT") finding line(s)."; return 0
  fi
  # DAST hits APP hosts ONLY: the classifier's app-only endpoint list. Appliance,
  # parked and (unpromoted) unknown hosts are never fuzzed. Fall back to the full
  # crawled list only if the classifier never ran (e.g. an older resumed run).
  local src_ep="$JS_ENDPOINTS"
  if [ -s "${JS_APP_ENDPOINTS:-}" ]; then
    src_ep="$JS_APP_ENDPOINTS"
    info "crawl-to-nuclei: restricting DAST to app-classified hosts ($(count "$JS_APP_ENDPOINTS") of $(count "$JS_ENDPOINTS") crawled endpoint(s)); appliance/parked/unknown excluded."
    dbg "crawl-nuclei: using app-only endpoints $(count "$JS_APP_ENDPOINTS")/$(count "$JS_ENDPOINTS")"
  elif [ -f "${JS_APP_ENDPOINTS:-}" ]; then
    info "crawl-to-nuclei: no app-classified hosts among the crawled endpoints."
    src_ep=""
  else
    dbg "crawl-nuclei: app-only endpoint list absent (classifier not run?) — falling back to full crawled list"
  fi
  # Content-discovery hits join the crawled list: page-like paths only, already
  # restricted to app-classified hosts when the classifier ran (webdepth.py).
  local srcs=()
  [ -s "${src_ep:-}" ] && srcs+=( "$src_ep" )
  if [ -s "${CONTENT_DAST:-}" ]; then
    srcs+=( "$CONTENT_DAST" )
    info "crawl-to-nuclei: adding $(count "$CONTENT_DAST") path(s) found by content discovery."
  fi
  if [ "${#srcs[@]}" -eq 0 ]; then
    info "crawl-to-nuclei: no crawled endpoints or discovered paths on app hosts (enable --js-scan on and/or --content-scan on). Nothing to test."
    : > "$NUCLEI_CRAWL_JSON"; : > "$NUCLEI_CRAWL_TXT"; mark_done crawl-nuclei; return 0
  fi
  # fuzzable endpoints (with query params) first, then the rest; cap the total.
  # Order-preserving de-dupe: crawled endpoints keep their order, then discovered paths.
  local capfile="$NUC_DIR/crawl_targets.txt" allep="$NUC_DIR/crawl_sources.txt"
  awk '!seen[$0]++' "${srcs[@]}" > "$allep"
  awk '/[?]/{print}'  "$allep" >  "$capfile"
  awk '!/[?]/{print}' "$allep" >> "$capfile"
  [ "$EXCL_N" -gt 0 ] && excl_filter "$capfile" "$capfile" >/dev/null
  local total; total="$(count "$capfile")"
  # Per-host cap first (params-first order preserved): a single host with a
  # pagination loop or a parameter explosion can't swallow the whole budget.
  if [ "$CRAWL_NUC_PER_HOST" -gt 0 ]; then
    awk -v m="$CRAWL_NUC_PER_HOST" '{ h=$0; sub(/^[a-z]+:\/\//,"",h); sub(/[\/?].*/,"",h); c[h]++; if (c[h]<=m) print }' "$capfile" > "$capfile.ph" && mv -f "$capfile.ph" "$capfile"
    local afterph; afterph="$(count "$capfile")"
    if [ "$afterph" -lt "$total" ]; then
      warn "crawl-to-nuclei: per-host cap (--crawl-nuclei-per-host $CRAWL_NUC_PER_HOST) trimmed $((total - afterph)) endpoint(s) on busy host(s)."
    alert budget "crawl-to-nuclei per-host cap trimmed $((total - afterph)) endpoint(s)."
      dbg "crawl-nuclei: per-host cap $total -> $afterph"; total="$afterph"
    fi
  fi
  if [ "$total" -gt "$CRAWL_NUC_MAX" ]; then
    head -n "$CRAWL_NUC_MAX" "$capfile" > "$capfile.cap" && mv -f "$capfile.cap" "$capfile"
    warn "crawl-to-nuclei: $total endpoints exceeds --crawl-nuclei-max ($CRAWL_NUC_MAX); testing the first $CRAWL_NUC_MAX (params-first)."
    alert budget "crawl-to-nuclei: $total endpoints capped to $CRAWL_NUC_MAX (--crawl-nuclei-max)."
    dbg "crawl-nuclei: capped $total -> $CRAWL_NUC_MAX endpoints"; total="$CRAWL_NUC_MAX"
  fi
  if [ "$total" -eq 0 ]; then
    stage_note crawl-nuclei no-input "the crawl found no eligible endpoints"; info "crawl-to-nuclei: no eligible endpoints remain — skipping."
    : > "$NUCLEI_CRAWL_JSON"; : > "$NUCLEI_CRAWL_TXT"; mark_done crawl-nuclei; return 0
  fi
  # Wall-clock budget for the whole stage: the tighter of --crawl-nuclei-budget
  # and (if set) --nuclei-max-time. The stall watchdog still runs underneath; on
  # either cutoff nuclei is TERM/KILLed and the findings it wrote are kept.
  local eff_budget="$CRAWL_NUC_BUDGET_MIN"
  if [ "$NUC_MAX_MIN" -gt 0 ] && { [ "$eff_budget" -eq 0 ] || [ "$NUC_MAX_MIN" -lt "$eff_budget" ]; }; then eff_budget="$NUC_MAX_MIN"; fi
  info "crawl-to-nuclei: $total crawled endpoint(s) -> nuclei with DAST/fuzzing ON."
  warn "  dos / intrusive / brute-force / destructive / out-of-band templates remain EXCLUDED; --exclude honoured. Authorized scope only."
  [ "$eff_budget" -gt 0 ] && info "  wall-clock budget ${eff_budget}m + stall watchdog (${NUC_STALL_MIN}m); partial findings kept on cutoff."
  dbg "crawl-nuclei: endpoints=$total sev=$NUC_SEV rl=$NUC_RL c=$NUC_C bs=$NUC_BS budget=${eff_budget}m per_host=$CRAWL_NUC_PER_HOST"
  local cmd=( "$NUCLEI_BIN" -l "$capfile" -dast
    -etags dos,intrusive,bruteforce,brute-force,oast,destructive
    -s "$NUC_SEV" -ni
    -rl "$NUC_RL" -c "$NUC_C" -bs "$NUC_BS"
    -timeout "$NUC_TIMEOUT" -retries "$NUC_RETRIES" -mhe "$NUC_MHE"
    -duc -nc -stats -irr -jsonl -o "$NUCLEI_CRAWL_JSON" )
  NW_MAX_MIN="$eff_budget"
  nuclei_watched "crawl-nuclei ($total endpoints)" "$NUC_DIR/nuclei_crawl.err" "${cmd[@]}" || true
  # tag source so the report/exports separate these from the front-door pass
  if [ -s "$NUCLEI_CRAWL_JSON" ] && have python3; then
    python3 -I - "$NUCLEI_CRAWL_JSON" <<'PYEOF'
import sys, json
p = sys.argv[1]; rows = []
for l in open(p, errors="replace"):
    l = l.strip()
    if not l: continue
    try: o = json.loads(l)
    except Exception: continue
    o["esm_basis"] = "crawl-nuclei"
    o.setdefault("esm_verdict", "detected")
    o.setdefault("esm_recheck", "n/a")
    rows.append(o)
open(p, "w").write("".join(json.dumps(o) + "\n" for o in rows))
PYEOF
  fi
  nuc_jsonl_to_txt "$NUCLEI_CRAWL_JSON" "$NUCLEI_CRAWL_TXT"
  local f; f="$(count "$NUCLEI_CRAWL_TXT")"
  mark_done crawl-nuclei
  if [ "$f" -gt 0 ]; then
    warn "crawl-to-nuclei: $f finding(s) on crawled endpoints -> $NUCLEI_CRAWL_TXT"
  else
    ok "crawl-to-nuclei: no findings on $total crawled endpoint(s) -> $NUCLEI_CRAWL_TXT"
  fi
}

# =============================================================================
#  Internal-infrastructure checks (v4.12) — UDP top-ports + read-only service
#  probes (item 9) and read-only SMB/LDAP posture checks (item 10). INTERNAL
#  profile only: on by default for internal, OFF for external (never probe
#  UDP/SNMP/IPMI/SMB/LDAP across the public internet). Both are read-only
#  enumeration — no writes, no brute force, no credential stuffing — and every
#  positive result becomes a finding in findings.json (via nuclei_udp.jsonl /
#  nuclei_netcheck.jsonl, which facts.py picks up like any other finding source), so
#  they flow into the exec summary, evidence bundle, CSV/XLSX, diff and the
#  audit trail automatically. Missing optional tools make the relevant check
#  skip with a logged note; --exclude is honoured; stdout/TUI stay clean.
# =============================================================================
# Emit ONE nuclei-shaped finding line (so facts.py treats it like a scanner
# finding). Positional args keep call sites readable:
#   net_finding <outfile> <basis> <tid> <severity> <host> <port> \
#               <name> <description> <remediation> <command> <raw-output> [cwe] [verdict]
# basis is "udp-service" or "net-check" (used for source attribution + report).
net_finding() {
  have python3 || { dbg "net_finding: python3 missing, cannot record ${3:-?}"; return 0; }
  NF_OUT="$1" NF_BASIS="$2" NF_TID="$3" NF_SEV="$4" NF_HOST="$5" NF_PORT="$6" \
  NF_NAME="$7" NF_DESC="$8" NF_REM="$9" NF_CMD="${10}" NF_OUTTEXT="${11}" \
  NF_CWE="${12:-}" NF_VERDICT="${13:-detected}" \
  python3 -I - <<'PYEOF' 2>/dev/null || { dbg "net_finding: write failed for ${3:-?}"; return 0; }
import os, json
host = os.environ["NF_HOST"]; port = os.environ.get("NF_PORT", "")
matched = ("%s:%s" % (host, port)) if port else host
rec = {
  "template-id": os.environ["NF_TID"], "type": os.environ["NF_BASIS"],
  "host": host, "ip": host, "matched-at": matched, "port": port,
  "info": {"name": os.environ["NF_NAME"], "severity": os.environ["NF_SEV"],
           "description": os.environ["NF_DESC"], "remediation": os.environ["NF_REM"]},
  "esm_basis": os.environ["NF_BASIS"],
  "esm_verdict": os.environ.get("NF_VERDICT", "detected"), "esm_recheck": "n/a",
  "request": os.environ.get("NF_CMD", ""), "response": os.environ.get("NF_OUTTEXT", ""),
}
cwe = os.environ.get("NF_CWE", "")
if cwe: rec["info"]["classification"] = {"cwe-id": cwe}
with open(os.environ["NF_OUT"], "a") as fh:
    fh.write(json.dumps(rec) + "\n")
PYEOF
}

# Unique hosts (IP/name, no port) from the open-port target list, exclusion- and
# IPv6-bracket-stripped. Used by both internal-check stages.
udp_live_hosts() {   # $1 = out file
  local out="$1"; : > "$out"
  [ -s "${TARGETS_ALL:-}" ] || { echo 0; return 0; }
  sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//' "$TARGETS_ALL" | sort -u > "$out.raw"
  if [ "$EXCL_N" -gt 0 ]; then
    : > "$out"
    while IFS= read -r h; do [ -n "$h" ] || continue; is_excluded "$h" || printf '%s\n' "$h" >> "$out"; done < "$out.raw"
  else
    mv -f "$out.raw" "$out"
  fi
  rm -f "$out.raw" 2>/dev/null
  count "$out"
}

# Hosts (no port) running a given service family, from services.tsv. $1=out,
# rest = tokens matched against service name (col2) OR port (host:PORT col1).
net_hosts_for() {   # $1 out, $2 awk-service-regex, $3 comma-ports
  local out="$1" svcre="$2" ports="$3"; : > "$out"
  [ -s "${SERVICES_TSV:-}" ] || { echo 0; return 0; }
  awk -F'\t' -v svcre="$svcre" -v ports="$ports" '
    BEGIN { n=split(ports,P,","); for(i=1;i<=n;i++) pm[P[i]]=1 }
    { hp=$1; svc=tolower($2); p=hp; sub(/^.*:/,"",p); h=hp; sub(/:[0-9]+$/,"",h)
      sub(/^\[/,"",h); sub(/\]$/,"",h)
      if ((svcre!="" && svc ~ svcre) || (p in pm)) print h }' "$SERVICES_TSV" | sort -u > "$out.raw"
  if [ "$EXCL_N" -gt 0 ]; then
    : > "$out"
    while IFS= read -r h; do [ -n "$h" ] || continue; is_excluded "$h" || printf '%s\n' "$h" >> "$out"; done < "$out.raw"
  else
    mv -f "$out.raw" "$out"
  fi
  rm -f "$out.raw" 2>/dev/null
  count "$out"
}

# A small, well-known SNMP community list, used when --snmp-community-file is
# not supplied. Written once into the UDP dir so onesixtyone has something to
# read. Deliberately tiny (read-only guesses of PUBLISHED defaults, not a brute).
write_default_communities() {   # $1 = out file
  cat > "$1" <<'EOF'
public
private
community
manager
admin
read
write
cisco
default
snmp
EOF
}

run_udp_stage() {
  hdr "Stage UDP — UDP top-ports + read-only service probes ($PROFILE)"
  if [ "$UDP_SCAN" -ne 1 ]; then
    info "UDP stage: off (--no-udp-scan)."; return 0
  fi
  if [ -z "${NMAP_BIN:-}" ]; then
    stage_note udp missing-tool "nmap not installed"; warn "UDP stage: nmap not found — skipped. Install with: $0 --install-deps"; alert missing "UDP stage: nmap not found — skipped. Install with: $0 --install-deps"; return 0
  fi
  mkdir -p "$UDP_DIR" "$NUC_DIR" 2>/dev/null || { warn "UDP stage: cannot create $UDP_DIR."; return 0; }
  if ! stage_should_run udp "$NUCLEI_UDP_JSON"; then
    ok "UDP stage (resumed): reusing $(count "$NUCLEI_UDP_JSON") finding line(s)."; return 0
  fi
  : > "$NUCLEI_UDP_JSON"

  local hostf="$UDP_DIR/hosts.txt" nh
  nh="$(udp_live_hosts "$hostf")"
  if [ "${nh:-0}" -eq 0 ]; then
    stage_note udp no-input "no live hosts left after scope and --exclude"; info "UDP stage: no live hosts to probe (nothing survived scope/--exclude)."; mark_done udp; return 0
  fi
  [ "${NMAP_PRIV:-0}" -eq 1 ] || warn "UDP stage: no raw-socket privileges (not root, nmap lacks cap_net_raw) — nmap -sU results may be incomplete. Run with sudo, or grant the capability: --install-deps --setcap-nmap."
  local uspec=() _l; while IFS= read -r _l; do uspec+=( "$_l" ); done < <(udp_port_spec)
  udp_port_spec >/dev/null   # (sets UDP_EXTRA_SWEEP in this shell; the loop ran in a subshell)
  info "UDP stage: nmap -sU ${uspec[*]} --open$([ -n "$UDP_MAX_RATE" ] && echo " --max-rate $UDP_MAX_RATE") on $nh host(s); then read-only SNMP/IPMI/NTP/TFTP follow-ups on what's open."
  [ "$SNMP_PUBLIC_ONLY" -eq 1 ] && info "  SNMP: trying the 'public' community only ($PROFILE profile; --snmp-community-file to supply your own list)."
  info "  read-only only: no SNMP writes, no IPMI exploitation, no TFTP file transfer; --exclude honoured."

  # 1) UDP top-ports sweep (open ports only, one quick retry, per-host timeout).
  local udpxml="$UDP_DIR/udp.xml" udpslog="$UDP_DIR/nmap_udp.log"
  local ncmd=( "$NMAP_BIN" -sU "${uspec[@]}" --open --max-retries 1 -Pn -n
    -iL "$hostf" -oX "$udpxml" -oG "$UDP_DIR/udp.gnmap" )
  [ -n "$UDP_MAX_RATE" ] && ncmd+=( --max-rate "$UDP_MAX_RATE" )
  [ "$UDP_HOST_TIMEOUT" -gt 0 ] && ncmd+=( --host-timeout "${UDP_HOST_TIMEOUT}s" )
  [ "$EXCL_N" -gt 0 ] && [ -s "${EXCL_NMAP:-}" ] && ncmd+=( --excludefile "$EXCL_NMAP" )
  AUDIT_TARGET="(udp top-$UDP_TOP${UDP_ADD_PORTS:+ +$UDP_ADD_PORTS}, $nh host(s))"
  exec_logged "udp-scan nmap -sU" "$udpslog" "${ncmd[@]}" || warn "UDP stage: nmap -sU returned non-zero (partial results kept)."
  if [ -n "$UDP_EXTRA_SWEEP" ]; then
    # nmap-services not found, so the extras (623) could not be folded into one
    # -p list: sweep just those ports in a second, tiny run and merge below.
    info "UDP stage: nmap-services not found — sweeping extra port(s) $UDP_EXTRA_SWEEP separately."
    local ecmd=( "$NMAP_BIN" -sU -p "U:$UDP_EXTRA_SWEEP" --open --max-retries 1 -Pn -n -iL "$hostf" -oX "$UDP_DIR/udp_extra.xml" )
    [ "$UDP_HOST_TIMEOUT" -gt 0 ] && ecmd+=( --host-timeout "${UDP_HOST_TIMEOUT}s" )
    [ "$EXCL_N" -gt 0 ] && [ -s "${EXCL_NMAP:-}" ] && ecmd+=( --excludefile "$EXCL_NMAP" )
    [ -n "$UDP_MAX_RATE" ] && ecmd+=( --max-rate "$UDP_MAX_RATE" )
    AUDIT_TARGET="(udp $UDP_EXTRA_SWEEP, $nh host(s))"
    exec_logged "udp-scan nmap -sU extra" "$udpslog" "${ecmd[@]}" || true
  fi

  # Parse open / open|filtered UDP services -> TSV (host, port, state, service).
  local udptsv="$UDP_DIR/udp_services.tsv"; : > "$udptsv"
  if [ -s "$udpxml" ] && have python3; then
    python3 -I - "$udpxml" "$UDP_DIR/udp_extra.xml" > "$udptsv" 2>/dev/null <<'PYEOF' || : > "$udptsv"
import sys, xml.etree.ElementTree as ET
hosts = []
for f in sys.argv[1:]:
    try: hosts += ET.parse(f).getroot().findall("host")
    except Exception: pass
for host in hosts:
    addr = None
    for a in host.findall("address"):
        if a.get("addrtype") in ("ipv4", "ipv6"): addr = a.get("addr"); break
    ports = host.find("ports")
    if not addr or ports is None: continue
    for p in ports.findall("port"):
        if p.get("protocol") != "udp": continue
        st = p.find("state")
        state = st.get("state") if st is not None else ""
        if state not in ("open", "open|filtered"): continue
        sv = p.find("service"); name = (sv.get("name") if sv is not None else "") or ""
        print("%s\t%s\t%s\t%s" % (addr, p.get("portid"), state, name))
PYEOF
  fi
  local nopen; nopen="$(count "$udptsv")"
  if [ "$nopen" -eq 0 ]; then
    ok "UDP stage: no open UDP services found on $nh host(s)."; mark_done udp; return 0
  fi
  info "UDP stage: $nopen open/open-filtered UDP service(s) found; running read-only follow-ups."

  # 2) Per-service read-only follow-ups. Each positive -> net_finding.
  local snmp_tool="" coms="$UDP_DIR/communities.txt"
  if [ -n "${ONESIXTYONE_BIN:-}" ]; then snmp_tool="onesixtyone"
  elif [ -n "${SNMPGET_BIN:-}" ]; then snmp_tool="snmpget"; fi
  if [ -n "$snmp_tool" ]; then
    if [ -n "${SNMP_COMMUNITY_FILE:-}" ] && [ -s "$SNMP_COMMUNITY_FILE" ]; then cp "$SNMP_COMMUNITY_FILE" "$coms" 2>/dev/null || write_default_communities "$coms"
    elif [ "$SNMP_PUBLIC_ONLY" -eq 1 ]; then printf 'public\n' > "$coms"
    else write_default_communities "$coms"; fi
  fi

  local host port state svc hit=0
  while IFS="$(printf '\t')" read -r host port state svc; do
    [ -n "$host" ] || continue
    case "$port" in
      161)  # SNMP: try well-known community strings (read-only GET of sysDescr).
        if [ -z "$snmp_tool" ]; then dbg "udp: SNMP on $host:161 skipped (no onesixtyone/snmpget; install via --install-deps)"; [ "${_snmp_alerted:-0}" -eq 1 ] || { alert missing "onesixtyone/snmpget not found — SNMP community checks skipped on open 161/udp."; _snmp_alerted=1; }; continue; fi
        local sslog="$UDP_DIR/snmp_${host}.log" found_c="" out=""
        if [ "$snmp_tool" = "onesixtyone" ]; then
          EXEC_DEADLINE="$UDP_HOST_TIMEOUT" AUDIT_TARGET="$host:161" \
            exec_logged "udp-snmp onesixtyone" "$sslog" "$ONESIXTYONE_BIN" -c "$coms" "$host" || true
          # onesixtyone prints: "<ip> [community] sysDescr"
          found_c="$(grep -oE '\[[^]]+\]' "$sslog" 2>/dev/null | head -1 | tr -d '[]')"
          out="$(grep -E "^$host " "$sslog" 2>/dev/null | head -3 | tr '\n' ' ')"
        else
          local c
          for c in $(head -n 2 "$coms" 2>/dev/null || echo public); do
            EXEC_DEADLINE="$UDP_HOST_TIMEOUT" AUDIT_TARGET="$host:161" \
              exec_logged "udp-snmp snmpget" "$sslog" "$SNMPGET_BIN" -v2c -c "$c" -r 0 -t 2 "$host" 1.3.6.1.2.1.1.1.0 || true
            if grep -qiE 'STRING:|OID:|INTEGER:|Hex-STRING:' "$sslog" 2>/dev/null && ! grep -qi 'Timeout\|No Response' "$sslog" 2>/dev/null; then
              found_c="$c"; out="$(grep -iE 'STRING:|=' "$sslog" 2>/dev/null | head -2 | tr '\n' ' ')"; break
            fi
          done
        fi
        if [ -n "$found_c" ]; then
          net_finding "$NUCLEI_UDP_JSON" "udp-service" "snmp-default-community" "high" "$host" "161" \
            "SNMP default/guessable community string ($found_c)" \
            "The SNMP service answered with the well-known community string '$found_c', giving read access to device configuration, interfaces, routing and sometimes credentials. An attacker on the network can enumerate the device in detail." \
            "Remove or change default SNMP community strings, prefer SNMPv3 with authentication+privacy, and restrict UDP/161 to trusted management hosts (ACL)." \
            "$snmp_tool against $host:161 (community '$found_c')" "${out:-community '$found_c' accepted}" "CWE-1392" "confirmed"
          hit=$((hit+1)); warn "UDP stage: SNMP community '$found_c' accepted on $host:161 (ACT ON THIS)."
        fi
        ;;
      623)  # IPMI: version + cipher-zero auth bypass (nmap NSE, read-only).
        local ilog="$UDP_DIR/ipmi_${host}.log"
        EXEC_DEADLINE="$UDP_HOST_TIMEOUT" AUDIT_TARGET="$host:623" \
          exec_logged "udp-ipmi nmap-nse" "$ilog" "$NMAP_BIN" -sU -p 623 -Pn -n --script ipmi-version,ipmi-cipher-zero "$host" || true
        if grep -qi 'cipher.*zero.*enabled\|Vulnerable' "$ilog" 2>/dev/null; then
          net_finding "$NUCLEI_UDP_JSON" "udp-service" "ipmi-cipher-zero" "critical" "$host" "623" \
            "IPMI Cipher 0 authentication bypass" \
            "The BMC/IPMI service accepts Cipher Suite 0, which disables authentication entirely. Anyone who can reach UDP/623 can execute privileged IPMI commands (dump password hashes, power-cycle, mount virtual media) without valid credentials." \
            "Disable Cipher Suite 0 on the BMC, apply vendor firmware updates, set strong unique BMC credentials, and isolate the management network." \
            "nmap --script ipmi-cipher-zero against $host:623" "$(grep -iE 'ipmi|cipher|vulnerable' "$ilog" 2>/dev/null | head -5 | tr '\n' ' ')" "CWE-306" "confirmed"
          hit=$((hit+1)); warn "UDP stage: IPMI Cipher 0 auth bypass on $host:623 (ACT ON THIS)."
        elif grep -qi 'ipmi-version' "$ilog" 2>/dev/null; then
          net_finding "$NUCLEI_UDP_JSON" "udp-service" "ipmi-exposed" "low" "$host" "623" \
            "IPMI/BMC management interface exposed" \
            "An IPMI baseboard management controller is reachable on UDP/623. IPMI has a long history of auth-bypass and hash-disclosure issues; exposing it widens the attack surface of the host's out-of-band management." \
            "Restrict UDP/623 to a dedicated management VLAN, keep BMC firmware patched, and use strong unique credentials." \
            "nmap --script ipmi-version against $host:623" "$(grep -iE 'ipmi|version' "$ilog" 2>/dev/null | head -5 | tr '\n' ' ')" "CWE-668"
          hit=$((hit+1))
        fi
        ;;
      123)  # NTP: monlist (info disclosure + amplification vector).
        local ntlog="$UDP_DIR/ntp_${host}.log"
        EXEC_DEADLINE="$UDP_HOST_TIMEOUT" AUDIT_TARGET="$host:123" \
          exec_logged "udp-ntp nmap-nse" "$ntlog" "$NMAP_BIN" -sU -p 123 -Pn -n --script ntp-monlist "$host" || true
        if grep -qi 'ntp-monlist' "$ntlog" 2>/dev/null && ! grep -qi "ntp-monlist:.*ERROR\|couldn't\|no response" "$ntlog" 2>/dev/null; then
          net_finding "$NUCLEI_UDP_JSON" "udp-service" "ntp-monlist" "medium" "$host" "123" \
            "NTP monlist enabled (info disclosure / amplification)" \
            "The NTP service responds to the monlist query, leaking a list of recent clients (internal host enumeration) and allowing the host to be abused in UDP amplification DDoS reflection attacks." \
            "Upgrade ntpd (>=4.2.7p26) or disable the monitor facility ('disable monitor' / 'noquery' restrict lines); restrict UDP/123 queries to trusted hosts." \
            "nmap --script ntp-monlist against $host:123" "$(grep -iA3 'ntp-monlist' "$ntlog" 2>/dev/null | head -6 | tr '\n' ' ')" "CWE-200"
          hit=$((hit+1)); warn "UDP stage: NTP monlist enabled on $host:123."
        fi
        ;;
      69)   # TFTP: just note the exposure; do NOT transfer files (read-only).
        net_finding "$NUCLEI_UDP_JSON" "udp-service" "tftp-exposed" "medium" "$host" "69" \
          "TFTP service exposed" \
          "A TFTP server is listening on UDP/69. TFTP is unauthenticated; depending on configuration it can allow anonymous download (config files, firmware) or upload. It is commonly left open on network appliances and PXE servers." \
          "Disable TFTP where it is not required, restrict UDP/69 to the provisioning network only, and never store sensitive files in the TFTP root." \
          "nmap -sU detected TFTP open on $host:69" "$svc open ($state) on $host:69" "CWE-306"
        hit=$((hit+1))
        ;;
    esac
  done < "$udptsv"

  mark_done udp
  if [ "$hit" -gt 0 ]; then
    warn "UDP stage: $hit finding(s) from read-only follow-ups -> findings.json"
  else
    ok "UDP stage: $nopen open UDP service(s), no issues from read-only follow-ups."
  fi
}

run_netcheck_stage() {
  hdr "Stage NET — read-only SMB / LDAP posture checks (internal)"
  if [ "$NET_CHECKS" -ne 1 ]; then
    if [ "$PROFILE" = external ]; then stage_note net-checks n/a "internal profile only (SMB/LDAP are LAN checks)"; info "net-checks stage: internal profile only — skipped on external (SMB/LDAP are AD/LAN checks; exposed 445/389 is still flagged by svc-checks + nuclei)."
    else info "net-checks stage: off (--no-net-checks)."; fi
    return 0
  fi
  mkdir -p "$NET_DIR" "$NUC_DIR" 2>/dev/null || { warn "net-checks stage: cannot create $NET_DIR."; return 0; }
  if ! stage_should_run net-checks "$NUCLEI_NET_JSON"; then
    ok "net-checks stage (resumed): reusing $(count "$NUCLEI_NET_JSON") finding line(s)."; return 0
  fi
  : > "$NUCLEI_NET_JSON"

  local smbf="$NET_DIR/smb_hosts.txt" ldapf="$NET_DIR/ldap_hosts.txt" nsmb nldap
  nsmb="$(net_hosts_for "$smbf" 'microsoft-ds|netbios-ssn|netbios-ns|smb' '445,139')"
  nldap="$(net_hosts_for "$ldapf" 'ldap|ldapssl|globalcatldap' '389,636,3268,3269')"
  if [ "${nsmb:-0}" -eq 0 ] && [ "${nldap:-0}" -eq 0 ]; then
    stage_note net-checks no-input "no SMB or LDAP services found"; info "net-checks stage: no SMB (445/139) or LDAP (389/636) hosts in scope — nothing to check."; mark_done net-checks; return 0
  fi
  info "net-checks stage: $nsmb SMB host(s), $nldap LDAP host(s). Read-only posture checks only (no writes, no password spraying, no brute force)."
  local hit=0 host

  # ---- SMB: signing-not-required (relay), SMBv1, null/guest session ----
  if [ "${nsmb:-0}" -gt 0 ]; then
    # (a) SMB signing not required -> NTLM relay. nxc writes a relay list of
    #     exactly the hosts where signing is not enforced. Read-only.
    if [ -n "${NXC_BIN:-}" ]; then
      local relay="$NET_DIR/smb_relay_list.txt" nxlog="$NET_DIR/nxc_smb_signing.log"
      EXEC_DEADLINE="$NET_HOST_TIMEOUT" AUDIT_TARGET="(smb signing, $nsmb host(s))" \
        exec_logged "net-check nxc-smb-signing" "$nxlog" "$NXC_BIN" smb "$smbf" --gen-relay-list "$relay" || true
      if [ -s "$relay" ]; then
        while IFS= read -r host; do
          [ -n "$host" ] || continue; is_excluded "$host" && continue
          net_finding "$NUCLEI_NET_JSON" "net-check" "smb-signing-not-required" "medium" "$host" "445" \
            "SMB message signing not required" \
            "The SMB server does not require message signing, so an attacker on the local network can relay NTLM authentication (e.g. via LLMNR/NBNS poisoning) to this host and act as the authenticating user — a common path to lateral movement and domain compromise." \
            "Enable and require SMB signing on servers and clients (GPO: 'Microsoft network server: Digitally sign communications (always)'), and disable LLMNR/NBT-NS to reduce coercion." \
            "nxc smb <scope> --gen-relay-list (host appeared on the relay list)" "SMB signing not required on $host (relay candidate)" "CWE-287"
          hit=$((hit+1))
        done < "$relay"
        warn "net-checks: SMB signing not required on $(count "$relay") host(s) (NTLM relay candidates)."
      fi
      # (c) null and guest sessions (v4.16: guest is tested too, and the finding
      # depends on what the session can actually READ). nxc prints "[+]" for an
      # accepted login and one line per share with its READ/WRITE permission.
      # Domain controllers accept a null session by default but expose nothing
      # useful through it, so: readable share(s) other than IPC$ -> medium
      # finding naming them; login accepted but nothing readable -> info only.
      local _sess _u _lbl sesslog _parsed
      for _sess in null guest; do
        if [ "$_sess" = null ]; then _u=''; _lbl="null (anonymous)"; else _u='guest'; _lbl="guest"; fi
        sesslog="$NET_DIR/nxc_smb_${_sess}.log"
        EXEC_DEADLINE="$NET_HOST_TIMEOUT" AUDIT_TARGET="(smb $_sess session, $nsmb host(s))" \
          exec_logged "net-check nxc-smb-$_sess" "$sesslog" "$NXC_BIN" smb "$smbf" -u "$_u" -p '' --shares || true
        _parsed="$NET_DIR/smb_${_sess}_sessions.tsv"
        sed 's/\x1b\[[0-9;]*m//g' "$sesslog" 2>/dev/null | awk '
          $1 == "SMB" && NF >= 4 { ip = $2 }
          $1 == "SMB" && /\[\+\]/ { ok[ip] = 1 }
          $1 == "SMB" && NF >= 6 && $5 != "Share" && $5 != "-----" && toupper($5) != "IPC$" && $6 ~ /^(READ|WRITE|READ,WRITE)$/ {
            sh[ip] = sh[ip] (sh[ip] != "" ? "," : "") $5 "(" $6 ")" }
          END { for (h in ok) printf "%s\t%s\n", h, sh[h] }' > "$_parsed"
        while IFS="$(printf '\t')" read -r host shares; do
          [ -n "$host" ] || continue; is_excluded "$host" && continue
          if [ -n "$shares" ]; then
            net_finding "$NUCLEI_NET_JSON" "net-check" "smb-${_sess}-session-shares" "medium" "$host" "445" \
              "SMB $_lbl session can read shares" \
              "The SMB server accepts a $_lbl session that can read the following share(s) without credentials: $shares. Anyone on the network can browse them for credentials, scripts, backups and other sensitive files." \
              "Disable anonymous/guest access (RestrictAnonymous / RestrictNullSessAccess, 'Guest account status: Disabled', no 'map to guest'), and remove Everyone/Anonymous/Guest permissions from these shares." \
              "nxc smb <host> -u '$_u' -p '' --shares" "$(grep -F "$host" "$sesslog" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | tr -s ' ' | head -20 | cut -c1-200 | tr '\n' ' ')" "CWE-284"
            hit=$((hit+1)); warn "net-checks: SMB $_lbl session reads share(s) on $host: $shares"
          else
            net_finding "$NUCLEI_NET_JSON" "net-check" "smb-${_sess}-session" "info" "$host" "445" \
              "SMB $_lbl session accepted (no readable shares)" \
              "The SMB server accepts a $_lbl login, but no share other than IPC\$ was readable with it. This is default behaviour on domain controllers; record it for context, it is not a finding on its own." \
              "Optionally restrict anonymous access (RestrictAnonymous=1/2) where compatible." \
              "nxc smb <host> -u '$_u' -p '' --shares" "$(grep -F "$host" "$sesslog" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | tr -s ' ' | head -6 | cut -c1-200 | tr '\n' ' ')" "CWE-284" "context only"
          fi
        done < "$_parsed"
      done
    else
      stage_note net-checks partial "SMB signing and null-session checks skipped: netexec not installed"; info "net-checks: nxc (netexec) not found — SMB signing + null-session checks skipped. Install with: $0 --install-deps"
      alert missing "nxc (netexec) not found — SMB signing + null/guest session checks skipped."
      dbg "net-check: nxc missing, skipping SMB signing/null checks"
    fi
    # (b) SMBv1. v4.16: the deep scan already ran smb-protocols on every SMB
    # host (safe SMB NSE), so its output is read from the nmap XML first; nmap
    # runs here (one host at a time) only for hosts the XML has no result for
    # (--no-nse, or an -i XML from elsewhere).
    local smbx="$NET_DIR/smb_protocols_from_xml.tsv"; : > "$smbx"
    if [ -s "${INPUT_XML:-}" ] && have python3; then
      python3 -I - "$INPUT_XML" > "$smbx" 2>/dev/null <<'PYEOF' || : > "$smbx"
import sys, xml.etree.ElementTree as ET
for h in ET.parse(sys.argv[1]).getroot().findall("host"):
    a = next((x.get("addr") for x in h.findall("address") if x.get("addrtype") in ("ipv4", "ipv6")), "")
    sc = [x for x in h.findall("hostscript/script") if x.get("id") == "smb-protocols"]
    if a and sc:
        print("%s\t%s" % (a, " ".join((sc[0].get("output") or "").split())))
PYEOF
    fi
    [ -s "$smbx" ] && info "net-checks: SMBv1 — reusing the deep scan's smb-protocols result for $(count "$smbx") host(s)."
    if [ -n "${NMAP_BIN:-}" ] || [ -s "$smbx" ]; then
      while IFS= read -r host; do
        [ -n "$host" ] || continue; is_excluded "$host" && continue
        local v1log="$NET_DIR/smbv1_${host}.log"
        if awk -F'\t' -v h="$host" '$1==h{f=1; print "| smb-protocols: (from the deep-scan nmap XML)"; print "|   " $2} END{exit f?0:1}' "$smbx" > "$v1log" 2>/dev/null; then
          dbg "net-check: smbv1 $host from deep-scan XML"
        elif [ -n "${NMAP_BIN:-}" ]; then
          EXEC_DEADLINE="$NET_HOST_TIMEOUT" AUDIT_TARGET="$host:445" \
            exec_logged "net-check nmap-smb-protocols" "$v1log" "$NMAP_BIN" -p 445,139 -Pn -n --script smb-protocols "$host" || true
        else continue; fi
        if grep -qiE 'SMBv1|^\|[[:space:]]*1\.0|NT LM 0\.12' "$v1log" 2>/dev/null; then
          net_finding "$NUCLEI_NET_JSON" "net-check" "smbv1-enabled" "high" "$host" "445" \
            "SMBv1 protocol enabled" \
            "The host still speaks SMBv1, a deprecated protocol with no modern security and a history of wormable RCE (EternalBlue / MS17-010). Its presence greatly raises the risk of mass compromise on the internal network." \
            "Disable SMBv1 on all systems (Windows: remove the SMB1Protocol feature / GPO), and ensure hosts are patched against MS17-010." \
            "nmap --script smb-protocols against $host:445" "$(grep -iA6 'smb-protocols' "$v1log" 2>/dev/null | head -8 | tr '\n' ' ')" "CWE-477"
          hit=$((hit+1)); warn "net-checks: SMBv1 enabled on $host (ACT ON THIS)."
        fi
      done < "$smbf"
    fi
  fi

  # ---- LDAP: anonymous bind (rootDSE read without credentials) ----
  if [ "${nldap:-0}" -gt 0 ]; then
    if [ -n "${LDAPSEARCH_BIN:-}" ]; then
      while IFS= read -r host; do
        [ -n "$host" ] || continue; is_excluded "$host" && continue
        local llog="$NET_DIR/ldap_${host}.log"
        EXEC_DEADLINE="$NET_HOST_TIMEOUT" AUDIT_TARGET="$host:389" \
          exec_logged "net-check ldapsearch-anon" "$llog" "$LDAPSEARCH_BIN" -x -o ldif-wrap=no -LLL -H "ldap://$host" -s base -b '' || true
        # Anonymous bind to rootDSE succeeds when we get attributes back without
        # a bind error (49 = invalid creds, 48 = inappropriate auth).
        if grep -qiE 'namingContexts|defaultNamingContext|rootDomainNamingContext|supportedLDAPVersion|dsServiceName' "$llog" 2>/dev/null \
           && ! grep -qiE 'ldap_bind|result: 49|result: 48|error' "$llog" 2>/dev/null; then
          net_finding "$NUCLEI_NET_JSON" "net-check" "ldap-anonymous-bind" "medium" "$host" "389" \
            "LDAP anonymous bind allowed" \
            "The LDAP/Active Directory service allows an anonymous bind and returns directory information (naming contexts, schema, and often user/computer objects) without any credentials, giving an attacker a map of the directory and accounts to target." \
            "Disable anonymous LDAP binds (AD: set dsHeuristics to deny anonymous ops / require authentication), and restrict LDAP to trusted hosts; prefer LDAPS." \
            "ldapsearch -x -H ldap://$host -s base -b '' (rootDSE)" "$(grep -iE 'namingContexts|dsServiceName|supportedLDAPVersion' "$llog" 2>/dev/null | head -4 | tr '\n' ' ' | cut -c1-240)" "CWE-287"
          hit=$((hit+1)); warn "net-checks: LDAP anonymous bind allowed on $host."
        fi
      done < "$ldapf"
    else
      stage_note net-checks partial "LDAP anonymous-bind check skipped: ldapsearch not installed"; info "net-checks: ldapsearch not found — LDAP anonymous-bind check skipped. Install with: $0 --install-deps"
      alert missing "ldapsearch not found — LDAP anonymous-bind check skipped."
      dbg "net-check: ldapsearch missing, skipping LDAP anon-bind check"
    fi
  fi

  mark_done net-checks
  if [ "$hit" -gt 0 ]; then
    warn "net-checks stage: $hit finding(s) -> findings.json"
  else
    ok "net-checks stage: no SMB/LDAP posture issues found."
  fi
}

# =============================================================================
#  v4.13 — three read-only check groups. (A) unauthenticated service checks
#  (item 2, BOTH profiles, triggered only by ports nmap already found open);
#  (B) DNS & email hygiene + subdomain takeover (item 4, EXTERNAL + --domains);
#  (C) cloud storage exposure (item 5, EXTERNAL + --domains). All read-only:
#  at most one anonymous/empty-credential attempt per service, no brute force,
#  no writes, no bulk download. Every positive -> net_finding -> findings.json.
#  No API keys anywhere. --exclude honoured; per-host/per-check timeouts; stdout
#  and the TUI stay clean (tool output -> the stage's own log + activity.log).
# =============================================================================
# Run a command, capture its combined output on stdout, and record it in the
# audit trail (activity.log) + debug.log. Used for the curl/dig/nmap-NSE probes
# in the v4.13 stages, which carry their own timeouts (curl --max-time, dig
# +time/+tries, nmap --host-timeout), so no _run_dl wrapper is needed.
audited_capture() {   # $1 = stage label, $2 = audit target, rest = command
  local label="$1" tgt="$2"; shift 2
  local siso eiso t0 rc out
  siso="$(iso)"; t0=$SECONDS
  dbg "svc/dns/bucket cmd: $label [$tgt]: $*"
  out="$("$@" 2>&1)"; rc=$?
  eiso="$(iso)"
  audit "${label%% *}" "$siso" "$eiso" "$((SECONDS - t0))" "$rc" "$tgt" "$@"
  printf '%s' "$out"
  return "$rc"
}

# ---- check-output parsers (v4.17.1) ------------------------------------------
# Pure text -> verdict functions used by the svc/DNS stages. Kept separate so
# tests/test_check_parsers.sh can feed them real tool output without a network.
# Each one reads exactly what the tool prints, so a banner, a URL or an
# unrelated word can no longer trigger a finding.

# nmap rdp-enum-encryption output -> 0 when the server accepts a non-NLA
# security layer (Native RDP or SSL: SUCCESS), i.e. NLA is NOT enforced.
# A server that only answers CredSSP/RDSTLS requires NLA -> 1.
rdp_nla_not_required() {   # $1 = nmap output
  grep -q 'rdp-enum-encryption' <<< "$1" || return 1
  grep -qiE '(Native RDP|[|[:space:]]SSL):[[:space:]]*SUCCESS' <<< "$1"
}

# showmount -e / nmap nfs-showmount output -> 0 when at least one export path
# is listed. Only lines that START with a path count ("/data *" from showmount,
# "|   /home 10.0.0.0/..." from nmap); the nmap banner URL and "111/tcp" do not.
nfs_exports_listed() {   # $1 = output
  grep -qiE 'clnt_create|RPC: ' <<< "$1" && return 1
  grep -qE '^[|_[:space:]]*/[^[:space:]]*([[:space:]]|$)' <<< "$1"
}

# nmap ms-sql-empty-password: success lines are "sa:<empty> => Login Success"
# (or "=> Password expired" etc., which still proves the empty password works).
mssql_empty_password() {
  grep -qE '<empty>[[:space:]]*=>' <<< "$1"
}
# nmap mysql-empty-password: "root account has empty password".
mysql_empty_password() {
  grep -qiE 'account has empty password' <<< "$1"
}

# SPF verdict from the TXT records of a domain (one record per line):
#   missing | multiple | permissive (+all / bare all) | neutral (?all) |
#   noall | redirect (no "all" but a redirect= modifier: fine) | ok (-all/~all)
# The "all" mechanism is matched as a whole TOKEN, so "include:spf.firewall.com"
# or "a:smallmail.example.com" can never read as "+all".
spf_verdict() {   # $1 = TXT records, one per line
  local recs n all
  recs="$(printf '%s\n' "$1" | grep -iE '^[[:space:]]*v=spf1([[:space:]]|$)')"
  n=$(printf '%s\n' "$recs" | grep -c .)
  if [ "$n" -eq 0 ]; then echo missing; return 0; fi
  if [ "$n" -gt 1 ]; then echo multiple; return 0; fi
  all="$(printf '%s\n' "$recs" | tr '[:space:]' '\n' | grep -iE '^[-~?+]?all$' | tail -n 1 | tr 'A-Z' 'a-z')"
  case "$all" in
    all|+all)  echo permissive ;;
    -all|~all) echo ok ;;
    '?all')    echo neutral ;;
    *) if grep -qiE '(^|[[:space:]])redirect=' <<< "$recs"; then echo redirect; else echo noall; fi ;;
  esac
}

# DMARC record -> its p= policy, lowercased (none|quarantine|reject|""). Tags
# are split on ";" so "sp=none" (the subdomain policy) is never read as p=none.
dmarc_policy() {   # $1 = record
  printf '%s\n' "$1" | tr ';' '\n' \
    | sed -n 's/^[[:space:]]*[pP][[:space:]]*=[[:space:]]*\([A-Za-z]*\).*/\1/p' | head -n 1 | tr 'A-Z' 'a-z'
}

# dig "+noall +comments +answer TXT" output on stdin -> first line = the DNS
# status (NOERROR, NXDOMAIN, SERVFAIL, … or FAILED when dig got no answer at
# all, e.g. a timeout), then one line per TXT record with its strings joined.
# The status is what separates "no record" from "the lookup failed".
dig_txt_parse() {
  awk '
    /status:/ { if (match($0, /status: [A-Z]+/)) st = substr($0, RSTART + 8, RLENGTH - 8) }
    /^[^;]/ && $4 == "TXT" {
      s = $0; sub(/^[^ \t]+[ \t]+[0-9]+[ \t]+IN[ \t]+TXT[ \t]+/, "", s)
      gsub(/" "/, "", s); gsub(/"/, "", s); r[++n] = s
    }
    END { print (st == "" ? "FAILED" : st); for (i = 1; i <= n; i++) print r[i] }'
}

# One audited TXT lookup -> dig_txt_parse output (status line, then records).
dns_txt() {   # $1 = audit label, $2 = name
  audited_capture "$1" "$2" "$DIG_BIN" +time=5 +tries=2 +noall +comments +answer TXT "$2" 2>/dev/null | dig_txt_parse
}

# "dig +short A <name>" output (CNAME hops end in ".", then addresses) ->
# "<service>\t<cname target>\t<resolves 0|1>" when any hop is a third-party
# service known for takeovers; nothing otherwise. Every hop is checked, not
# only the first. resolves=0 (the chain ends without an address) is the
# dangling case that matters; a CNAME that still resolves is only inventory.
takeover_assess() {   # $1 = dig +short A output
  local hop svc="" tgt="" res=0
  while IFS= read -r hop; do
    case "$hop" in
      ''|';'*) continue ;;   # blank / dig error comment (timeout etc.)
      *[!0-9.]*) [ -z "$svc" ] && { svc="$(dns_takeover_fingerprint "${hop%.}")"; [ -n "$svc" ] && tgt="${hop%.}"; } ;;
      *) res=1 ;;
    esac
  done <<EOF
$1
EOF
  [ -n "$svc" ] && printf '%s\t%s\t%s\n' "$svc" "$tgt" "$res"
  return 0
}

# ---- (A) unauthenticated service checks -------------------------------------
run_svc_checks_stage() {
  hdr "Stage SVC — unauthenticated service checks (read-only)"
  if [ "$SVC_CHECKS" -ne 1 ]; then
    info "service checks: off (--svc-checks on to enable; on by default on both profiles)."; return 0
  fi
  if [ -z "${NMAP_BIN:-}" ] && [ -z "${CURL_BIN:-}" ]; then
    stage_note svc-checks missing-tool "neither nmap nor curl installed"; warn "service checks: neither nmap nor curl available — skipped."; alert missing "service checks: neither nmap nor curl available — skipped."; return 0
  fi
  mkdir -p "$SVC_DIR" "$NUC_DIR" 2>/dev/null || { warn "service checks: cannot create $SVC_DIR."; return 0; }
  if ! stage_should_run svc-checks "$NUCLEI_SVC_JSON"; then
    ok "service checks (resumed): reusing $(count "$NUCLEI_SVC_JSON") finding line(s)."; return 0
  fi
  : > "$NUCLEI_SVC_JSON"
  if [ ! -s "${SERVICES_TSV:-}" ] && [ ! -s "${TARGETS_ALL:-}" ]; then
    stage_note svc-checks no-input "no open-port inventory"; info "service checks: no open-port inventory — nothing to check."; mark_done svc-checks; return 0
  fi
  # host:port<TAB>service inventory, exclusion-filtered. Prefer services.tsv
  # (has the service name); fall back to targets_all.txt (host:port only).
  local inv="$SVC_DIR/targets.tsv"; : > "$inv"
  if [ -s "${SERVICES_TSV:-}" ]; then awk -F'\t' 'NF{print $1"\t"$2}' "$SERVICES_TSV" > "$inv"
  else awk 'NF{print $0"\t"}' "$TARGETS_ALL" > "$inv"; fi
  if [ "$EXCL_N" -gt 0 ]; then
    : > "$inv.f"; while IFS="$(printf '\t')" read -r hp sv; do
      local h="${hp%:*}"; h="${h#[}"; h="${h%]}"
      is_excluded "$h" || printf '%s\t%s\n' "$hp" "$sv" >> "$inv.f"
    done < "$inv"; mv -f "$inv.f" "$inv"
  fi
  local n; n="$(count "$inv")"
  if [ "$n" -eq 0 ]; then info "service checks: nothing in scope after --exclude."; mark_done svc-checks; return 0; fi
  local NMAP_T="-T4"; [ "$PROFILE" = "external" ] && NMAP_T="-T3"
  info "service checks: probing $n open service(s) — at most one anonymous/empty-credential attempt each, no brute force."
  [ "$PROFILE" = "external" ] && info "  external profile: gentler nmap timing ($NMAP_T)."

  local hit=0
  # nmap NSE probe: runs one script set on one host:port under a per-check
  # host-timeout; prints the combined output for the caller to match.
  _svcnmap() {   # $1 host, $2 port, $3 script-csv, $4 label
    [ -n "${NMAP_BIN:-}" ] || return 1
    local ht=""; [ "$SVC_HOST_TIMEOUT" -gt 0 ] && ht="--host-timeout ${SVC_HOST_TIMEOUT}s"
    audited_capture "svc-check $4" "$1:$2" "$NMAP_BIN" -Pn -n $NMAP_T $ht -p "$2" --script "$3" "$1"
  }
  # curl probe: GET a URL, body -> $3, prints the HTTP status code (000 on error).
  _svccurl() {   # $1 url, $2 label, $3 body-out
    [ -n "${CURL_BIN:-}" ] || { echo 000; return 1; }
    local st; st="$(audited_capture "svc-check $2" "$1" "$CURL_BIN" -sS -k --max-time "$([ "$SVC_HOST_TIMEOUT" -gt 0 ] && echo "$SVC_HOST_TIMEOUT" || echo 10)" -o "$3" -w '%{http_code}' "$1")"
    printf '%s' "${st:-000}"
  }
  local hp sv host port out st body nfs_done=""
  while IFS="$(printf '\t')" read -r hp sv; do
    [ -n "$hp" ] || continue
    host="${hp%:*}"; port="${hp##*:}"; host="${host#[}"; host="${host%]}"
    [ -n "$port" ] || continue
    case "$port" in
      3306)  out="$(_svcnmap "$host" "$port" mysql-empty-password mysql)"
        if mysql_empty_password "$out"; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "mysql-empty-password" "critical" "$host" "$port" \
            "MySQL accessible with an empty password" \
            "A MySQL account (often root) accepts an empty password, so anyone who can reach the port has direct database access — reading, modifying or dumping all data." \
            "Set strong passwords on every MySQL account, remove anonymous accounts, and bind MySQL to trusted interfaces / restrict the port by firewall." \
            "nmap --script mysql-empty-password against $host:$port" "$(printf '%s' "$out" | grep -iE 'password|account' | head -4 | tr '\n' ' ')" "CWE-521" "confirmed"
          hit=$((hit+1)); warn "service checks: MySQL empty password on $host:$port (ACT ON THIS)."
        fi ;;
      1433)  out="$(_svcnmap "$host" "$port" ms-sql-empty-password mssql)"
        if mssql_empty_password "$out"; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "mssql-empty-password" "critical" "$host" "$port" \
            "MSSQL accessible with an empty password" \
            "A Microsoft SQL Server login (often sa) accepts an empty password, giving an attacker full database access and, via xp_cmdshell, often code execution on the host." \
            "Set a strong sa password (or disable sa), enforce strong passwords on all logins, and restrict TCP/1433 to trusted hosts." \
            "nmap --script ms-sql-empty-password against $host:$port" "$(printf '%s' "$out" | grep -iE 'login|password|sa' | head -4 | tr '\n' ' ')" "CWE-521" "confirmed"
          hit=$((hit+1)); warn "service checks: MSSQL empty password on $host:$port (ACT ON THIS)."
        fi ;;
      6379)  out="$(_svcnmap "$host" "$port" redis-info redis)"
        if grep -qiE 'redis_version|Version|uptime' <<< "$out"; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "redis-no-auth" "high" "$host" "$port" \
            "Redis reachable without authentication" \
            "The Redis server answered INFO without a password, so anyone who can reach it can read and overwrite all keys, and often achieve code execution (e.g. writing an SSH key or cron job via CONFIG/SAVE)." \
            "Require authentication (requirepass / Redis ACLs), enable protected-mode, bind to localhost or a trusted interface, and firewall TCP/6379." \
            "nmap --script redis-info against $host:$port" "$(printf '%s' "$out" | grep -iE 'version|mode|role' | head -4 | tr '\n' ' ')" "CWE-306" "confirmed"
          hit=$((hit+1)); warn "service checks: Redis no-auth on $host:$port (ACT ON THIS)."
        fi ;;
      27017|27018)  out="$(_svcnmap "$host" "$port" mongodb-info mongodb)"
        if grep -qiE 'MongoDB Build info|buildEnvironment|gitVersion|ok = true' <<< "$out"; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "mongodb-no-auth" "high" "$host" "$port" \
            "MongoDB reachable without authentication" \
            "The MongoDB server returned build/server information without credentials, indicating authentication is not enforced — databases can be listed, read and modified by anyone who can reach the port." \
            "Enable authentication (--auth / SCRAM), create least-privilege users, and bind MongoDB to trusted interfaces behind a firewall." \
            "nmap --script mongodb-info against $host:$port" "$(printf '%s' "$out" | grep -iE 'version|build|ok' | head -4 | tr '\n' ' ')" "CWE-306" "confirmed"
          hit=$((hit+1)); warn "service checks: MongoDB no-auth on $host:$port (ACT ON THIS)."
        fi ;;
      9200|9201)  body="$SVC_DIR/es_${host}_${port}.body"
        st="$(_svccurl "http://$host:$port/" es "$body")"
        if [ "$st" = "200" ] && grep -qiE '"cluster_name"|"cluster_uuid"|"lucene_version"' "$body" 2>/dev/null; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "elasticsearch-open" "high" "$host" "$port" \
            "Elasticsearch exposed without authentication" \
            "The Elasticsearch node answered an unauthenticated request with cluster information (HTTP 200), so indices can be read, searched and in many cases modified or deleted by anyone who can reach it." \
            "Enable the security features (authentication + TLS), restrict the HTTP port to trusted hosts, and never expose Elasticsearch directly to untrusted networks." \
            "curl http://$host:$port/" "$(head -c 400 "$body" 2>/dev/null | tr '\n' ' ')" "CWE-306" "confirmed"
          hit=$((hit+1)); warn "service checks: Elasticsearch open on $host:$port (ACT ON THIS)."
        fi ;;
      2049|111)  out=""
        # one NFS check per host (111 and 2049 are the same exports list)
        case " $nfs_done " in *" $host "*) continue ;; esac
        nfs_done="$nfs_done $host"
        if [ -n "${SHOWMOUNT_BIN:-}" ]; then out="$(audited_capture "svc-check nfs" "$host" "$SHOWMOUNT_BIN" -e "$host")"
        else out="$(_svcnmap "$host" "$port" nfs-showmount nfs)"; fi
        if nfs_exports_listed "$out"; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "nfs-exports" "medium" "$host" "$port" \
            "NFS exports are enumerable" \
            "The host exports NFS shares that can be listed remotely. Overly broad exports (e.g. * or a wide subnet, no_root_squash) let an attacker mount and read/write the data." \
            "Export only to specific trusted hosts, enable root_squash, use NFSv4 with Kerberos where possible, and firewall the NFS/portmapper ports." \
            "showmount -e / nfs-showmount against $host" "$(printf '%s\n' "$out" | grep -E '^[|_[:space:]]*/' | head -6 | tr '\n' ' ')" "CWE-732"
          hit=$((hit+1)); warn "service checks: NFS exports listable on $host."
        fi ;;
      21)  out="$(_svcnmap "$host" "$port" ftp-anon ftp)"
        if grep -qi 'Anonymous FTP login allowed' <<< "$out"; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "ftp-anon" "medium" "$host" "$port" \
            "Anonymous FTP login allowed" \
            "The FTP server accepts the anonymous account, so anyone can connect and read (and sometimes upload) files without credentials." \
            "Disable anonymous FTP unless it is deliberately a public file drop; prefer SFTP/FTPS; restrict write access and the exposed directory." \
            "nmap --script ftp-anon against $host:$port" "$(printf '%s' "$out" | grep -iE 'anonymous|ftp' | head -3 | tr '\n' ' ')" "CWE-287"
          hit=$((hit+1)); warn "service checks: anonymous FTP on $host:$port."
        fi ;;
      5900|5901|5902|5903)  out="$(_svcnmap "$host" "$port" vnc-info vnc)"
        if grep -qiE 'none.*\(1\)|security type.*none|Authentication.*disabled' <<< "$out"; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "vnc-no-auth" "high" "$host" "$port" \
            "VNC accessible without authentication" \
            "The VNC service offers a 'None' security type, so an attacker can open a remote desktop session with no password and control the machine." \
            "Require a strong VNC password or, better, tunnel VNC over SSH/VPN; restrict the port to trusted hosts; disable 'None' auth." \
            "nmap --script vnc-info against $host:$port" "$(printf '%s' "$out" | grep -iE 'security|auth|none' | head -4 | tr '\n' ' ')" "CWE-306" "confirmed"
          hit=$((hit+1)); warn "service checks: VNC without auth on $host:$port (ACT ON THIS)."
        fi ;;
      3389)  out="$(_svcnmap "$host" "$port" rdp-enum-encryption rdp)"
        if rdp_nla_not_required "$out"; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "rdp-no-nla" "medium" "$host" "$port" \
            "RDP reachable without Network Level Authentication (NLA)" \
            "The RDP service does not require NLA, so authentication happens after a session is established. This widens exposure to pre-auth RDP vulnerabilities (e.g. BlueKeep-class) and credential-less probing." \
            "Require NLA (CredSSP), keep the host patched, and restrict RDP to a VPN/jump host rather than exposing TCP/3389." \
            "nmap --script rdp-enum-encryption against $host:$port" "$(printf '%s' "$out" | grep -iE 'credssp|native rdp|ssl:|rdstls' | head -6 | tr '\n' ' ')" "CWE-287"
          hit=$((hit+1)); warn "service checks: RDP without NLA on $host:$port."
        fi ;;
      2375|2376)  body="$SVC_DIR/docker_${host}_${port}.body"
        local scheme="http"; [ "$port" = 2376 ] && scheme="https"
        st="$(_svccurl "$scheme://$host:$port/version" docker "$body")"
        if [ "$st" = "200" ] && grep -qiE '"ApiVersion"|"GitCommit"|"GoVersion"' "$body" 2>/dev/null; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "docker-api-exposed" "low" "$host" "$port" \
            "Docker Engine version endpoint responds without credentials" \
            "The /version response disclosed Docker Engine metadata. Access to privileged daemon operations was unverified." \
            "Never expose the Docker API on a TCP socket without mutual TLS; bind it to a local socket, require client certificates, and firewall 2375/2376." \
            "curl $scheme://$host:$port/version" "$(head -c 400 "$body" 2>/dev/null | tr '\n' ' ')" "CWE-200" "observed (version response)"
          hit=$((hit+1)); warn "service checks: Docker version endpoint responded on $host:$port."
        fi ;;
      2379)  body="$SVC_DIR/etcd_${host}.body"
        st="$(_svccurl "http://$host:$port/version" etcd "$body")"
        if [ "$st" = "200" ] && grep -qiE '"etcdserver"|"etcdcluster"' "$body" 2>/dev/null; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "etcd-exposed" "low" "$host" "$port" \
            "etcd version endpoint responds without credentials" \
            "The /version response disclosed etcd version metadata. Read and write access to stored data were unverified." \
            "Enable client certificate authentication and TLS on etcd, and restrict TCP/2379 to the control-plane hosts only." \
            "curl http://$host:$port/version" "$(head -c 300 "$body" 2>/dev/null | tr '\n' ' ')" "CWE-200" "observed (version response)"
          hit=$((hit+1)); warn "service checks: etcd version endpoint responded on $host:$port."
        fi ;;
      6443|8443)  body="$SVC_DIR/k8s_${host}_${port}.body"
        st="$(_svccurl "https://$host:$port/version" k8s "$body")"
        if [ "$st" = "200" ] && grep -qiE '"gitVersion"|"buildDate"' "$body" 2>/dev/null; then
          local apibody="$SVC_DIR/k8sapi_${host}_${port}.body" apist
          apist="$(_svccurl "https://$host:$port/api" k8s-api "$apibody")"
          if [ "$apist" = "200" ] && grep -qiE '"serverAddressByClientCIDRs"|"versions"' "$apibody" 2>/dev/null; then
            net_finding "$NUCLEI_SVC_JSON" "svc-check" "k8s-anonymous-api" "low" "$host" "$port" \
              "Kubernetes API discovery responds without credentials" \
              "The /api endpoint returned API discovery metadata without credentials. Access to cluster resources and actions was unverified." \
              "Disable anonymous auth (--anonymous-auth=false) or lock it down with RBAC, require authentication, and restrict the API port to trusted networks." \
              "curl https://$host:$port/api" "$(head -c 300 "$apibody" 2>/dev/null | tr '\n' ' ')" "CWE-200" "observed (API discovery)"
            hit=$((hit+1)); warn "service checks: Kubernetes API discovery responded on $host:$port."
          else
            net_finding "$NUCLEI_SVC_JSON" "svc-check" "k8s-version-exposed" "low" "$host" "$port" \
              "Kubernetes API server version exposed" \
              "The /version endpoint returned version metadata without credentials. The probe did not record a matching API discovery response." \
              "Restrict the API server port to trusted networks; keep the cluster patched." \
              "curl https://$host:$port/version" "$(head -c 200 "$body" 2>/dev/null | tr '\n' ' ')" "CWE-200"
            hit=$((hit+1))
          fi
        fi ;;
      10250)  body="$SVC_DIR/kubelet_${host}.body"
        st="$(_svccurl "https://$host:$port/pods" kubelet "$body")"
        if [ "$st" = "200" ] && grep -qiE '"kind":"PodList"|"items"' "$body" 2>/dev/null; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "kubelet-exposed" "high" "$host" "$port" \
            "Kubelet endpoint returned a pod-list response without credentials" \
            "The /pods response matched the pod-list indicators. Assess the returned workload data separately. Other kubelet permissions were unverified." \
            "Set --anonymous-auth=false and --authorization-mode=Webhook on the kubelet, and restrict TCP/10250 to the control plane." \
            "curl https://$host:$port/pods" "$(head -c 300 "$body" 2>/dev/null | tr '\n' ' ')" "CWE-200" "observed (pod-list response)"
          hit=$((hit+1)); warn "service checks: kubelet pod-list indicators on $host:$port."
        fi ;;
      22)  out="$(_svcnmap "$host" "$port" ssh2-enum-algos,ssh-auth-methods ssh)"
        if grep -qiE 'diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|ssh-dss|arcfour|3des-cbc|aes[0-9]+-cbc|hmac-md5|hmac-sha1($|[^-])|hmac-sha1-96' <<< "$out"; then
          net_finding "$NUCLEI_SVC_JSON" "svc-check" "ssh-weak-algorithms" "low" "$host" "$port" \
            "SSH offers weak algorithms" \
            "The SSH server advertises deprecated key-exchange, cipher or MAC algorithms (e.g. SHA-1 KEX, CBC ciphers, DSA keys, HMAC-MD5/SHA1). These weaken the session's confidentiality/integrity guarantees." \
            "Restrict sshd to modern algorithms (curve25519/ecdh-sha2 KEX, AES-GCM/ChaCha20 ciphers, ETM HMACs) and disable CBC ciphers, SHA-1 KEX and DSA host keys." \
            "nmap --script ssh2-enum-algos,ssh-auth-methods against $host:$port" "$(printf '%s' "$out" | grep -iE 'cbc|sha1|md5|arcfour|dss|group1|auth' | head -8 | tr '\n' ' ')" "CWE-326"
          hit=$((hit+1))
        fi ;;
    esac
  done < "$inv"

  mark_done svc-checks
  if [ "$hit" -gt 0 ]; then
    warn "service checks: $hit finding(s) from unauthenticated service probes -> findings.json"
  else
    ok "service checks: $n service(s) probed, no unauthenticated exposure found."
  fi
}

# ---- (B) DNS & email hygiene + subdomain takeover ---------------------------
# Common DKIM selectors to probe (a miss on all is only informational — many
# orgs use a custom selector, so we flag it "verify", never as a hard finding).
DNS_DKIM_SELECTORS="default google selector1 selector2 k1 dkim mail smtp s1 s2 mandrill"
# CNAME-target fingerprints that commonly point at claimable third-party
# services (subdomain takeover). substring match, case-insensitive.
dns_takeover_fingerprint() {   # $1 = CNAME target -> prints a service label or nothing
  local t; t="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
  case "$t" in
    *s3.amazonaws.com|*s3-website*|*.s3.*.amazonaws.com) echo "AWS S3" ;;
    *cloudfront.net)                     echo "AWS CloudFront" ;;
    *elasticbeanstalk.com)               echo "AWS Elastic Beanstalk" ;;
    *herokuapp.com|*herokudns.com)       echo "Heroku" ;;
    *github.io)                          echo "GitHub Pages" ;;
    *gitlab.io)                          echo "GitLab Pages" ;;
    *azurewebsites.net|*cloudapp.net|*cloudapp.azure.com|*trafficmanager.net|*blob.core.windows.net|*azureedge.net|*azurefd.net) echo "Microsoft Azure" ;;
    *.netlify.app|*netlify.com)          echo "Netlify" ;;
    *.surge.sh)                          echo "Surge.sh" ;;
    *pantheonsite.io)                    echo "Pantheon" ;;
    *wpengine.com)                       echo "WP Engine" ;;
    *ghost.io)                           echo "Ghost" ;;
    *fastly.net)                         echo "Fastly" ;;
    *readme.io)                          echo "ReadMe" ;;
    *zendesk.com)                        echo "Zendesk" ;;
    *bitbucket.io)                       echo "Bitbucket" ;;
    *shopify*.com|*myshopify.com)        echo "Shopify" ;;
    *) : ;;
  esac
}

run_dns_checks_stage() {
  hdr "Stage DNS — DNS & email hygiene + subdomain takeover (read-only)"
  if [ "$DNS_CHECKS" -ne 1 ]; then
    info "DNS checks: off (--dns-checks on to enable)."; return 0
  fi
  if [ "$PROFILE" != "external" ]; then
    info "DNS checks: external-profile only — skipped (current profile: $PROFILE)."; return 0
  fi
  if [ "${#DOMAINS[@]}" -eq 0 ]; then
    info "DNS checks: no --domains given — nothing to check (pass --domains example.com)."; return 0
  fi
  if [ -z "${DIG_BIN:-}" ]; then
    stage_note dns-checks missing-tool "dig not installed"; warn "DNS checks: 'dig' not found — skipped. Install with: $0 --install-deps (dnsutils / bind-utils)."; alert missing "DNS checks: 'dig' not found — skipped. Install with: $0 --install-deps (dnsutils / bind-utils)."; return 0
  fi
  mkdir -p "$DNS_DIR" "$NUC_DIR" 2>/dev/null || { warn "DNS checks: cannot create $DNS_DIR."; return 0; }
  if ! stage_should_run dns-checks "$NUCLEI_DNS_JSON"; then
    ok "DNS checks (resumed): reusing $(count "$NUCLEI_DNS_JSON") finding line(s)."; return 0
  fi
  : > "$NUCLEI_DNS_JSON"
  info "DNS checks: ${#DOMAINS[@]} domain(s) — SPF / DMARC / DKIM, AXFR per nameserver, dangling-CNAME takeover. Read-only lookups."
  local hit=0 d dmarc sel found_dkim ns axfr tgt

  for d in "${DOMAINS[@]}"; do
    # --exclude by domain name too (a do-not-touch host list may name a domain).
    is_excluded "$d" && { dbg "dns: $d excluded"; continue; }

    # ---- SPF ----
    # Full dig (status + answer) instead of +short: an empty answer only means
    # "no record" when the server said NOERROR/NXDOMAIN. A timeout or SERVFAIL
    # is a failed lookup and is reported as "not assessed", never as missing.
    local res st recs spf sv
    res="$(dns_txt "dns-spf" "$d")"; st="${res%%
*}"; recs="$(printf '%s\n' "$res" | sed 1d)"
    if [ "$st" = NXDOMAIN ]; then
      stage_note dns-checks partial "$d does not exist (NXDOMAIN): mail-record checks skipped for it"; warn "DNS checks: $d does not exist (NXDOMAIN) — SPF/DMARC/DKIM/AXFR skipped for it."
      alert fallback "DNS checks: $d returned NXDOMAIN — email/DNS checks skipped for it."
      continue
    fi
    if [ "$st" != NOERROR ]; then
      stage_note dns-checks partial "TXT lookup for $d failed ($st): SPF not assessed"; warn "DNS checks: TXT lookup for $d failed ($st) — SPF not assessed (not reported as missing)."
      alert fallback "DNS checks: TXT lookup for $d failed ($st); SPF not assessed."
    else
      sv="$(spf_verdict "$recs")"
      spf="$(printf '%s\n' "$recs" | grep -iE '^[[:space:]]*v=spf1' | head -3 | tr '\n' ' ')"
      case "$sv" in
        missing)
          net_finding "$NUCLEI_DNS_JSON" "dns-check" "spf-missing" "medium" "$d" "" \
            "SPF record missing" \
            "The domain publishes no SPF (v=spf1) record, so receivers have no sender policy to check and the domain is easier to spoof in phishing." \
            "Publish an SPF TXT record listing authorized senders and ending in -all (hard fail) or ~all (soft fail)." \
            "dig TXT $d" "status NOERROR, no v=spf1 record returned" "CWE-290"
          hit=$((hit+1)) ;;
        multiple)
          net_finding "$NUCLEI_DNS_JSON" "dns-check" "spf-multiple" "medium" "$d" "" \
            "Multiple SPF records (SPF permerror)" \
            "The domain publishes more than one v=spf1 record. RFC 7208 treats this as a permanent error, so receivers may ignore SPF for the domain entirely." \
            "Merge the records into a single v=spf1 TXT record." \
            "dig TXT $d" "$spf" "CWE-290"
          hit=$((hit+1)) ;;
        permissive)
          net_finding "$NUCLEI_DNS_JSON" "dns-check" "spf-permissive-all" "high" "$d" "" \
            "SPF record ends in +all (any host may send)" \
            "The SPF record uses +all (or a bare 'all'), which authorizes every host on the internet to send mail as this domain — effectively no protection against spoofing." \
            "Replace +all with -all (or ~all) and enumerate only the legitimate senders." \
            "dig TXT $d" "$spf" "CWE-290" "confirmed"
          hit=$((hit+1)) ;;
        neutral|noall)
          net_finding "$NUCLEI_DNS_JSON" "dns-check" "spf-no-all" "low" "$d" "" \
            "SPF record has no restrictive 'all' mechanism" \
            "The SPF record ends in $([ "$sv" = neutral ] && echo "?all (neutral)" || echo "no 'all' mechanism"), so hosts not listed are neither rejected nor soft-failed, weakening spoofing protection." \
            "End the SPF record with -all (hard fail) or ~all (soft fail)." \
            "dig TXT $d" "$spf" "CWE-290"
          hit=$((hit+1)) ;;
        *) dbg "dns: SPF for $d: $sv" ;;   # ok / redirect= (policy lives at the redirect target)
      esac
    fi

    # ---- DMARC ----
    local dmarc pol
    res="$(dns_txt "dns-dmarc" "_dmarc.$d")"; st="${res%%
*}"
    if [ "$st" != NOERROR ] && [ "$st" != NXDOMAIN ]; then
      warn "DNS checks: DMARC lookup for _dmarc.$d failed ($st) — DMARC not assessed."
      alert fallback "DNS checks: DMARC lookup for $d failed ($st); DMARC not assessed."
    else
      dmarc="$(printf '%s\n' "$res" | sed 1d | grep -iE '^[[:space:]]*v=DMARC1' | head -1)"
      pol="$(dmarc_policy "$dmarc")"
      if [ -z "$dmarc" ]; then
        net_finding "$NUCLEI_DNS_JSON" "dns-check" "dmarc-missing" "medium" "$d" "" \
          "DMARC record missing" \
          "The domain publishes no DMARC policy, so receivers get no instruction on how to handle SPF/DKIM failures and the domain owner gets no visibility into abuse." \
          "Publish a _dmarc TXT record, starting at p=none with rua reporting, then move to p=quarantine and p=reject once senders are aligned." \
          "dig TXT _dmarc.$d" "status $st, no v=DMARC1 record returned" "CWE-290"
        hit=$((hit+1))
      elif [ "$pol" = none ]; then
        net_finding "$NUCLEI_DNS_JSON" "dns-check" "dmarc-policy-none" "low" "$d" "" \
          "DMARC policy is p=none (monitor only)" \
          "The DMARC policy is p=none, which only monitors — it does not tell receivers to quarantine or reject spoofed mail, so the domain can still be abused." \
          "After confirming legitimate mail is aligned, move the policy to p=quarantine and then p=reject." \
          "dig TXT _dmarc.$d" "$dmarc" "CWE-290"
        hit=$((hit+1))
      fi
    fi

    # ---- DKIM (informational; a custom selector may exist) ----
    local dk_fail=0
    found_dkim=0
    for sel in $DNS_DKIM_SELECTORS; do
      res="$(dns_txt "dns-dkim" "$sel._domainkey.$d")"; st="${res%%
*}"
      case "$st" in NOERROR|NXDOMAIN) : ;; *) dk_fail=$((dk_fail+1)) ;; esac
      if grep -qiE 'v=DKIM1|(^|;)[[:space:]]*p=' <<< "$(printf '%s\n' "$res" | sed 1d)"; then found_dkim=1; break; fi
    done
    if [ "$found_dkim" -eq 0 ] && [ "$dk_fail" -gt 0 ]; then
      warn "DNS checks: $dk_fail DKIM selector lookup(s) for $d failed — DKIM not assessed."
    elif [ "$found_dkim" -eq 0 ]; then
      net_finding "$NUCLEI_DNS_JSON" "dns-check" "dkim-not-found" "low" "$d" "" \
        "No DKIM record found on common selectors" \
        "No DKIM key was found on the common selectors probed ($DNS_DKIM_SELECTORS). Without DKIM, DMARC alignment relies on SPF alone. NOTE: the domain may use a custom selector not in this list." \
        "Publish a DKIM key and sign outbound mail; verify which selector your mail provider uses." \
        "dig TXT <selector>._domainkey.$d (common selectors)" "no DKIM record on: $DNS_DKIM_SELECTORS" "CWE-290" "verify"
      hit=$((hit+1))
    fi

    # ---- AXFR against each authoritative nameserver ----
    while IFS= read -r ns; do
      [ -n "$ns" ] || continue; ns="${ns%.}"
      axfr="$(audited_capture "dns-axfr" "$d@$ns" "$DIG_BIN" +time=5 +tries=1 AXFR "$d" "@$ns" 2>/dev/null)"
      # A successful transfer returns the SOA plus multiple records; failures say
      # "Transfer failed", "connection timed out", "communications error", or print nothing.
      if grep -qiE '[[:space:]]SOA[[:space:]]' <<< "$axfr" \
         && [ "$(printf '%s\n' "$axfr" | grep -cE '[[:space:]](A|AAAA|CNAME|MX|NS|TXT|SOA)[[:space:]]')" -ge 2 ] \
         && ! grep -qiE 'Transfer failed|communications error|connection timed out|REFUSED' <<< "$axfr"; then
        net_finding "$NUCLEI_DNS_JSON" "dns-check" "dns-zone-transfer" "high" "$d" "" \
          "DNS zone transfer (AXFR) allowed on $ns" \
          "The authoritative nameserver $ns allowed a full zone transfer of $d to an arbitrary client, disclosing every record in the zone (internal hostnames, mail/VPN infrastructure, etc.) — a detailed map for an attacker." \
          "Restrict zone transfers to the secondary nameservers only (allow-transfer / TSIG); deny AXFR from the internet." \
          "dig AXFR $d @$ns" "$(printf '%s\n' "$axfr" | head -6 | tr '\n' ' ' | cut -c1-300)" "CWE-200" "confirmed"
        hit=$((hit+1)); warn "DNS checks: AXFR allowed for $d on $ns (ACT ON THIS)."
      fi
    done <<EOF
$(audited_capture "dns-ns" "$d" "$DIG_BIN" +short NS "$d" 2>/dev/null)
EOF
  done

  # ---- subdomain takeover: dangling CNAMEs among discovered subdomains ----
  # Uses the subdomain list the subs stage already produced (SUBS_ALL). For each
  # name, resolve its CNAME; if it points at a claimable third-party service,
  # flag it (and, when nuclei is available, confirm with takeover templates).
  local subsrc=""
  for f in "${SUBS_ALL:-}" "${SUBS_INSCOPE_HOSTS:-}"; do [ -s "$f" ] && { subsrc="$f"; break; }; done
  if [ -n "$subsrc" ]; then
    local cand="$DNS_DIR/takeover_candidates.txt"; : > "$cand"
    local name chain ta svc cn res
    while IFS= read -r name; do
      name="$(printf '%s' "$name" | awk '{print $1}')"; [ -n "$name" ] || continue
      is_excluded "$name" && continue
      # Whole chain (every CNAME hop + final addresses), not just the first hop.
      chain="$(audited_capture "dns-cname" "$name" "$DIG_BIN" +time=5 +tries=2 +short A "$name" 2>/dev/null)"
      ta="$(takeover_assess "$chain")"
      [ -n "$ta" ] || continue
      svc="$(printf '%s' "$ta" | cut -f1)"; cn="$(printf '%s' "$ta" | cut -f2)"; res="$(printf '%s' "$ta" | cut -f3)"
      printf '%s\n' "$name" >> "$cand"
      if [ "$res" = 0 ]; then
        # The chain ends without an address: the third-party resource is gone,
        # which is the precondition for a takeover. Still "verify" until nuclei
        # (below) or a manual claim test proves it.
        net_finding "$NUCLEI_DNS_JSON" "dns-check" "dns-dangling-cname" "medium" "$name" "" \
          "Potential subdomain takeover — dangling CNAME to $svc" \
          "$name is a CNAME to $cn ($svc) and that target does not resolve to any address. If the resource at $svc is unclaimed or deleted, an attacker can register it and serve content from your subdomain. VERIFY whether the target can actually be claimed before reporting it as confirmed." \
          "Remove the dangling CNAME, or (re)claim the target resource at $svc. Audit DNS for records pointing at decommissioned services." \
          "dig +short A $name" "$(printf '%s' "$chain" | tr '\n' ' ') (no address at the end of the chain)" "CWE-350" "verify"
        hit=$((hit+1)); warn "DNS checks: dangling CNAME — $name -> $cn ($svc) does not resolve [verify]."
      else
        # Resolves fine: an ordinary CDN/SaaS CNAME. Recorded as inventory (info)
        # so the takeover templates still run on it, but not as a risk.
        net_finding "$NUCLEI_DNS_JSON" "dns-check" "dns-third-party-cname" "info" "$name" "" \
          "CNAME to third-party service ($svc)" \
          "$name is a CNAME to $cn ($svc), which currently resolves. No takeover is indicated; listed so the hosting dependency is visible." \
          "Keep the record only while the $svc resource is in use; remove it when the resource is decommissioned." \
          "dig +short A $name" "$(printf '%s' "$chain" | tr '\n' ' ')" "CWE-350" "observed (resolves)"
      fi
    done < "$subsrc"
    # Confirm with nuclei takeover templates when nuclei is available.
    if [ -s "$cand" ] && [ -n "${NUCLEI_BIN:-}" ] && [ "$SKIP_NUCLEI" -ne 1 ]; then
      local tko="$DNS_DIR/takeover.jsonl"
      info "DNS checks: confirming $(count "$cand") takeover candidate(s) with nuclei -tags takeover…"
      nuclei_watched "dns-takeover ($(count "$cand") candidates)" "$DNS_DIR/takeover.err" \
        "$NUCLEI_BIN" -l "$cand" -tags takeover -s low,medium,high,critical \
        -etags "${NUC_ETAGS:-fuzz,fuzzing,dos,intrusive,bruteforce,brute-force,oast,default-login}" -ni -dast=false \
        -rl "$NUC_RL" -c "$NUC_C" -bs "$NUC_BS" -timeout "$NUC_TIMEOUT" -retries "$NUC_RETRIES" -mhe "$NUC_MHE" \
        -stats -duc -nc -irr -jsonl -o "$tko" || true   # v4.16: same safety bundle + profile rates as every other nuclei run
      if [ -s "$tko" ] && have python3; then
        python3 -I - "$tko" >> "$NUCLEI_DNS_JSON" <<'PYEOF' 2>/dev/null || true
import sys, json
for l in open(sys.argv[1], errors="replace"):
    l=l.strip()
    if not l: continue
    try: o=json.loads(l)
    except Exception: continue
    o["esm_basis"]="dns-check"; o["esm_verdict"]="confirmed (takeover)"; o["esm_recheck"]="n/a"
    sys.stdout.write(json.dumps(o)+"\n")
PYEOF
      fi
      # A confirmed takeover replaces its own "potential"/inventory record, so
      # the same subdomain is not listed twice at two severities.
      if [ -s "$tko" ] && have python3; then
        python3 -I - "$NUCLEI_DNS_JSON" <<'PYEOF' 2>/dev/null || true
import sys, json, re
p = sys.argv[1]
rows = [l for l in open(p, errors="replace").read().splitlines() if l.strip()]
recs = []
for l in rows:
    try: recs.append(json.loads(l))
    except Exception: pass
def hn(o):
    v = str(o.get("host") or o.get("matched-at") or "").lower()
    v = re.sub(r"^[a-z0-9+.-]+://", "", v); return re.split(r"[/:?#]", v)[0].rstrip(".")
conf = {hn(o) for o in recs if o.get("esm_verdict") == "confirmed (takeover)"}
keep = [o for o in recs if not (o.get("template-id") in ("dns-dangling-cname", "dns-third-party-cname") and hn(o) in conf)]
with open(p, "w") as fh:
    for o in keep: fh.write(json.dumps(o) + "\n")
PYEOF
      fi
    fi
  else
    dbg "dns: no subdomain list for takeover check (subs stage not run?)"
  fi

  mark_done dns-checks
  if [ "$hit" -gt 0 ]; then
    warn "DNS checks: $hit finding(s) -> findings.json"
  else
    ok "DNS checks: no DNS/email hygiene or takeover issues found."
  fi
}

# ---- (C) cloud storage exposure ---------------------------------------------
run_bucket_checks_stage() {
  hdr "Stage BUCKET — cloud storage exposure (read-only, unauthenticated)"
  if [ "$BUCKET_CHECKS" -ne 1 ]; then
    info "bucket checks: off (--bucket-checks on to enable)."; return 0
  fi
  if [ "$PROFILE" != "external" ]; then
    info "bucket checks: external-profile only — skipped (current profile: $PROFILE)."; return 0
  fi
  if [ "${#DOMAINS[@]}" -eq 0 ]; then
    info "bucket checks: no --domains given — nothing to check."; return 0
  fi
  if [ -z "${CURL_BIN:-}" ]; then
    stage_note bucket-checks missing-tool "curl not installed"; warn "bucket checks: 'curl' not found — skipped. Install curl, then re-run."; alert missing "bucket checks: 'curl' not found — skipped. Install curl, then re-run."; return 0
  fi
  mkdir -p "$BUCKET_DIR" "$NUC_DIR" 2>/dev/null || { warn "bucket checks: cannot create $BUCKET_DIR."; return 0; }
  if ! stage_should_run bucket-checks "$NUCLEI_BUCKET_JSON"; then
    ok "bucket checks (resumed): reusing $(count "$NUCLEI_BUCKET_JSON") finding line(s)."; return 0
  fi
  : > "$NUCLEI_BUCKET_JSON"

  # Build candidate bucket names from the client name + domain labels + suffixes.
  local base="$BUCKET_DIR/bases.txt" cand="$BUCKET_DIR/candidates.txt"
  : > "$base"
  printf '%s\n' "$CLIENT_SAFE" | tr 'A-Z' 'a-z' | tr -cs 'a-z0-9-' '\n' | grep . >> "$base"
  local d lbl
  for d in "${DOMAINS[@]}"; do
    lbl="$(printf '%s' "$d" | tr 'A-Z' 'a-z')"
    printf '%s\n' "${lbl%%.*}" >> "$base"           # apex label (acme)
    printf '%s\n' "$(printf '%s' "$lbl" | tr '.' '-')" >> "$base"   # acme-com
  done
  sort -u -o "$base" "$base"
  local suffixes="- -backup -backups -prod -production -dev -development -staging -stage -test -qa -assets -static -media -uploads -files -data -logs -log -archive -private -public -internal -app -api -cdn -images -db -dump -web -site -storage -bucket"
  : > "$cand"
  local b s
  while IFS= read -r b; do
    [ -n "$b" ] || continue
    printf '%s\n' "$b" >> "$cand"
    for s in $suffixes; do
      [ "$s" = "-" ] && continue
      printf '%s%s\n' "$b" "$s" >> "$cand"
    done
  done < "$base"
  # Bucket naming: lower-case, 3-63 chars, no leading/trailing dash.
  awk '{ n=length($0); if (n>=3 && n<=63 && $0 !~ /^-/ && $0 !~ /-$/) print }' "$cand" | sort -u > "$cand.ok" && mv -f "$cand.ok" "$cand"
  local total; total="$(count "$cand")"
  if [ "$total" -gt "$BUCKET_MAX" ]; then
    head -n "$BUCKET_MAX" "$cand" > "$cand.cap" && mv -f "$cand.cap" "$cand"
    warn "bucket checks: $total candidate names exceeds --bucket-max ($BUCKET_MAX); testing the first $BUCKET_MAX."
    alert budget "bucket checks: $total candidate names capped to $BUCKET_MAX (--bucket-max)."
    total="$BUCKET_MAX"
  fi
  info "bucket checks: $total candidate name(s) across S3 / Azure Blob / GCS. Read/list only — no download, no writes."
  warn "  every bucket finding is marked 'verify ownership before reporting' — a matching name may belong to a third party."

  local hit=0 name body st kind url verdict sev desc
  # classify_and_report <provider> <url> <name> : GET url, classify, emit finding.
  _bucket_probe() {   # $1 provider, $2 url, $3 name, $4 listmarker-regex
    local prov="$1" u="$2" nm="$3" lm="$4" bd="$BUCKET_DIR/.body"
    local code; code="$(audited_capture "bucket $prov" "$u" "$CURL_BIN" -sS --max-time 10 -o "$bd" -w '%{http_code}' "$u" 2>/dev/null)"
    code="${code:-000}"
    # NOT-FOUND FIRST: a missing bucket 404s with an <Error><Code>NoSuch…</Code>
    # body (which still contains "<Error>"), so it must be ruled out before the
    # "exists-private" branch, or every random name looks like it exists. A
    # curl failure (000, e.g. DNS NXDOMAIN for the subdomain style) = not found.
    if [ "$code" = "000" ] || [ "$code" = "404" ] \
       || grep -qiE 'NoSuchBucket|BucketNotFound|NoSuchKey|The specified bucket does not exist|ResourceNotFound|AccountIsDisabled' "$bd" 2>/dev/null; then
      dbg "bucket: $prov $nm not found (http=$code)"; return 0
    fi
    local klass="" ksev="" kdesc=""
    if [ "$code" = "200" ] && grep -qiE "$lm" "$bd" 2>/dev/null; then
      klass="public-listable"; ksev="high"
      kdesc="An unauthenticated request listed the contents of this $prov bucket (HTTP 200 with a listing). Anyone can enumerate and read the objects in it."
    elif printf '%s' "$code" | grep -qE '^40[13]$' || grep -qiE 'AccessDenied|AuthenticationRequired|InvalidSecurity|PublicAccessNotPermitted' "$bd" 2>/dev/null; then
      klass="exists-private"; ksev="info"
      kdesc="A $prov bucket with this name exists but denied the unauthenticated request (HTTP $code). Listed only because the name matches the target; confirm ownership."
    fi
    [ -n "$klass" ] || return 0
    local provslug; provslug="$(printf '%s' "$prov" | tr 'A-Z ' 'a-z-')"
    net_finding "$NUCLEI_BUCKET_JSON" "cloud-bucket" "cloud-bucket-$provslug-$([ "$klass" = public-listable ] && echo public || echo exists)" "$ksev" "$nm" "" \
      "$prov bucket $klass: $nm" \
      "$kdesc  VERIFY OWNERSHIP BEFORE REPORTING — this bucket name matched the client/domain but may belong to an unrelated third party." \
      "$([ "$klass" = public-listable ] && echo 'Restrict the bucket to authenticated/authorized principals, disable public listing/ACLs, and enable public-access-block.' || echo 'If this bucket is yours, confirm its access policy is intended; if not, no action — it is a name collision.')" \
      "curl $u" "provider=$prov name=$nm url=$u http=$code class=$klass" "CWE-284" "verify"
    hit=$((hit+1))
    [ "$klass" = "public-listable" ] && warn "bucket checks: PUBLIC $prov bucket '$nm' ($u) [verify ownership]."
    return 0
  }
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    _bucket_probe "S3"    "https://$name.s3.amazonaws.com/"            "$name" '<ListBucketResult|<Contents>'
    _bucket_probe "GCS"   "https://storage.googleapis.com/$name"       "$name" '<ListBucketResult|<Contents>'
    _bucket_probe "Azure" "https://$name.blob.core.windows.net/?restype=container&comp=list" "$name" '<EnumerationResults|<Blobs>'
  done < "$cand"

  mark_done bucket-checks
  if [ "$hit" -gt 0 ]; then
    warn "bucket checks: $hit candidate finding(s) -> findings.json (ALL need ownership verification)."
  else
    ok "bucket checks: no matching public/private buckets among $total candidate(s)."
  fi
}

# =============================================================================
#  Default-login (v4.7) — admin-panel-scoped. Runs ONLY against the live,
#  in-scope URLs httpx fingerprinted as a known admin panel (Tomcat, Jenkins,
#  iLO, Grafana, …), never a blanket sweep. For each panel it runs only the
#  default-login templates tagged with that panel's technology, one nuclei
#  invocation per host with -stop-at-first-match and a low per-host error cap,
#  honouring --exclude. A valid default credential becomes a report finding
#  (verdict "confirmed (default login)") and nothing escalates further.
# =============================================================================
# Technologies with default-login templates worth wiring to a fingerprint. A
# httpx tech or webserver token is matched case-insensitively against these;
# the matched word is also the nuclei tag the default-login templates carry
# (-tc contains(tags,'<word>')), so only that panel's templates ever run.
DL_ADMIN_TECH="tomcat jboss wildfly weblogic websphere glassfish jenkins gitlab gitea grafana kibana zabbix nagios cacti prometheus phpmyadmin adminer solr couchdb elasticsearch rabbitmq activemq kafka kubernetes rancher portainer harbor nexus artifactory sonarqube jira confluence splunk airflow superset metabase keycloak vault consul minio coldfusion dotnetnuke webmin cockpit cpanel plesk directadmin zimbra roundcube pfsense opnsense fortinet fortigate sonicwall mikrotik routeros sophos pulse citrix vcenter vmware esxi proxmox ilo idrac ipmi supermicro jupyter druid nifi geoserver jellyfin sonarr radarr grafana tplink dlink netgear ubiquiti unifi axis hikvision dahua printer jetdirect lantronix weblogic struts manageengine"

# Build dl_panels.tsv: "url<TAB>space-separated matched tech words" from the
# httpx tech/webserver fingerprints. Returns the panel count on stdout.
build_dl_panels() {
  local out="$1"
  : > "$out"
  [ -s "${HTTPX_TECH:-}" ] || { echo 0; return 0; }
  awk -F'\t' -v kw="$DL_ADMIN_TECH" '
    BEGIN { n=split(kw, a, " "); }
    { url=$1; blob=tolower($2 " " $3); gsub(/[^a-z0-9]+/, " ", blob); hit=""
      for (i=1;i<=n;i++) { w=a[i]; if (index(" " blob " ", " " w " ") || index(blob, w)) {
        if (index(" " hit " ", " " w " ")==0) hit=hit (hit?" ":"") w } }
      if (url!="" && hit!="") print url "\t" hit }' "$HTTPX_TECH" | sort -u > "$out"
  awk 'END{print NR+0}' "$out"
}

run_default_login_stage() {
  hdr "Stage DL — default-login (admin panels)"
  # Guards: must be explicitly enabled AND default-login templates allowed.
  if [ "$DL_SCAN" -ne 1 ]; then
    stage_note default-login n/a "dedicated admin-panel stage off (--dl-scan off); default-login templates ran inside the main nuclei pass"
    info "default-login stage: off (--dl-scan off; on by default on both profiles)."; return 0
  fi
  if [ "$DEFAULT_LOGIN" -ne 1 ]; then
    stage_note default-login n/a "default-login templates are off"; info "default-login stage: skipped because default-login templates are off (--no-default-login)."; return 0
  fi
  if [ "$SKIP_NUCLEI" -eq 1 ] || [ -z "$NUCLEI_BIN" ]; then
    stage_note default-login missing-tool "nuclei not available"; warn "default-login stage: nuclei unavailable/skipped — not run."; return 0
  fi
  mkdir -p "$NUC_DIR" || { warn "default-login stage: cannot create $NUC_DIR."; return 0; }

  if ! stage_should_run default-login "$NUCLEI_DL_TXT"; then
    ok "default-login (resumed): reusing $(count "$NUCLEI_DL_TXT") finding line(s)."
    return 0
  fi

  # Scope: only live in-scope URLs httpx confirmed. No httpx URLs -> nothing.
  if [ "$PROBEN" -eq 0 ] || [ ! -s "$HTTPX_URLS" ]; then
    stage_note default-login no-input "no live web services"; info "default-login stage: no live web URLs from httpx — nothing to check."
    : > "$NUCLEI_DL_JSON"; : > "$NUCLEI_DL_TXT"; mark_done default-login; return 0
  fi

  local np; np="$(build_dl_panels "$DL_PANELS")"
  # --exclude: drop any panel URL on the do-not-touch list.
  if [ "$EXCL_N" -gt 0 ] && [ -s "$DL_PANELS" ]; then
    excl_filter "$DL_PANELS" "$DL_PANELS" >/dev/null; np="$(count "$DL_PANELS")"
  fi
  if [ "${np:-0}" -eq 0 ]; then
    info "default-login stage: no admin panels fingerprinted among $(count "$HTTPX_URLS") live URL(s) — nothing to check."
    : > "$NUCLEI_DL_JSON"; : > "$NUCLEI_DL_TXT"; mark_done default-login; return 0
  fi
  if [ "$np" -gt "$DL_MAX" ]; then
    warn "default-login stage: $np fingerprinted panels exceeds --dl-max-panels ($DL_MAX); checking the first $DL_MAX only."
    alert budget "default-login: $np panels capped to $DL_MAX (--dl-max-panels)."
    head -n "$DL_MAX" "$DL_PANELS" > "$DL_PANELS.cap" && mv -f "$DL_PANELS.cap" "$DL_PANELS"; np="$DL_MAX"
  fi

  info "default-login stage: $np fingerprinted admin panel(s) -> default-login templates for their tech only."
  warn "default-login performs REAL login attempts with vendor-default credentials — authorized scope only; accounts under a lockout policy can lock."
  info "  guards: one nuclei run per host · -stop-at-first-match · -mhe $DL_MHE · $([ "$EXCL_N" -gt 0 ] && echo "--exclude honoured · ")no escalation beyond reporting the valid credential."

  : > "$NUCLEI_DL_JSON"; : > "$NUC_DIR/nuclei_dl.err"
  local url techs tcexpr w tmp rc=0 done_n=0 hit=0
  while IFS="$(printf '\t')" read -r url techs; do
    [ -n "$url" ] || continue
    # Build an OR of contains(tags,'word') over this panel's matched tech words,
    # so only that panel's default-login templates are selected.
    tcexpr=""
    for w in $techs; do tcexpr="${tcexpr:+$tcexpr || }contains(tags,'$w')"; done
    [ -n "$tcexpr" ] || continue
    done_n=$((done_n+1))
    info "default-login $done_n/$np — $url (tech: $(printf '%s' "$techs" | tr ' ' ','))"
    tmp="$NUC_DIR/.dl.$$.jsonl"; : > "$tmp"
    local cmd=( "$NUCLEI_BIN" -u "$url"
      -tags default-login -itags default-login -tc "$tcexpr"
      -s "$NUC_SEV" -spm -ni -dast=false
      -rl "$NUC_RL" -c "$NUC_C" -bs 1
      -timeout "$NUC_TIMEOUT" -retries "$NUC_RETRIES" -mhe "$DL_MHE"
      -duc -nc -stats -irr -jsonl -o "$tmp" )
    [ "$EXCL_N" -gt 0 ] && [ -s "${EXCL_HOSTS:-}" ] && cmd+=( -eh "$EXCL_HOSTS" )
    nuclei_watched "default-login $done_n/$np ($url, tech: $(printf '%s' "$techs" | tr ' ' ','))" "$NUC_DIR/nuclei_dl.err" "${cmd[@]}" || rc=$?
    if [ -s "$tmp" ]; then cat "$tmp" >> "$NUCLEI_DL_JSON"; hit=$((hit + $(count "$tmp"))); fi
    rm -f "$tmp"
  done < "$DL_PANELS"

  # Tag each finding as a confirmed default-login result (it IS a working
  # credential, so no verify re-run — that would just be another login attempt).
  if [ -s "$NUCLEI_DL_JSON" ] && have python3; then
    python3 -I - "$NUCLEI_DL_JSON" <<'PYEOF' 2>/dev/null || true
import sys, json
p = sys.argv[1]
rows = []
for l in open(p, errors="replace"):
    l = l.strip()
    if not l: continue
    try: o = json.loads(l)
    except Exception: continue
    o["esm_verdict"] = "confirmed (default login)"
    o["esm_recheck"] = "n/a"
    o["esm_basis"] = "default-login"
    info = o.get("info")
    if not isinstance(info, dict):
        info = {}; o["info"] = info
    panel = info.get("name") or o.get("template-id") or o.get("templateID") or "an admin panel"
    if not (info.get("description") or "").strip():
        info["description"] = ("A vendor-default / well-known credential was accepted by %s. "
                               "Anyone who can reach this panel can authenticate with public default "
                               "credentials and gain administrative access." % panel)
    if not (info.get("remediation") or "").strip():
        info["remediation"] = ("Change the default credential to a unique strong password immediately, "
                               "disable or rename any shipped default account, and restrict the "
                               "management interface to trusted networks (ACL/VPN).")
    rows.append(o)
open(p, "w").write("".join(json.dumps(o) + "\n" for o in rows))
PYEOF
  fi
  nuc_jsonl_to_txt "$NUCLEI_DL_JSON" "$NUCLEI_DL_TXT"
  local f; f=$(count "$NUCLEI_DL_TXT")
  mark_done default-login
  if [ "$f" -gt 0 ]; then
    warn "default-login stage: $f VALID default credential finding(s) -> $NUCLEI_DL_TXT  (ACT ON THESE)"
  else
    ok "default-login stage: no default credentials accepted on $np panel(s) -> $NUCLEI_DL_TXT"
  fi
}

# ---- run the JavaScript & secret sweep (v4.8): crawl live in-scope sites,
# collect endpoints (for --crawl-to-nuclei) and scan JS for exposed secrets.
run_js_secrets_stage

# ---- run the default-login stage (after httpx/gowitness, before the main
# nuclei pass). When it runs, default-login is handled here (panel-scoped),
# so the blanket nuclei pass below excludes it.
run_default_login_stage

# =============================================================================
#  STAGE 4 — nuclei (safe internal profile)
# =============================================================================
if [ "$SKIP_NUCLEI" -eq 1 ]; then
  hdr "Stage 4 — nuclei (SKIPPED)"
  warn "nuclei skipped (--skip-nuclei). Target lists are ready in $PARSE_DIR."
elif [ -z "$NUCLEI_BIN" ]; then
  hdr "Stage 4 — nuclei (UNAVAILABLE)"
  stage_note nuclei missing-tool "nuclei not installed"; warn "nuclei not found — looked on PATH and in the Go bin dirs:"
  alert missing "nuclei not found — vulnerability scan skipped (default-login, crawl-to-nuclei, takeover confirm too)."
  warn "  $(go_bin_candidates | tr '\n' ' ')"
  warn "Install it by re-running with: $0 --install-deps"
  warn "(or manually: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)"
  warn "Or pin it:  NUCLEI_BIN=/root/go/bin/nuclei $0 ..."
else
  RUN_STAGE="Stage 4 — nuclei"
  mkdir -p "$NUC_DIR" || die "Cannot create nuclei dir: $NUC_DIR"
  if ! stage_should_run nuclei "$NUCLEI_TXT"; then
    hdr "Stage 4 — nuclei (resumed)"
    FIND=$(count "$NUCLEI_TXT")
    ok "nuclei (resumed): reusing $FIND finding line(s) -> $NUCLEI_TXT"
  else
  # Genuine nuclei run: snapshot scan-time template freshness (and the stage
  # map, so -i XML runs that skip nmap still persist it) for the coverage panel.
  persist_coverage "template_age_state=$TEMPLATE_AGE_STATE" \
    "template_age_days=$TEMPLATE_AGE_DAYS" "template_max_age=$TEMPLATE_MAX_AGE_DAYS" \
    "feat=$(feat_string)" "stage_origin=$STAGE_ORIGIN" "mode=$MODE"
  # Exclude tags: always the safety set; add default-login when it's off
  # (external profile default, or --no-default-login).
  NUC_ETAGS="fuzz,fuzzing,dos,intrusive,bruteforce,brute-force,oast"
  dl_state=""
  if [ "$DEFAULT_LOGIN" -eq 1 ] && [ "$DL_SCAN" -eq 1 ]; then
    # default-login handled by the dedicated admin-panel stage; keep it OUT of
    # the blanket web pass so it is never a mass login sweep.
    dl_state="panel-scoped stage"; NUC_ETAGS="$NUC_ETAGS,default-login"
  elif [ "$DEFAULT_LOGIN" -eq 1 ]; then
    dl_state="ON (blanket — consider --dl-scan on)"
  else
    dl_state="OFF"; NUC_ETAGS="$NUC_ETAGS,default-login"
  fi

  # What to scan (--nuclei-scope):
  #   web (default)   -type http,ssl on the URLs httpx confirmed live (or the
  #                   web-port host:port list if httpx didn't run). Running the
  #                   ~8000 http templates against SMB/LDAP/Kerberos ports was
  #                   where most of the requests (and errors) of the old
  #                   single pass went.
  #   split           the web pass, then a net pass: -type tcp,ssl,dns on the
  #                   open ports that are NOT web ports.
  #   all             the old single pass: http,tcp,ssl,dns on URLs + every
  #                   open host:port.
  # httpx ran -> only the URLs it confirmed live (none = nothing to scan);
  # httpx skipped/unavailable -> the web-port host:port list instead.
  NUC_WEB_IN="$TARGETS_WEB"
  if [ "$HTTPX_PROBED" -eq 1 ]; then NUC_WEB_IN="$HTTPX_URLS"
  elif [ "$PROBEN" -eq 0 ]; then NUC_WEB_IN="$TARGETS_PROBE"; fi
  NUC_NET_IN="$PARSE_DIR/targets_nonweb.txt"
  # Non-web = open ports that are neither in the web-port set nor answered
  # HTTP to httpx (v4.4: odd-port web apps found by httpx are web, not net).
  { cat "$TARGETS_WEB" 2>/dev/null
    [ "$HTTPX_PROBED" -eq 1 ] && [ -s "$HTTPX_URLS" ] \
      && sed -E 's#^[a-z]+://##; s#/.*$##' "$HTTPX_URLS" | awk -F: '{ if (NF==1) print $1 ":80"; else print }'
  } | sort -u > "$PARSE_DIR/.webish"
  if [ -s "$PARSE_DIR/.webish" ]; then grep -vxF -f "$PARSE_DIR/.webish" "$TARGETS_ALL" > "$NUC_NET_IN" 2>/dev/null || : > "$NUC_NET_IN"
  else cp "$TARGETS_ALL" "$NUC_NET_IN" 2>/dev/null || : > "$NUC_NET_IN"; fi
  rm -f "$PARSE_DIR/.webish"
  if [ ! -s "$NUC_WEB_IN" ] && { [ "$NUC_SCOPE" = web ] || { [ "$NUC_SCOPE" = split ] && [ ! -s "$NUC_NET_IN" ]; }; }; then
    hdr "Stage 4 — nuclei (nothing to do)"
  else
    hdr "Stage 4 — nuclei (safe internal profile)"
    info "Using nuclei: $NUCLEI_BIN"
    info "Profile [$PROFILE]: scope $NUC_SCOPE$([ "$NUC_AUTO" -eq 1 ] && echo ' +tech-detect (-as)') | $NUC_SEV | default-login $dl_state | fuzz/dos/intrusive/brute/oast OFF | no OOB | DAST off | rl=$NUC_RL c=$NUC_C bs=$NUC_BS timeout=${NUC_TIMEOUT}s retries=$NUC_RETRIES mhe=$NUC_MHE"
    if [ "$DEFAULT_LOGIN" -eq 1 ] && [ "$DL_SCAN" -eq 1 ]; then
      info "default-login: handled by the admin-panel stage above (not part of this blanket pass)."
    elif [ "$DEFAULT_LOGIN" -eq 1 ]; then
      warn "default-login is ENABLED in the blanket web pass and performs real login attempts — it CAN lock out accounts. Consider --dl-scan on to scope it to fingerprinted panels."
    else
      info "default-login is DISABLED for this run (enable with --default-login)."
    fi
  fi

  # One nuclei pass. $1 name, $2 input list, $3 -type list.
  #   -ni no interactsh (no OOB) · -dast=false no fuzzing · -duc skip the
  #   startup update check (can stall with restricted egress; run nuclei -ut
  #   yourself) · -nc no colour codes in the logs · -stats progress every 5s
  #   (JSON with -jsonl), watched by nuclei_watched.
  # $1 name, $2 input list, $3 -type list, $4 extra -etags (or ""), rest =
  # extra nuclei args. Outputs nuclei_<name>.{txt,jsonl,err}. A pass that
  # finished is marked nuclei.<name> and reused on --resume.
  run_nuclei_pass() {
    local name="$1" in="$2" types="$3" xet="$4" n; shift 4
    n=$(count "$in")
    if [ "$n" -gt 0 ] && is_done "nuclei.$name" && [ -f "$NUC_DIR/nuclei_$name.txt" ]; then
      ok "nuclei [$name]: already finished in this run; reusing $(count "$NUC_DIR/nuclei_$name.txt") finding line(s)."
      return 0
    fi
    : > "$NUC_DIR/nuclei_$name.txt"; : > "$NUC_DIR/nuclei_$name.jsonl"
    if [ "$n" -eq 0 ]; then info "nuclei [$name]: no targets, skipped."; clear_done "nuclei.$name"; return 0; fi
    info "nuclei [$name]: $n target(s), -type $types${xet:+, also excluding $xet}"
    : > "$NUC_DIR/nuclei_$name.err"
    local cmd=( "$NUCLEI_BIN" -l "$in" -type "$types" -s "$NUC_SEV"
      -etags "$NUC_ETAGS${xet:+,$xet}" -ni -dast=false
      -rl "$NUC_RL" -c "$NUC_C" -bs "$NUC_BS"
      -timeout "$NUC_TIMEOUT" -retries "$NUC_RETRIES" -mhe "$NUC_MHE"
      -stats -duc -nc )
    [ "$NUC_AUTO" -eq 1 ] && [ "$name" != "net" ] && cmd+=( -as )
    [ $# -gt 0 ] && cmd+=( "$@" )
    cmd+=( -irr -jsonl -o "$NUC_DIR/nuclei_$name.jsonl" )   # -irr: include request/response in JSON (evidence bundle, v4.10)
    local rc=0
    nuclei_watched "nuclei $name ($n targets)" "$NUC_DIR/nuclei_$name.err" "${cmd[@]}" || rc=$?
    nuc_jsonl_to_txt "$NUC_DIR/nuclei_$name.jsonl" "$NUC_DIR/nuclei_$name.txt"
    if [ "$rc" -eq 0 ]; then
      mark_done "nuclei.$name"
      ok "nuclei [$name]: $(count "$NUC_DIR/nuclei_$name.txt") finding line(s)"
    else
      NUC_FAILED_PASSES=$((NUC_FAILED_PASSES + 1))
      if grep -qiE '\[FTL\].*no templates provided for scan' "$NUC_DIR/nuclei_$name.err"; then
        warn "nuclei [$name]: no templates loaded, zero coverage. See $NUC_DIR/nuclei_$name.err."
      else
        warn "nuclei [$name] exited non-zero (see $NUC_DIR/nuclei_$name.err)."
      fi
    fi
  }

  NUC_PASSES=""
  NUC_FAILED_PASSES=0
  case "$NUC_SCOPE" in
    split) run_web_passes; run_nuclei_pass net "$NUC_NET_IN" "tcp,ssl,dns" ""
           NUC_PASSES="$WEB_PASSES net" ;;
    web)   run_web_passes; NUC_PASSES="$WEB_PASSES" ;;
    all)   cat "$NUC_WEB_IN" "$TARGETS_ALL" 2>/dev/null | sort -u > "$NUCLEI_INPUT_FILE"
           run_nuclei_pass all "$NUCLEI_INPUT_FILE" "http,tcp,ssl,dns" ""; NUC_PASSES="all" ;;
  esac
  # Merge the passes into the files the report and --resume expect.
  : > "$NUCLEI_TXT.tmp"; : > "$NUCLEI_JSON"
  for _p in $NUC_PASSES; do
    cat "$NUC_DIR/nuclei_$_p.txt" >> "$NUCLEI_TXT.tmp" 2>/dev/null
    cat "$NUC_DIR/nuclei_$_p.jsonl" >> "$NUCLEI_JSON" 2>/dev/null
  done
  mv -f "$NUCLEI_TXT.tmp" "$NUCLEI_TXT"
  FIND=$(count "$NUCLEI_TXT")
  if [ "$NUC_FAILED_PASSES" -eq 0 ]; then
    ok "nuclei complete: $FIND finding line(s) -> $NUCLEI_TXT (JSONL: $NUCLEI_JSON)"
  else
    warn "nuclei incomplete: $NUC_FAILED_PASSES failed pass(es), $FIND finding line(s) saved -> $NUCLEI_TXT"
  fi
  [ -s "$NUCLEI_JSON" ] && nuclei_verify
  nuclei_review
  [ "$NUC_FAILED_PASSES" -eq 0 ] && mark_done nuclei
  fi
fi

# =============================================================================
#  STAGE SW — in-scope subdomain web scan (httpx/gowitness/nuclei -> *_subs)
# =============================================================================
if [ "$SUBS_ENABLED" -eq 1 ]; then
  run_subs_web_stage
fi

# =============================================================================
#  Web-depth stages — content discovery (feroxbuster) and CMS deep scan
#  (WPScan / droopescan). Content discovery is OFF by default (opt in with
#  --content-scan on); the CMS scan is ON by default but only acts on sites
#  httpx fingerprinted as a CMS (--cms-scan off to disable). They run after the JS sweep and the
#  subdomain web scan (whose host classes and live URLs they reuse) and before
#  crawl-to-nuclei (which DASTs the page-like paths content discovery finds).
#  Parsing lives in webdepth.py beside the engine. Findings land in
#  nuclei_content.jsonl / nuclei_cms.jsonl, which facts.py reads like any source.
# =============================================================================
content_wordlist() {   # prints the wordlist to use (empty = none usable)
  local w
  if [ -n "$CONTENT_WORDLIST" ]; then [ -r "$CONTENT_WORDLIST" ] && printf '%s' "$CONTENT_WORDLIST"; return 0; fi
  # Default: dirb's common.txt. dirb ships it under two layouts depending on the
  # distro/package (Kali's package installs /usr/share/dirb/wordlists/; some
  # setups symlink /usr/share/wordlists/dirb/). SecLists ships the same list
  # under its own path. Probe all three.
  for w in /usr/share/wordlists/dirb/common.txt /usr/share/dirb/wordlists/common.txt /usr/share/seclists/Discovery/Web-Content/common.txt; do
    [ -r "$w" ] && { printf '%s' "$w"; return 0; }
  done
  return 0
}

# Well-known API-documentation / spec endpoints probed ALONGSIDE the wordlist
# during content discovery. The filenames carry their own extension, so no
# global JSON/YAML extension is added to every wordlist entry (that would
# balloon the per-host request budget). A handful of extra words only.
# webdepth.py's "api" category turns any hit into an unverified finding.
content_api_seeds() {
  cat <<'EOF'
swagger
swagger.json
swagger-ui.html
swagger/index.html
swagger/v1/swagger.json
api/swagger.json
openapi.json
openapi.yaml
api-docs
v2/api-docs
v3/api-docs
graphql
graphiql
EOF
}

webdepth_slug() { printf '%s' "$1" | sed 's#^[a-zA-Z]*://##; s#/.*##; s#[^A-Za-z0-9._-]#_#g'; }

run_content_scan_stage() {
  hdr "Stage CD — content discovery (feroxbuster)"
  if [ "$CONTENT_SCAN" -ne 1 ]; then
    info "content scan: off (--content-scan on to enable; off by default on both profiles)."; return 0
  fi
  if [ -z "${FEROXBUSTER_BIN:-}" ]; then
    stage_note content-scan missing-tool "feroxbuster not installed"; warn "content scan: feroxbuster not found — skipped (install: $0 --install-deps, or apt install feroxbuster)."
    alert missing "content scan: feroxbuster not found — skipped."; return 0
  fi
  local wl; wl="$(content_wordlist)"
  if [ -z "$wl" ]; then
    stage_note content-scan missing-tool "no readable wordlist"; if [ -n "$CONTENT_WORDLIST" ]; then warn "content scan: wordlist not readable: $CONTENT_WORDLIST — skipped."
    else warn "content scan: no wordlist found (dirb's common.txt under /usr/share/wordlists/dirb/, /usr/share/dirb/wordlists/ or SecLists' Discovery/Web-Content/) — skipped. Install dirb or seclists, or pass --content-wordlist <file>."; fi
    alert missing "content scan: no usable wordlist — skipped."; return 0
  fi
  if [ ! -r "$SCRIPT_DIR/webdepth.py" ]; then
    stage_note content-scan missing-tool "webdepth.py not found beside the engine"; warn "content scan: webdepth.py not found beside the engine ($SCRIPT_DIR) — skipped."; return 0
  fi
  local hx=() f
  for f in "${HTTPX_JSON:-}" "${HTTPX_SUBS_JSON:-}"; do [ -s "$f" ] && hx+=( "$f" ); done
  if [ "${#hx[@]}" -eq 0 ]; then
    stage_note content-scan no-input "no live web services"; info "content scan: no live web URLs from httpx — nothing to scan."; return 0
  fi
  mkdir -p "$CONTENT_DIR/ferox" "$NUC_DIR" 2>/dev/null || { warn "content scan: cannot create $CONTENT_DIR."; return 0; }
  if ! stage_should_run content-scan "$CONTENT_HITS"; then
    ok "content scan (resumed): reusing $(count "$CONTENT_HITS") discovered path(s)."; return 0
  fi
  # A forced re-run starts clean; an interrupted run keeps finished hosts (.ok).
  stage_forced content-scan && rm -f "$CONTENT_DIR/ferox/"* 2>/dev/null
  : > "$NUCLEI_CONTENT_JSON"; : > "$CONTENT_HITS"; : > "$CONTENT_DAST"

  # Targets: live in-scope URLs; appliance/parked hosts skipped; one host per
  # identical-fingerprint cluster (the JS sweep's classifier, when it ran).
  local cls="$JS_HOSTCLASS"; [ -s "$cls" ] || cls="$JS_CLASSIFY"
  local targets="$CONTENT_DIR/targets.txt" tsum
  tsum="$(python3 -I "$SCRIPT_DIR/webdepth.py" content-targets "$targets" "$cls" "$JS_CLUSTERS" "${hx[@]}" 2>>"$CONTENT_DIR/content.err")" \
    || { warn "content scan: target selection failed (see $CONTENT_DIR/content.err)."; return 0; }
  dbg "content: $tsum"
  [ "$EXCL_N" -gt 0 ] && excl_filter "$targets" "$targets" >/dev/null
  local n; n="$(count "$targets")"
  if [ "$n" -gt "$CONTENT_MAX_HOSTS" ]; then
    warn "content scan: $n eligible host(s) exceeds --content-max-hosts ($CONTENT_MAX_HOSTS); scanning the first $CONTENT_MAX_HOSTS."
    alert budget "content scan: $n hosts capped to $CONTENT_MAX_HOSTS (--content-max-hosts)."
    head -n "$CONTENT_MAX_HOSTS" "$targets" > "$targets.cap" && mv -f "$targets.cap" "$targets"; n="$CONTENT_MAX_HOSTS"
  fi
  if [ "$n" -eq 0 ]; then
    stage_note content-scan no-input "no eligible web hosts (appliance, parked or excluded only)"; info "content scan: no eligible web hosts (appliance/parked/excluded hosts are skipped) — nothing to scan."
    mark_done content-scan; return 0
  fi

  # Prepend the API-doc seed paths to the chosen wordlist (deduped, comments
  # dropped) and scan from the merged copy, so swagger/openapi/graphql specs are
  # probed without adding JSON/YAML extensions to every word. Falls back to the
  # original wordlist if the merged copy cannot be written.
  local wlmerged="$CONTENT_DIR/wordlist.txt"
  if { content_api_seeds; grep -Ev '^[[:space:]]*(#|$)' "$wl"; } 2>/dev/null \
       | awk 'NF && !seen[$0]++' > "$wlmerged" 2>/dev/null && [ -s "$wlmerged" ]; then
    dbg "content: wordlist = $(count "$wlmerged") entries ($wl + API-doc seeds)"
    wl="$wlmerged"
  else
    dbg "content: could not build merged wordlist; using $wl as-is"
  fi

  local rate tlim threads nwords next=0 e exts=() reqs est
  rate="${CONTENT_RATE:-$([ "$PROFILE" = external ] && echo 20 || echo 100)}"
  tlim="${CONTENT_TIME_MIN:-$([ "$PROFILE" = external ] && echo 10 || echo 15)}"
  threads="$([ "$PROFILE" = external ] && echo 10 || echo 30)"
  IFS=',' read -r -a exts <<< "$CONTENT_EXT"
  for e in ${exts[@]+"${exts[@]}"}; do [ -n "$e" ] && next=$((next+1)); done
  # grep -c prints 0 AND exits 1 on no match, so never chain "|| echo 0" here
  nwords="$(grep -Evc '^[[:space:]]*(#|$)' "$wl" 2>/dev/null)"; nwords="${nwords:-0}"
  reqs=$(( nwords * (1 + next) )); est=$(( reqs / rate / 60 ))
  info "content scan: $n host(s) · wordlist $wl ($nwords words) × $((1 + next)) variants (ext: ${CONTENT_EXT:-none}) ≈ $reqs requests per directory · depth $CONTENT_DEPTH · $rate req/s per directory · ${tlim}m per host."
  if [ "$est" -ge "$tlim" ]; then
    warn "content scan: one directory needs ~${est}m at $rate req/s, more than the ${tlim}m per-host limit — scans will be cut short. Raise --content-time / --content-rate, or trim --content-ext."
  fi
  warn "content scan brute-forces paths (loud: WAF/IDS will notice; rate limits apply) — authorized scope only."

  local url slug out i=0
  while IFS= read -r url; do
    [ -n "$url" ] || continue
    i=$((i+1))
    slug="$(webdepth_slug "$url")"; out="$CONTENT_DIR/ferox/$slug.jsonl"
    if [ -f "$out.ok" ]; then dbg "content: checkpoint hit for $url -> reuse"; continue; fi
    : > "$out"
    info "content scan $i/$n — $url"
    local cmd=( "$FEROXBUSTER_BIN" -u "$url" -w "$wl" -d "$CONTENT_DEPTH"
      --rate-limit "$rate" -t "$threads" --scan-limit 2 --time-limit "${tlim}m"
      -k --auto-bail --no-state --silent --json -o "$out"
      -C 404 -C 400 -C 429 -C 503 )
    for e in ${exts[@]+"${exts[@]}"}; do [ -n "$e" ] && cmd+=( -x "$e" ); done
    EXEC_DEADLINE=$(( tlim * 60 + 90 )) AUDIT_TARGET="$url" \
      exec_logged "feroxbuster ($url)" "$CONTENT_DIR/ferox.log" "${cmd[@]}" \
      || dbg "content: feroxbuster exited non-zero on $url (partial output kept)"
    : > "$out.ok"
  done < "$targets"

  local isum nh nf nd
  isum="$(python3 -I "$SCRIPT_DIR/webdepth.py" content-ingest "$CONTENT_DIR/ferox" "$CONTENT_HITS" "$CONTENT_DAST" \
           "$NUCLEI_CONTENT_JSON" "$cls" "$JS_CLUSTERS" "$CONTENT_MAX_FIND" 2>>"$CONTENT_DIR/content.err")" \
    || warn "content scan: result parsing failed (see $CONTENT_DIR/content.err)."
  dbg "content: $isum"
  nh="$(printf '%s' "$isum" | sed -n 's/.*hits=\([0-9]*\).*/\1/p')"
  nf="$(printf '%s' "$isum" | sed -n 's/.*findings=\([0-9]*\).*/\1/p')"
  nd="$(printf '%s' "$isum" | sed -n 's/.*dast=\([0-9]*\).*/\1/p')"
  mark_done content-scan
  if [ "${nf:-0}" -gt 0 ]; then
    warn "content scan: ${nf} notable path(s) recorded as unverified finding(s); ${nh:-0} path(s) in total -> $CONTENT_HITS"
  else
    ok "content scan: ${nh:-0} path(s) found, none notable -> $CONTENT_HITS"
  fi
  if [ "${nd:-0}" -gt 0 ]; then
    if [ "$CRAWL_TO_NUCLEI" -eq 1 ]; then info "content scan: ${nd} page-like path(s) on app hosts queued for crawl-to-nuclei."
    else dbg "content: ${nd} DAST candidate(s) unused (--crawl-to-nuclei off)"; fi
  fi
}

run_cms_scan_stage() {
  hdr "Stage CMS — CMS deep scan (WPScan / droopescan)"
  if [ "$CMS_SCAN" -ne 1 ]; then
    info "cms scan: off (--cms-scan off given)."; return 0
  fi
  if [ ! -r "$SCRIPT_DIR/webdepth.py" ]; then
    stage_note cms-scan missing-tool "webdepth.py not found beside the engine"; warn "cms scan: webdepth.py not found beside the engine ($SCRIPT_DIR) — skipped."; return 0
  fi
  local hx=() f
  for f in "${HTTPX_JSON:-}" "${HTTPX_SUBS_JSON:-}"; do [ -s "$f" ] && hx+=( "$f" ); done
  if [ "${#hx[@]}" -eq 0 ]; then
    stage_note cms-scan no-input "no live web services"; info "cms scan: no live web URLs from httpx — nothing to scan."; return 0
  fi
  mkdir -p "$CMS_DIR" "$NUC_DIR" 2>/dev/null || { warn "cms scan: cannot create $CMS_DIR."; return 0; }
  if ! stage_should_run cms-scan "$CMS_INVENTORY"; then
    ok "cms scan (resumed): reusing $(count "$CMS_INVENTORY") CMS site(s)."; return 0
  fi
  : > "$NUCLEI_CMS_JSON"; : > "$CMS_INVENTORY"

  local sites="$CMS_DIR/cms_sites.tsv" csum n
  # Select uncapped (WordPress first), drop --exclude hosts, THEN cap — so an
  # excluded site never takes a slot.
  csum="$(python3 -I "$SCRIPT_DIR/webdepth.py" cms-targets "$sites" 0 "${hx[@]}" 2>>"$CMS_DIR/cms.err")" \
    || { warn "cms scan: site selection failed (see $CMS_DIR/cms.err)."; return 0; }
  dbg "cms: $csum"
  [ "$EXCL_N" -gt 0 ] && excl_filter "$sites" "$sites" >/dev/null
  n="$(count "$sites")"
  if [ "$n" -eq 0 ]; then
    stage_note cms-scan no-input "no WordPress, Drupal or Joomla site fingerprinted"; info "cms scan: no WordPress, Drupal or Joomla site fingerprinted by httpx (after --exclude) — nothing to scan."
    mark_done cms-scan; return 0
  fi
  if [ "$CMS_MAX" -gt 0 ] && [ "$n" -gt "$CMS_MAX" ]; then
    warn "cms scan: $n CMS site(s) exceeds --cms-max-sites ($CMS_MAX); scanning the first $CMS_MAX (WordPress first)."
    alert budget "cms scan: $n sites capped to $CMS_MAX (--cms-max-sites)."
    head -n "$CMS_MAX" "$sites" > "$sites.cap" && mv -f "$sites.cap" "$sites"; n="$CMS_MAX"
  fi
  # Tool check only once a CMS is actually found, so a run with no CMS never
  # nags about wpscan/droopescan. Without tools the sites are still listed in
  # the CMS inventory (nuclei's CMS templates cover them).
  if [ -z "${WPSCAN_BIN:-}" ] && [ -z "${DROOPESCAN_BIN:-}" ]; then
    stage_note cms-scan partial "$n CMS site(s) inventoried only: wpscan and droopescan not installed"; warn "cms scan: $n CMS site(s) found but neither wpscan nor droopescan is installed — inventory only (install: $0 --install-deps)."
    alert missing "cms scan: wpscan/droopescan not found — $n CMS site(s) inventoried, not deep-scanned."
  fi
  local tlim; tlim="${CMS_TIME_MIN:-$([ "$PROFILE" = external ] && echo 15 || echo 20)}"
  info "cms scan: $n CMS site(s) · WPScan $([ -n "${WPSCAN_BIN:-}" ] && echo "on ($([ "$CMS_AGGRESSIVE" -eq 1 ] && echo 'mixed detection — loud' || echo 'passive detection'))" || echo 'not installed') · droopescan $([ -n "${DROOPESCAN_BIN:-}" ] && echo on || echo 'not installed') · ${tlim}m per site."
  { [ -n "${WPSCAN_BIN:-}" ] || [ -n "${DROOPESCAN_BIN:-}" ]; } && \
    warn "cms scan enumerates plugins/themes/users (noisy) — authorized scope only. No password attacks are made."

  # WPScan API token -> a private option file ($dir/.wpscan/scan.yml, 0600) that
  # WPScan reads from its working directory. The token never appears on a
  # command line, in run.log or in the audit trail.
  local tokdir="" tokmsg="none"
  if [ -n "${WPSCAN_BIN:-}" ] && awk -F'\t' '$2=="wordpress"{f=1} END{exit !f}' "$sites"; then
    tokdir="$(mktemp -d "${TMPDIR:-/tmp}/r3cms.XXXXXX" 2>/dev/null)" && chmod 700 "$tokdir" || tokdir=""
    if [ -n "$tokdir" ]; then
      tokmsg="$(python3 -I "$SCRIPT_DIR/webdepth.py" wpscan-optfile "$tokdir" "${R3CONFORG3_KEY_CONFIG:-$SCRIPT_DIR/key.config}" 2>>"$CMS_DIR/cms.err")" || tokmsg="none"
    fi
    if [ "${tokmsg:-none}" = "none" ]; then
      info "cms scan: no WPScan API token (WPSCAN_API_TOKEN in a private key.config, or the environment) — enumeration only, no vulnerability data."
    else
      local tsrc="${tokmsg#token (}"; tsrc="${tsrc%)}"
      info "cms scan: WPScan API token from the $tsrc — vulnerability data on."
    fi
    # Refresh WPScan's local database once (stdin is /dev/null, so it can't prompt),
    # then every site scan runs with --no-update.
    EXEC_DEADLINE=180 AUDIT_TARGET="wpscan database" \
      exec_logged "wpscan --update" "$CMS_DIR/wpscan.log" "$WPSCAN_BIN" --update --no-banner \
      || warn "cms scan: WPScan database update failed; scanning with the local database."
  fi

  local url fam ver i=0 slug out isum cmsabs
  cmsabs="$(cd "$CMS_DIR" 2>/dev/null && pwd)" || cmsabs="$CMS_DIR"
  while IFS="$(printf '\t')" read -r url fam ver; do
    [ -n "$url" ] || continue
    i=$((i+1)); slug="$(webdepth_slug "$url")"
    case "$fam" in
      wordpress)
        if [ -z "${WPSCAN_BIN:-}" ]; then
          info "cms scan $i/$n — $url (WordPress): wpscan not installed — covered by nuclei's wordpress templates only."
          printf '%s\tWordPress\t%s\t\t\twpscan not installed (nuclei wordpress templates only)\n' "$url" "${ver:-?}" >> "$CMS_INVENTORY"; continue
        fi
        out="$cmsabs/wpscan_$slug.json"; : > "$out"
        info "cms scan $i/$n — $url (WordPress${ver:+ $ver}) -> WPScan"
        local wcmd=( "$WPSCAN_BIN" --url "$url" --format json --output "$out" --no-banner --no-update
          --disable-tls-checks --request-timeout 30 --connect-timeout 15 --max-threads 5 )
        if [ "$CMS_AGGRESSIVE" -eq 1 ]; then
          wcmd+=( --enumerate vp,vt,u1-10 --plugins-detection mixed --themes-detection mixed )
        else
          wcmd+=( --enumerate p,t,u1-10 --plugins-detection passive --themes-detection passive )
        fi
        [ "$PROFILE" = external ] && wcmd+=( --throttle 200 )
        # Run WPScan inside the private token dir (it reads ./.wpscan/scan.yml);
        # only WPScan changes directory — logging stays in the engine's cwd.
        EXEC_DEADLINE=$(( tlim * 60 )) AUDIT_TARGET="$url" \
          exec_logged "wpscan ($url)" "$CMS_DIR/wpscan.log" \
          /bin/sh -c 'cd "$1" && shift && exec "$@"' sh "${tokdir:-$cmsabs}" "${wcmd[@]}" \
          || dbg "cms: wpscan exit non-zero on $url (exit 5 = vulnerabilities found; output parsed regardless)"
        isum="$(python3 -I "$SCRIPT_DIR/webdepth.py" wpscan-ingest "$url" "$out" "$NUCLEI_CMS_JSON" "$CMS_INVENTORY" 2>>"$CMS_DIR/cms.err")"
        dbg "cms: wpscan $url: $isum" ;;
      drupal)
        if [ -z "${DROOPESCAN_BIN:-}" ]; then
          info "cms scan $i/$n — $url (Drupal): droopescan not installed — covered by nuclei's drupal templates only."
          printf '%s\tDrupal\t%s\t\t\tdroopescan not installed (nuclei drupal templates only)\n' "$url" "${ver:-?}" >> "$CMS_INVENTORY"; continue
        fi
        out="$cmsabs/droopescan_$slug.json"; : > "$out"
        info "cms scan $i/$n — $url (Drupal${ver:+ $ver}) -> droopescan"
        EXEC_DEADLINE=$(( tlim * 60 )) AUDIT_TARGET="$url" \
          exec_logged "droopescan ($url)" "$out" "$DROOPESCAN_BIN" scan drupal -u "$url" -o json --hide-progressbar \
            -t "$([ "$PROFILE" = external ] && echo 2 || echo 4)" \
          || dbg "cms: droopescan exit non-zero on $url (partial output kept)"
        isum="$(python3 -I "$SCRIPT_DIR/webdepth.py" droope-ingest "$url" "$out" "$NUCLEI_CMS_JSON" "$CMS_INVENTORY" 2>>"$CMS_DIR/cms.err")"
        dbg "cms: droopescan $url: $isum" ;;
      joomla)
        info "cms scan $i/$n — $url (Joomla): covered by nuclei's joomla templates (no dedicated scanner integrated)."
        printf '%s\tJoomla\t%s\t\t\tnuclei joomla templates only (joomscan not integrated)\n' "$url" "${ver:-?}" >> "$CMS_INVENTORY" ;;
    esac
  done < "$sites"
  [ -n "$tokdir" ] && rm -rf "$tokdir"

  local nf; nf="$(count "$NUCLEI_CMS_JSON")"
  mark_done cms-scan
  if [ "$nf" -gt 0 ]; then
    warn "cms scan: $nf finding(s) on $n CMS site(s) -> $NUCLEI_CMS_JSON (inventory: $CMS_INVENTORY)"
  else
    ok "cms scan: no findings on $n CMS site(s) (inventory: $CMS_INVENTORY)"
  fi
}

# ---- web-depth stages: content discovery (opt-in), then CMS deep scan (default on).
run_content_scan_stage
run_cms_scan_stage

# ---- feature B: feed crawled endpoints into nuclei (off unless --crawl-to-nuclei).
run_crawl_nuclei_stage

# ---- v4.12: internal-infrastructure checks (internal profile only by default).
# UDP top-ports + read-only SNMP/IPMI/NTP/TFTP follow-ups, then read-only
# SMB/LDAP posture checks. Both feed findings.json automatically.
run_udp_stage
run_netcheck_stage

# ---- v4.13: unauthenticated service checks (both profiles), then the
# external-only DNS/email + cloud-bucket checks (skip cleanly off external /
# without --domains). All read-only; all feed findings.json.
run_svc_checks_stage
run_dns_checks_stage
run_bucket_checks_stage

# =============================================================================
#  TLS & security headers (v4.5) — runs after the web scans, before the report.
#  Passive checks only: tlsx does one handshake per protocol version per TLS
#  port (plus cipher enumeration with --tls-ciphers); the header checks read
#  the response headers httpx already saved (no extra HTTP requests).
# =============================================================================
# TLS targets: every https URL httpx confirmed (keeps the hostname, so the
# name-mismatch check means something), plus open ports nmap saw as SSL/TLS
# (tunnel=ssl, *s services, well-known TLS ports). Exclusions applied.
# (build_tls_targets follows run_exposure_findings below.)

# -----------------------------------------------------------------------------
# v4.16 exposure findings. The report's "notable exposure" table used to be the
# only place exposed RDP/SMB/DB/telnet showed up, so they never reached
# findings.json / CSV / XLSX / the run diff. Per profile (they are different
# engagements):
#   external: every sensitive service reachable from the internet -> a finding
#   internal: only cleartext remote-access protocols (telnet, r-services, FTP)
#             -> a finding; SMB/RDP/DBs on a LAN are normal and stay table-only
# Pure post-processing of services.tsv (no packets sent). Rebuilt every run.
# -----------------------------------------------------------------------------
run_exposure_findings() {
  local out="$NUC_DIR/nuclei_exposure.jsonl"
  mkdir -p "$NUC_DIR" 2>/dev/null; : > "$out"
  [ -s "${SERVICES_TSV:-}" ] && have python3 || return 0
  X_PROFILE="$PROFILE" python3 -I - "$SERVICES_TSV" "$out" "$INPUT_XML_ABS" <<'PYEOF' 2>>"${DEBUG_LOG:-/dev/null}" || true
import sys, os, json
import xml.etree.ElementTree as ET
svc_f, out, xml = sys.argv[1:]
ext = os.environ.get("X_PROFILE") == "external"
# port: (slug, label, external-sev, internal-sev or None, remediation)
EXP = {
  "3389": ("rdp", "RDP (Remote Desktop)", "high", None, "Remove RDP from the internet; put it behind a VPN or an RD Gateway with MFA."),
  "445":  ("smb", "SMB file sharing", "high", None, "Block TCP/445 and 139 at the perimeter; SMB should never be internet-facing."),
  "139":  ("netbios", "NetBIOS/SMB", "high", None, "Block TCP/139 and 445 at the perimeter."),
  "3306": ("mysql", "MySQL/MariaDB", "high", None, "Bind the database to private interfaces or restrict it to application hosts by firewall."),
  "5432": ("postgresql", "PostgreSQL", "high", None, "Bind the database to private interfaces or restrict it to application hosts by firewall."),
  "1433": ("mssql", "Microsoft SQL Server", "high", None, "Restrict TCP/1433 to application hosts; never expose it to the internet."),
  "27017":("mongodb", "MongoDB", "high", None, "Bind MongoDB to private interfaces, enable authentication, and firewall TCP/27017."),
  "6379": ("redis", "Redis", "high", None, "Bind Redis to localhost/private interfaces, require AUTH/ACLs, and firewall TCP/6379."),
  "11211":("memcached", "Memcached", "high", None, "Bind memcached to localhost/private interfaces and disable UDP; firewall TCP/UDP 11211."),
  "9200": ("elasticsearch", "Elasticsearch", "high", None, "Restrict Elasticsearch to private networks and enable its security features (auth + TLS)."),
  "2375": ("docker", "Docker API", "medium", None, "Restrict daemon access to approved management paths and require client authentication."),
  "5900": ("vnc", "VNC", "high", None, "Remove VNC from the internet; tunnel it over a VPN/SSH and require strong authentication."),
  "23":   ("telnet", "Telnet (cleartext)", "high", "medium", "Disable Telnet and use SSH; credentials and sessions cross the network in cleartext."),
  "512":  ("rexec", "rexec (cleartext)", "high", "medium", "Disable the r-services and use SSH."),
  "513":  ("rlogin", "rlogin (cleartext)", "high", "medium", "Disable the r-services and use SSH."),
  "514":  ("rsh", "rsh (cleartext)", "high", "medium", "Disable the r-services and use SSH."),
  "21":   ("ftp", "FTP", "medium", "low", "Require encrypted file transfer and verify that clients cannot authenticate over a cleartext session."),
}
SERVICE_NAMES = {
    "rdp": {"rdp", "ms-wbt-server", "ms-wbt-server-ssl"},
    "smb": {"smb", "microsoft-ds"}, "netbios": {"netbios-ssn", "smb"},
    "mysql": {"mysql", "mariadb"}, "mssql": {"ms-sql-s", "mssql"},
    "mongodb": {"mongodb", "mongod"}, "memcached": {"memcached", "memcache"},
    "docker": {"docker", "docker-api"}, "rexec": {"exec", "rexec"},
    "rlogin": {"login", "rlogin"}, "rsh": {"shell", "rsh"},
}
try:
    root = ET.parse(xml).getroot()
except (OSError, ET.ParseError):
    sys.exit(0)
observed = {}
for entry in root.findall("host"):
    if entry.find("status[@state='down']") is not None:
        continue
    addr = next((node.get("addr") for node in entry.findall("address")
                 if node.get("addrtype") in ("ipv4", "ipv6")), None)
    if not addr:
        continue
    for p in entry.findall("ports/port[@protocol='tcp']"):
        service = p.find("service[@method='probed']")
        if service is not None and p.find("state[@state='open']") is not None:
            observed[(addr, p.get("portid"))] = service.attrib
n = 0
seen = set()
with open(out, "a") as fh:
    for l in open(svc_f, errors="replace"):
        c = l.rstrip("\n").split("\t")
        if not c or not c[0] or ":" not in c[0]: continue
        hp = c[0]; port = hp.rsplit(":", 1)[1]; host = hp.rsplit(":", 1)[0]
        if host.startswith("["): host = host[1:-1]
        e = EXP.get(port)
        if not e: continue
        slug, label, esev, isev, rem = e
        sev = esev if ext else isev
        key = (host, port)
        service = observed.get(key, {})
        svcname = service.get("name", "")
        if not sev or key in seen or svcname.lower() not in SERVICE_NAMES.get(slug, {slug}):
            continue
        legacy = slug in ("telnet", "rexec", "rlogin", "rsh", "ftp")
        if legacy and service.get("tunnel") == "ssl":
            continue
        seen.add(key)
        name = "%s reachable from the assessment host" % label
        desc = ("Nmap identified %s on %s during the %s-profile run. "
                "The service probe established reachability and protocol identification. "
                "Authentication and access permissions were unverified."
                % (svcname, hp, "external" if ext else "internal"))
        rec = {"template-id": "exposed-%s" % slug, "type": "exposure", "host": host, "ip": host,
               "matched-at": hp, "port": port,
               "info": {"name": name, "severity": sev, "description": desc, "remediation": rem,
                        "classification": {"cwe-id": "CWE-319" if legacy and slug != "ftp" else "CWE-668"}},
               "esm_basis": "exposure", "esm_verdict": "observed (service fingerprint)", "esm_recheck": "n/a",
               "request": "nmap -sV (port scan) — open %s/tcp" % port, "response": "\t".join(c)}
        fh.write(json.dumps(rec) + "\n"); n += 1
sys.stderr.write("exposure findings: %d (%s profile)\n" % (n, "external" if ext else "internal"))
PYEOF
  dbg "exposure findings: $(count "$out") -> $out"
  return 0
}

build_tls_targets() {
  local out="$1"
  {
    for f in "${HTTPX_URLS:-}" "${HTTPX_SUBS_URLS:-}"; do
      [ -s "$f" ] || continue
      sed -n 's|^https://\([^/?#]*\).*|\1|p' "$f" | awk '{ if ($0 ~ /^\[/) { print; next } if ($0 !~ /:[0-9]+$/) $0 = $0 ":443"; print }'
    done
    [ -s "${SERVICES_TSV:-}" ] && awk -F'\t' -v ports="$TLS_PORTS" '
      BEGIN { n = split(ports, a, ","); for (i = 1; i <= n; i++) tp[a[i]] = 1
              split("https ssl ldaps imaps pop3s smtps ftps ircs nntps sips xmpps https-alt ms-wbt-server-ssl globalcatLDAPssl", b, " "); for (i in b) ts[b[i]] = 1 }
      { p = $1; sub(/^.*:/, "", p) }
      $4 == "ssl" || ($2 in ts) || (p in tp) { print $1 }' "$SERVICES_TSV"
  } | sort -u > "$out"
  [ "$EXCL_N" -gt 0 ] && excl_filter "$out" "$out" >/dev/null
  return 0
}

# Turn tlsx JSONL + httpx JSONL into checks.jsonl / checks.tsv. Every check
# carries its own description and remediation so the report is ready to use.
build_checks() {   # $1 tlsx jsonl, $2 out jsonl, $3 out tsv, rest = httpx jsonl files
  local tj="$1" oj="$2" ot="$3"; shift 3
  python3 -I - "$tj" "$oj" "$ot" "$@" <<'PYEOF'
import sys, json, re, datetime
tj, oj, ot = sys.argv[1:4]
hx = sys.argv[4:]
INFO = {
 "tls-sslv3":       ("SSLv3 enabled", "high", "CWE-327", "The service accepts SSL 3.0, which is broken (POODLE) and must not be used.", "Disable SSL 3.0 on the service; allow only TLS 1.2 and TLS 1.3."),
 "tls-legacy":      ("TLS 1.0 / 1.1 enabled", "medium", "CWE-327", "The service accepts deprecated TLS 1.0 and/or 1.1 (RFC 8996). They lack modern ciphers and are disallowed by PCI DSS.", "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and TLS 1.3."),
 "tls-no-modern":   ("No TLS 1.2 or 1.3", "high", "CWE-327", "The service supports no current TLS version.", "Enable TLS 1.2 and TLS 1.3 and disable older protocols."),
 "tls-insecure-cipher": ("Insecure cipher suites", "medium", "CWE-327", "The service accepts cipher suites considered insecure (e.g. RC4, 3DES, NULL, EXPORT, anonymous).", "Remove insecure suites; prefer AEAD suites with forward secrecy (ECDHE + AES-GCM / ChaCha20-Poly1305)."),
 "tls-weak-cipher": ("Weak cipher suites", "low", "CWE-326", "The service accepts cipher suites rated weak (e.g. CBC-mode or no forward secrecy).", "Prefer ECDHE suites with AES-GCM or ChaCha20-Poly1305 and drop CBC / static-RSA suites where clients allow."),
 "tls-expired":     ("Certificate expired", "medium", "CWE-298", "The TLS certificate is past its expiry date, so clients show warnings and users learn to click through them.", "Renew the certificate and set up expiry monitoring or automated renewal."),
 "tls-expiring":    ("Certificate expires within 30 days", "low", "CWE-298", "The TLS certificate expires soon.", "Renew the certificate before it expires; automate renewal where possible."),
 "tls-self-signed": ("Self-signed certificate", "low", "CWE-295", "The certificate is self-signed, so clients cannot verify the server's identity, which makes interception easier.", "Use a certificate from a trusted public or internal CA."),
 "tls-untrusted":   ("Certificate not trusted", "info", "CWE-295", "The certificate chain does not lead to a CA trusted by this host (may be an internal CA).", "Use a certificate from a CA your clients trust, and serve the full chain."),
 "tls-mismatch":    ("Certificate name mismatch", "low", "CWE-297", "The certificate's names do not cover the hostname being served.", "Issue a certificate whose SAN list includes every hostname served."),
 "hdr-hsts":        ("Missing Strict-Transport-Security", "low", "CWE-319", "The HTTPS site does not send HSTS, so a first visit or a typed http:// link can be downgraded to plain HTTP.", "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses."),
 "hdr-clickjacking":("Missing clickjacking protection", "low", "CWE-1021", "HTML pages send neither X-Frame-Options nor CSP frame-ancestors, so they can be framed by other sites (clickjacking).", "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY / SAMEORIGIN)."),
 "hdr-csp":         ("Missing Content-Security-Policy", "info", "CWE-693", "HTML pages send no Content-Security-Policy, which would limit the impact of cross-site scripting.", "Define a Content-Security-Policy suited to the application."),
 "hdr-nosniff":     ("Missing X-Content-Type-Options", "info", "CWE-693", "Responses do not send X-Content-Type-Options: nosniff, so browsers may MIME-sniff content.", "Send X-Content-Type-Options: nosniff."),
 "hdr-referrer":    ("Missing Referrer-Policy", "info", "CWE-200", "HTML pages send no Referrer-Policy, so full URLs may leak to other sites in the Referer header.", "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter)."),
 "hdr-server-version": ("Server version disclosed", "info", "CWE-200", "The Server header reveals software and version, which helps an attacker pick exploits.", "Configure the server to send a generic Server header without a version."),
 "hdr-powered-by":  ("X-Powered-By disclosed", "info", "CWE-200", "The X-Powered-By header reveals the framework or language version.", "Remove the X-Powered-By header."),
}
INSECURE = re.compile(r"RC4|3DES|DES[-_]CBC|_DES_|NULL|EXPORT|EXP-|anon|ADH|AECDH|MD5", re.I)
out = []
def add(cid, target, host, port, detail, source):
    n, sev, cwe, desc, rem = INFO[cid]
    out.append({"check-id": cid, "name": n, "severity": sev, "cwe": cwe, "target": target, "host": host,
                "port": str(port), "detail": detail, "description": desc, "remediation": rem, "source": source})
isip = lambda h: re.match(r"^\d+\.\d+\.\d+\.\d+$", h or "") is not None or ":" in (h or "")
now = datetime.datetime.now(datetime.timezone.utc)
# Extra protocol versions from the ztls pass (SSL 3.0 support), keyed host:port.
import os
zvers = {}
zf = os.environ.get("X_TLSX_ZTLS", "")
if zf and os.path.isfile(zf):
    for l in open(zf, errors="replace"):
        try: z = json.loads(l)
        except Exception: continue
        if not z.get("probe_status"): continue
        zk = "%s:%s" % (z.get("host") or z.get("ip") or "", z.get("port") or "")
        zvers.setdefault(zk, set()).update(v.lower() for v in (z.get("version_enum") or []))
seen = set()
try:
    lines = open(tj, errors="replace").read().splitlines()
except Exception:
    lines = []
for l in lines:
    try: o = json.loads(l)
    except Exception: continue
    if not o.get("probe_status"): continue
    host, port = o.get("host") or o.get("ip") or "", o.get("port") or ""
    t = "%s:%s" % (host, port)
    if t in seen: continue
    seen.add(t)
    vers = [v.lower() for v in (o.get("version_enum") or ([o["tls_version"]] if o.get("tls_version") else []))]
    vers += sorted(v for v in zvers.get(t, ()) if v not in vers)
    if "ssl30" in vers: add("tls-sslv3", t, host, port, "accepts SSL 3.0", "tlsx")
    leg = [v for v in ("tls10", "tls11") if v in vers]
    if leg: add("tls-legacy", t, host, port, "accepts " + ", ".join(v.replace("tls1", "TLS 1.") for v in leg), "tlsx")
    if o.get("version_enum") and not any(v in vers for v in ("tls12", "tls13")): add("tls-no-modern", t, host, port, "versions: " + ", ".join(vers), "tlsx")
    ins, weak = set(), set()
    for ce in o.get("cipher_enum") or []:
        c = ce.get("ciphers") or {}
        ins.update(c.get("insecure") or []); weak.update(c.get("weak") or [])
    if o.get("cipher") and INSECURE.search(o["cipher"]): ins.add(o["cipher"])
    if ins: add("tls-insecure-cipher", t, host, port, ", ".join(sorted(ins)[:8]) + (" …" if len(ins) > 8 else ""), "tlsx")
    if weak: add("tls-weak-cipher", t, host, port, "%d weak suite(s), e.g. %s" % (len(weak), ", ".join(sorted(weak)[:4])), "tlsx")
    na = o.get("not_after") or ""
    try: exp = datetime.datetime.strptime(na[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except Exception: exp = None
    if o.get("expired") or (exp and exp < now):
        add("tls-expired", t, host, port, "expired %s (CN %s)" % (na[:10], o.get("subject_cn") or "?"), "tlsx")
    elif exp and (exp - now).days <= 30:
        add("tls-expiring", t, host, port, "expires %s (%d days)" % (na[:10], (exp - now).days), "tlsx")
    if o.get("self_signed"): add("tls-self-signed", t, host, port, "subject CN %s" % (o.get("subject_cn") or "?"), "tlsx")
    elif o.get("untrusted"): add("tls-untrusted", t, host, port, "issuer %s" % (o.get("issuer_cn") or "?"), "tlsx")
    # Scanning by IP always "mismatches"; only meaningful for a hostname.
    if o.get("mismatched") and not isip(host): add("tls-mismatch", t, host, port, "served %s, cert CN %s" % (host, o.get("subject_cn") or "?"), "tlsx")

hseen = set()
for f in hx:
    try: rows = open(f, errors="replace").read().splitlines()
    except Exception: continue
    for l in rows:
        try: o = json.loads(l)
        except Exception: continue
        url = o.get("url") or ""
        if not url or url in hseen: continue
        hseen.add(url)
        h = {str(k).lower().replace("-", "_"): str(v) for k, v in (o.get("header") or {}).items()}
        if not h: continue
        # v4.17.1: httpx follows redirects, so these headers belong to the LAST
        # page. When that page is on another host (an SSO / IdP / vendor site),
        # its headers say nothing about this URL: skip rather than mis-attribute.
        fu = o.get("final_url") or ""
        hn_ = lambda u: (re.match(r"^[a-z]+://(\[[^]]+\]|[^/:?#]+)", u.lower()) or [None, ""])[1]
        if fu and hn_(fu) and hn_(fu) != hn_(url):
            continue
        try: sc = int(o.get("status_code") or 0)
        except Exception: sc = 0
        host = o.get("host") or ""; port = o.get("port") or ""
        m = re.match(r"^https?://([^/:]+|\[[^]]+\])(?::(\d+))?", url)
        if m: host, port = m.group(1), m.group(2) or ("443" if url.startswith("https") else "80")
        html = "html" in (o.get("content_type") or h.get("content_type") or "").lower()
        ok2 = 200 <= sc < 300
        csp = h.get("content_security_policy", "")
        if url.startswith("https://") and sc and sc < 400 and "strict_transport_security" not in h:
            add("hdr-hsts", url, host, port, "status %s" % sc, "httpx headers")
        if ok2 and html:
            if "x_frame_options" not in h and "frame-ancestors" not in csp.lower():
                add("hdr-clickjacking", url, host, port, "no X-Frame-Options / frame-ancestors", "httpx headers")
            if not csp: add("hdr-csp", url, host, port, "no Content-Security-Policy", "httpx headers")
            if "referrer_policy" not in h: add("hdr-referrer", url, host, port, "no Referrer-Policy", "httpx headers")
        if ok2 and h.get("x_content_type_options", "").lower().strip() != "nosniff":
            add("hdr-nosniff", url, host, port, "no X-Content-Type-Options: nosniff", "httpx headers")
        sv = h.get("server", "")
        if re.search(r"\d", sv): add("hdr-server-version", url, host, port, "Server: " + sv[:80], "httpx headers")
        if h.get("x_powered_by"): add("hdr-powered-by", url, host, port, "X-Powered-By: " + h["x_powered_by"][:80], "httpx headers")

order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
out.sort(key=lambda x: (order.get(x["severity"], 9), x["check-id"], x["target"]))
with open(oj, "w") as f:
    for x in out: f.write(json.dumps(x) + "\n")
with open(ot, "w") as f:
    for x in out: f.write("\t".join((x["severity"], x["check-id"], x["target"], x["detail"].replace("\t", " "), x["name"])) + "\n")
c = {}
for x in out: c[x["severity"]] = c.get(x["severity"], 0) + 1
tl = sum(1 for x in out if x["source"] == "tlsx"); hd = len(out) - tl
print("%d %d %d %s" % (len(seen), tl, hd, ",".join("%s=%d" % (k, c[k]) for k in sorted(c, key=lambda k: order.get(k, 9)))))
PYEOF
}

if [ "$SKIP_TLS" -eq 1 ]; then
  hdr "TLS & security headers (SKIPPED)"
  warn "TLS and header checks skipped (--skip-tls)."
elif ! have python3; then
  hdr "TLS & security headers (UNAVAILABLE)"
  warn "python3 not found; skipping TLS and header checks."
else
  hdr "TLS & security headers"
  mkdir -p "$TLS_DIR" || die "Cannot create TLS dir: $TLS_DIR"
  TLS_TARGETS="$TLS_DIR/tls_targets.txt"
  build_tls_targets "$TLS_TARGETS"
  TLSN=$(count "$TLS_TARGETS")
  if [ -z "$TLSX_BIN" ]; then
    stage_note tls partial "tlsx not installed: certificate/protocol checks skipped, header checks ran"; warn "tlsx not found — TLS certificate/protocol checks skipped (install: go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest, or --install-deps). Header checks still run."
    alert missing "tlsx not found — TLS certificate/protocol checks skipped (header checks still ran)."
    : > "$TLSX_JSON"
  elif [ "$TLSN" -eq 0 ]; then
    stage_note tls no-input "no TLS ports or https URLs to check"; info "TLS: no TLS ports or https URLs to check."
    : > "$TLSX_JSON"; mark_done tls
  elif stage_should_run tls "$TLSX_JSON"; then
    info "Using tlsx: $TLSX_BIN"
    info "TLS: checking $TLSN TLS port(s) (versions, cipher, certificate$([ "$TLS_CIPHERS" -eq 1 ] && echo ', cipher enumeration')); concurrency $TLSX_C…"
    : > "$TLS_DIR/tlsx.err"; rm -f "$TLSX_JSON"
    tlsx_cmd=( "$TLSX_BIN" -l "$TLS_TARGETS" -json -silent -duc -nc
      -tv -cipher -ve -ex -ss -mm -un
      -c "$TLSX_C" -timeout 5 -retry 1 -o "$TLSX_JSON" )
    [ -n "$TLSX_DELAY" ] && tlsx_cmd+=( -delay "$TLSX_DELAY" )
    [ "$TLS_CIPHERS" -eq 1 ] && tlsx_cmd+=( -ce -ct insecure,weak -cec 5 )
    _tls_ok=1
    exec_logged "tlsx TLS checks ($TLSN targets)" "$TLS_DIR/tlsx.err" "${tlsx_cmd[@]}" \
      || { _tls_ok=0; warn "tlsx exited non-zero (see $TLS_DIR/tlsx.err); using whatever it wrote."; }
    # v4.17.1: tlsx's default client (Go crypto/tls) cannot speak SSL 3.0, so
    # its version list can never show SSLv3. A second, version-only pass with
    # the zcrypto client (-sm ztls, supports SSL 3.0 … TLS 1.2) is merged into
    # the protocol checks; TLS 1.3 still comes from the first pass.
    rm -f "$TLSX_ZTLS_JSON"
    tlsx_z=( "$TLSX_BIN" -l "$TLS_TARGETS" -json -silent -duc -nc -sm ztls -tv -ve
      -c "$TLSX_C" -timeout 5 -retry 1 -o "$TLSX_ZTLS_JSON" )
    [ -n "$TLSX_DELAY" ] && tlsx_z+=( -delay "$TLSX_DELAY" )
    exec_logged "tlsx legacy-protocol pass, ztls ($TLSN targets)" "$TLS_DIR/tlsx.err" "${tlsx_z[@]}" \
      || warn "tlsx ztls pass exited non-zero; SSLv3 detection relies on the first pass only."
    [ "$_tls_ok" -eq 1 ] && mark_done tls
  fi
  _hx=(); for _f in "${HTTPX_JSON:-}" "${HTTPX_SUBS_JSON:-}"; do [ -s "$_f" ] && _hx+=( "$_f" ); done
  set -- $(X_TLSX_ZTLS="$TLSX_ZTLS_JSON" build_checks "$TLSX_JSON" "$CHECKS_JSON" "$CHECKS_TSV" ${_hx[@]+"${_hx[@]}"} 2>>"$TLS_DIR/tlsx.err")
  CHK_TLS_HOSTS="${1:-0}"; CHK_TLS="${2:-0}"; CHK_HDR="${3:-0}"; CHK_SEV="${4:-}"
  set --
  ok "TLS checks: $CHK_TLS issue(s) on $CHK_TLS_HOSTS TLS port(s); header checks: $CHK_HDR issue(s) -> $CHECKS_TSV${CHK_SEV:+ ($CHK_SEV)}"
fi

# =============================================================================
#  STAGE 5 — consolidated client report (report.md + report.html)
# =============================================================================
build_stage_reports() {
  local script_dir
  script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" || return 1
  if [ ! -r "$script_dir/stage_reports.py" ]; then
    warn "Stage report builder not found beside the engine; continuing without stage reports."
    return 1
  fi
  local options=( --link-final-report --profile "$PROFILE" --input-xml "$INPUT_XML_ABS" )
  if [ "$NVD_CVES" -eq 1 ]; then
    options+=( --nvd-cves )
    info "Looking up saved product versions in NVD (no target addresses sent)."
  fi
  if [ "$USE_NMAP" -eq 0 ]; then options+=( --skip-nmap )
  elif [ "$NMAP_PN" -eq 1 ]; then options+=( --skip-discovery ); fi
  if python3 -I "$script_dir/stage_reports.py" "$SUMMARY_DIR" "${options[@]}" 2>>"$RUN_LOG"; then
    ok "Stage reports -> $SUMMARY_DIR/stages/index.md"
  else
    warn "Stage report build failed (see $RUN_LOG)."
    return 1
  fi
  return 0
}

client_reports_current() {
  [ "$REPORT_SOURCE_CHANGED" -eq 0 ] && [ -s "$REPORT_MD" ] && [ -s "$REPORT_HTML" ] || return 1
  [ "$USE_NMAP" -eq 1 ] && [ "$EXCL_N" -eq 0 ] || return 1
  if grep -Fq -- '- **Excluded (do-not-touch):**' "$REPORT_MD"; then return 1; fi
  [ ! -f "$REPORT_LOGO_SOURCE" ] || {
    cmp -s "$REPORT_LOGO_SOURCE" "$SUMMARY_DIR/report-logo.png" \
      && grep -Fq 'alt="R3conForg3 logo"' "$REPORT_MD" \
      && grep -Fq "alt='R3conForg3 logo'" "$REPORT_HTML"
  }
}

# v4.19 referenced-host leads: host names the scanned sites refer to (JS code,
# root HTML, CSP / redirect / CORS headers, crawl URLs) that are NOT in scope.
# Offline: built from files this run already saved; nothing is contacted. The
# report lists them for the client to confirm — they are never scanned.
build_host_leads() {
  rm -f "$HOST_LEADS_TSV"
  if [ ! -r "$SCRIPT_DIR/hostleads.py" ]; then
    warn "hostleads.py not found beside the engine — referenced-host leads not built."; return 0
  fi
  local _hlx="" _f _res
  for _f in "${HTTPX_JSON:-}" "${HTTPX_SUBS_JSON:-}"; do [ -s "$_f" ] && _hlx="$_hlx$_f"$'\n'; done
  _res="$(HL_OUT="$HOST_LEADS_TSV" HL_HTTPX="$_hlx" \
    HL_JS_FILEMAP="$JS_FILEMAP" HL_JS_FILES_DIR="$JS_FILES_DIR" HL_BODYMAP="$JS_BODYMAP" \
    HL_ENDPOINTS="$JS_ENDPOINTS" HL_TARGETS_FILE="${TARGETS_FILE:-}" HL_TARGETS="${POSITIONAL[*]:-}" \
    HL_INSCOPE_HOSTS="$SUBS_INSCOPE_HOSTS" HL_DOMAINS="${DOMAINS[*]:-}" \
    HL_CLIENT="$CLIENT"$'\n'"$CLIENT_DISPLAY" HL_EXCLUDE="${EXCL_LIST:-}" \
    python3 -I "$SCRIPT_DIR/hostleads.py" 2>>"${RUN_LOG:-/dev/null}")" || {
      warn "Referenced-host leads failed to build (see run.log)."; rm -f "$HOST_LEADS_TSV"; return 0; }
  local _i _c _cl
  _i="$(printf '%s' "$_res" | sed -n 's/.*internal=\([0-9]*\).*/\1/p')"
  _c="$(printf '%s' "$_res" | sed -n 's/.*client=\([0-9]*\).*/\1/p')"
  _cl="$(printf '%s' "$_res" | sed -n 's/.*cloud=\([0-9]*\).*/\1/p')"
  ok "Referenced hosts not in scope: ${_c:-0} client-related, ${_cl:-0} cloud resource(s), ${_i:-0} internal name(s) leaked → $HOST_LEADS_TSV"
  [ "${_c:-0}" -gt 0 ] || [ "${_cl:-0}" -gt 0 ] && info "Referenced hosts are leads only — none were scanned. Confirm with the client before adding any to scope."
  logline "host leads: $_res"
  return 0
}

if [ "$SKIP_SUMMARY" -eq 1 ]; then
  hdr "Stage 5 — report (SKIPPED)"
  warn "Consolidated report skipped (--skip-summary). Raw outputs are in the run folders."
elif ! have python3; then
  hdr "Stage 5 — report (UNAVAILABLE)"
  warn "python3 not found; skipping the consolidated report. Raw outputs are in the run folders."
elif [ "$NVD_CVES" -eq 0 ] && client_reports_current && ! stage_should_run summary "$REPORT_MD"; then
  build_stage_reports
else
  hdr "Stage 5 — consolidated report"
  clear_done summary
  rm -f -- "$SUMMARY_DIR/run-outcome.json"
  prepare_report_logo
  run_exposure_findings
  # v4.5: spreadsheet exports + run diff first (the report shows both).
  info "Building exports (CSV + XLSX) and the run diff…"
  rm -f "$SUMMARY_DIR/diff.json" "$SUMMARY_DIR/diff.md"
  if [ ! -r "$SCRIPT_DIR/facts.py" ]; then
    warn "facts.py not found beside the engine ($SCRIPT_DIR) — cannot build findings.json / exports / diff; the report will be limited."
    : > "$SUMMARY_DIR/.exports.out"
  else
    X_OUT="$OUT_DIR" X_CLIENT="$CLIENT_SAFE" X_RUN="$RUN_TS" X_SUMMARY="$SUMMARY_DIR" \
    X_NMAP_XML="$INPUT_XML_ABS" X_DIFF_TS="$DIFF_TS" X_NO_DIFF="$NO_DIFF" X_EXCL="$EXCL_LIST" \
    X_GW_DIR="$GW_DIR" X_VER="v${VERSION}" X_VNUCLEI="$(tool_ver "$NUCLEI_BIN" -version)" X_VNTPL="$(nuclei_templates_ver)" \
    python3 -I "$SCRIPT_DIR/facts.py" > "$SUMMARY_DIR/.exports.out" 2>> "$RUN_LOG"
  fi
  _exports_rc=$?
  if [ "$_exports_rc" -eq 0 ] && [ -s "$SUMMARY_DIR/.exports.out" ]; then
    while IFS= read -r _l; do ok "$_l"; done < "$SUMMARY_DIR/.exports.out"
    ok "Exports -> $SUMMARY_DIR/exports/"
    [ -f "$SUMMARY_DIR/diff.md" ] && ok "Run diff -> $SUMMARY_DIR/diff.md"
  else
    warn "Exports / run diff failed (see $RUN_LOG)."
  fi
  rm -f "$SUMMARY_DIR/.exports.out"
  _stages_rc=0
  build_stage_reports || _stages_rc=$?
  build_host_leads
  info "Building report.md + report.html in $SUMMARY_DIR …"
  if [ ! -r "$SCRIPT_DIR/report.py" ]; then
    warn "report.py not found beside the engine ($SCRIPT_DIR) — report.md / report.html not built."
  else
  REPORT_CLIENT="$CLIENT_SAFE" \
  REPORT_ENGAGEMENT="$ENGAGEMENT" \
  REPORT_CLIENT_DISPLAY="$CLIENT_DISPLAY" \
  REPORT_HAS_LOGO="$REPORT_HAS_LOGO" \
  REPORT_ASSESSOR="$ASSESSOR" \
  REPORT_SCOPE_SUMMARY="$SCOPE_SUMMARY" \
  REPORT_METHODOLOGY_NOTE="$METHODOLOGY_NOTE" \
  REPORT_RUN="$RUN_TS" \
  REPORT_PROFILE="$PROFILE" \
  REPORT_NUC_DL="$([ "$DEFAULT_LOGIN" -eq 1 ] && echo on || echo off)" \
  REPORT_NUC_RATES="rl=$NUC_RL c=$NUC_C bs=$NUC_BS" \
  REPORT_NMAP_SET="timing=$NMAP_TIMING -Pn=$([ "$NMAP_PN" -eq 1 ] && echo yes || echo no) retries=$NMAP_MAX_RETRIES SMB-NSE=$([ "$NMAP_NSE" -eq 1 ] && echo on || echo off)" \
  REPORT_WHEN="$(ts)" \
  REPORT_CMD="$0 ${RAW_ARGV[*]:-}" \
  REPORT_OPERATOR="$(id -un 2>/dev/null) on $(hostname 2>/dev/null)" \
  REPORT_SCOPE="$([ "$USE_NMAP" -eq 1 ] && echo "${TARGETS_FILE:+--targets $TARGETS_FILE }${POSITIONAL[*]:-}" || echo "-i $INPUT_XML_ABS (nmap skipped)")" \
  REPORT_NMAP_XML="$INPUT_XML_ABS" \
  REPORT_ALLOWED_TARGETS="$([ "$EXCL_N" -gt 0 ] && printf '%s' "$TARGETS_ALL")" \
  REPORT_HTTPX="$HTTPX_OUT" \
  REPORT_SUBS_ENABLED="$SUBS_ENABLED" \
  REPORT_SUBS_DOMAINS="${DOMAINS[*]:-}" \
  REPORT_SUBS_ALL="$SUBS_ALL" \
  REPORT_SUBS_INSCOPE="$SUBS_INSCOPE" \
  REPORT_SUBS_SCOPE_MATCHES="$SUBS_SCOPE_MATCHES" \
  REPORT_SUBS_OUTSCOPE="$SUBS_OUTSCOPE" \
  REPORT_SUBS_UNRESOLVED="$SUBS_UNRESOLVED" \
  REPORT_SUBS_HTTPX="$HTTPX_SUBS_OUT" \
  REPORT_SUBS_NUCLEI="$NUCLEI_SUBS_JSON" \
  REPORT_GW_DIR="$GW_DIR" \
  REPORT_GW_DB="$GW_DIR/gowitness.sqlite3" \
  REPORT_SUMMARY_DIR="$SUMMARY_DIR" \
  REPORT_EXPORTS_RC="$_exports_rc" \
  REPORT_STAGES_RC="$_stages_rc" \
  REPORT_FINDINGS_JSON="$SUMMARY_DIR/findings.json" \
  REPORT_DL_PANELS="$DL_PANELS" \
  REPORT_JS_ENDPOINTS="$JS_ENDPOINTS" \
  REPORT_JS_APP_ENDPOINTS="$JS_APP_ENDPOINTS" \
  REPORT_BUCKET_CANDIDATES="$BUCKET_DIR/candidates.txt" \
  REPORT_BUCKET_BASES="$BUCKET_DIR/bases.txt" \
  REPORT_CONTENT_HITS="$CONTENT_HITS" \
  REPORT_CMS_INVENTORY="$CMS_INVENTORY" \
  REPORT_OWNERSHIP="$OWNER_TSV" \
  REPORT_HOST_LEADS="$HOST_LEADS_TSV" \
  REPORT_OWNER_NAMES="$OWNER_NAMES" \
  REPORT_NMAP_PRIV="$NMAP_PRIV" \
  REPORT_NMAP_PRIV_SRC="$NMAP_PRIV_SRC" \
  REPORT_NMAP_SCANTYPE="$NMAP_SCANTYPE" \
  REPORT_TEMPLATE_MAX_AGE="$TEMPLATE_MAX_AGE_DAYS" \
  REPORT_TEMPLATE_AGE_DAYS="$TEMPLATE_AGE_DAYS" \
  REPORT_TEMPLATE_AGE_STATE="$TEMPLATE_AGE_STATE" \
  REPORT_FEAT="$(feat_string)" REPORT_STAGE_ORIGIN="$STAGE_ORIGIN" REPORT_MODE="$MODE" \
  REPORT_VER="v${VERSION}" \
  REPORT_VNMAP="$(tool_ver "$NMAP_BIN" --version)" \
  REPORT_VHTTPX="$(tool_ver "$HTTPX_BIN" -version)" \
  REPORT_VNUCLEI="$(tool_ver "$NUCLEI_BIN" -version)" \
  REPORT_VNTPL="$(nuclei_templates_ver)" \
  REPORT_VGOW="$(tool_ver "$GOWITNESS_BIN" version)" \
  REPORT_VTLSX="$(tool_ver "$TLSX_BIN" -version)" \
  REPORT_CHECKS="$([ "$SKIP_TLS" -eq 1 ] || echo "$CHECKS_JSON")" \
  REPORT_DIFF="$SUMMARY_DIR/diff.json" \
  REPORT_EXCL="$([ "$EXCL_N" -gt 0 ] && echo "$EXCL_N entr(ies) from $EXCLUDE_FILE; $EXCL_DROPPED open target(s) dropped")" \
  python3 -I "$SCRIPT_DIR/report.py" "$REPORT_MD" "$REPORT_HTML"
  fi
  _report_rc=$?
  if [ "$_report_rc" -eq 0 ] && [ -s "$REPORT_MD" ] && [ -s "$REPORT_HTML" ]; then
    ok "Report written -> $REPORT_MD"
    ok "Report written -> $REPORT_HTML"
    [ "$_stages_rc" -eq 0 ] && mark_done summary
  else
    die "Client report generation did not complete."
  fi
fi

# ---- manifest: every output file in this run, with sizes -------------------
MANIFEST="$SUMMARY_DIR/manifest.txt"
{
  echo "R3conForg3 ${VERSION} — run manifest"
  echo "client: $CLIENT_SAFE   run: $RUN_TS   generated: $(ts)"
  echo
  for d in "$NMAP_DIR" "$SUBS_DIR" "$PARSE_DIR" "$HTTPX_DIR" "$GW_DIR" "$NUC_DIR" "$TLS_DIR" \
           "$JS_DIR" "$UDP_DIR" "$NET_DIR" "$SVC_DIR" "$DNS_DIR" "$BUCKET_DIR" "$SUMMARY_DIR"; do
    [ -d "$d" ] || continue
    find "$d" -type f 2>/dev/null | sort | while IFS= read -r f; do
      sz=$(wc -c < "$f" 2>/dev/null | tr -d ' ')
      printf '%12s  %s\n' "${sz:-0}" "$f"
    done
  done
} > "$MANIFEST" 2>/dev/null || true
[ -f "$MANIFEST" ] && ok "Manifest -> $MANIFEST"
logline ""; logline "=== END [$(ts)] run complete"

# =============================================================================
#  Summary
# =============================================================================
hdr "Summary"
printf '  %-22s %s\n' "client / run:"      "$CLIENT_SAFE / $RUN_TS"
[ -d "$NMAP_DIR" ]    && printf '  %-22s %s\n' "nmap scan:"         "$NMAP_DIR/ (discovery/ports/deep -oA)"
if [ "$SUBS_ENABLED" -eq 1 ] && [ -f "$SUBS_SUMMARY" ]; then
  printf '  %-22s %s\n' "subdomains:"        "identified $(count "$SUBS_ALL") · in-scope $(count "$SUBS_INSCOPE") · out $(count "$SUBS_OUTSCOPE")  ($SUBS_SUMMARY)"
fi
printf '  %-22s %s\n' "open targets (all):" "$(count "$TARGETS_ALL")  ($TARGETS_ALL)"
printf '  %-22s %s\n' "web targets:"        "$(count "$TARGETS_WEB")  ($TARGETS_WEB)"
[ -f "$HTTPX_URLS" ]  && printf '  %-22s %s\n' "live web (httpx):"  "$(count "$HTTPX_URLS")  ($HTTPX_DIR/)"
[ -d "$GW_DIR" ]      && printf '  %-22s %s\n' "gowitness shots:"   "$(find "$GW_DIR" -type f \( -name '*.jpeg' -o -name '*.png' \) 2>/dev/null | wc -l | tr -d ' ')  ($GW_DIR/)"
[ -f "$NUCLEI_TXT" ]  && printf '  %-22s %s\n' "nuclei findings:"   "$(count "$NUCLEI_TXT")  ($NUCLEI_TXT)"
[ -f "$CHECKS_TSV" ]  && printf '  %-22s %s\n' "TLS/header issues:" "$(count "$CHECKS_TSV")  ($CHECKS_TSV)"
[ "$EXCL_N" -gt 0 ]   && printf '  %-22s %s\n' "excluded:"          "$EXCL_N entr(ies), $EXCL_DROPPED open target(s) dropped  ($EXCL_LIST)"
[ -f "$SUMMARY_DIR/diff.md" ] && printf '  %-22s %s\n' "run diff:"   "$SUMMARY_DIR/diff.md"
[ -d "$SUMMARY_DIR/exports" ] && printf '  %-22s %s\n' "exports:"    "$SUMMARY_DIR/exports/ (CSV + XLSX)"
[ -f "$REPORT_HTML" ] && printf '  %-22s %s\n' "report:"            "$REPORT_HTML"
[ -f "$REPORT_MD" ]   && printf '  %-22s %s\n' "report (md):"       "$REPORT_MD"
_alerts_run=$(( $(count "${ALERTS_LOG:-/dev/null}") - ${ALERTS_START:-0} ))
[ "$_alerts_run" -gt 0 ] && printf '  %-22s %s\n' "alerts:"            "$_alerts_run fallback/skip/cut-off notice(s)  ($ALERTS_LOG)"
echo
ok "Done. Output folders under: $RUN_DIR"
for d in "$NMAP_DIR" "$SUBS_DIR" "$PARSE_DIR" "$HTTPX_DIR" "$GW_DIR" "$NUC_DIR" "$TLS_DIR" "$SUMMARY_DIR"; do [ -d "$d" ] && printf '    %s\n' "$d"; done
[ -f "$REPORT_HTML" ] && ok "Open the report: $REPORT_HTML"

# A completed run is a success regardless of which optional stages were skipped
# or how many findings a tool reported. Only die()/usage errors exit non-zero.
exit 0
