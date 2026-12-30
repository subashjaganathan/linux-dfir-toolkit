#!/usr/bin/env bash
# =============================================================================
# 22_log_rules.sh - Community (Sigma) attack rules on this machine's logs
# Linux DFIR Toolkit
#
# Reads the audit log, sign-in log, system log, cron log, sudo, shell histories and
# running programs, and checks them against the rules in Tools/hawk_rules_linux.tsv.
# Rules by the SigmaHQ authors, Detection Rule License 1.1.
#
# A matching rule is a lead, not proof, so its level goes down one step. Three or more
# serious rules for different techniques within one hour are reported as one high finding.
# Reads only. DFIR_ROOT=/mnt/image reads a mounted image instead of this system.
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"
. "${TOOLKIT_ROOT}/Tools/lib_detect.sh"

_ARG_CASE=""; _ARG_INV=""; _ARG_OUTPUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --case)           _ARG_CASE="${2:-}";   shift; [ $# -gt 0 ] && shift ;;
        --case=*)         _ARG_CASE="${1#*=}";  shift   ;;
        --investigator)   _ARG_INV="${2:-}";    shift; [ $# -gt 0 ] && shift ;;
        --investigator=*) _ARG_INV="${1#*=}";   shift   ;;
        --output)         _ARG_OUTPUT="${2:-}"; shift; [ $# -gt 0 ] && shift ;;
        --output=*)       _ARG_OUTPUT="${1#*=}"; shift  ;;
        --debug)          export DFIR_DEBUG=1;  shift   ;;
        *) shift ;;
    esac
done

export DFIR_SCRIPT_DIR="$TOOLKIT_ROOT"
DFIR_CASE=$(resolve_case_number "$_ARG_CASE")
DFIR_INV=$(resolve_investigator "$_ARG_INV")
DFIR_OUTPUT=$(resolve_output_dir "$_ARG_OUTPUT")
export DFIR_CASE DFIR_INV DFIR_OUTPUT

detect_distro; check_privilege
init_output_dir "$DFIR_OUTPUT" || exit 1
init_collector "log_rules"

CAT="log_rules"
_seq=0
_next() { _seq=$((_seq+1)); _ID=$(printf 'LOGRULE-%03d' "$_seq"); }
_W=$(mktemp -d 2>/dev/null || { mkdir -p "${DFIR_OUTPUT}/.logrules_$$" && printf '%s' "${DFIR_OUTPUT}/.logrules_$$"; })
trap 'rm -rf "$_W" 2>/dev/null' EXIT
_US=$(printf '\037')
_RULES="${TOOLKIT_ROOT}/Tools/hawk_rules_linux.tsv"
_AUDIT_MAX=200000; _TEXT_MAX=200000

if [ ! -r "$_RULES" ]; then
    _next; add_finding "$_ID" "$CAT" "coverage" "The rules file is missing, so no log was checked" "false" "info" "$(json_obj missing "Tools/hawk_rules_linux.tsv")" ""
    emit_json; exit 0
fi

_events() { LC_ALL=C awk "$@" 2>/dev/null; }
_LE="${TOOLKIT_ROOT}/Tools/log_events.awk"
_read=""; _short=""
: > "$_W/events"

# Newest rotated files last, so the kept lines are the newest ones.
_join() {        # LIMIT FILE...: writes the lines to $_W/lines, sets _got
    local _max="$1" _f _n; shift; _got=""; : > "$_W/all"
    for _f in "$@"; do
        [ -f "$_f" ] && [ -r "$_f" ] && in_image "$_f" || continue
        case "$_f" in *.gz) gzip -dc "$_f" 2>/dev/null ;; *) cat "$_f" 2>/dev/null ;; esac >> "$_W/all"
        _got="${_got:+$_got, }$(_logical "$_f")"
    done
    _n=$(wc -l < "$_W/all" | tr -d ' ')
    if [ "$_n" -gt "$_max" ]; then _short="${_short:+$_short; }newest $_max of $_n lines of $(_logical "$1")"; tail -n "$_max" "$_W/all" > "$_W/lines"; else mv "$_W/all" "$_W/lines"; fi
}
_rotated() {     # PATH -> its rotated files, oldest first, then the file itself
    local _p; _p="$(rp "$1")"
    # shellcheck disable=SC2012
    ls -1tr "$_p".[0-9]* "$_p"-[0-9]* 2>/dev/null | tail -4; printf '%s\n' "$_p"
}

log_info "Reading the audit log..."
# shellcheck disable=SC2046
_join "$_AUDIT_MAX" $(_rotated /var/log/audit/audit.log)
if [ -n "$_got" ]; then _read="${_read}${_got}; "; _events -v what=audit -f "$_LE" "$_W/lines" >> "$_W/events"; fi

log_info "Reading sign-in, system and cron logs..."
_text=""
for _l in /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages /var/log/cron /var/log/cron.log /var/log/sudo.log; do
    [ -r "$(rp "$_l")" ] || continue
    # shellcheck disable=SC2046
    _join "$_TEXT_MAX" $(_rotated "$_l"); [ -n "$_got" ] || continue
    _text=1; _read="${_read}${_got}; "
    _events -v what=text -v source="$_l" -f "$_LE" "$_W/lines" >> "$_W/events"
done
if [ -z "$_text" ] && [ -z "${DFIR_ROOT:-}" ] && cmd_available journalctl; then
    journalctl -o short-iso --no-pager -n "$_TEXT_MAX" 2>/dev/null > "$_W/lines"
    if [ -s "$_W/lines" ]; then _read="${_read}system journal; "; _events -v what=text -v source="system journal" -f "$_LE" "$_W/lines" >> "$_W/events"; fi
fi

log_info "Reading shell histories and running programs..."
while IFS=: read -r _u _ _ _ _ _h _; do
    [ -n "$_h" ] && [ "$_h" != "/" ] || continue
    for _hf in .bash_history .zsh_history .ash_history .history .local/share/fish/fish_history; do
        _hp="$(rp "$_h/$_hf")"
        [ -f "$_hp" ] && [ -r "$_hp" ] && in_image "$_hp" || continue
        _read="${_read}$_h/$_hf; "
        tail -n 20000 "$_hp" 2>/dev/null | tr -d '\000' | _events -v what=history -v user="$_u" -v source="history $_h/$_hf" -f "$_LE" >> "$_W/events"
    done
done < "$(rp /etc/passwd)" 2>/dev/null
if [ -z "${DFIR_ROOT:-}" ]; then
    { ls -l /proc/[0-9]*/exe 2>/dev/null | sed -n 's#.* /proc/\([0-9]*\)/exe -> \(.*\)#E \1 \2#p'
      ls -l /proc/[0-9]*/cwd 2>/dev/null | sed -n 's#.* /proc/\([0-9]*\)/cwd -> \(.*\)#D \1 \2#p'
      ps -eo pid=,ppid=,user=,args= 2>/dev/null | sed 's/^/P /'; } | _events -v what=proc -v me="$$" -f "$_LE" >> "$_W/events"
    _read="${_read}running programs; "
fi

_total=$(wc -l < "$_W/events" | tr -d ' ')
_rules=$(grep -vc '^#' "$_RULES")
log_info "Checking ${_total} events against ${_rules} rules..."
if ! LC_ALL=C awk -v rules="$_RULES" -f "${TOOLKIT_ROOT}/Tools/log_rules.awk" "$_W/events" 2>"$_W/err" > "$_W/found"; then
    log_error "The rules could not be run: $(head -1 "$_W/err")"; exit 1
fi

_sec() { case "$1" in '') ;; *) log_epoch "$1" ;; esac; }
_iso() { [ -n "$1" ] && date -u -d "@$1" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null; }
: > "$_W/serious"; : > "$_W/order"
while IFS="$_US" read -r _lvl _sid _tech _title _fp _author _n _lo _hi _l1 _l2 _pid _ex; do
    [ -n "$_sid" ] || continue
    _a=$(_sec "$_l1"); _b=$(_sec "$_l2")
    if [ -n "$_a" ] && { [ -z "$_lo" ] || [ "$_a" -lt "$_lo" ]; }; then _lo="$_a"; fi
    if [ -n "$_b" ] && { [ -z "$_hi" ] || [ "$_b" -gt "$_hi" ]; }; then _hi="$_b"; fi
    case "$_lvl" in critical) _sev=high ;; high) _sev=medium ;; medium) _sev=low ;; *) _sev=info ;; esac
    _why=""
    # Reading a machine runs commands too, and its audit log writes them down.
    if [ -n "$_lo" ] && [ -n "${DFIR_STARTED:-}" ] && [ "$_lo" -ge "$DFIR_STARTED" ]; then
        _why="Seen only while this collection was running, so the toolkit itself may have caused it."
        [ "$_sev" = info ] || _sev=low
    fi
    case "$_sev" in high|medium) _susp=true ;; *) _susp=false ;; esac
    _when=""; if [ -n "$_lo" ]; then _when="at:$_lo"; elif [ -n "$_pid" ]; then _when="pid:$_pid"; fi
    _ev=$(printf '%s' "$_ex" | tr '\001\002' '\n:')
    if [ "$_susp" = true ]; then printf '%s\t%s\t%s\t%s\n' "${_lo:-0}" "$_tech" "$_title" "$(printf '%s' "$_ex" | cut -d"$(printf '\001')" -f1)" >> "$_W/serious"; fi
    _next; add_finding "$_ID" "$CAT" "sigma" "Log rule: ${_title} (${_n} time$([ "$_n" -eq 1 ] || printf s))" "$_susp" "$_sev" \
        "$(json_obj rule "$_title" rule_id "$_sid" rule_level "$_lvl" rule_author "$_author" matches "$_n" first_seen "$(_iso "$_lo")" last_seen "$(_iso "$_hi")" \
            evidence "$_ev" other_explanations "$_fp" note "$_why")" "$_tech" "$_when"
done <<EOF
$(tr '\t' '\037' < "$_W/found")
EOF

# Several serious rules close together
sort -n "$_W/serious" | awk -F'\t' '$1 > 0 { n++; t[n] = $1; k[n] = $2; name[n] = $3; ex[n] = $4 }
    END {
        for (i = 1; i <= n; i++) {
            split("", tk); split("", te); a = b = c = 0; list = ""; all = ""
            for (j = i; j <= n && t[j] - t[i] <= 3600; j++) {
                c++; if (!(ex[j] in te)) { te[ex[j]] = 1; b++ }
                m = split(k[j], p, ","); for (q = 1; q <= m; q++) { u = p[q]; sub(/\..*/, "", u); if (!(u in tk)) { tk[u] = 1; a++; all = all (all == "" ? "" : ",") u } }
                list = list (list == "" ? "" : ", ") name[j]
            }
            if (a >= 3 && b >= 3 && c > best) { best = c; out = c "\t" t[i] "\t" all "\t" list }
        }
        if (best) print out
    }' > "$_W/cluster"
while IFS="$(printf '\t')" read -r _n _lo _tech _list; do
    [ -n "$_n" ] || continue
    _next; add_finding "$_ID" "$CAT" "several_rules" "${_n} different attack rules matched within one hour" "true" "high" \
        "$(json_obj rules "$_list" note "One match can be normal work; this many together rarely is. A security test looks the same.")" "$_tech" "at:$_lo"
done < "$_W/cluster"

_next; add_finding "$_ID" "$CAT" "coverage" "${_total} events checked against ${_rules} community log rules" "false" "info" \
    "$(json_obj events "$_total" rules "$_rules" read "${_read%; }" not_read "$_short" rules_source "$(head -1 "$_RULES" | sed 's/^# *//')" \
        limit "A history has no program folder, so /usr/bin is assumed. Without an audit log only histories, sudo and running programs show commands.")" ""

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
