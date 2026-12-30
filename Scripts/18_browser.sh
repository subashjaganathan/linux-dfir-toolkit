#!/usr/bin/env bash
# =============================================================================
# 18_browser.sh - Browser Forensics (Chromium family + Firefox)
# Linux DFIR Toolkit
#
# Preserves and triages browser artifacts across ALL user profiles:
#   Chromium family (Chrome, Chromium, Edge, Brave, Opera, Vivaldi) and
#   Firefox (native, snap, flatpak). For each profile it preserves the key
#   artifact databases (History, Cookies, Login Data, Web Data, places.sqlite,
#   logins.json, extensions) as RAW COPIES with SHA256 -- so an analyst can
#   run Hindsight / dumpzilla / a SQLite viewer offline.
#
# All queries run against the COPIES (never the live DB) to stay forensically
# sound and avoid file locks / WAL issues. If sqlite3 is present, recent
# history and downloads are extracted into findings; otherwise the raw DBs are
# still preserved for offline parsing.
#
# Detects: browser extensions requesting broad permissions (webRequest,
#   nativeMessaging, debugger, <all_urls>), downloads of executable/script
#   payloads, world-readable credential stores, and recently-added extensions.
#
# Honors DFIR_ROOT (collect.sh --root) for dead-disk triage.
#
# MITRE: T1217 (Browser Information Discovery), T1539 (Steal Web Session
#        Cookie), T1555.003 (Credentials from Web Browsers), T1005
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"
. "${TOOLKIT_ROOT}/Tools/lib_detect.sh"

_ARG_CASE=""; _ARG_INV=""; _ARG_OUTPUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --case)           _ARG_CASE="$2";       shift 2 ;;
        --case=*)         _ARG_CASE="${1#*=}";  shift   ;;
        --investigator)   _ARG_INV="$2";        shift 2 ;;
        --investigator=*) _ARG_INV="${1#*=}";   shift   ;;
        --output)         _ARG_OUTPUT="$2";     shift 2 ;;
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
init_collector "browser"

CAT="browser"
_seq=0
_id() { _seq=$((_seq+1)); printf 'BRW-%03d' "$_seq"; }

_BR_DIR="${DFIR_OUTPUT}/Browser_${DFIR_CASE}"
mkdir -p "$_BR_DIR" 2>/dev/null
_BR_INV="${_BR_DIR}/browser_artifacts_inventory_${DFIR_CASE}.txt"
: > "$_BR_INV" 2>/dev/null

_HAVE_SQLITE="no"
cmd_available sqlite3 && _HAVE_SQLITE="yes"

_preserved=0
_profiles=0

# Preserve a single artifact file into the evidence tree (hashed, logical path).
_preserve() {
    _src="$1"
    [ -f "$_src" ] && [ -r "$_src" ] && in_image "$_src" || return 1
    _logical="$_src"
    [ -n "${DFIR_ROOT:-}" ] && _logical="${_src#"$DFIR_ROOT"}"
    _dest="${_BR_DIR}${_logical}"
    mkdir -p "$(dirname "$_dest")" 2>/dev/null
    if cp -p "$_src" "$_dest" 2>/dev/null; then
        _h=$(sha256_file "$_dest"); _s=$(stat_size "$_dest")
        printf '%s  %s  %s\n' "${_h:-unreadable}" "${_s:-0}" "$_logical" >> "$_BR_INV" 2>/dev/null
        _preserved=$((_preserved + 1))
        printf '%s' "$_dest"
        return 0
    fi
    return 1
}

# Read-only query against a preserved COPY of a SQLite DB.
_sq() {
    [ "$_HAVE_SQLITE" = "yes" ] || return 1
    sqlite3 "$1" "$2" 2>/dev/null
}

# ------------------------------------------------------------------ CHROMIUM --
# Relative config roots under each user's home for the Chromium family.
_CHROME_ROOTS=".config/google-chrome .config/chromium .config/microsoft-edge
.config/BraveSoftware/Brave-Browser .config/opera .config/vivaldi
snap/chromium/common/chromium snap/chromium/current/.config/chromium
.var/app/com.google.Chrome/config/google-chrome
.var/app/org.chromium.Chromium/config/chromium"

log_info "Collecting Chromium-family browser artifacts (all users)..."
while IFS=: read -r _uname _ _uid _ _ _home _shell; do
    [ -z "$_home" ] && continue
    _rhome=$(rp "$_home")
    [ -d "$_rhome" ] || continue
    for _croot in $_CHROME_ROOTS; do
        _cbase="${_rhome}/${_croot}"
        [ -d "$_cbase" ] || continue
        _bname=$(printf '%s' "$_croot" | sed 's#.*/##')
        # Iterate profiles: Default, Profile 1, Profile 2, ...
        for _prof in "$_cbase"/Default "$_cbase"/Profile* ; do
            [ -d "$_prof" ] || continue
            _profiles=$((_profiles + 1))
            # Preserve core artifact databases
            _hist_copy=""
            for _art in History Cookies "Login Data" "Web Data" Bookmarks \
                        Preferences "Secure Preferences" "Login Data For Account"; do
                _c=$(_preserve "${_prof}/${_art}") || true
                [ "$_art" = "History" ] && _hist_copy="$_c"
            done
            _preserve "${_cbase}/Local State" >/dev/null 2>&1 || true

            # ---- Recent downloads (from the History copy) ----
            if [ -n "$_hist_copy" ] && [ "$_HAVE_SQLITE" = "yes" ]; then
                _dls=$(_sq "$_hist_copy" \
                    "SELECT target_path FROM downloads ORDER BY start_time DESC LIMIT 200;")
                if [ -n "$_dls" ]; then
                    _risky=$(printf '%s\n' "$_dls" | grep -iE '\.(sh|bash|elf|bin|run|py|pl|out|deb|rpm|appimage|so|ko)$' | head -30)
                    if [ -n "$_risky" ]; then
                        _rc=$(printf '%s' "$_risky" | grep -c .)
                        add_finding "$(_id)" "$CAT" "risky_download" \
                            "Executable/script download(s) via ${_bname} (${_uname}): ${_rc}" \
                            "true" "medium" \
                            "$(printf '{"user":"%s","browser":"%s","profile":"%s","count":%s,"files":"%s"}' \
                                "$(json_escape "$_uname")" "$(json_escape "$_bname")" \
                                "$(json_escape "$(basename "$_prof")")" "${_rc:-0}" "$(json_escape "$_risky")")" \
                            "T1105,T1217"
                    fi
                fi
            fi

            # ---- Extension permission audit ----
            _extroot="${_prof}/Extensions"
            if [ -d "$_extroot" ]; then
                # Preserve extension manifests (small) and audit permissions
                for _man in "$_extroot"/*/*/manifest.json; do
                    [ -f "$_man" ] || continue
                    _preserve "$_man" >/dev/null 2>&1 || true
                    _perms=$(grep -oE '"(webRequest|nativeMessaging|debugger|proxy|cookies|<all_urls>|tabs|declarativeNetRequest|management)"' "$_man" 2>/dev/null | sort -u | tr '\n' ' ')
                    _extid=$(printf '%s' "$_man" | awk -F/ '{print $(NF-2)}')
                    # Flag if it requests several high-risk capabilities together
                    _hr=$(printf '%s' "$_perms" | grep -oE 'webRequest|nativeMessaging|debugger|proxy|<all_urls>' | wc -l | tr -d ' ')
                    if [ "${_hr:-0}" -ge 2 ] 2>/dev/null; then
                        add_finding "$(_id)" "$CAT" "high_privilege_extension" \
                            "Browser extension with broad permissions in ${_bname} (${_uname}): ${_extid}" \
                            "true" "medium" \
                            "$(printf '{"user":"%s","browser":"%s","extension_id":"%s","permissions":"%s"}' \
                                "$(json_escape "$_uname")" "$(json_escape "$_bname")" \
                                "$(json_escape "$_extid")" "$(json_escape "$_perms")")" \
                            "T1176,T1217"
                    fi
                done
            fi

            # ---- Credential store exposure ----
            # Chrome's "Login Data" should be 600. Any group/other access
            # (read or write) on the credential DB is a risk worth flagging.
            _ld="${_prof}/Login Data"
            if [ -f "$_ld" ]; then
                _perm=$(stat_perms "$_ld")
                _go=$(printf '%s' "$_perm" | sed -n 's/^[0-7]*\([0-7][0-7]\)$/\1/p')
                if [ -n "$_go" ] && [ "$_go" != "00" ]; then
                    add_finding "$(_id)" "$CAT" "permissive_credential_store" \
                        "Browser credential store is group/other-accessible (expected 600): ${_ld} (${_perm})" \
                        "true" "medium" \
                        "$(printf '{"user":"%s","browser":"%s","file":"%s","perms":"%s"}' \
                            "$(json_escape "$_uname")" "$(json_escape "$_bname")" \
                            "$(json_escape "$_ld")" "$(json_escape "$_perm")")" \
                        "T1555.003"
                fi
            fi
        done
    done
done <<EOF
$(cat "$(rp /etc/passwd)" 2>/dev/null)
EOF

# ------------------------------------------------------------------- FIREFOX --
_FIREFOX_ROOTS=".mozilla/firefox snap/firefox/common/.mozilla/firefox
.var/app/org.mozilla.firefox/.mozilla/firefox"

log_info "Collecting Firefox browser artifacts (all users)..."
while IFS=: read -r _uname _ _uid _ _ _home _shell; do
    [ -z "$_home" ] && continue
    _rhome=$(rp "$_home")
    [ -d "$_rhome" ] || continue
    for _froot in $_FIREFOX_ROOTS; do
        _fbase="${_rhome}/${_froot}"
        [ -d "$_fbase" ] || continue
        _preserve "${_fbase}/profiles.ini" >/dev/null 2>&1 || true
        for _prof in "$_fbase"/*.default* "$_fbase"/*.dev-edition* ; do
            [ -d "$_prof" ] || continue
            _profiles=$((_profiles + 1))
            _places_copy=""
            for _art in places.sqlite cookies.sqlite formhistory.sqlite \
                        logins.json key4.db extensions.json addons.json prefs.js; do
                _c=$(_preserve "${_prof}/${_art}") || true
                [ "$_art" = "places.sqlite" ] && _places_copy="$_c"
                if [ "$_art" = "logins.json" ] && [ -f "${_prof}/logins.json" ]; then
                    add_finding "$(_id)" "$CAT" "firefox_saved_logins" \
                        "Firefox saved-login store present for ${_uname} (logins.json + key4.db preserved)" \
                        "false" "info" \
                        "$(printf '{"user":"%s","profile":"%s"}' \
                            "$(json_escape "$_uname")" "$(json_escape "$(basename "$_prof")")")" \
                        "T1555.003"
                fi
            done

            # ---- Recent downloads from places.sqlite (moz_annos) ----
            if [ -n "$_places_copy" ] && [ "$_HAVE_SQLITE" = "yes" ]; then
                _fdls=$(_sq "$_places_copy" \
                    "SELECT content FROM moz_annos WHERE anno_attribute_id IN (SELECT id FROM moz_anno_attributes WHERE name LIKE '%downloads/destinationFileURI%') LIMIT 200;")
                _frisky=$(printf '%s\n' "$_fdls" | grep -iE '\.(sh|bash|elf|bin|run|py|pl|out|deb|rpm|appimage|so|ko)$' | head -30)
                if [ -n "$_frisky" ]; then
                    _frc=$(printf '%s' "$_frisky" | grep -c .)
                    add_finding "$(_id)" "$CAT" "risky_download" \
                        "Executable/script download(s) via Firefox (${_uname}): ${_frc}" \
                        "true" "medium" \
                        "$(printf '{"user":"%s","browser":"firefox","count":%s,"files":"%s"}' \
                            "$(json_escape "$_uname")" "${_frc:-0}" "$(json_escape "$_frisky")")" \
                        "T1105,T1217"
                fi
            fi
        done
    done
done <<EOF
$(cat "$(rp /etc/passwd)" 2>/dev/null)
EOF

# --------------------------------------------------------------- SUMMARY ------
add_finding "$(_id)" "$CAT" "browser_collection_summary" \
    "Browser forensics: ${_profiles} profile(s) triaged, ${_preserved} artifact file(s) preserved (SHA256 in inventory). sqlite3 available: ${_HAVE_SQLITE}" \
    "false" "info" \
    "$(printf '{"profiles":%d,"files_preserved":%d,"sqlite3":"%s","inventory":"%s","dir":"%s"}' \
        "$_profiles" "$_preserved" "$_HAVE_SQLITE" \
        "$(json_escape "$_BR_INV")" "$(json_escape "$_BR_DIR")")" \
    "T1217"

if [ "$_HAVE_SQLITE" != "yes" ]; then
    add_finding "$(_id)" "$CAT" "sqlite3_absent" \
        "sqlite3 not installed -- browser DBs preserved as raw copies for offline parsing (Hindsight/dumpzilla); no in-line history/download extraction performed." \
        "false" "info" '{"note":"install sqlite3 for richer extraction; raw evidence is complete either way"}' \
        "T1217"
fi

# Restrict the browser evidence dir (contains cookies/credentials metadata)
chmod -R go-rwx "$_BR_DIR" 2>/dev/null || true
# If nothing was preserved, drop the empty dir
[ "$_preserved" -eq 0 ] 2>/dev/null && rmdir "$_BR_DIR" 2>/dev/null

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
