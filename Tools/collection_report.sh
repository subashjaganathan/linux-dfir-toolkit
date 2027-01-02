#!/usr/bin/env bash
# =============================================================================
# collection_report.sh - what was collected, what was not, why, and what to do
#
# Sourced by collect.sh. A collector that ends without an error has not always
# collected something: a tool, a right or a log can be missing. So each one is
# judged by what it left behind and by the warnings in its own part of the log.
#
# States: Collected, Partly, Failed, Skipped (nobody asked for it), NotHere (this
# computer has no such thing), NotStarted (the collection was interrupted).
#
# Writes COLLECTION_ITEMS_<case>.tsv (kept up to date during the run, so it also
# tells how far an interrupted run came), Collection_Report_<case>.json and one
# page for people, COLLECTION_REPORT_<case>.html. Needs only sh tools and awk.
# =============================================================================

# number | group | name | what it is | R = needs root for all of it
CR_CATALOG="
RAM|Memory|Copy of the memory (RAM)|Everything that was running, also what never touched the disk|R
00|Memory|Memory state|Usage, unusual memory areas, deleted files still open|R
01|System|System information|Distribution, kernel, disks, settings|R
02|Network|Network connections|Connections, open ports, neighbours, routes|R
21|Network|Live state|Tracked connections, sockets, shared memory, sessions|R
13|Network|Live network traffic|A short recording of the traffic|R
03|Running programs|Running programs|Programs, their files and memory maps|R
23|Running programs|Files of running programs|Deleted programs that still run, raw process data|R
29|Files|Suspicious files for the malware check|Copies of programs that run, start by themselves or were named in a finding|R
27|Running programs|Live paths of your list|The /proc and /sys lines of the path list|R
26|Files|Temporary folders|/tmp, /dev/shm and others that a restart can empty|R
17|Files|File timeline|Times of all files|R
25|Files|Deleted files|From the journal of the file system|R
07|Files|Unusual files|SUID, writable by all, recently changed, without owner|R
24|Files|Original files behind the evidence|Settings, tasks, histories, trash, temporary folders|R
28|Files|Paths of your list|Every path of the path list, by priority|R
19|Files|Known attack places|Hooks, tunnels, remote-control tools, USB history|R
04|Accounts|Users and logins|Accounts, sudo rights, login history|R
09|Accounts|Keys and logins on the disk|SSH keys and cloud logins (names, no secrets)|R
05|Autostart|Autostart places|Cron, systemd, shell start files, SSH keys|R
06|Logs|Logins and command history|Sign-in log, journal, histories|R
14|Logs|Audit log|Programs started, accounts, rule changes|R
15|Logs|Application logs|Web, database, mail, packages|R
16|Logs|Original log files|All of /var/log with fingerprints|R
08|System|Kernel and rootkit check|Modules, settings, hidden processes|R
10|Applications|Containers|Docker and Podman|R
18|Applications|Browser history|History, downloads, extensions of every user|R
11|Attack checks|Attack traces|Web backdoors, reverse shells, miners, rootkit files|R
12|Attack checks|AI tools and AI-assisted attacks|Model files, tools, signs of use|R
20|Attack checks|Attack patterns|Password theft, spreading, data theft, encryption|R
22|Attack checks|Community rules on the logs|Sigma rules|R
DISK|Whole disk|Full image of the disk|Every sector, with the empty space|R
"
CR_AGAIN='Collect this item again. If it fails again, the collection log in the evidence folder has the details.'
CR_ROOT='Start the collection as root (sudo) and collect this item again.'

cr_clean() { LC_ALL=C sed 's/\x1b\[[0-9;]*m//g' | LC_ALL=C tr '\t\r\037\036' '    ' | LC_ALL=C tr -d '\000-\010\013\014\016-\035\177'; }

# cr_init FILE: every item is on the list from the start, so none can go missing quietly.
cr_init() {
    # Set here and not in cr_write: that one runs in a subshell, where they would be lost.
    local _safe; _safe=$(printf '%s' "$DFIR_CASE" | tr -c 'A-Za-z0-9._-' '_')
    CR_HTML="${DFIR_OUTPUT}/COLLECTION_REPORT_${_safe}.html"; CR_JSON="${DFIR_OUTPUT}/Collection_Report_${_safe}.json"
    CR_TSV="$1"; CR_BEGAN=$(iso_timestamp); CR_T0=$(epoch_seconds)
    { printf '#host\t%s\n#case\t%s\n#investigator\t%s\n#started\t%s\n#root\t%s\n#mode\t%s\n#earlier\t%s\n#version\t%s\n#os\t%s\n#tz\t%s\n' \
        "$(target_host | cr_clean)" "$(printf '%s' "$DFIR_CASE" | cr_clean)" "$(printf '%s' "$DFIR_INV" | cr_clean)" "$CR_BEGAN" "${IS_ROOT:-0}" "$CR_MODE" "$(printf '%s' "$CR_EARLIER" | cr_clean)" "$TOOLKIT_VERSION" "$(printf '%s %s' "${DISTRO_PRETTY:-Linux}" "$([ -n "${DFIR_ROOT:-}" ] && echo "(disk image)" || uname -r)" | cr_clean)" "$(date '+%Z (UTC%z)')"
      printf '%s\n' "$CR_CATALOG" | while IFS='|' read -r _n _ _name _ _; do
          [ -n "$_n" ] && printf '%s\tNotStarted\t0\t0\t0\t0\t\t\n' "$_n"; done; } > "$CR_TSV"
}

# cr_set NUM STATUS FILES KB SECONDS TRIES FROM REASONS     (REASONS: kind US text US fix, joined by RS)
cr_set() {
    local _tmp="${CR_TSV}.new"
    CR_ROW=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "${9:-}")
    export CR_ROW
    awk -F '\t' -v n="$1" '$1 == n { print ENVIRON["CR_ROW"]; next } { print }' "$CR_TSV" > "$_tmp" 2>/dev/null && mv "$_tmp" "$CR_TSV"
}
cr_reason() { printf '%s\037%s\037%s' "$1" "$2" "$3"; }
cr_skip() { cr_set "$1" Skipped 0 0 0 0 "" "$(cr_reason fail "$2" "$3")"; }

cr_measure() { CR_FILES=$(find "$DFIR_OUTPUT" -type f ! -path '*/.tmp/*' 2>/dev/null | wc -l | tr -d ' '); CR_KB=$(du -sk "$DFIR_OUTPUT" 2>/dev/null | awk '{print $1}'); }
cr_begin() { CR_AT=$(iso_timestamp); cr_measure; CR_F0=$CR_FILES; CR_K0=${CR_KB:-0}; CR_L0=$(wc -c < "$_COLLECT_LOG" 2>/dev/null | tr -d ' '); }

# What the log of a collector means for the reader, one reason per line.
# fail = the main thing is missing, part = a part is missing, here = there is no such thing here, info = nothing is missing.
cr_meaning() {
    awk -v again="$CR_AGAIN" -v rootfix="$CR_ROOT" -v isroot="${IS_ROOT:-0}" '
    function say(k, t, f) { gsub(/[ ]+/, " ", t); if (length(t) > 260) t = substr(t, 1, 260) "..."; if (!((k t) in seen)) { seen[k t] = 1; print k "\037" t "\037" f } }
    { line = $0; l = tolower($0) }
    l ~ /permission denied/ && l !~ /\[(warn |error|skip )\]/ { denied++; next }
    l ~ /(syntax error|unbound variable|command not found|no space left on device)/ && l !~ /\[(info |susp )\]/ {
        if (l ~ /no space left/) say("fail", "The evidence drive is full.", "Connect a larger evidence drive and collect this item again.")
        else { sub(/^.*\/Scripts\//, "", line); say("part", "A command in this step did not work: " line, again) }
        next }
    line !~ /\[(WARN |ERROR|SKIP )\]/ { next }
    { sub(/^.*\[(WARN |ERROR|SKIP )\][ ]*/, "", line); l = tolower(line) }
    l ~ /full memory capture|avml|lime|kcore|unknown argument|find -printf|lsblk not available/ { next }
    l ~ /there is no path list/              { say("here", "There is no path list in the Paths folder of the toolkit.", ""); next }
    l ~ /auditd not present/                 { say("here", "The audit system (auditd) is not installed.", ""); next }
    l ~ /docker not available/               { docker = 1; next }
    l ~ /podman not available/               { podman = 1; next }
    l ~ /yara not installed/                 { say("info", "YARA is not installed, so its file check was left out. The other checks ran.", ""); next }
    l ~ /neither ss nor netstat/             { say("part", "The tools that list connections (ss, netstat) are missing.", "Install iproute2 or net-tools only if you may change this computer; otherwise use the file /proc/net from the live data."); next }
    l ~ /systemd not available/              { say("info", "This computer does not use systemd. The older start scripts were read.", ""); next }
    l ~ /no auth log found/                  { say("part", "There is no sign-in log on this computer. It may be sent elsewhere, or it was deleted.", "Nothing to collect again. Ask where the logs are sent."); next }
    l ~ /sysctl not available/               { say("info", "The program sysctl is missing, so kernel settings were not listed.", ""); next }
    l ~ /missing program: /                  { say("part", line, "Put a static busybox in the Tools folder of the toolkit (the USB kit has one) and collect this item again."); next }
    l ~ /tar not available/                  { say("part", "The program tar is missing, so the logs were listed but not packed.", again); next }
    l ~ /truncated|hit cap|reached cap/      { say("part", line, "Raise the limit named here and collect this item again."); next }
    l ~ /snapshot only|only the connection snapshot/ { say("fail", (l ~ /requires root/ ? "Recording traffic needs root." : "There is no program to record traffic (tcpdump, dumpcap or tshark)."), (l ~ /requires root/ ? rootfix : "Install tcpdump only if you may change this computer.")); next }
    l ~ /root/                               { if (isroot != "1") say("part", line, rootfix); next }
    l ~ /emit_json failed/                   { say("fail", "The result could not be written.", "Check the free space of the evidence drive, then collect this item again."); next }
    { say("part", line, again) }
    END { if (docker && podman) say("here", "Neither Docker nor Podman is in use on this computer.", "")
          if (denied) say("info", "The system refused access in " denied " place(s).", "") }'
}

# cr_finish NUM EXIT OUTFILE SECONDS TRY
cr_finish() {
    local _n="$1" _x="$2" _out="$3" _s="$4" _try="$5" _why _st=Collected _sec
    cr_measure
    _sec=$(tail -c "+$((CR_L0 + 1))" "$_COLLECT_LOG" 2>/dev/null | cr_clean)
    _why=$(printf '%s\n' "$_sec" | cr_meaning)
    if [ "$_x" = timeout ]; then
        _why="$(cr_reason fail "It took longer than ${_s} seconds and was stopped." "Collect this item again with a longer limit, for example --timeout 3600.")
$_why"
    elif [ "$_x" != 0 ] || [ -z "$_out" ] || [ ! -s "$_out" ]; then
        case "$_why" in *fail"$(printf '\037')"*) ;; *)
            _why="$(cr_reason fail "It stopped with an error: $(printf '%s\n' "$_sec" | grep -av '^=====' | grep -av '^$' | tail -n 1 | cut -c1-200)" "$CR_AGAIN")
$_why" ;; esac
    elif [ "${IS_ROOT:-0}" != 1 ]; then
        _why="$_why
$(cr_reason part "Collected without root. Linux hides a part of this from normal users." "$CR_ROOT")"
    fi
    case "$_why" in here"$(printf '\037')"*|*"
here$(printf '\037')"*) _st=NotHere ;; esac
    if printf '%s\n' "$_why" | grep -q "^fail"; then _st=Failed
    elif [ "$_st" != NotHere ] && printf '%s\n' "$_why" | grep -q "^part"; then _st=Partly; fi
    _why=$(printf '%s\n' "$_why" | grep -v '^$' | tr '\n' '\036')
    cr_set "$_n" "$_st" "$((CR_FILES - CR_F0))" "$(( ${CR_KB:-0} - CR_K0 ))" "$_s" "$_try" "" "$_why" "$CR_AT"
    CR_STATUS="$_st"
}

# The memory copy is made inside collector 00, but it is an item of its own for the reader.
cr_memory() {
    local _img _sz _note
    if [ "$_ARG_FULL_MEMORY" != 1 ]; then cr_skip RAM "The memory was not asked for in this run." "Add --full-memory, or choose option 3 of the USB kit. Do it before a restart: the memory is lost then."; return; fi
    _img=$(find "$DFIR_OUTPUT" -maxdepth 2 -type f \( -name memory.lime -o -name kcore.raw \) -size +0 2>/dev/null | tail -n 1)
    _note=$(cr_clean < "$_COLLECT_LOG" | sed -n 's/^.*\[WARN \] *\(.*\(AVML\|avml\|Full memory\).*\)$/\1/p' | tail -n 1 | cut -c1-220)
    if [ -z "$_img" ]; then
        if [ "${IS_ROOT:-0}" != 1 ]; then _note=$(cr_reason fail "Copying the memory needs root." "$CR_ROOT")
        else _note=$(cr_reason fail "The memory was not copied. ${_note:-No memory tool worked here.}" "Put avml in the Tools folder, or use the USB kit with option 3. Do it soon: the memory is lost when the computer restarts."); fi
        cr_set RAM Failed 0 0 0 1 "" "$_note" "$CR_AT"; return
    fi
    _sz=$(du -k "$_img" | awk '{print $1}')
    case "$_img" in
        */kcore.raw) cr_set RAM Partly 1 "$_sz" 0 1 "" "$(cr_reason part "Only the kernel's own view was copied (/proc/kcore, first 2 GB). ${_note}" "Put avml in the Tools folder and collect this item again.")" "$CR_AT" ;;
        *) cr_set RAM Collected 1 "$_sz" 0 1 "" "" "$CR_AT" ;;
    esac
}

# Numbers of the items worth collecting again, from the item list of an earlier collection.
cr_gaps() {
    awk -F '\t' -v skipped="$2" '/^#/ { next }
        $1 == "DISK" { next }
        $2 == "Failed" || $2 == "NotStarted" || (skipped == 1 && $2 == "Skipped") { print $1; next }
        $2 == "Partly" { n = split($8, r, "\036"); for (i = 1; i <= n; i++) { split(r[i], p, "\037"); if (p[1] == "part" && p[3] != "" && p[3] !~ /^Nothing to collect again/) { print $1; next } } }' "$1"
}

# One page with every line of the path list and what became of it. Prints "file | total | summary".
cr_paths() {
    local _f="${DFIR_OUTPUT}/PATHS_${DFIR_CASE}_files.tsv" _l="${DFIR_OUTPUT}/PATHS_${DFIR_CASE}_live.tsv" _o="${CR_HTML%/*}/COLLECTION_PATHS_${CR_HTML##*/COLLECTION_REPORT_}"
    [ -s "$_f" ] || [ -s "$_l" ] || return
    cat "$_l" "$_f" 2>/dev/null | awk -F '\t' -v mark="$(dirname "${BASH_SOURCE[0]}")/hawk_mark.html" -v o="$_o" -v host="$(target_host | cr_clean)" -v cno="$(printf '%s' "$DFIR_CASE" | cr_clean)" -v logs="$(ls "${DFIR_OUTPUT}"/OTHER_LOGS_*.tsv 2>/dev/null | head -n 1 | sed 's#.*/##')" '
    function logo(  l) { while (mark != "" && (getline l < mark) > 0) { sub(/@NAME@/, "Linux", l); print l > o }; close(mark) }
    function h(t) { gsub(/&/, "\\&amp;", t); gsub(/</, "\\&lt;", t); gsub(/>/, "\\&gt;", t); gsub(/"/, "\\&quot;", t); return t }
    function size(k) { k += 0; if (k >= 1048576) return sprintf("%.1f GB", k / 1048576); if (k >= 1024) return sprintf("%.1f MB", k / 1024); return k > 0 ? k " KB" : "" }
    BEGIN { c = split("Failed Partly TooLarge LeftOut Collected Empty NotHere NotAsked Never", order, " "); split("Failed|Partly|Too large|Only listed: passwords or keys|Collected|There, but empty|Not on this computer|Not asked for|Never read", label, "|") }
    { n[$3]++; total++; rows[$3] = rows[$3] "<tr><td>" h($1) "</td><td>" h($2) "</td><td class=\"p\">" h($7) "</td><td>" h($8) "</td><td class=\"r\">" ($4 + $6 ? $4 + $6 : "") "</td><td class=\"r\">" size($5) "</td><td class=\"m\">" h($9) "</td></tr>\n" }
    END {
        print "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src \047none\047; style-src \047unsafe-inline\047\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Every path on the list - " h(host) "</title><style>" > o
        print "*{box-sizing:border-box}body{margin:0;background:#eef1f5;color:#1c2733;font:14.5px/1.5 \047Segoe UI\047,system-ui,sans-serif}main{max-width:1360px;margin:28px auto;background:#fff;border:1px solid #d5dbe3;border-top:6px solid #16324f;padding:36px 44px 48px}h1{font-size:28px;line-height:1.2;margin:0;color:#16324f}.sub{font-size:16px;color:#4d5b6b;margin:4px 0 0}p{margin:0 0 4px}.m{color:#566475}details{border:1px solid #d5dbe3;margin:12px 0}summary{cursor:pointer;padding:11px 14px;font-size:16px;font-weight:600;color:#16324f;background:#f6f8fa}summary span{color:#566475;font-weight:400}table{width:100%;border-collapse:collapse;table-layout:fixed}th,td{text-align:left;vertical-align:top;padding:6px 10px;border-top:1px solid #e3e8ee;overflow-wrap:anywhere}th{background:#16324f;color:#fff;font-size:13px}td.r,th.r{text-align:right}td.p{font:13px Consolas,monospace}@media print{body{background:#fff}main{border:0;margin:0;padding:0;max-width:none}tr{break-inside:avoid}}</style></head>" > o
        print "<body><main>" > o; logo()
        print "<h1>Every path on the list</h1><p class=\"m\">" h(host) ", case " h(cno) ". " total " paths.</p><p class=\"m\">\"Not on this computer\" means that nothing exists at this path. It does not say why: the program may never have been there, or somebody removed it.</p>" > o
        for (i = 1; i <= c; i++) if (n[order[i]]) {
            print "<details" (i <= 4 ? " open" : "") "><summary>" label[i] " <span>" n[order[i]] "</span></summary><table><colgroup><col style=\"width:70px\"><col style=\"width:44px\"><col style=\"width:38%\"><col style=\"width:16%\"><col style=\"width:64px\"><col style=\"width:84px\"><col></colgroup><tr><th>ID</th><th>Pr.</th><th>Path</th><th>What</th><th class=\"r\">Files</th><th class=\"r\">Size</th><th>Note</th></tr>" rows[order[i]] "</table></details>" > o
            s = s (s == "" ? "" : ", ") "<b>" n[order[i]] "</b> " tolower(substr(label[i], 1, 1)) substr(label[i], 2) }
        if (logs != "") print "<p class=\"m\">Logs that are on no list are named with size and date in " h(logs) ".</p>" > o
        print "<p style=\047text-align:right;font-size:11px;margin:20px 0 0;opacity:.8\047>Developed by <a href=\047https://subashjaganathan.github.io/\047 target=\047_blank\047 rel=\047noopener noreferrer\047 style=\047color:inherit\047>Subash J</a></p></main></body></html>" > o
        m = split(o, a, "/"); print "<h2>Path list</h2><div><p>" total " paths were on the list: " s ".</p><p>Each path with its reason: <a href=\"" h(a[m]) "\">" h(a[m]) "</a></p></div>" }'
}

# Did this computer record which programs were started? Prints: state|sentence. Nothing when it did, or when it cannot be told.
# Without such a record "nothing found" says much less, so the reader has to know it before anything else.
cr_commands() {
    local _d _f _st=""
    _d=$(rp /var/log/audit)
    if [ -z "${DFIR_ROOT:-}" ]; then
        [ "${IS_ROOT:-0}" = 1 ] || return 0
        if command -v auditctl >/dev/null 2>&1; then _st=$(auditctl -s 2>/dev/null | tr '=' ' ' | awk '$1 == "enabled" { print $2; exit }'); fi
    elif [ ! -d "$(rp /var/log)" ]; then return 0; fi
    if ! ls "$_d"/audit.log* >/dev/null 2>&1; then printf 'none|The audit system (auditd) left no log here. It is not installed, was never started, or its log was deleted.'; return 0; fi
    for _f in "$_d"/audit.log*; do
        case "$_f" in *.gz) gzip -dc "$_f" 2>/dev/null ;; *) cat "$_f" 2>/dev/null ;; esac | LC_ALL=C grep -aq '^\(node=[^ ]* \)\{0,1\}type=EXECVE ' || continue
        [ "$_st" = 0 ] && printf 'off|There is an audit log, but recording is switched off at the moment. Later commands are missing from it.'
        return 0
    done
    printf 'partly|There is an audit log, but it does not record which programs were started. No audit rule asks for that.'
}

cr_write() {
    CR_COMMANDS=$(cr_commands); export CR_COMMANDS
    CR_PATHS=$(cr_paths); export CR_PATHS
    CR_CATALOG="$CR_CATALOG" CR_DIR="$DFIR_OUTPUT" awk -F '\t' -v mark="$(dirname "${BASH_SOURCE[0]}")/hawk_mark.html" -v html="$CR_HTML" -v json="$CR_JSON" -v secs="$(( $(epoch_seconds) - CR_T0 ))" -v now="$(iso_timestamp)" '
    function logo(  l) { while (mark != "" && (getline l < mark) > 0) { sub(/@NAME@/, "Linux", l); print l > html }; close(mark) }
    function h(t) { gsub(/&/, "\\&amp;", t); gsub(/</, "\\&lt;", t); gsub(/>/, "\\&gt;", t); gsub(/"/, "\\&quot;", t); gsub(/\047/, "\\&#39;", t); return t }
    function j(t) { gsub(/\\/, "\\\\", t); gsub(/"/, "\\\"", t); return "\"" t "\"" }
    function size(k) { k += 0; if (k >= 1048576) return sprintf("%.1f GB", k / 1048576); if (k >= 1024) return sprintf("%.1f MB", k / 1024); return k > 0 ? k " KB" : "" }
    function row(a, b, c, d) { return "<tr><th>" a "</th><td>" h(b) "</td><th>" c "</th><td>" h(d) "</td></tr>" }
    function tag(s) { return "<span class=\"t " s "\">" label[s] "</span>" }
    function why(n, kinds,   i, c, r, p, o) { c = split(reason[n], r, "\036"); o = ""; for (i = 1; i <= c; i++) { split(r[i], p, "\037"); if (p[1] != "" && index(kinds, p[1])) o = o "<p>" h(p[2]) "</p>" } return o }
    function fixes(n,   i, c, r, p, o, s) { c = split(reason[n], r, "\036"); o = ""; for (i = 1; i <= c; i++) { split(r[i], p, "\037"); if ((p[1] == "fail" || p[1] == "part") && p[3] != "" && !(p[3] in s)) { s[p[3]] = 1; o = o "<p>" h(p[3]) "</p>" } } return o }
    BEGIN {
        c = split("Collected Partly Failed NotStarted Skipped NotHere", order, " ")
        label["Collected"] = "Collected"; label["Partly"] = "Partly"; label["Failed"] = "Failed"; label["NotStarted"] = "Not started"; label["Skipped"] = "Skipped"; label["NotHere"] = "Not on this computer"
        # The order of volatility: what disappears first is taken first. All others are on the disk (5).
        stage["02"] = stage["21"] = 1; stage["RAM"] = stage["00"] = 2; stage["03"] = stage["23"] = stage["27"] = 3; stage["26"] = stage["01"] = 4; stage["13"] = 6; stage["DISK"] = 7
        split("Connections, sessions, neighbours and routes|Memory|Running programs and their files|Temporary folders, system state|Disk: files, logs, accounts, deleted files|Recording of live traffic (looks forward in time)|Full image of the disk", sname, "|")
        m = split(ENVIRON["CR_CATALOG"], cat, "\n")
        for (i = 1; i <= m; i++) if (split(cat[i], f, "|") >= 4) { ids[++items] = f[1]; group[f[1]] = f[2]; name[f[1]] = f[3]; what[f[1]] = f[4]; if (!(f[2] in gseen)) { gseen[f[2]] = 1; groups[++ng] = f[2] } }
    }
    /^#/ { meta[substr($1, 2)] = $2; next }
    { st[$1] = $2; files[$1] = $3; kb[$1] = $4; sec[$1] = $5; tries[$1] = $6; from[$1] = $7; reason[$1] = $8; began[$1] = $9; n[$2]++; tf += $3; tk += $4 }
    END {
        bad = n["Failed"] + n["NotStarted"]; applies = items - n["NotHere"]
        if (!bad && !n["Partly"] && !n["Skipped"]) head = "Everything this toolkit looks for was collected."
        else if (!bad && !n["Partly"]) head = "Everything that was asked for was collected."
        else if (bad) head = bad " item" (bad > 1 ? "s" : "") " could not be collected."
        else head = "All items were collected, " n["Partly"] " of them only partly."
        # ---- for programs
        printf "{\n \"report_type\": \"collection_report\",\n \"host\": %s, \"case\": %s, \"investigator\": %s, \"started\": %s, \"finished\": %s, \"root\": %s, \"mode\": %s, \"earlier_collection\": %s,\n \"counts\": {", j(meta["host"]), j(meta["case"]), j(meta["investigator"]), j(meta["started"]), j(now), (meta["root"] == 1 ? "true" : "false"), j(meta["mode"]), j(meta["earlier"]) > json
        for (i = 1; i <= c; i++) printf "%s\"%s\": %d", (i > 1 ? ", " : ""), order[i], n[order[i]] > json
        split(ENVIRON["CR_COMMANDS"], cm, "|")
        printf "},\n \"commands_recorded\": %s, \"commands_note\": %s,\n \"items\": [" , j(cm[1] == "" ? "yes or unknown" : cm[1]), j(cm[2]) > json
        for (i = 1; i <= items; i++) { x = ids[i]
            printf "%s\n  {\"id\": %s, \"group\": %s, \"name\": %s, \"status\": %s, \"files\": %d, \"size_kb\": %d, \"seconds\": %d, \"tries\": %d, \"from\": %s, \"reasons\": [", (i > 1 ? "," : ""), j(x), j(group[x]), j(name[x]), j(st[x]), files[x], kb[x], sec[x], tries[x], j(from[x]) > json
            q = split(reason[x], r, "\036"); first = 1
            for (k = 1; k <= q; k++) { split(r[k], p, "\037"); if (p[1] == "") continue; printf "%s{\"kind\": %s, \"text\": %s, \"fix\": %s}", (first ? "" : ", "), j(p[1]), j(p[2]), j(p[3]) > json; first = 0 }
            printf "]}" > json }
        print "\n ]\n}" > json
        # ---- for people
        o = html
        print "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src \047none\047; style-src \047unsafe-inline\047\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Collection report - " h(meta["host"]) "</title><style>" > o
        print "*{box-sizing:border-box}body{margin:0;background:#eef1f5;color:#1c2733;font:14.5px/1.5 \047Segoe UI\047,system-ui,sans-serif}main{max-width:1120px;margin:28px auto;background:#fff;border:1px solid #d5dbe3;border-top:6px solid #16324f;padding:36px 44px 48px}h1{font-size:28px;line-height:1.2;margin:0;color:#16324f}.sub{font-size:16px;color:#4d5b6b;margin:4px 0 0}p{margin:0 0 4px}.m{color:#566475}" > o
        print "body{counter-reset:s}h2{font-size:18px;color:#16324f;margin:36px 0 10px;padding-bottom:6px;border-bottom:1px solid #c9d1db;break-after:avoid}h2:before{counter-increment:s;content:counter(s) \047. \047}.box{background:#f6f8fa;border-left:3px solid #16324f;padding:12px 16px;margin-top:12px}.big{font-size:19px;font-weight:600;margin:0 0 12px}" > o
        print ".n{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));border:1px solid #d5dbe3}.n div{padding:12px 14px;border-right:1px solid #d5dbe3}.n div:last-child{border-right:0}.n b{display:block;font-size:26px;line-height:1.25;font-variant-numeric:tabular-nums}" > o
        print "table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid #e3e8ee;overflow-wrap:anywhere}th{background:#16324f;color:#fff;font-weight:600;font-size:13px}td.r,th.r{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}tr.g td{background:#eef2f6;font-weight:600;color:#16324f}table.d th{background:#f6f8fa;color:#4d5b6b;width:19%}table.d td{width:31%}table.s td{height:46px}" > o
        print ".t{display:inline-block;border-radius:3px;padding:1px 8px;font-size:13px;font-weight:600;white-space:nowrap}.Collected{background:#dff3e4;color:#14532d}.Partly{background:#fdf0d0;color:#7a4b00}.Failed,.NotStarted{background:#fbdcdc;color:#8b1a1a}.Skipped,.NotHere{background:#e8ecf1;color:#3d4a5a}" > o
        print "code{background:#eef2f6;border-radius:3px;padding:2px 6px;font:13px Consolas,monospace;overflow-wrap:anywhere}@media(max-width:760px){main{margin:0;padding:22px 16px}table{display:block;overflow-x:auto}}@media print{@page{size:A4;margin:14mm}body{background:#fff;font-size:11px;print-color-adjust:exact;-webkit-print-color-adjust:exact}main{border:0;margin:0;padding:0;max-width:none}tr{break-inside:avoid}}" > o
        print "</style></head><body><main>" > o; logo()
        print "<h1>Evidence Collection Report</h1><p class=\"sub\">" h(meta["host"]) ", case " h(meta["case"]) "</p>" > o
        print "<h2>Summary</h2><p class=\"big\">" head "</p><div class=\"n\">" > o
        for (i = 1; i <= c; i++) if (n[order[i]] || (order[i] != "NotStarted" && order[i] != "NotHere")) print "<div><b>" (n[order[i]] + 0) "</b>" tag(order[i]) "</div>" > o
        print "</div><p class=\"m\" style=\"margin-top:10px\">" (n["Collected"] + 0) " of the " applies " items that apply to this computer were collected in full.</p>" > o
        if (meta["root"] != 1) print "<p class=\"box\"><b>This collection ran without root rights.</b> Linux hides much of the evidence from normal users. Collect again as root if you can.</p>" > o
        if (ENVIRON["CR_COMMANDS"] != "") { split(ENVIRON["CR_COMMANDS"], cm, "|")
            print "<p class=\"box\"><b>This computer " (cm[1] == "off" ? "stopped recording" : "did not record") " which commands were run.</b> " h(cm[2]) " Commands of an attacker can then only be seen in shell histories, which are easy to delete, and in the traces they left in files, logs and running programs. If nothing was found, that does not mean nothing happened.</p>" > o }
        if (meta["earlier"] != "") print "<p class=\"box\">This is a repeat of an earlier collection. Items marked <b>first collection</b> are in <code>" h(meta["earlier"]) "</code>. Keep both folders together.</p>" > o
        print "<h2>Case and system</h2><table class=\"d\">" row("Case", meta["case"], "Investigator", meta["investigator"]) row("Computer", meta["host"], "Operating system", meta["os"]) row("Started", meta["started"], "Finished", now) row("Duration", (secs < 60 ? secs " s" : int(secs / 60 + 0.5) " min"), "Time zone of the computer", meta["tz"]) row("Collection", meta["mode"], "Root rights", (meta["root"] == 1 ? "Yes" : "No")) row("Evidence", tf " files, " size(tk), "Tool", "Linux DFIR Toolkit v" meta["version"]) "</table>" > o
        gap = 0
        if (bad || n["Partly"]) {
            print "<h2>Items not complete</h2><table><tr><th>Item</th><th>State</th><th>Why</th><th>What to do</th></tr>" > o
            for (z = 1; z <= 2; z++) for (i = 1; i <= items; i++) { x = ids[i]
                if (z == 1 ? !(st[x] == "Failed" || st[x] == "NotStarted") : st[x] != "Partly") continue
                f2 = fixes(x); if (x != "DISK" && (st[x] == "NotStarted" || (f2 != "" && f2 !~ /^<p>Nothing to collect again/))) gap++
                print "<tr><td><b>" h(name[x]) "</b><p class=\"m\">" h(what[x]) "</p></td><td>" tag(st[x]) (tries[x] > 1 ? "<p class=\"m\">tried " tries[x] " times</p>" : "") "</td><td>" (st[x] == "NotStarted" ? "<p>The collection stopped before it reached this item.</p>" : why(x, "fail part")) "</td><td>" f2 "</td></tr>" > o }
            print "</table>" > o }
        if (ENVIRON["CR_PATHS"] != "") print ENVIRON["CR_PATHS"] > o
        if (gap) print "<h2>Collecting the missing items</h2><div class=\"box\"><p>Fix the cause first. Then run this on the same computer. It collects only the missing items into a new folder; this folder stays as it is.</p><p><code>sudo ./collect.sh --recollect \047" h(ENVIRON["CR_DIR"]) "\047</code></p><p class=\"m\">With the USB kit: start it again and choose option 4.</p></div>" > o
        print "<h2>Order of collection</h2><p class=\"m\">What disappears first was taken first, as NIST SP 800-86 (5.2.1.3) and RFC 3227 (2.1) advise.</p><table><tr><th class=\"r\">Step</th><th>What</th><th class=\"r\">Items run</th><th>Began (UTC)</th></tr>" > o
        for (g = 1; g <= 7; g++) { cnt = 0; t = ""
            for (i = 1; i <= items; i++) { x = ids[i]; z = (x in stage) ? stage[x] : 5; if (z != g || began[x] == "") continue; cnt++; if (t == "" || began[x] < t) t = began[x] }
            print "<tr><td class=\"r\">" g "</td><td>" sname[g] "</td><td class=\"r\">" (cnt ? cnt : "-") "</td><td>" (t == "" ? "not run" : h(t)) "</td></tr>" > o }
        print "</table>" > o
        if (n["Skipped"] || n["NotHere"]) {
            print "<h2>Items left out</h2><table><tr><th>Item</th><th>State</th><th>Why</th></tr>" > o
            nk = 0
            for (i = 1; i <= items; i++) { x = ids[i]; if (st[x] != "Skipped" && st[x] != "NotHere") continue
                k = tag(st[x]) "</td><td>" why(x, "fail here"); if (!(k in same)) { keys[++nk] = k; same[k] = h(name[x]) } else same[k] = same[k] ", " h(name[x]) }
            for (i = 1; i <= nk; i++) print "<tr><td style=\"width:50%\">" same[keys[i]] "</td><td>" keys[i] "</td></tr>" > o
            print "</table>" > o }
        print "<h2>All items</h2><table><colgroup><col style=\"width:32%\"><col style=\"width:16%\"><col style=\"width:7%\"><col style=\"width:9%\"><col style=\"width:8%\"><col></colgroup><tr><th>Item</th><th>State</th><th class=\"r\">Files</th><th class=\"r\">Size</th><th class=\"r\">Time</th><th>Good to know</th></tr>" > o
        for (g = 1; g <= ng; g++) { print "<tr class=\"g\"><td colspan=\"6\">" h(groups[g]) "</td></tr>" > o
            for (i = 1; i <= items; i++) { x = ids[i]; if (group[x] != groups[g]) continue
                print "<tr><td>" h(name[x]) "<p class=\"m\">" h(what[x]) "</p></td><td>" tag(st[x]) (from[x] != "" ? "<p class=\"m\">" h(from[x]) "</p>" : "") "</td><td class=\"r\">" (files[x] > 0 ? files[x] : "") "</td><td class=\"r\">" size(kb[x]) "</td><td class=\"r\">" (tries[x] > 0 ? sec[x] " s" : "") "</td><td class=\"m\">" why(x, "info") "</td></tr>" > o } }
        print "</table><h2>Integrity</h2><p>The SHA-256 value of each result file is in <code>COLLECTION_MANIFEST_" h(meta["case"]) ".txt</code>. With <code>--archive</code>, <code>SHA256SUMS_" h(meta["case"]) ".txt</code> lists every file of the evidence folder.</p><h2>Notes</h2><p><b>Collected</b> means that the tool read this place and saved what was there. It does not mean that something bad was found.</p><p>Data that was overwritten, or that was only in the memory before the last restart, cannot be collected by any tool.</p><p>This report describes the collection only. Findings are in the analysis report.</p><h2>Handover</h2><table class=\047s\047><tr><th style=\047width:20%\047></th><th>Name</th><th>Signature</th><th>Date and time</th></tr><tr><td>Collected by</td><td>" h(meta["investigator"]) "</td><td></td><td></td></tr><tr><td>Received by</td><td></td><td></td><td></td></tr></table><p style=\047text-align:right;font-size:11px;margin:20px 0 0;opacity:.8\047>Developed by <a href=\047https://subashjaganathan.github.io/\047 target=\047_blank\047 rel=\047noopener noreferrer\047 style=\047color:inherit\047>Subash J</a></p></main></body></html>" > o
        # ---- for the screen
        if (ENVIRON["CR_COMMANDS"] != "") { split(ENVIRON["CR_COMMANDS"], cm, "|"); print "  Commands   : NOT RECORDED on this computer. " cm[2] }
        printf "  Collected  : %d in full | %d partly | %d failed | %d skipped | %d not on this computer\n", n["Collected"], n["Partly"], bad, n["Skipped"], n["NotHere"]
        for (i = 1; i <= items; i++) { x = ids[i]; if (st[x] != "Failed" && st[x] != "NotStarted" && st[x] != "Partly") continue
            q = split(reason[x], r, "\036"); t = (st[x] == "NotStarted") ? "The collection stopped before it reached this item." : ""; for (k = 1; k <= q && t == ""; k++) { split(r[k], p, "\037"); if (p[1] == "fail" || p[1] == "part") t = p[2] }
            print "    " (st[x] == "Partly" ? "~" : "x") " " name[x] ": " t }
    }' "$CR_TSV"
}
