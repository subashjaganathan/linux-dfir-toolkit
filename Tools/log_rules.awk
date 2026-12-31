# log_rules.awk - checks events against the Sigma rules in hawk_rules_linux.tsv
# Works with gawk, mawk and busybox awk. Run with LC_ALL=C. Nothing in an event is ever run.
#
#   awk -v rules=Tools/hawk_rules_linux.tsv -f log_rules.awk events
#
# events:  kind[,kind]  <tab>  when  <tab>  source  <tab>  text to show  <tab>  field \002 value \001 field \002 value ...
#          when is "at:SECONDS", "log:LINE", "pid:NUMBER" or empty (see _event_time in lib_common.sh)
# result:  level, id, techniques, title, other explanations, author, matches, earliest and latest second,
#          first and last log line, process, examples (source \002 text, separated by \001)
#
# Tools/hawk_logs.py is the same engine in Python; test/test_log_rules.sh compares both.

function trim(s) { sub(/[ \t\r\n]+$/, "", s); sub(/^[ \t\r\n]+/, "", s); return s }

function load(   line, p, n, i, c, k, id, item) {
    while ((getline line < rules) > 0) {
        if (substr(line, 1, 1) == "#" || line == "") continue
        split(line, p, "\t"); nr++
        level[nr] = p[2]; sid[nr] = p[3]; tech[nr] = p[4]; title[nr] = p[5]; fp[nr] = p[6]; author[nr] = p[7]
        of_kind[p[1]] = of_kind[p[1]] " " nr
        n = split(p[8], item, "\001"); len[nr] = n
        for (i = 1; i <= n; i++) {
            c = item[i]
            if (c == "&" || c == "|" || c == "!") { code[nr, i] = c; continue }
            if (!(c in leaf)) {
                leaf[c] = ++nl; k = split(c, id, "\002"); how[nl] = id[1]; field[nl] = id[2]; tests[nl] = k - 2
                for (k = 3; k <= tests[nl] + 2; k++) { op[nl, k - 2] = substr(id[k], 1, 1); text[nl, k - 2] = substr(id[k], 2) }
            }
            code[nr, i] = leaf[c]
        }
    }
    close(rules)
}

# plain text pieces with gaps between them; an empty first or last piece means that end is open
function glob(t, s,   n, i, p, at) {
    n = split(t, p, "\003")
    if (p[1] != "") { if (substr(s, 1, length(p[1])) != p[1]) return 0; s = substr(s, length(p[1]) + 1) }
    for (i = 2; i < n; i++) { if (p[i] == "") continue; at = index(s, p[i]); if (!at) return 0; s = substr(s, at + length(p[i])) }
    return p[n] == "" || (length(s) >= length(p[n]) && substr(s, length(s) - length(p[n]) + 1) == p[n])
}

function check(o, t, v, s,   n) {
    n = length(t)
    if (o == "c") return index(s, t) > 0
    if (o == "q") return s == t || trim(s) == t
    if (o == "s") return substr(s, 1, n) == t
    if (o == "e") { if (length(s) >= n && substr(s, length(s) - n + 1) == t) return 1; s = trim(s); return length(s) >= n && substr(s, length(s) - n + 1) == t }
    if (o == "g") return glob(t, s)
    if (o == "r") return s ~ t
    if (o == "p") return v ~ t
    if (o == "a") return 1
    return 0
}

function test(l,   f, v, s, i, all) {
    f = field[l]
    if (f == "*") {
        if (!has_every) { every = shown_line; if (every == "") for (i = 1; i <= nf; i++) if (name[i] != "Computer" && name[i] != "node") every = every F[name[i]] "\n"; every_low = tolower(every); has_every = 1 }
        v = every; s = every_low
    } else {
        if (how[l] == "n") return !(f in F)
        if (!(f in F)) return 0
        if (how[l] == "x") return 1
        v = F[f]; if (!(f in LOW)) LOW[f] = tolower(v); s = LOW[f]
    }
    all = how[l] == "&" || how[l] == "R"
    for (i = 1; i <= tests[l]; i++) if (check(op[l, i], text[l, i], v, s)) { if (!all) return 1 } else if (all) return 0
    return all
}

function matches(r,   i, c, d) {
    d = 0
    for (i = 1; i <= len[r]; i++) {
        c = code[r, i]
        if (c == "&") { d--; st[d] = st[d] && st[d + 1] }
        else if (c == "|") { d--; st[d] = st[d] || st[d + 1] }
        else if (c == "!") st[d] = !st[d]
        else { if (stamp[c] != NR) { stamp[c] = NR; got[c] = test(c) } st[++d] = got[c] }
    }
    return st[1]
}

# Can this rule match at all for an audit record of this type? Every other field counts as unknown (2).
function possible(r,   i, c, d) {
    d = 0
    for (i = 1; i <= len[r]; i++) {
        c = code[r, i]
        if (c == "&") { d--; st[d] = (st[d] == 0 || st[d + 1] == 0) ? 0 : (st[d] == 1 && st[d + 1] == 1) ? 1 : 2 }
        else if (c == "|") { d--; st[d] = (st[d] == 1 || st[d + 1] == 1) ? 1 : (st[d] == 0 && st[d + 1] == 0) ? 0 : 2 }
        else if (c == "!") { if (st[d] != 2) st[d] = 1 - st[d] }
        else st[++d] = field[c] == "type" ? test(c) : 2
    }
    return st[1] != 0
}

function note(r, w,   s, ex) {
    count[r]++
    if (substr(w, 1, 3) == "at:") { s = substr(w, 4) + 0; if (!(r in lo) || s < lo[r]) lo[r] = s; if (!(r in hi) || s > hi[r]) hi[r] = s }
    else if (substr(w, 1, 4) == "log:") { if (!(r in l1)) l1[r] = substr(w, 5, 200); l2[r] = substr(w, 5, 200) }
    else if (substr(w, 1, 4) == "pid:") pid[r] = substr(w, 5)
    ex = $3 "\002" substr($4, 1, 400)
    if (shown[r] < 5 && !((r, ex) in seen)) { seen[r, ex] = 1; shown[r]++; examples[r] = examples[r] (examples[r] == "" ? "" : "\001") ex }
}

BEGIN { FS = "\t"; load() }

{
    # The same command again: the answer is known.
    same = index($1, "process_creation") ? $1 "\t" $5 : ""
    if (same != "" && (same in known)) { n = split(known[same], hits, " "); for (i = 1; i <= n; i++) note(hits[i], $2); next }
    split("", F); split("", LOW); has_every = 0; every = ""
    shown_line = $1 ~ /^(process_creation|file_event|file_access|auditd)/ ? "" : $4
    nf = split($5, pair, "\001")
    for (i = 1; i <= nf; i++) { k = index(pair[i], "\002"); name[i] = substr(pair[i], 1, k - 1); F[name[i]] = substr(pair[i], k + 1) }
    found = ""; nk = split($1, kind, ",")
    for (j = 1; j <= nk; j++) {
        k = kind[j]
        if (k == "auditd") {
            k = k " " F["type"]
            if (!(k in of_kind)) { of_kind[k] = ""; m = split(of_kind["auditd"], cand, " "); for (i = 1; i <= m; i++) if (possible(cand[i])) of_kind[k] = of_kind[k] " " cand[i] }
        }
        m = split(of_kind[k], cand, " ")
        for (i = 1; i <= m; i++) if (matches(cand[i])) { found = found " " cand[i]; note(cand[i], $2) }
    }
    if (same != "") known[same] = found
}

END {
    n = split("critical high medium low", order, " ")
    for (j = 1; j <= n; j++) for (r = 1; r <= nr; r++) if (level[r] == order[j] && count[r])
        printf "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", level[r], sid[r], tech[r], title[r], fp[r], author[r], count[r],
            (r in lo) ? sprintf("%d", lo[r]) : "", (r in hi) ? sprintf("%d", hi[r]) : "", l1[r], l2[r], pid[r], examples[r]
}
