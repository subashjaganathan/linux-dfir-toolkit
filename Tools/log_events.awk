# log_events.awk - turns logs and shell histories into the events log_rules.awk reads
#   awk -v what=audit|text|history|proc [-v user=NAME -v source=TEXT] -f log_events.awk FILE
# Run with LC_ALL=C. Works with gawk, mawk and busybox awk.

function clean(s) { gsub(/[\001\002\t\r\n]/, " ", s); return s }
function add(f, k, v) { return f (f == "" ? "" : "\001") k "\002" clean(v) }
function event(kinds, when, src, show, f) { printf "%s\t%s\t%s\t%s\t%s\n", kinds, clean(when), src, substr(clean(show), 1, 600), substr(f, 1, 20000) }

# audit writes values with spaces as hex
function unhex(v,   i, n, out, c) {
    if (v ~ /^".*"$/ || v ~ /^'.*'$/) return substr(v, 2, length(v) - 2)
    n = length(v)
    if (n < 6 || n % 2 || v !~ /^[0-9A-F]+$/ || v !~ /[A-F]|20|2F/) return v
    if (n > 8000) n = 8000
    for (i = 1; i < n; i += 2) {
        c = 16 * (index(H, substr(v, i, 1)) - 1) + index(H, substr(v, i + 1, 1)) - 1
        if (c == 0) c = 32
        if (c < 32 && c != 9 && c != 10) return v
        out = out sprintf("%c", c)
    }
    return out
}
function pairs(s, kind,   k, v, p) {
    while (match(s, /[A-Za-z][A-Za-z0-9_-]*=("[^"]*"|'[^']*'|[^ ]+)/)) {
        p = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
        k = substr(p, 1, index(p, "=") - 1); v = substr(p, index(p, "=") + 1)
        if (k == "msg" && v ~ /^'/) inner = substr(v, 2, length(v) - 2)
        if (k in V) continue
        if (kind != "EXECVE" && k ~ /^(arch|syscall|items|pid|ppid|success|exit|a0|a1|a2|a3)$/) gsub(/"/, "", v)
        else v = unhex(v)
        V[k] = v; keys[++nk] = k
    }
}
# Lowest bits of a hexadecimal number, as audit writes the arguments of a system call
function bits(h,   n, i, v) { h = toupper(h); n = length(h); for (i = (n > 4 ? n - 3 : 1); i <= n; i++) v = v * 16 + index(H, substr(h, i, 1)) - 1; return v }
function has(v, bit) { return int(v / bit) % 2 }
# What a system call did to the file it names: read, write (with append or empty), create, delete, change. Empty: not a file call.
function action(type,   s, m) {
    if (sc_ok == "no") return ""
    s = (arch == "c000003e") ? X64[nr] : (arch == "c00000b7") ? ARM[nr] : (arch == "40000003") ? X86[nr] : ""
    if (s == "") return ""
    if (type == "CREATE") return "create"
    if (type == "DELETE") return "delete"
    if (s == "other") return "change"
    if (s == "empty") return "empty"
    m = bits(s == "a1" ? sa1 : sa2)
    if (has(m, 512)) return "empty"
    if (m % 4 == 0) return "read"
    return has(m, 1024) ? "append" : "write"
}
function full(p) { if (p !~ /^\// && cwd ~ /^\// && p != "") { sub(/^\.\//, "", p); p = (cwd == "/" ? "" : cwd) "/" p } return p }
function flush(   f, i, c, w) {
    if (argc) {
        c = ""; for (i = 0; i < argc; i++) c = c (i ? " " : "") A[i]
        f = add("", "CommandLine", c); f = add(f, "Image", exe != "" ? exe : A[0]); f = add(f, "User", uid); f = add(f, "CurrentDirectory", cwd); f = add(f, "LogonId", auid)
        event("process_creation", "at:" sec, "audit log", c, f)
    }
    for (i = 1; i <= made; i++) {
        c = full(P[i])
        if (PT[i] == "CREATE") { f = add("", "TargetFilename", c); f = add(f, "Image", exe); event("file_event", "at:" sec, "audit log", exe " made " c, f) }
        w = argc ? "" : action(PT[i])
        if (w == "") continue
        f = add("", "TargetFilename", c); f = add(f, "Image", exe); f = add(f, "Action", w); f = add(f, "User", uid); f = add(f, "LogonId", auid)
        event("file_access", "at:" sec, "audit log", exe " " DID[w] " " c, f)
    }
    split("", A); argc = made = 0; exe = uid = auid = cwd = arch = nr = sa1 = sa2 = sc_ok = ""
}

# "> file" and ">> file" change a file without any program that a log would show.
function redirect(line, i, when, who, src, all,   add_to, c, q, t, f) {
    if (substr(line, i + 1, 1) == ">") { add_to = 1; i++ }
    if (substr(line, i + 1, 1) ~ /[&(]/) return
    if (substr(line, i + 1, 1) == "|") i++
    while (substr(line, i + 1, 1) == " ") i++
    for (i++; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (q != "") { if (c == q) q = ""; else t = t c; continue }
        if (c == "\"" || c == "'") { q = c; continue }
        if (c ~ /[ \t;|&<>()]/) break
        t = t c
    }
    if (home != "") { sub(/^~\//, home "/", t); sub(/^\$\{?HOME\}?\//, home "/", t) }
    if (t !~ /^\// || t ~ /^\/dev\//) return
    f = add("", "TargetFilename", t); f = add(f, "Image", "/usr/bin/bash"); f = add(f, "Action", add_to ? "append" : "empty"); f = add(f, "User", who)
    event("file_access", when, src, all, f)
}
# One history line can hold several commands. The folder of a program is not in a history: /usr/bin is assumed.
function commands(line, when, who, src,   c, i, n, ch, q, part) {
    n = length(line); if (n > 4000) n = 4000
    q = ""; part = ""
    for (i = 1; i <= n; i++) {
        ch = substr(line, i, 1)
        if (q != "") { if (ch == q) q = ""; part = part ch; continue }
        if (ch == "\\") { part = part ch substr(line, ++i, 1); continue }
        if (ch == "\"" || ch == "'") { q = ch; part = part ch; continue }
        if (ch == ">" && substr(line, i - 1, 1) != ">" && (i == 1 || substr(line, i - 1, 1) !~ /[2&]/)) redirect(line, i, when, who, src, line)
        if (ch == "|" || ch == ";" || (ch == "&" && substr(line, i + 1, 1) == "&")) { one(part, when, who, src, line); part = ""; if (substr(line, i + 1, 1) == ch) i++; continue }
        part = part ch
    }
    one(part, when, who, src, line)
}
function one(c, when, who, src, line,   w, f, u) {
    sub(/^[ \t]+/, "", c); sub(/[ \t]+$/, "", c)
    u = who
    while (match(c, /^([A-Za-z_][A-Za-z0-9_]*=[^ ]*|sudo([ ]+-[A-Za-z]+)*|nohup|time|exec|then|do|else|\(|\{)[ \t]+/)) { if (c ~ /^sudo/) u = "root"; c = substr(c, RLENGTH + 1) }
    if (c == "" || c ~ /^#/) return
    w = c; sub(/[ \t].*/, "", w); gsub(/["'\\]/, "", w)
    if (w !~ /\//) w = "/usr/bin/" w
    f = add("", "CommandLine", c); f = add(f, "Image", w); f = add(f, "User", u)
    event("process_creation", when, src, line, f)
}

BEGIN {
    H = "0123456789ABCDEF"
    # number of the system call -> argument that holds the open mode, or what the call does
    n = split("2:a1 257:a2 85:empty 76:empty 82:other 264:other 316:other 87:other 263:other 86:other 265:other 88:other 266:other 90:other 268:other 452:other 92:other 94:other 260:other 188:other 189:other", W, " "); for (i = 1; i <= n; i++) { split(W[i], w, ":"); X64[w[1]] = w[2] }
    n = split("56:a2 45:empty 38:other 276:other 35:other 37:other 36:other 53:other 452:other 54:other 5:other 6:other", W, " "); for (i = 1; i <= n; i++) { split(W[i], w, ":"); ARM[w[1]] = w[2] }
    n = split("5:a1 295:a2 8:empty 92:empty 193:empty 38:other 302:other 353:other 10:other 301:other 9:other 303:other 83:other 304:other 15:other 306:other 182:other 212:other 298:other 226:other 227:other", W, " "); for (i = 1; i <= n; i++) { split(W[i], w, ":"); X86[w[1]] = w[2] }
    split("", W); split("", w)
    DID["read"] = "read"; DID["write"] = "changed"; DID["append"] = "added to"; DID["empty"] = "emptied"; DID["create"] = "made"; DID["delete"] = "deleted"; DID["change"] = "changed the entry of"
}

what == "audit" {
    if (!match($0, /type=[^ ]+ msg=audit\([0-9]+(\.[0-9]+)?:[0-9]+\):/)) next
    head = substr($0, RSTART, RLENGTH); rest = substr($0, RSTART + RLENGTH); gsub(/\035/, " ", rest)
    kind = head; sub(/^type=/, "", kind); sub(/ .*/, "", kind)
    t = head; sub(/.*\(/, "", t); s = t; sub(/[.:].*/, "", s); sub(/^[^:]*:/, "", t); sub(/\).*/, "", t)
    if (t != serial) { flush(); serial = t }
    sec = s
    split("", V); nk = 0; inner = ""; pairs(rest, kind); if (inner != "") pairs(inner, kind)
    f = add("", "type", kind); for (i = 1; i <= nk; i++) f = add(f, keys[i], V[keys[i]])
    event("auditd,any", "at:" sec, "audit log", $0, f)
    if (kind == "SYSCALL") { exe = V["exe"]; uid = ("UID" in V) ? V["UID"] : V["uid"]; auid = V["auid"]; arch = V["arch"]; nr = V["syscall"]; sa1 = V["a1"]; sa2 = V["a2"]; sc_ok = V["success"] }
    else if (kind == "CWD") cwd = V["cwd"]
    else if (kind == "EXECVE") { for (i = 1; i <= nk; i++) if (keys[i] ~ /^a[0-9]+$/) { n = substr(keys[i], 2) + 0; if (n < 2000) { A[n] = V[keys[i]]; if (n >= argc) argc = n + 1 } } }
    else if (kind == "PATH" && V["nametype"] ~ /^(CREATE|DELETE|NORMAL)$/) { P[++made] = V["name"]; PT[made] = V["nametype"] }
    next
}

what == "text" {
    # program name of "Dec  3 10:11:12 host prog[1]:" and of "2026-12-03T10:11:12+00:00 host prog[1]:"
    n = split($0, w, " "); prog = ""
    if ($0 ~ /^[A-Z][a-z][a-z] +[0-9]+ [0-9][0-9]:/) prog = w[5]; else if ($0 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/) prog = w[3]
    sub(/[:\[].*/, "", prog); prog = tolower(prog)
    k = "syslog,any"
    if (prog ~ /ssh|sudo|su$|login|pkexec|polkit|useradd|passwd/) k = k ",auth"
    if (prog ~ /sshd/) k = k ",sshd"
    if (prog ~ /cron/) k = k ",cron"
    if (prog ~ /clam/) k = k ",clamav"
    if (prog ~ /vsft/) k = k ",vsftpd"
    if (prog ~ /guac/) k = k ",guacamole"
    f = ""
    if (prog ~ /sudo/) {
        k = k ",sudo"; s = $0
        while (match(s, /[A-Za-z_]+=[^;]+/)) { p = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH); v = substr(p, index(p, "=") + 1); sub(/ +$/, "", v); f = add(f, substr(p, 1, index(p, "=") - 1), v) }
        if (match($0, /COMMAND=.*/)) one(substr($0, RSTART + 8), "log:" $0, "root", source, $0)
    }
    event(k, "log:" $0, source, $0, f)
    next
}

what == "history" {
    if (home == "") { home = source; sub(/^history /, "", home); sub(/\/[^\/]*$/, "", home); sub(/\/\.local\/share\/fish$/, "", home) }
    if (/^#[0-9]+$/) { t = substr($0, 2); next }
    if (/^- cmd: /)  { c = substr($0, 8); next }                       # fish: the time follows
    if (/^ +when: [0-9]+$/) { event("any", "at:" $2, source, c, ""); commands(c, "at:" $2, user, source); c = ""; next }
    if (match($0, /^: [0-9]+:[0-9]+;/)) { t = substr($0, 3); sub(/:.*/, "", t); $0 = substr($0, RLENGTH + 1) }   # zsh
    if ($0 !~ /^[ \t]*(#|$)/) { event("any", t == "" ? "" : "at:" t, source, $0, ""); commands($0, t == "" ? "" : "at:" t, user, source) }
    t = ""
    next
}

# "E pid exe", "D pid cwd", then "P pid ppid user args"; own is the list of processes of this toolkit
what == "proc" {
    k = $1; p = $2
    if (k == "E" || k == "D") { v = $0; sub(/^[ED] [0-9]+ /, "", v); if (k == "E") X[p] = v; else W[p] = v; next }
    if (k != "P") next
    v = $0; sub(/^P +[0-9]+ +[0-9]+ +[^ ]+ +/, "", v)
    up[p] = $3; who[p] = $4; arg[p] = v; list[++np] = p
}
END {
    if (what == "audit") flush()
    if (what == "proc") {
        for (p = me; p > 1 && (p in arg); p = up[p]) { mine[p] = 1; if (arg[p] ~ /collect\.sh/) break }
        for (i = 1; i <= np; i++) {
            p = list[i]; own = 0; n = 0
            for (q = p; q > 1 && (q in arg) && n++ < 64; q = up[q]) if (q in mine) own = 1
            if (own || arg[p] ~ /^\[.*\]$/) continue
            v = arg[p]; sub(/ .*/, "", v)
            f = add("", "CommandLine", arg[p]); f = add(f, "Image", (p in X) ? X[p] : v); f = add(f, "User", who[p])
            if (p in W) f = add(f, "CurrentDirectory", W[p])
            q = up[p]; if (q in arg) { f = add(f, "ParentCommandLine", arg[q]); if (q in X) f = add(f, "ParentImage", X[q]) }
            event("process_creation", "pid:" p, "running program " p, arg[p], f)
        }
    }
}
