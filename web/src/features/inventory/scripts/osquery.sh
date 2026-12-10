#!/bin/sh
# Vedette installer for Linux (one command for every common distribution). Served by your Vedette box: @@BOX@@
# Where osquery runs (glibc with dpkg or rpm: Debian, Ubuntu, RHEL, Rocky, Alma, Fedora, Amazon Linux, SUSE; x86_64 or arm64) it installs osquery.
# Where it cannot (Alpine and other musl systems, Arch, other architectures) it installs a small package reporter instead: a shell script that
# enrols with the same token, takes its schedule from the box like osquery does, and sends the operating system, hardware, network addresses,
# running kernel, listening ports and installed packages (apk, pacman, dpkg or rpm) to the same box endpoints.
# Run as root. Safe to run again: it upgrades or repairs. Remove everything with: --uninstall
# What the osquery path does, in order:
#   1. writes the Vedette box CA certificate (embedded below) to /etc/osquery/vedette-ca.pem
#   2. downloads osquery @@VERSION@@ and SHA256SUMS from the box (the box mirrors the official osquery release; servers need no Internet),
#      checks the SHA-256 of the package, installs it with dpkg or rpm (chosen by what this machine has, not by its name)
#   3. writes the enroll secret (mode 600) and /etc/osquery/osquery.flags; with a token this machine does not hold yet, it first removes
#      osquery's database (/var/osquery/osquery.db: the old node key and unsent results) so that the machine enrols under the new token
#   4. enables and starts the osqueryd service (systemd, else the SysV init script), then waits until this machine has enrolled (not for its first report, due within a few minutes) and exits 0
# What the reporter path does: writes the box CA, the enrol secret (mode 600) and the reporter (/usr/local/sbin/vedette-reporter), schedules
# it every five minutes (systemd timer, else cron.d, else busybox crond), and runs it once (it enrols, then sends its full report). Each run
# asks the box for its schedule; the full report goes when the box asks for it, when packages or the kernel changed, and at least hourly.
set -eu
umask 022 # files this installer writes do not depend on root's umask; secrets are written in their own 077 subshell
BOX='@@BOX@@'
OSQ_VERSION='@@VERSION@@'
TOKEN=''
ACTION=install
while [ $# -gt 0 ]; do
  case "$1" in
    --token) TOKEN="$2"; shift 2 ;;
    --uninstall) ACTION=uninstall; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "Run as root (for example: sudo sh $0 ...)." >&2; exit 1; }
DIR=/etc/osquery
CA=$DIR/vedette-ca.pem
DB=/var/osquery/osquery.db # osqueryd's default --database_path: its node key and its unsent results

# Service manager, by capability: systemd only when it is the running init (not merely installed), else the SysV init script that both
# osquery packages ship (/etc/init.d/osqueryd, run directly: Rocky and others have no 'service' command). That script needs ps and
# pkill (checked on debian:12 and rockylinux:9 with the real packages: status exits 0 while running and 7 when stopped, stop exits 0
# when not running; without procps its stop hangs), so SysV is used only where both exist.
SYSV=/etc/init.d/osqueryd
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then INIT=systemd
elif [ -d /etc/init.d ] && command -v ps >/dev/null 2>&1 && command -v pkill >/dev/null 2>&1; then INIT=sysv
else INIT=none; fi
svc_known() { if [ "$INIT" = systemd ]; then systemctl cat osqueryd >/dev/null 2>&1; else [ -x "$SYSV" ]; fi; }
# Stopping something that is not running is not a failure (set -e): a SysV stop may exit non-zero then; it fails only if osqueryd still runs.
svc_stop() { if [ "$INIT" = systemd ]; then systemctl stop osqueryd; else "$SYSV" stop >/dev/null 2>&1 || ! svc_active; fi; }
# An osqueryd is Vedette's when this installer wrote its CA, or its flags point at this box.
osq_ours() { [ -f "$CA" ] || { [ -f "$DIR/osquery.flags" ] && grep -q "^--tls_hostname=${BOX#https://}\$" "$DIR/osquery.flags"; }; }
svc_disable_stop() {
  if [ "$INIT" = systemd ]; then systemctl disable --now osqueryd 2>/dev/null || true
  else
    "$SYSV" stop >/dev/null 2>&1 || true
    if command -v update-rc.d >/dev/null 2>&1; then update-rc.d -f osqueryd remove >/dev/null 2>&1 || true
    elif command -v chkconfig >/dev/null 2>&1; then chkconfig osqueryd off >/dev/null 2>&1 || true; fi
  fi
}
svc_enable_restart() {
  if [ "$INIT" = systemd ]; then
    # A crashed osqueryd comes back by itself. The drop-in is read back from systemd, and the install fails if it did not apply.
    mkdir -p /etc/systemd/system/osqueryd.service.d
    printf '[Service]\nRestart=on-failure\nRestartSec=10\n' > /etc/systemd/system/osqueryd.service.d/vedette-restart.conf
    systemctl daemon-reload
    [ "$(systemctl show -p Restart osqueryd 2>/dev/null)" = Restart=on-failure ] || { echo "systemd did not apply Restart=on-failure to osqueryd (see /etc/systemd/system/osqueryd.service.d/vedette-restart.conf); osquery is installed but was not started, because it would not come back after a crash." >&2; exit 1; }
    systemctl enable --quiet osqueryd; systemctl restart osqueryd; return
  fi
  if command -v update-rc.d >/dev/null 2>&1; then update-rc.d osqueryd defaults >/dev/null 2>&1 || true
  elif command -v chkconfig >/dev/null 2>&1; then chkconfig osqueryd on >/dev/null 2>&1 || true; fi
  "$SYSV" restart >/dev/null 2>&1
}
svc_active() { if [ "$INIT" = systemd ]; then systemctl is-active --quiet osqueryd; else "$SYSV" status >/dev/null 2>&1; fi; }

RDIR=/etc/vedette-reporter
RSTATE=/var/lib/vedette-reporter
RBIN=/usr/local/sbin/vedette-reporter
CRON_D=/etc/cron.d/vedette-reporter
BB_CRON=/etc/crontabs/root
# Takes this installer's line out of the busybox crontab. A grep that finds nothing (exit 1) is fine; a grep that fails (exit 2) must never
# leave root's crontab empty, so the file is replaced only after grep ran.
cron_strip() {
  rc=0; grep -v '# vedette-reporter$' "$BB_CRON" > "$BB_CRON.vedette-new" || rc=$?
  if [ "$rc" -le 1 ]; then cat "$BB_CRON.vedette-new" > "$BB_CRON"; fi
  rm -f "$BB_CRON.vedette-new"
  [ "$rc" -le 1 ]
}
# The reporter's schedule is removed wherever it was put (also when the machine has since changed init).
reporter_remove() {
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then systemctl disable --now vedette-reporter.timer >/dev/null 2>&1 || true; fi
  rm -f /etc/systemd/system/vedette-reporter.timer /etc/systemd/system/vedette-reporter.service "$CRON_D" "$RBIN"
  if [ -f "$BB_CRON" ]; then cron_strip || true; fi
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
  rm -rf "$RDIR" "$RSTATE"
}

if [ "$ACTION" = uninstall ]; then
  reporter_remove
  [ "$INIT" = none ] || svc_disable_stop
  rm -f /etc/systemd/system/osqueryd.service.d/vedette-restart.conf
  rmdir /etc/systemd/system/osqueryd.service.d 2>/dev/null || true
  if [ "$INIT" = systemd ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
  if command -v dpkg >/dev/null 2>&1 && dpkg -s osquery >/dev/null 2>&1; then dpkg -r osquery 2>/dev/null || true
  elif command -v rpm >/dev/null 2>&1; then rpm -e osquery 2>/dev/null || true; fi
  rm -f "$DIR/osquery.flags" "$DIR/enroll.secret" "$CA"
  rm -rf "$DB"
  echo "osquery, the package reporter and the Vedette settings were removed from this machine."
  exit 0
fi

# The package reporter: for systems osquery cannot run on. It needs a way to run every five minutes (systemd, cron.d or busybox crond) and curl
# (installed with apk where it is missing: Alpine has none by default); everything else it uses is in busybox and coreutils.
install_reporter() {
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then SCHED=systemd
  elif [ -d /etc/cron.d ]; then SCHED=cron.d
  elif [ -d /etc/crontabs ]; then SCHED=busybox
  else echo "Cannot install the package reporter on ${OS_NAME}: no scheduler found (systemd, /etc/cron.d or /etc/crontabs). Install cron and run this command again." >&2; return 1; fi
  if ! command -v curl >/dev/null 2>&1; then
    if command -v apk >/dev/null 2>&1; then
      echo "Installing curl with apk (the reporter needs curl to talk to the box over TLS; this needs access to your apk repositories)..."
      apk add --no-cache curl >/dev/null 2>&1 || { echo "apk could not install curl: install curl and run this command again." >&2; return 1; }
    else echo "Cannot install the package reporter on ${OS_NAME}: 'curl' is required and is not installed." >&2; return 1; fi
  fi
  for NEED in awk sed grep mktemp ip; do
    command -v "$NEED" >/dev/null 2>&1 || { echo "Cannot install the package reporter on ${OS_NAME}: '$NEED' is required and is not installed." >&2; return 1; }
  done
  # With a token this machine does not hold yet the reporter's node key is dropped, so that it enrols under the new token.
  if [ "$(cat "$RDIR/enroll.secret" 2>/dev/null || true)" != "$TOKEN" ]; then rm -f "$RSTATE/node-key"; fi
  # osquery and the reporter never both enrol this machine: the box keeps one node per host name, so each enrolment would replace the other's.
  mkdir -p "$RDIR" "$RSTATE" "$RDIR/capath" /usr/local/sbin
  chmod 700 "$RDIR" "$RSTATE"
  chmod 755 "$RDIR/capath"
  cat > "$RDIR/ca.pem" <<'VEDETTE_CA'
@@CA@@
VEDETTE_CA
  chmod 644 "$RDIR/ca.pem"
  printf '%s\n' "$BOX" > "$RDIR/box"
  printf '%s\n' "$HOSTID" > "$RDIR/host-id"
  ( umask 077; printf '%s\n' "$TOKEN" > "$RDIR/enroll.secret" )
  RTMP=$(mktemp "$RBIN.XXXXXX") # created exclusively in the target directory: no name another user can plant a link at
  cat > "$RTMP" <<'VEDETTE_REPORTER'
#!/bin/sh
# Vedette package reporter. Installed by the Vedette install command on Linux systems osquery cannot run on (Alpine and other musl
# systems, Arch, other architectures). It enrols with the box like an osquery node and is driven by the box like one: the system's
# scheduler runs it every five minutes, and each run first asks the box for its schedule (the config call). A full report (the operating
# system, hardware, network addresses, running kernel, listening ports and installed packages: apk, pacman, dpkg or rpm) goes to the box's
# osquery endpoints when the box asks for one (a first report, a person's "ask now", a list it wants again), when the package database
# or the running kernel changed, and at least once an hour. Safe to run by hand; --now sends the full report at once.
# The enrol secret is read from a file (mode 600) and every request body is a file: nothing secret is ever an argument or is printed.
# Of the box's answers only a node key and whole numbers are read, each by a strict pattern; nothing in them is ever run.
set -eu
umask 077
# A scheduler's PATH can be short (cron.d: /usr/bin:/bin), and ip lives in /usr/sbin on some systems; the job runs as root, so PATH is fixed.
# The C locale keeps what every tool prints, and the character ranges below, the same on every system.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
# This reporter's version, sent at every run: the box says when the install command it serves brings a newer one.
RVERSION=2
D=/etc/vedette-reporter
S=/var/lib/vedette-reporter
MAXROWS=5000
NOW_ASKED=''
case "${1:-}" in
  '') ;;
  --now) NOW_ASKED=1 ;;
  *) printf 'Usage: %s [--now]\n' "$0" >&2; exit 2 ;;
esac
mkdir -p "$S"
say() { printf '%s\n' "$*" >&2; }
fail() { printf '%s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "failed: $*" > "$S/last-run"; say "vedette-reporter: $*"; exit "${2:-1}"; }
for NEED in curl awk sed uname mktemp grep ip; do command -v "$NEED" >/dev/null 2>&1 || fail "'$NEED' is required and is not installed"; done

# ---- one run at a time ----
# The lock is a symbolic link, made in one step, that names its run (process, boot, start time). A run that finds it held leaves (--now
# waits for it, up to about five minutes); a lock whose run is gone (another boot, a process that died) or older than 30 minutes is taken over.
L=$S/lock
BOOT=$(tr -cd 'a-f0-9-' 2>/dev/null < /proc/sys/kernel/random/boot_id || true)
START=$(date +%s)
ME="$$ ${BOOT:-none} $START"
held() {
  O=$(readlink "$L" 2>/dev/null) || return 1
  OP=${O%% *}; OT=${O##* }; OB=${O#* }; OB=${OB% *}
  case "$OP" in ''|*[!0-9]*) return 1 ;; esac
  case "$OT" in ''|*[!0-9]*) return 1 ;; esac
  [ "${#OT}" -le 12 ] && [ "$OB" = "${BOOT:-none}" ] && [ $(($(date +%s) - OT)) -lt 1800 ] && kill -0 "$OP" 2>/dev/null
}
TMP=''
cleanup() {
  [ -z "$TMP" ] || rm -rf "$TMP"
  if [ "$(readlink "$L" 2>/dev/null || true)" = "$ME" ]; then rm -f "$L"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# a directory in its place would take the link inside it
if [ ! -L "$L" ] && [ -e "$L/." ]; then rm -rf "$L"; fi
W=0; WAITED=''
until ln -s "$ME" "$L" 2>/dev/null; do
  W=$((W + 1))
  [ "$W" -le 170 ] || fail "cannot take the lock $L"
  if held; then
    if [ -z "$NOW_ASKED" ]; then say "vedette-reporter: another run is in progress"; exit 0; fi
    WAITED=1; sleep 2
  # a stale lock goes only while it is still the one held() read: another run may have taken it since
  elif [ -z "$O" ]; then
    [ -L "$L" ] || rm -f "$L"
  elif [ "$(readlink "$L" 2>/dev/null || true)" = "$O" ]; then
    rm -f "$L"
  fi
done
TMP=$(mktemp -d)

read -r BOX < "$D/box" || fail "cannot read $D/box"
read -r HOSTID < "$D/host-id" || fail "cannot read $D/host-id"
read -r TOKEN < "$D/enroll.secret" || fail "cannot read $D/enroll.secret"
printf '%s' "$TOKEN" | grep -Eq '^vdt_[a-z]+_[a-z0-9]{32}$' || fail "the enrol secret in $D/enroll.secret is not a Vedette token"
printf '%s' "$BOX" | grep -Eq '^https://[]A-Za-z0-9.:[-]+$' && [ "${#BOX}" -le 270 ] || fail "$D/box is not an https address"
printf '%s' "$HOSTID" | grep -Eq '^[A-Za-z0-9._-]{1,200}$' || fail "$D/host-id is not a host name"

# One HTTPS call to the box with the box's own certificate pinned. The body is $TMP/req and the answer $TMP/resp.
# --capath points at an empty directory: --cacert alone leaves the system's CA directory trusted too (Debian and Ubuntu curl), so any public CA
# could stand in for the box. HTTPCODE is 000 when the box could not be reached at all.
post() {
  HTTPCODE=$(curl -sS --proto '=https' --max-time 120 --cacert "$D/ca.pem" --capath "$D/capath" -H 'Content-Type: application/json' --data-binary @"$TMP/req" -o "$TMP/resp" -w '%{http_code}' "$BOX/api/v1/intake/osquery/$1") || HTTPCODE=000
  case "$HTTPCODE" in 2??) return 0 ;; esac
  return 1
}
# why says what a failed call was: no answer (address, certificate), or the box's HTTP status (429: asked again within a minute; wait and retry).
why() { if [ "$HTTPCODE" = 000 ]; then printf 'cannot reach the box at %s (is the address reachable and its certificate the one in %s/ca.pem?)' "$BOX" "$D"; else printf 'the box at %s answered HTTP %s' "$BOX" "$HTTPCODE"; fi; }
invalid() { grep -q '"node_invalid" *: *true' "$TMP/resp"; }

# ---- what this machine is ----
# os-release is read in a subshell (its VERSION, NAME, ... must not overwrite this script's variables).
OSF=/etc/os-release; [ -r "$OSF" ] || OSF=/usr/lib/os-release
# shellcheck disable=SC1090 # the file is os-release, read on purpose
OSROW=$( . "$OSF" 2>/dev/null; printf '%s\t%s\t%s' "${NAME:-}" "${VERSION_ID:-${BUILD_ID:-}}" "${ID:-linux}" ) || OSROW=''
OS_NAME=$(printf '%s' "$OSROW" | cut -f1)
OS_VERSION=$(printf '%s' "$OSROW" | cut -f2)
OS_ID=$(printf '%s' "$OSROW" | cut -f3)
ARCH=$(uname -m)
# The host name is read at every run (a renamed machine reports its new name); the identifier it enrolled under stays the stored one.
LIVEHOST=$(uname -n | tr -cd 'A-Za-z0-9._-' | cut -c1-200); [ -n "$LIVEHOST" ] || LIVEHOST=$HOSTID
# Free text becomes a JSON string only after it has been cut to a plain character set: nothing in it needs escaping. The set keeps what
# names of companies and products hold ("Micro-Star International Co., Ltd.", "AT&T", "Dell's").
PLAINSET="A-Za-z0-9 ._+()/:,&'-"
plain() { printf '%s' "$1" | tr -cd "$PLAINSET" | cut -c1-"$2"; }
# os-release's ID is lower-case letters, digits, '.', '_' and '-' only (os-release(5)).
OS_NAME=$(plain "$OS_NAME" 80); OS_VERSION=$(plain "$OS_VERSION" 60); OS_ID=$(printf '%s' "$OS_ID" | tr 'A-Z ' 'a-z-' | tr -cd 'a-z0-9._-' | cut -c1-32); ARCH=$(plain "$ARCH" 32)
[ -n "$OS_NAME" ] || OS_NAME=Linux
[ -n "$OS_ID" ] || OS_ID=linux
# The running kernel release ("6.18.63-0-lts"); only characters that are safe in a JSON string and a file path are kept.
KREL=$(uname -r)
printf '%s' "$KREL" | grep -Eq '^[A-Za-z0-9._+~-]{1,100}$' || KREL=$(plain "$KREL" 100 | tr -d ' /')

# The package manager whose list is sent, and the file it changes when a package is added, removed or upgraded. Chosen by what the
# machine has, not by its name. rpm keeps its database where its own %{_dbpath} says (/var/lib/rpm, /usr/lib/sysimage/rpm); only the
# database file is watched, never the directory (an rpm query makes and removes the SQLite journal files there).
PKQ=''; PKDB=''
if command -v apk >/dev/null 2>&1 && [ -d /lib/apk/db ]; then PKQ=apk_packages; PKDB=/lib/apk/db/installed
elif command -v pacman >/dev/null 2>&1 && [ -d /var/lib/pacman/local ]; then PKQ=pacman_packages; PKDB=/var/lib/pacman/local
elif command -v dpkg-query >/dev/null 2>&1 && [ -e /var/lib/dpkg/status ]; then PKQ=deb_packages; PKDB=/var/lib/dpkg/status
elif command -v rpm >/dev/null 2>&1; then
  PKQ=rpm_packages
  RPMDB=$(rpm -E '%{_dbpath}' 2>/dev/null || true)
  case "$RPMDB" in /*) ;; *) RPMDB=/var/lib/rpm ;; esac
  for F in rpmdb.sqlite Packages.db Packages; do
    if [ -f "$RPMDB/$F" ]; then PKDB=$RPMDB/$F; break; fi
  done
fi
# What a full report is built from changes when the fingerprint does: the package database's modification time, the running kernel, the
# list's kind and this reporter's version (a newer reporter sends what it reads at once).
FP="$RVERSION $PKQ $(stat -c %Y "$PKDB" 2>/dev/null || true) $KREL"

# ---- enrol, once: the node key is kept; it is asked for again only when the box no longer knows it ----
KEYF=$S/node-key
keyval() { sed -n 's/.*"node_key" *: *"\([A-Za-z0-9_-]*\)".*/\1/p' "$1" | head -n 1; }
enrol() {
  printf '{"enroll_secret":"%s","host_identifier":"%s","host_details":{"system_info":{"hostname":"%s"},"os_version":{"platform":"%s"}}}' "$TOKEN" "$HOSTID" "$HOSTID" "$OS_ID" > "$TMP/req"
  post enroll || fail "$(why)"
  NODEKEY=$(keyval "$TMP/resp")
  printf '%s' "$NODEKEY" | grep -Eq '^[A-Za-z0-9_-]{43}$' || fail "the box did not accept this enrol secret (revoked or expired token: run the install command again)" 2
  printf '%s\n' "$NODEKEY" > "$KEYF"
  # a new node has had no report yet
  rm -f "$S/last-full"
}
NODEKEY=''
# read returns 1 at the end of a file without a final newline although it set the variable: the key is written with one and read either way
[ ! -s "$KEYF" ] || read -r NODEKEY < "$KEYF" || [ -n "$NODEKEY" ] || NODEKEY=''
printf '%s' "$NODEKEY" | grep -Eq '^[A-Za-z0-9_-]{43}$' || { NODEKEY=''; enrol; }

# ---- ask the box for this node's schedule, as osquery does every five minutes ----
config() {
  printf '{"node_key":"%s","reporter":"%s"}' "$NODEKEY" "$RVERSION" > "$TMP/req"
  post config || fail "asking the box for this machine's schedule failed: $(why)"
}
config
if invalid; then enrol; config; fi
if invalid; then fail "the box refused this machine's node key twice" 2; fi
# The interval the box gives each query this reporter answers, by name. A small JSON reader goes through the answer (the query texts hold quotes,
# commas and braces) and prints "name seconds" for each schedule entry whose interval is a whole number; nothing else of it is used.
head -c 65536 "$TMP/resp" | awk '
  { s = s $0 "\n" }
  END {
    n = length(s); d = 0; instr = 0; str = ""; last = ""
    for (i = 1; i <= n; i++) {
      c = substr(s, i, 1)
      if (instr) {
        if (c == "\\") { i++; str = str "?"; continue }
        if (c == "\"") { instr = 0; last = str; continue }
        if (length(str) < 64) str = str c
        continue
      }
      if (c == "\"") { instr = 1; str = ""; continue }
      if (c == "{" || c == "[") { d++; key[d] = ""; continue }
      if (c == "}" || c == "]") { if (d > 0) d--; continue }
      if (c == ":") { key[d] = last; continue }
      if (c == ",") { key[d] = ""; continue }
      if (c ~ /[-0-9]/) {
        num = c
        while (i < n && substr(s, i + 1, 1) ~ /[-+0-9.eE]/) { i++; num = num substr(s, i, 1) }
        if (d == 3 && key[1] == "schedule" && key[3] == "interval" && num ~ /^(0|[1-9][0-9]*)$/ && length(num) <= 9) print key[2], num
      }
    }
  }' > "$TMP/intervals" 2>/dev/null || : > "$TMP/intervals"
# The shortest of those intervals is how often the box wants a full report, never less often than hourly (an answer without them: hourly).
EVERY=3600
while read -r Q IV; do
  case "$Q" in os_version|system_info|interfaces|kernel_info|listening_ports|deb_packages) ;; *) continue ;; esac
  case "$IV" in ''|*[!0-9]*) continue ;; esac
  if [ "${#IV}" -le 9 ] && [ "$IV" -lt "$EVERY" ]; then EVERY=$IV; fi
done < "$TMP/intervals"

# ---- is a full report due ----
NOW=$(date +%s)
LAST=''; [ ! -s "$S/last-full" ] || read -r LAST < "$S/last-full" || true
case "$LAST" in ''|*[!0-9]*|?????????????*) LAST='' ;; esac
OLDFP=''; [ ! -s "$S/fingerprint" ] || read -r OLDFP < "$S/fingerprint" || true
# --now that waited for another run is answered by that run's report, when it sent one after this run started
if [ -n "$NOW_ASKED" ] && [ -n "$WAITED" ] && [ -n "$LAST" ] && [ "$LAST" -ge "$START" ]; then NOW_ASKED=''; fi
DUE=''
if [ -n "$NOW_ASKED" ]; then DUE='asked by hand'
elif [ -z "$LAST" ]; then DUE='first report'
elif [ "$EVERY" -le 60 ]; then DUE='the box asked for it'
# a minute early, so that a run a few seconds before the hour does not put the report off by five minutes; a clock set back counts as due
elif [ "$NOW" -lt "$LAST" ] || [ $((NOW - LAST)) -ge $((EVERY - 60)) ]; then DUE='scheduled'
# the box takes one list per address every 5 minutes: a change sooner after the last report waits for the next run (the fingerprint
# is kept as it was, so that run still sees the change)
elif [ "$FP" != "$OLDFP" ] && [ $((NOW - LAST)) -ge 305 ]; then DUE='packages or kernel changed'
fi
if [ -z "$DUE" ]; then
  printf '%s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "checked in with $BOX; no report due" > "$S/last-run"
  exit 0
fi

# ---- network addresses: IPv4 and MAC of each card; the address this machine reaches the box from comes first ----
# The box accepts a report only from an address the report itself lists, so that address must be in the first eight rows.
BOXHOST=${BOX#https://}; BOXHOST=${BOXHOST%:*}
SRCIP=''
if printf '%s' "$BOXHOST" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then BOXIP=$BOXHOST
elif command -v getent >/dev/null 2>&1; then BOXIP=$(getent ahostsv4 "$BOXHOST" 2>/dev/null | awk 'NR==1{print $1}')
else BOXIP=''; fi
if printf '%s' "$BOXIP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
  SRCIP=$(ip -4 route get "$BOXIP" 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
fi
ip -o -4 addr show scope global 2>/dev/null | while read -r _ IFACE _ ADDR _; do
  IFACE=${IFACE%%@*}; ADDR=${ADDR%%/*}
  printf '%s' "$ADDR" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || continue
  printf '%s' "$IFACE" | grep -Eq '^[A-Za-z0-9._-]{1,32}$' || continue
  MAC=''; read -r MAC 2>/dev/null < "/sys/class/net/$IFACE/address" || continue
  printf '%s' "$MAC" | grep -Eq '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$' || continue
  if [ "$ADDR" = "$SRCIP" ]; then printf '0 '; else printf '1 '; fi
  printf '{"mac":"%s","address":"%s"}\n' "$MAC" "$ADDR"
done | sort | head -n 8 | cut -d' ' -f2- | paste -sd, - > "$TMP/ifaces" || true
[ -s "$TMP/ifaces" ] || fail "no IPv4 address with a hardware address was found on this machine"

# ---- hardware, and whether this is a container ----
# A container shares its host's kernel and firmware: its hardware and its kernel's package are not its own, so they are sent empty.
CONTAINER=''
if [ -e /run/.containerenv ] || [ -e /.dockerenv ] || [ -e /run/systemd/container ]; then CONTAINER=1
elif tr '\000' '\n' < /proc/1/environ 2>/dev/null | grep -q '^container='; then CONTAINER=1; fi
# The maker and model the firmware reports (SMBIOS, what osquery's system_info reads); a board without one (ARM) names itself in its
# device tree. Placeholders such as "Default string" are sent as they are: the box knows them.
HWVENDOR=''; HWMODEL=''
if [ -z "$CONTAINER" ]; then
  HWVENDOR=$(head -c 512 /sys/class/dmi/id/sys_vendor 2>/dev/null | head -n 1 || true)
  HWMODEL=$(head -c 512 /sys/class/dmi/id/product_name 2>/dev/null | head -n 1 || true)
  [ -n "$HWMODEL" ] || HWMODEL=$(head -c 512 /proc/device-tree/model 2>/dev/null | tr -d '\000' | head -n 1 || true)
fi
HWVENDOR=$(plain "$HWVENDOR" 100); HWMODEL=$(plain "$HWMODEL" 100)

# ---- installed packages ----
# Each package manager's output is read with a strict shape per line; a line that does not fit is dropped and counted, and when nothing fits
# at all the report is refused (the output is of a shape this script does not know), never guessed. A machine with none of these package
# managers still sends the rest of the report.
case "$PKQ" in
apk_packages)
  apk list -I > "$TMP/raw" 2>/dev/null || fail "apk list failed"
  # openssh-10.2_p1-r1 x86_64 {openssh} (BSD-2-Clause) [installed]
  awk -v max="$MAXROWS" '
    $1 == "" { next }
    { bad_line = 1 }
    NF >= 3 && $3 ~ /^\{[a-z0-9][a-z0-9+._-]*\}$/ && $2 ~ /^[a-z0-9_]+$/ && match($1, /-[0-9][0-9A-Za-z._]*-r[0-9]+$/) && RSTART > 1 {
      name = substr($1, 1, RSTART - 1); ver = substr($1, RSTART + 1); origin = substr($3, 2, length($3) - 2)
      if (name ~ /^[a-z0-9][a-z0-9+._-]*$/ && length(name) <= 100 && length(ver) <= 60 && length(origin) <= 100) {
        bad_line = 0
        if (good < max) { printf "%s{\"name\":\"%s\",\"version\":\"%s\",\"arch\":\"%s\",\"origin\":\"%s\"}", (good ? "," : ""), name, ver, $2, origin; good++ }
      }
    }
    bad_line { bad++ }
    END { if (good == 0) exit 4; if (bad > 0) print bad " apk lines were not read" > "/dev/stderr" }' "$TMP/raw" > "$TMP/pkgs" || fail "apk list printed nothing this script can read" 4
  ;;
pacman_packages)
  pacman -Q > "$TMP/raw" 2>/dev/null || fail "pacman -Q failed"
  # linux 6.12.1.arch1-1
  awk -v max="$MAXROWS" '
    $1 == "" { next }
    { bad_line = 1 }
    NF == 2 && $1 ~ /^[a-z0-9][a-z0-9+._-]*$/ && length($1) <= 100 && $2 ~ /^([0-9]+:)?[A-Za-z0-9._+~]+-[A-Za-z0-9._+]+$/ && length($2) <= 60 {
      bad_line = 0
      if (good < max) { printf "%s{\"name\":\"%s\",\"version\":\"%s\"}", (good ? "," : ""), $1, $2; good++ }
    }
    bad_line { bad++ }
    END { if (good == 0) exit 4; if (bad > 0) print bad " pacman lines were not read" > "/dev/stderr" }' "$TMP/raw" > "$TMP/pkgs" || fail "pacman -Q printed nothing this script can read" 4
  ;;
deb_packages)
  # Who built each package: the host of its Homepage, the domain of its Maintainer's address (never the name or the address), and the
  # Origin label and host of the apt archive whose list holds the installed version (the Release file next to the list names it; the
  # box reads its own packages the same way). The Maintainer is the last field: it is free text, and a tab in it stays in it.
  dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${Source}\t${Homepage}\t${Maintainer}\n' > "$TMP/raw" 2>/dev/null || fail "dpkg-query failed"
  awk -F '\t' '$1 ~ /^[hi]i/ { print $2 "\t" $3 }' "$TMP/raw" > "$TMP/installed"
  : > "$TMP/origins"
  for L in /var/lib/apt/lists/*_Packages; do
    [ -f "$L" ] && [ -s "$TMP/installed" ] || continue
    P=${L%_Packages}; ORIG=''
    while :; do
      for R in "${P}_InRelease" "${P}_Release"; do
        if [ -f "$R" ]; then ORIG=$(awk 'NR > 200 { exit } /^Origin:/ { sub(/^Origin:[ \t]*/, ""); print; exit }' "$R"); break 2; fi
      done
      case ${P##*/} in *_*) P=${P%_*} ;; *) break ;; esac
    done
    ORIG=$(plain "$ORIG" 64)
    [ -n "$ORIG" ] || continue
    LH=${L##*/}; LH=${LH%%_*}; LH=${LH%%%*}
    printf '%s' "$LH" | grep -Eq '^[A-Za-z0-9.-]{1,253}$' || LH=''
    awk -v o="$ORIG" -v h="$LH" '
      FILENAME == ARGV[1] { want[$1 "\t" $2] = 1; next }
      /^Package: / { n = $2 }
      /^Version: / { v = $2 }
      /^$/ { if ((n "\t" v) in want) print n "\t" v "\t" o "\t" h; n = ""; v = "" }
      END { if ((n "\t" v) in want) print n "\t" v "\t" o "\t" h }' "$TMP/installed" "$L" >> "$TMP/origins" 2>/dev/null || true
  done
  awk -F '\t' -v max="$MAXROWS" '
    function hostpart(s) {
      sub(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, "", s); sub(/[\/?#].*$/, "", s); sub(/^.*@/, "", s); sub(/:.*$/, "", s); s = tolower(s)
      return (s ~ /^[a-z0-9][a-z0-9.-]*\.[a-z0-9-]+$/ && length(s) <= 253) ? s : ""
    }
    function maildomain(s) { return match(s, /@[A-Za-z0-9.-]+/) ? hostpart(substr(s, RSTART + 1, RLENGTH - 1)) : "" }
    FILENAME == ARGV[1] {
      k = $1 "\t" $2
      if (!(k in org)) { org[k] = $3; hst[k] = $4 } else if (org[k] != $3) { org[k] = ""; hst[k] = "" }
      next
    }
    $1 !~ /^[hi]i/ { next }
    { bad_line = 1; src = $5; k = $2 "\t" $3 }
    $2 ~ /^[a-z0-9][a-z0-9+.-]*$/ && length($2) <= 100 && $3 ~ /^[A-Za-z0-9.+~:-]+$/ && length($3) <= 100 && $4 ~ /^[a-z0-9-]+$/ && (src == "" || (src ~ /^[a-z0-9][a-z0-9+.-]*( \([A-Za-z0-9.+~:-]+\))?$/ && length(src) <= 150)) {
      bad_line = 0
      if (good < max) { printf "%s{\"name\":\"%s\",\"version\":\"%s\",\"arch\":\"%s\",\"source\":\"%s\",\"maintainer\":\"%s\",\"homepage\":\"%s\",\"archive\":\"%s\",\"repo\":\"%s\"}", (good ? "," : ""), $2, $3, $4, src, maildomain($7), hostpart($6), org[k], hst[k]; good++ }
    }
    bad_line { bad++ }
    END { if (good == 0) exit 4; if (bad > 0) print bad " dpkg lines were not read" > "/dev/stderr" }' "$TMP/origins" "$TMP/raw" > "$TMP/pkgs" || fail "dpkg-query printed nothing this script can read" 4
  ;;
rpm_packages)
  # Who built each package: its Vendor (an organisation's name, without an address part), the host of its URL, and the domain of its
  # Packager's address (never the name or the address). The Packager is the last field: it is free text, and a tab in it stays in it.
  rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{URL}\t%{PACKAGER}\n' > "$TMP/raw" 2>/dev/null || fail "rpm -qa failed"
  awk -F '\t' -v max="$MAXROWS" '
    function hostpart(s) {
      sub(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, "", s); sub(/[\/?#].*$/, "", s); sub(/^.*@/, "", s); sub(/:.*$/, "", s); s = tolower(s)
      return (s ~ /^[a-z0-9][a-z0-9.-]*\.[a-z0-9-]+$/ && length(s) <= 253) ? s : ""
    }
    function maildomain(s) { return match(s, /@[A-Za-z0-9.-]+/) ? hostpart(substr(s, RSTART + 1, RLENGTH - 1)) : "" }
    function label(s) { sub(/[ ]*<.*$/, "", s); gsub(/[^A-Za-z0-9 ._+(),&:-]/, "", s); if (s == "(none)") s = ""; return substr(s, 1, 64) }
    $1 == "gpg-pubkey" { next }
    { bad_line = 1 }
    $1 ~ /^[A-Za-z0-9][A-Za-z0-9._+-]*$/ && length($1) <= 100 && $2 ~ /^[0-9]+$/ && $3 ~ /^[A-Za-z0-9._+~^]+$/ && length($3) <= 100 && $4 ~ /^[A-Za-z0-9._+~^]+$/ && length($4) <= 100 && $5 ~ /^[A-Za-z0-9_]+$/ {
      bad_line = 0
      if (good < max) { printf "%s{\"name\":\"%s\",\"epoch\":\"%s\",\"version\":\"%s\",\"release\":\"%s\",\"arch\":\"%s\",\"vendor\":\"%s\",\"url\":\"%s\",\"packager\":\"%s\"}", (good ? "," : ""), $1, $2, $3, $4, $5, label($6), hostpart($7), maildomain($8); good++ }
    }
    bad_line { bad++ }
    END { if (good == 0) exit 4; if (bad > 0) print bad " rpm lines were not read" > "/dev/stderr" }' "$TMP/raw" > "$TMP/pkgs" || fail "rpm printed nothing this script can read" 4
  ;;
esac

# ---- the running kernel and the package it came from ----
# The package that owns the running kernel's modules.builtin, asked of this machine's own package manager; "" when no package owns it (a
# kernel built by hand) and in a container (the kernel is the host's). Usr-merged systems register the file under /lib or /usr/lib: both
# names, and the file's real path, are asked.
KPKG=''
if [ -z "$CONTAINER" ] && [ -n "$PKQ" ] && printf '%s' "$KREL" | grep -Eq '^[A-Za-z0-9._+~-]{1,100}$'; then
  for F in "/lib/modules/$KREL/modules.builtin" "/usr/lib/modules/$KREL/modules.builtin" "$(readlink -f "/lib/modules/$KREL/modules.builtin" 2>/dev/null || true)"; do
    [ -n "$F" ] && [ -e "$F" ] || continue
    O=''
    case "$PKQ" in
      # /lib/modules/6.18.63-0-lts/modules.builtin is owned by linux-lts-6.18.63-r0
      apk_packages) O=$(apk info --who-owns "$F" 2>/dev/null | sed -n 's/^.* is owned by //p' | head -n 1 | sed 's/-[0-9][^-]*-r[0-9][0-9]*$//') ;;
      pacman_packages) O=$(pacman -Qqo "$F" 2>/dev/null | head -n 1) ;;
      # linux-image-6.12.57+deb13-amd64: /usr/lib/modules/6.12.57+deb13-amd64/modules.builtin
      deb_packages) O=$(dpkg-query -S "$F" 2>/dev/null | grep -v '^diversion ' | head -n 1 | sed 's/[:,].*//') ;;
      rpm_packages) O=$(rpm -qf --qf '%{NAME}\n' "$F" 2>/dev/null | head -n 1) ;;
    esac
    if printf '%s' "$O" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$'; then KPKG=$O; break; fi
  done
fi

# ---- listening ports, as Vedette's osquery query reads them (schedule.go, listening_ports) ----
# TCP sockets in LISTEN and bound UDP sockets of this machine's network namespace, from /proc/net; loopback (127/8, ::1) is left out.
# /proc/net prints each address as the 32-bit words of the kernel's memory: the bytes are turned on a little-endian machine only.
LE=1; [ "$(printf ab | od -An -tx2 2>/dev/null | tr -d ' \n')" != 6162 ] || LE=0
PORTS_READ=''
: > "$TMP/listen"
for F in tcp tcp6 udp udp6; do
  [ -r "/proc/net/$F" ] || continue
  PORTS_READ=1
  awk -v f="$F" -v le="$LE" '
    function hex(s,   i, v) { v = 0; for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789ABCDEF", substr(s, i, 1)) - 1; return v }
    function word(h) { return le ? substr(h, 7, 2) substr(h, 5, 2) substr(h, 3, 2) substr(h, 1, 2) : h }
    # an IPv6 address as inet_ntop (osquery) prints it: lower-case groups, the first longest run of two or more zero groups as "::",
    # and the IPv4 address inside ::a.b.c.d and ::ffff:a.b.c.d dotted
    function v6(h,   b, w, x, i, best, bl, cs, o) {
      b = ""; for (w = 0; w < 4; w++) b = b word(substr(h, w * 8 + 1, 8))
      for (i = 0; i < 8; i++) x[i] = hex(substr(b, i * 4 + 1, 4))
      best = -1; bl = 0; cs = -1
      for (i = 0; i < 8; i++) {
        if (x[i] != 0) { cs = -1; continue }
        if (cs < 0) cs = i
        if (i - cs + 1 > bl) { bl = i - cs + 1; best = cs }
      }
      if (bl < 2) best = -1
      if (best == 0 && (bl == 6 || (bl == 5 && x[5] == 65535)))
        return "::" (bl == 5 ? "ffff:" : "") int(x[6] / 256) "." (x[6] % 256) "." int(x[7] / 256) "." (x[7] % 256)
      o = ""
      for (i = 0; i < 8; i++) {
        if (i == best) { o = o "::"; i += bl - 1; continue }
        o = o ((o == "" || o ~ /:$/) ? "" : ":") sprintf("%x", x[i])
      }
      return o
    }
    FNR == 1 { next }
    {
      if ($2 !~ /^[0-9A-F]+:[0-9A-F][0-9A-F][0-9A-F][0-9A-F]$/ || $3 !~ /:[0-9A-F]+$/ || $10 !~ /^[0-9]+$/) next
      split($2, l, ":"); split($3, r, ":")
      port = hex(l[2])
      if (port == 0) next
      if (f ~ /^tcp/) { if ($4 != "0A") next; proto = 6 } else { if (hex(r[2]) != 0) next; proto = 17 }
      if (length(l[1]) == 8) { a = word(l[1]); a = hex(substr(a, 1, 2)) "." hex(substr(a, 3, 2)) "." hex(substr(a, 5, 2)) "." hex(substr(a, 7, 2)) }
      else if (length(l[1]) == 32) a = v6(l[1])
      else next
      if (a ~ /^127\./ || a == "::1") next
      print proto "\t" port "\t" a "\t" $10
    }' "/proc/net/$F" >> "$TMP/listen" 2>/dev/null || true
done
# The program behind each socket. One ls of every process's open files gives the candidates whose link reads socket:[inode] for an inode
# above; each is then read back with readlink and kept only when its link is exactly that (a file named "socket:[N]", or a name with a
# line break that forges a line of ls, is never taken for the socket). A holder other than pid 1 is preferred: systemd's socket
# activation hands its listening socket to the service.
: > "$TMP/holders"
if [ -s "$TMP/listen" ]; then
  # shellcheck disable=SC2012 # ls is read for candidates only; each is checked with readlink below
  QUOTING_STYLE=literal ls -ln /proc/[0-9]*/fd 2>/dev/null | awk '
    FILENAME == ARGV[1] { want[$4] = 1; next }
    /^\/proc\/[0-9]+\/fd:$/ { split($0, p, "/"); pid = p[3]; next }
    pid != "" {
      i = index($0, " -> "); if (i == 0) next
      n = split(substr($0, 1, i - 1), w, " "); t = substr($0, i + 4)
      if (w[n] !~ /^[0-9]+$/ || t !~ /^socket:\[[0-9]+\]$/) next
      ino = substr(t, 9, length(t) - 9)
      if ((ino in want) && c++ < 5000) print ino, pid, w[n]
    }' "$TMP/listen" - > "$TMP/candidates" 2>/dev/null || true
  while read -r INO P FDN; do
    if [ "$(readlink "/proc/$P/fd/$FDN" 2>/dev/null || true)" = "socket:[$INO]" ]; then printf '%s %s\n' "$INO" "$P"; fi
  done < "$TMP/candidates" > "$TMP/holders"
fi
# One row per port, protocol and address (osquery's DISTINCT), with the program's name (its comm, through the plain set). At most one
# row more than the box keeps: a longer list then reaches the box as cut, and it keeps the ports it knows (as for osquery's).
awk -v keep="$PLAINSET" '
  FILENAME == ARGV[1] { if (!($1 in pid) || pid[$1] == 1 || ($2 != 1 && $2 + 0 < pid[$1] + 0)) pid[$1] = $2; next }
  {
    k = $1 "\t" $2 "\t" $3
    name = ""
    if ($4 in pid) {
      p = pid[$4]
      if (!(p in comm)) { c = ""; f = "/proc/" p "/comm"; if ((getline c < f) <= 0) c = ""; close(f); gsub("[^" keep "]", "", c); comm[p] = substr(c, 1, 64) }
      name = comm[p]
    }
    if (!(k in row) || (row[k] == "" && name != "")) row[k] = name
  }
  END { for (k in row) { split(k, v, "\t"); printf "{\"port\":\"%s\",\"protocol\":\"%s\",\"address\":\"%s\",\"name\":\"%s\"}\n", v[2], v[1], v[3], row[k] } }' \
  "$TMP/holders" "$TMP/listen" | sort | head -n "$((MAXROWS + 1))" | paste -sd, - > "$TMP/ports" || true

send() {
  {
    printf '{"node_key":"%s","log_type":"result","data":[' "$NODEKEY"
    printf '{"name":"os_version","action":"snapshot","snapshot":[{"name":"%s","version":"%s","platform":"%s","arch":"%s"}]},' "$OS_NAME" "$OS_VERSION" "$OS_ID" "$ARCH"
    printf '{"name":"system_info","action":"snapshot","snapshot":[{"hostname":"%s","hardware_vendor":"%s","hardware_model":"%s"}]},' "$LIVEHOST" "$HWVENDOR" "$HWMODEL"
    printf '{"name":"interfaces","action":"snapshot","snapshot":[%s]},' "$(cat "$TMP/ifaces")"
    printf '{"name":"kernel_info","action":"snapshot","snapshot":[{"version":"%s","package":"%s"}]}' "$KREL" "$KPKG"
    if [ -n "$PORTS_READ" ]; then printf ',{"name":"listening_ports","action":"snapshot","snapshot":['; cat "$TMP/ports"; printf ']}'; fi
    if [ -n "$PKQ" ]; then printf ',{"name":"%s","action":"snapshot","snapshot":[' "$PKQ"; cat "$TMP/pkgs"; printf ']}'; fi
    printf ']}'
  } > "$TMP/req"
  post log || fail "sending the report failed: $(why)"
}
send
if invalid; then NODEKEY=''; enrol; send; fi
if invalid; then fail "the box refused this machine's node key twice" 2; fi
date +%s > "$S/last-full"
printf '%s\n' "$FP" > "$S/fingerprint"
printf '%s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "sent the full report (${DUE}; ${PKQ:-no package list}) to $BOX" > "$S/last-run"
VEDETTE_REPORTER
  chmod 755 "$RTMP"; mv -f "$RTMP" "$RBIN"
  # osquery and the reporter never both enrol this machine (the box keeps one node per host name). Only an osqueryd that Vedette's own install
  # set up is stopped; one that belongs to the customer (Fleet, Kolide, a hand-built one) is left running.
  if [ "$INIT" != none ] && svc_known; then
    if osq_ours; then svc_disable_stop; else echo "osqueryd is installed here and is not managed by Vedette; the reporter was installed next to it and osqueryd was left as it is."; fi
  fi
  # Every five minutes, as often as osquery asks the box for its config, so that the box's asks (a first report, a person's "ask now", a list it
  # wants again) are answered within five minutes and a silent machine is noticed. Each machine has its own place in the five minutes (cron:
  # its minute; systemd: its delay after boot, the timer then counts five minutes from each run), so that a fleet does not call at once.
  SPREAD=$(printf '%s' "$HOSTID" | cksum | awk '{ print $1 % 1200 }') # small, so the shell's arithmetic below never overflows
  MINS=$(awk -v o="$((SPREAD % 5))" 'BEGIN { for (m = o; m < 60; m += 5) printf "%s%d", (m > o ? "," : ""), m }')
  case "$SCHED" in
    systemd)
      cat > /etc/systemd/system/vedette-reporter.service <<UNIT
[Unit]
Description=Vedette package reporter
After=network-online.target

[Service]
Type=oneshot
ExecStart=$RBIN
TimeoutStartSec=20min
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
UNIT
      cat > /etc/systemd/system/vedette-reporter.timer <<UNIT
[Unit]
Description=Vedette package reporter, every five minutes

[Timer]
OnBootSec=$((60 + SPREAD % 240))s
OnUnitActiveSec=300
AccuracySec=1s

[Install]
WantedBy=timers.target
UNIT
      systemctl daemon-reload
      # restarted, not only started: a timer from an earlier install keeps its old schedule until then. It runs the reporter at once
      # (its boot delay has passed); the first report below waits for that run.
      if ! systemctl enable --quiet vedette-reporter.timer >/dev/null 2>&1 || ! systemctl restart vedette-reporter.timer >/dev/null 2>&1 || ! systemctl is-active --quiet vedette-reporter.timer; then
        echo "systemd did not start vedette-reporter.timer: the reporter would not run." >&2; return 1
      fi
      WHEN="every five minutes, systemd timer" ;;
    cron.d)
      printf '%s * * * * root %s >/dev/null 2>&1\n' "$MINS" "$RBIN" > "$CRON_D"
      chmod 644 "$CRON_D"
      WHEN="every five minutes from minute $((SPREAD % 5)), cron.d" ;;
    busybox)
      touch "$BB_CRON"
      cron_strip || { echo "Could not read $BB_CRON; the crontab was left as it is." >&2; return 1; }
      printf '%s * * * * %s >/dev/null 2>&1 # vedette-reporter\n' "$MINS" "$RBIN" >> "$BB_CRON"
      WHEN="every five minutes from minute $((SPREAD % 5)), busybox crond"
      if command -v rc-service >/dev/null 2>&1; then rc-update add crond default >/dev/null 2>&1 || true; rc-service crond start >/dev/null 2>&1 || true; fi
      if command -v pgrep >/dev/null 2>&1 && ! pgrep crond >/dev/null 2>&1; then echo "Note: crond is not running on this machine, so the reporter will not run until it is started (Alpine: rc-service crond start)." >&2; fi ;;
  esac
  # The schedule is in place before the first report, so a failure of the first one (a network that is not up yet) does not leave a reporter that never runs.
  # --now: the full report goes now (an upgrade in place included), or is the one a scheduled run started meanwhile has just sent.
  echo "Sending this machine's packages to Vedette..."
  "$RBIN" --now || { echo "The package reporter was installed and runs $WHEN, but its first report failed (see above and $RSTATE/last-run). Check that the box address is reachable from here and the token is still valid, then run: $RBIN --now" >&2; return 3; }
  echo "Installed. This machine's operating system, packages, kernel and listening ports appear in Vedette now. The reporter checks in with the box $WHEN; it sends them again when Vedette asks, when packages or the kernel change, and at least hourly."
}

[ -n "$TOKEN" ] || { echo "Missing --token. Copy the install command from Vedette, Devices › Setup › Agents." >&2; exit 2; }
# "Show setup" shows a token's install command with PASTE_YOUR_TOKEN_HERE in its place (the secret is shown once, when it is made): say what
# to put there rather than failing later with "not a Vedette token".
case "$TOKEN" in
  PASTE_YOUR_TOKEN_HERE) echo "Replace PASTE_YOUR_TOKEN_HERE with the token you saved when it was made, or make a new token in Vedette (Devices › Setup › Agents) and copy its full install command." >&2; exit 2 ;;
esac
printf '%s' "$TOKEN" | grep -Eq '^vdt_[a-z]+_[a-z0-9]{32}$' || { echo "The value after --token is not a Vedette token (vdt_…). Copy the full install command of a token from Vedette, Devices › Setup › Agents." >&2; exit 2; }
# The package must match the userland, not the kernel: a 32-bit system on a 64-bit kernel (Raspberry Pi OS armhf) says aarch64 in uname -m.
ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m)
# WHY stays empty while osquery can be installed here; the first thing it cannot do is named in it and the reporter is installed instead.
WHY=
case "$ARCH" in
  x86_64|amd64) DEB_ARCH=amd64; RPM_ARCH=x86_64; GLIBC_LOADER=/lib64/ld-linux-x86-64.so.2 ;;
  aarch64|arm64) DEB_ARCH=arm64; RPM_ARCH=aarch64; GLIBC_LOADER=/lib/ld-linux-aarch64.so.1 ;;
  *) DEB_ARCH=''; RPM_ARCH=''; GLIBC_LOADER=''; WHY="osquery from this box runs on x86_64 and arm64 (aarch64) servers only; this one is $ARCH" ;;
esac
# os-release is read in subshells: sourced here it would overwrite this script's own variables (VERSION, NAME, ...). It only names the
# system in messages; what to do is decided by what the machine has.
OSF=/etc/os-release; [ -r "$OSF" ] || OSF=/usr/lib/os-release
# shellcheck disable=SC1090 # the file is os-release, read on purpose
OS_NAME=$( . "$OSF" 2>/dev/null; printf '%s' "${PRETTY_NAME:-unknown}" ) || OS_NAME=unknown
# osquery's official Linux builds are dynamically linked against glibc (they do not run on musl systems such as Alpine, with or without gcompat).
if [ -z "$WHY" ] && [ ! -e "$GLIBC_LOADER" ]; then WHY="its official build needs glibc ($GLIBC_LOADER is missing; this looks like a musl system such as Alpine)"; fi
FMT=; FILE=
if [ -n "$WHY" ]; then :
elif command -v dpkg >/dev/null 2>&1 && [ -e /var/lib/dpkg/status ]; then FMT=deb; FILE="osquery_${OSQ_VERSION}-1.linux_${DEB_ARCH}.deb"
elif command -v rpm >/dev/null 2>&1; then FMT=rpm; FILE="osquery-${OSQ_VERSION}-1.linux.${RPM_ARCH}.rpm"
else WHY="neither dpkg nor rpm is present, and the osquery package of this box is a .deb or .rpm"; fi
if [ -z "$WHY" ] && [ "$INIT" = none ]; then WHY="no service manager found (systemd, or SysV init scripts with ps and pkill installed)"; fi

HOSTID=$(uname -n | tr -cd 'A-Za-z0-9._-')
[ -n "$HOSTID" ] || { echo "Cannot read this machine's host name (uname -n)." >&2; exit 1; }

if [ -n "$WHY" ]; then
  echo "osquery cannot be installed on ${OS_NAME}: ${WHY}."
  echo "Installing the Vedette package reporter instead (same token, same box; it checks in every five minutes and reports this machine's packages at least hourly)."
  install_reporter
  exit $?
fi
for NEED in curl sha256sum mktemp; do
  command -v "$NEED" >/dev/null 2>&1 || { echo "Cannot install osquery on ${OS_NAME}: '$NEED' is required and is not installed." >&2; exit 1; }
done

# The name this machine enrols under is chosen here (--host_identifier=specified), so the status check below asks for exactly that name;
# osquery's own hostname lookup can be the short or the full name depending on the machine.
mkdir -p "$DIR"
cat > "$CA" <<'VEDETTE_CA'
@@CA@@
VEDETTE_CA
chmod 644 "$CA"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/capath" # empty: --cacert alone leaves the system's CA directory trusted too (Debian and Ubuntu curl), so only the box's own certificate is accepted
curl -fsS --cacert "$CA" --capath "$TMP/capath" "$BOX/api/v1/install/osquery/SHA256SUMS" -o "$TMP/SHA256SUMS"
curl -fsS --cacert "$CA" --capath "$TMP/capath" "$BOX/api/v1/install/osquery/$FILE" -o "$TMP/$FILE"
( cd "$TMP" && grep " $FILE\$" SHA256SUMS | sha256sum -c - ) || { echo "Checksum of $FILE does not match. Nothing was installed." >&2; exit 1; }
# The package manager's output (and whatever osquery's own package scripts print, such as a bare line of numbers) goes to a log shown
# only when the install fails, so a normal run prints Vedette's lines only.
# One machine runs one agent: a reporter from an earlier run is removed, since both enrol under this machine's name and would replace each other's node.
# Only now, after the package is downloaded and its checksum matched, so a failed download leaves what the machine had.
reporter_remove
echo "Installing osquery $OSQ_VERSION..."
if [ "$FMT" = deb ]; then set -- dpkg -i "$TMP/$FILE"; else set -- rpm -Uvh --replacepkgs "$TMP/$FILE"; fi
"$@" >"$TMP/install.log" 2>&1 || { cat "$TMP/install.log" >&2; echo "Installing $FILE failed (output above)." >&2; exit 1; }

# osqueryd keeps the node key of its enrolment in its database and does not enrol again while the box accepts that key. Unless this
# machine already holds this very token (a repair keeps its key), its database is removed so that it enrols under this token.
if [ "$(cat "$DIR/enroll.secret" 2>/dev/null || true)" != "$TOKEN" ]; then
  [ ! -s "$DIR/enroll.secret" ] || echo "This machine was enrolled with another token; it enrols again under this one. The old token lists it until it has been silent for 90 days or you revoke that token in Vedette."
  # stopped whenever the unit exists (also while it is activating or restarting); a failed stop ends the script: a running osqueryd keeps its key
  if svc_known; then svc_stop || { echo "osqueryd is still running and could not be stopped; stop it and run this command again." >&2; exit 1; }; fi
  rm -rf "$DB"
fi
( umask 077; printf '%s' "$TOKEN" > "$DIR/enroll.secret" )
[ -f "$DIR/osquery.conf" ] || echo '{}' > "$DIR/osquery.conf"
HOSTPORT=${BOX#https://}
cat > "$DIR/osquery.flags" <<FLAGS
--config_plugin=tls
--logger_plugin=tls
--host_identifier=specified
--specified_identifier=$HOSTID
--enroll_secret_path=$DIR/enroll.secret
--tls_server_certs=$CA
--tls_hostname=$HOSTPORT
--enroll_tls_endpoint=/api/v1/intake/osquery/enroll
--config_tls_endpoint=/api/v1/intake/osquery/config
--config_refresh=300
--logger_tls_endpoint=/api/v1/intake/osquery/log
FLAGS
# status answers for THIS machine: sent its name (the host_identifier set above), it returns host_last_seen, when
# the box last heard from a machine of this token with that name (null = none yet). Success = osqueryd runs and that value appeared or moved
# since before the restart; the first report itself comes later and is not waited for. Other machines of the token do not count.
vstatus() { curl -fsS --cacert "$CA" --capath "$TMP/capath" -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "{\"host_identifier\":\"$HOSTID\"}" "$BOX/api/v1/intake/osquery/status" 2>/dev/null || true; }
seen_of() { sed -n 's/.*"host_last_seen":"\([^"]*\)".*/\1/p'; }
BASE=$(vstatus | seen_of)
svc_enable_restart

echo "Waiting for this machine to enrol with Vedette (up to 2 minutes)..."
i=0
while [ $i -lt 24 ]; do
  NOW=$(vstatus | seen_of)
  if [ -n "$HOSTID" ] && [ -n "$NOW" ] && [ "$NOW" != "$BASE" ] && svc_active; then
    echo "Installed and enrolled; this machine's operating system and packages appear in Vedette within a few minutes."; exit 0
  fi
  i=$((i+1)); sleep 5
done
if [ "$INIT" = systemd ]; then STATUS_CMD='systemctl status osqueryd'; else STATUS_CMD="$SYSV status"; fi
echo "osquery is installed, but this machine did not enrol with Vedette within 2 minutes. Check that the box address is reachable from here and the token is still valid, then: ${STATUS_CMD}" >&2
exit 3
