#!/bin/sh
# Runs the package reporter (embedded in osquery.sh) in a throwaway alpine container against a stub curl that answers like the box, and
# checks what each run sends: the config call at every run with the reporter's version, the full report only when it is due (first run,
# the box asking with an interval of 60, a changed package database five minutes or more after the last report, an hour, --now), the node key kept between runs, the lock, and the
# report itself (valid JSON, every value a string, listening ports with the program that really holds each socket).
# Needs podman; wrap it in heavy: ~/vedette-wt/heavy sh modules/agent-intake/scripts/reporter_test.sh
# The reporter's own paths are the real ones, so it only runs inside the container (nothing on this machine is touched).
set -eu
if [ "${REPORTER_TEST_INNER:-}" != 1 ]; then
  here=$(cd "$(dirname "$0")" && pwd)
  exec podman run --rm --network host -e REPORTER_TEST_INNER=1 -v "$here/osquery.sh:/t/osquery.sh:ro" -v "$here/reporter_test.sh:/t/reporter_test.sh:ro" docker.io/library/alpine:3.23 sh /t/reporter_test.sh
fi
apk add --no-cache -q jq >/dev/null 2>&1 || { echo "FAIL: jq could not be installed (the test reads the report with it)"; exit 1; }
mkdir -p /etc/vedette-reporter/capath /var/lib/vedette-reporter /usr/local/sbin /tmp/bodies
sed -n "/<<'VEDETTE_REPORTER'/,/^VEDETTE_REPORTER/p" /t/osquery.sh | sed '1d;$d' > /usr/local/sbin/vedette-reporter
chmod 755 /usr/local/sbin/vedette-reporter
RVERSION=$(sed -n 's/^RVERSION=\([0-9][0-9]*\)$/\1/p' /usr/local/sbin/vedette-reporter)
[ -n "$RVERSION" ] || { echo "FAIL: the reporter has no RVERSION=<digits> line"; exit 1; }
printf 'https://192.0.2.1:8443\n' > /etc/vedette-reporter/box
printf 'testhost\n' > /etc/vedette-reporter/host-id
printf 'vdt_osquery_abcdefghijklmnopqrstuvwxyz012345\n' > /etc/vedette-reporter/enroll.secret
printf 'stub\n' > /etc/vedette-reporter/ca.pem
KEY1=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
KEY2=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
printf '%s\n' "$KEY1" > /tmp/next-key
cat > /usr/local/bin/curl <<'STUB'
#!/bin/sh
# stub box: logs each endpoint and keeps each request body; enrol answers the key in /tmp/next-key, config the file /tmp/config-answer
# (once {"node_invalid":true} while /tmp/config-invalid-once exists), log an empty answer
out=''; url=''; body=''
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2; shift 2 ;; --data-binary) body=${2#@}; shift 2 ;; -w|-H|--cacert|--capath|--max-time|--proto) shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac
done
ep=${url##*/}
echo "$ep" >> /tmp/calls
n=$(wc -l < /tmp/bodies/.n 2>/dev/null || echo 0); echo >> /tmp/bodies/.n
cp "$body" "/tmp/bodies/$(printf '%04d' "$n")-$ep.json"
case "$ep" in
  enroll) printf '{"node_key":"%s","node_invalid":false}' "$(cat /tmp/next-key)" > "$out" ;;
  config)
    if [ -e /tmp/config-invalid-once ]; then rm -f /tmp/config-invalid-once; printf '{"node_invalid":true}' > "$out"
    else cat /tmp/config-answer > "$out"; fi ;;
  *) printf '{"node_invalid":false}' > "$out" ;;
esac
printf 200
STUB
chmod 755 /usr/local/bin/curl

# The box's answer, shaped as the real one: every query of the schedule, with query texts that hold quotes, commas, braces and an escaped
# '"interval":60' that must not be read as an interval; a Windows-only query asked every minute is not one the reporter answers.
answer() { # $1: interval of deb_packages, $2: interval of os_revision
  printf '{"schedule":{"os_version":{"interval":3600,"query":"SELECT name, version, major, minor, patch, build, platform, arch FROM os_version;","snapshot":true},'
  printf '"decoy":{"interval":5,"query":"SELECT 1;","snapshot":true},'
  printf '"system_info":{"interval":3600,"query":"SELECT hostname, hardware_vendor, hardware_model FROM system_info WHERE \\"{\\\\\\"interval\\\\\\":60}\\" != '"'"'}'"'"';","snapshot":true},'
  printf '"interfaces":{"interval":3600,"query":"SELECT d.mac, a.address FROM interface_details d JOIN interface_addresses a USING (interface) WHERE a.address NOT LIKE '"'"'%%:%%'"'"';","snapshot":true},'
  printf '"deb_packages":{"interval":%s,"platform":"linux","query":"SELECT name, CASE WHEN instr(maintainer, '"'"'@'"'"') > 0 THEN rtrim(substr(maintainer, instr(maintainer, '"'"'@'"'"') + 1), '"'"'> '"'"') ELSE '"'"''"'"' END AS maintainer FROM deb_packages;","snapshot":true},' "$1"
  printf '"kernel_info":{"interval":3600,"platform":"linux","query":"SELECT version FROM kernel_info;","snapshot":true},'
  printf '"os_revision":{"interval":%s,"platform":"windows","query":"SELECT name, version, revision, arch FROM os_version;","snapshot":true},' "$2"
  printf '"listening_ports":{"interval":3600,"platform":"linux","query":"SELECT DISTINCT l.port, l.protocol FROM listening_ports l WHERE l.address != '"'"'::1'"'"';","snapshot":true}}}'
}
answer 3600 3600 > /tmp/config-answer
jq -e .schedule.os_version.interval /tmp/config-answer >/dev/null || { echo "FAIL: the test's own config answer is not JSON"; exit 1; }

# Listening sockets: TCP on all addresses (IPv6 dual-stack) and on IPv4, UDP, and loopback ones that are left out. A process started
# before the listener (so with a lower pid) holds a regular file renamed to "socket:[<the listener's inode>]" and one whose name forges a
# line of ls: the listener's program must still be nc.
: > /tmp/spoof1; : > /tmp/spoof2
sleep 1000 3< /tmp/spoof1 4< /tmp/spoof2 &
nc -l -p 8080 >/dev/null 2>&1 &
nc -l -p 9090 -s 0.0.0.0 >/dev/null 2>&1 &
nc -u -l -p 5353 >/dev/null 2>&1 &
nc -l -p 9091 -s 127.0.0.1 >/dev/null 2>&1 &
nc -l -p 9092 -s ::1 >/dev/null 2>&1 &
i=0; INO=''
while [ -z "$INO" ] && [ $i -lt 50 ]; do
  INO=$(awk '$2 ~ /:1F90$/ && $4 == "0A" { print $10; exit }' /proc/net/tcp /proc/net/tcp6)
  [ -n "$INO" ] || { sleep 0.1; i=$((i + 1)); }
done
[ -n "$INO" ] || { echo "FAIL: the test listener on 8080 did not start"; exit 1; }
mv /tmp/spoof1 "/tmp/socket:[$INO]"
mv /tmp/spoof2 "/tmp/x$(printf '\nlr-x------    1 0        0               64 Dec 10 04:31 3 -> socket:[%s]' "$INO")"
sleep 0.5

FAILED=0
# run [args]: one run of the reporter; then the endpoints it called, in order, are in $CALLS
run() {
  : > /tmp/calls
  /usr/local/sbin/vedette-reporter "$@" >/dev/null 2>/tmp/stderr || { echo "FAIL: the reporter exited $? ($(cat /tmp/stderr))"; FAILED=1; }
  CALLS=$(paste -sd' ' /tmp/calls)
}
want() { # $1: what the run was, $2: the calls it must have made
  if [ "$CALLS" != "$2" ]; then echo "FAIL: $1: called '$CALLS', want '$2'"; FAILED=1; else echo "ok: $1: $2"; fi
}
lastbody() { B=''; for F in /tmp/bodies/*-"$1".json; do B=$F; done; printf '%s' "$B"; }

run; want "first run" "enroll config log"
CFG=$(cat "$(lastbody config)")
[ "$CFG" = "{\"node_key\":\"$KEY1\",\"reporter\":\"$RVERSION\"}" ] || { echo "FAIL: config body is $CFG"; FAILED=1; }
LOG=$(lastbody log)
if ! jq -e . "$LOG" >/dev/null; then echo "FAIL: the report is not JSON"; FAILED=1; fi
jq -e '[.data[].snapshot[][]] | length > 0 and all(type == "string")' "$LOG" >/dev/null || { echo "FAIL: a value of the report is not a string"; FAILED=1; }
jq -e '[.data[].name] == ["os_version","system_info","interfaces","kernel_info","listening_ports","apk_packages"]' "$LOG" >/dev/null || { echo "FAIL: the report's queries are $(jq -c '[.data[].name]' "$LOG")"; FAILED=1; }
KV=$(jq -r '.data[] | select(.name == "kernel_info") | .snapshot[0] | .version + "|" + .package' "$LOG")
[ "$KV" = "$(uname -r)|" ] || { echo "FAIL: kernel_info is '$KV' (want the running release and no package inside a container)"; FAILED=1; }
HW=$(jq -r '.data[] | select(.name == "system_info") | .snapshot[0] | .hostname + "|" + .hardware_vendor + "|" + .hardware_model' "$LOG")
[ "$HW" = "$(uname -n | tr -cd 'A-Za-z0-9._-')||" ] || { echo "FAIL: system_info is '$HW' (want no hardware inside a container)"; FAILED=1; }
NP=$(jq '.data[] | select(.name == "apk_packages") | .snapshot | length' "$LOG")
[ "$NP" = "$(apk list -I 2>/dev/null | wc -l | tr -d ' ')" ] || { echo "FAIL: $NP apk packages sent, apk lists $(apk list -I 2>/dev/null | wc -l)"; FAILED=1; }
PORTS=$(jq -r '.data[] | select(.name == "listening_ports") | .snapshot[] | .protocol + " " + .port + " " + .name + " " + .address' "$LOG" | sort | paste -sd, -)
# 8080 and 5353 listen on :: where the network has IPv6 and on 0.0.0.0 where it has not
for P in '6 8080 nc ' '6 9090 nc 0.0.0.0' '17 5353 nc '; do
  case ",$PORTS," in *",$P"*) ;; *) echo "FAIL: listening_ports lacks '$P': $PORTS"; FAILED=1 ;; esac
done
case "$PORTS" in *9091*|*9092*) echo "FAIL: a loopback listener was sent: $PORTS"; FAILED=1 ;; esac
[ "$FAILED" = 1 ] || echo "ok: the report: JSON, strings only, kernel, hardware, $NP packages, ports $PORTS"

run; want "a second run right after" "config"
answer 60 3600 > /tmp/config-answer
run; want "the box asks for the list every minute" "config log"
answer 3600 60 > /tmp/config-answer
run; want "only a query this reporter does not answer is asked every minute" "config"
answer 3600 3600 > /tmp/config-answer
sleep 1; touch /lib/apk/db/installed # a second later than the database's last change: the fingerprint reads whole seconds
# the box takes one list per address every 5 minutes: a change within them waits for the next run, which still sees it
run; want "the package database changed within 5 minutes of the last report" "config"
echo $(( $(date +%s) - 305 )) > /var/lib/vedette-reporter/last-full
run; want "the package database changed" "config log"
run; want "nothing changed" "config"
printf 'not json {' > /tmp/config-answer
run; want "an answer that cannot be read (hourly)" "config"
answer 3600 3600 > /tmp/config-answer
echo $(( $(date +%s) - 3600 )) > /var/lib/vedette-reporter/last-full
run; want "an hour since the last full report" "config log"
run --now; want "--now" "config log"
touch /tmp/config-invalid-once; printf '%s\n' "$KEY2" > /tmp/next-key
run; want "the box no longer knows the node key" "config enroll config log"
[ "$(cat /var/lib/vedette-reporter/node-key)" = "$KEY2" ] || { echo "FAIL: the new node key was not kept"; FAILED=1; }
[ "$(cat "$(lastbody config)")" = "{\"node_key\":\"$KEY2\",\"reporter\":\"$RVERSION\"}" ] || { echo "FAIL: config after enrolling again: $(cat "$(lastbody config)")"; FAILED=1; }
sleep 1000 & HOLDER=$!
ln -s "$HOLDER $(tr -cd 'a-f0-9-' < /proc/sys/kernel/random/boot_id) $(date +%s)" /var/lib/vedette-reporter/lock
run; want "another run holds the lock" ""
kill "$HOLDER"; wait "$HOLDER" 2>/dev/null || true
run; want "the lock of a run that is gone" "config"
[ ! -e /var/lib/vedette-reporter/lock ] && [ ! -L /var/lib/vedette-reporter/lock ] || { echo "FAIL: the run left its lock"; FAILED=1; }
mv /lib/apk/db /lib/apk/db.off
echo $(( $(date +%s) - 305 )) > /var/lib/vedette-reporter/last-full
run; want "no package manager this reporter reads" "config log"
mv /lib/apk/db.off /lib/apk/db
jq -e '[.data[].name] == ["os_version","system_info","interfaces","kernel_info","listening_ports"]' "$(lastbody log)" >/dev/null || { echo "FAIL: without a package manager the report is $(jq -c '[.data[].name]' "$(lastbody log)")"; FAILED=1; }
# GNU ls (coreutils) prints a line break in a link target as it is, busybox ls as '?': the forged line is a real line of GNU ls
# shellcheck disable=SC2012 # ls says which ls it is
if apk add --no-cache -q coreutils >/dev/null 2>&1 && [ "$(ls --version 2>/dev/null | head -n 1 | cut -d" " -f2)" = "(GNU" ]; then
  run --now; want "--now with GNU ls" "config log"
  N=$(jq -r '.data[] | select(.name == "listening_ports") | .snapshot[] | select(.port == "8080" and .protocol == "6") | .name' "$(lastbody log)")
  if [ "$N" = nc ]; then echo "ok: GNU ls: 8080 is nc's"; else echo "FAIL: GNU ls: 8080 is '$N''s, not nc's"; FAILED=1; fi
else echo "FAIL: coreutils could not be installed (the test reads ports with GNU ls too)"; FAILED=1; fi
for B in /tmp/bodies/*.json; do jq -e . "$B" >/dev/null 2>&1 || { echo "FAIL: $B is not JSON"; FAILED=1; }; done
[ "$FAILED" = 0 ] || exit 1
echo "ok: all runs"
