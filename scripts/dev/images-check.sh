#!/usr/bin/env bash
# make images-check: build the sensor and scan images one at a time and check each BY EFFECT, not by exit code of the build:
# the binary prints the SemVer it was built with, nuclei is built from the pinned source with the pinned Go and runs offline from an empty tmpfs HOME, the pack is where
# the worker looks, scan-base holds no nmap, and the on-box image holds the pinned nmap. Removes the images at the end (build-artifacts rule).
# CONTAINER=podman (default) or docker. Linux or macOS. No scan, no traffic besides the downloads of the builds.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
c=${CONTAINER:-podman}
ver=${IMAGE_VERSION:-9.8.7}
tag=check
# shellcheck disable=SC1091
set -a; . deploy/containers/pins.env; set +a
cleanup() { $c rmi -f "localhost/vedette-sensor:$tag" "localhost/vedette-scan-base:$tag" "localhost/vedette-scan-nmap:$tag" >/dev/null 2>&1 || true; }
trap cleanup EXIT
fail() { echo "images-check: FAIL $*" >&2; exit 1; }
ok() { echo "images-check: ok   $*"; }
mk() { make --no-print-directory "$@" CONTAINER="$c" IMAGE_TAG=$tag IMAGE_VERSION="$ver"; }

mk sensor-image
got=$($c run --rm "localhost/vedette-sensor:$tag" -version)
[ "$got" = "$ver" ] || fail "sensor -version printed '$got', want '$ver'"
ok "sensor: /vedette-sensor -version prints $got"
$c run --rm --network none --tmpfs /tmp "localhost/vedette-sensor:$tag" healthcheck && fail "sensor healthcheck must be unhealthy with no heartbeat"
ok "sensor: healthcheck fails without a heartbeat (exec form, no shell needed)"
$c image inspect "localhost/vedette-sensor:$tag" --format '{{.Config.User}}' | grep -qx '65532:65532' || fail "sensor image user"
ok "sensor: default user 65532:65532 (non-root)"

mk scan-base-image
got=$($c run --rm "localhost/vedette-scan-base:$tag" -version)
[ "$got" = "$ver" ] || fail "scan-base -version printed '$got', want '$ver'"
ok "scan-base: /vedette-sensor -version prints $got"
# nuclei is built from source: its build information must name exactly the Go of GOLANG_IMAGE and every module at the version the
# patched go.mod requires (no substring match), the pack must be SCAN_PACK_VERSION and no file may be named nmap: the same file check
# make release-gates runs on the platform images it records, read from the exported image, nothing run.
GOFLAGS='' go run ./scripts/release check-image -container "$c" -kind scan-base -image "localhost/vedette-scan-base:$tag" || fail "scan-base: the file check of the release gates (above)"
ok "scan-base: nuclei's Go and modules are exactly the pinned ones, the pack is $SCAN_PACK_VERSION, no nmap (release check-image)"
out=$($c run --rm --network none --read-only --tmpfs /tmp --env HOME=/tmp/h --entrypoint /usr/local/bin/nuclei "localhost/vedette-scan-base:$tag" -version -duc 2>&1) || fail "nuclei -version -duc exited non-zero offline: $out"
echo "$out" | grep -q "Nuclei Engine Version: v$NUCLEI_VERSION" || fail "nuclei version line: $out"
ok "scan-base: nuclei -version -duc exits 0 offline on an empty tmpfs HOME: $(echo "$out" | grep 'Engine Version' | sed 's/\x1b\[[0-9;]*m//g')"
pv=$($c run --rm --entrypoint sh "localhost/vedette-scan-base:$tag" -c 'cat /usr/local/share/vedette/nuclei-pack/index.json' | grep -o '"version": "[^"]*"' | head -1 | cut -d'"' -f4)
[ "$pv" = "$SCAN_PACK_VERSION" ] || fail "pack index version '$pv', pinned '$SCAN_PACK_VERSION' (stale pack)"
ok "scan-base: pack index version $pv equals the pin"
$c run --rm --entrypoint sh "localhost/vedette-scan-base:$tag" -c 'test -s /usr/local/share/vedette/nuclei-pack/index.json && ls /usr/share/vedette/nuclei-templates >/dev/null' || fail "pack index or templates missing"
n=$($c run --rm --entrypoint sh "localhost/vedette-scan-base:$tag" -c 'find /usr/share/vedette/nuclei-templates -type f | wc -l')
bad=$($c run --rm --entrypoint sh "localhost/vedette-scan-base:$tag" -c 'find /usr/share/vedette/nuclei-templates ! -type f ! -type d | wc -l')
[ "$bad" = 0 ] && [ "$n" -gt 0 ] || fail "pack tree: $n files, $bad entries that are neither files nor folders"
ok "scan-base: pack index present, $n template files, only plain files and folders"
if $c run --rm --entrypoint sh "localhost/vedette-scan-base:$tag" -c 'command -v nmap' >/dev/null 2>&1; then fail "scan-base holds nmap"; fi
ok "scan-base: no nmap (command -v nmap finds nothing)"
# The pinned Debian security updates over the base (deploy/containers/security-debs.lock): dpkg names exactly the pinned version of
# each and its files are the package's.
while read -r pkg _ pver _; do
	case $pkg in '' | '#'*) continue ;; esac
	# shellcheck disable=SC2016 # dpkg-query's own format
	got=$($c run --rm --entrypoint dpkg-query "localhost/vedette-scan-base:$tag" -W -f '${Version}' "$pkg" </dev/null)
	[ "$got" = "$pver" ] || fail "scan-base: $pkg is '$got', pinned $pver (security-debs.lock)"
	$c run --rm --entrypoint dpkg "localhost/vedette-scan-base:$tag" --verify "$pkg" </dev/null || fail "scan-base: dpkg --verify $pkg reports changed or missing files"
	ok "scan-base: $pkg $got, and dpkg --verify finds its files intact"
done <deploy/containers/security-debs.lock
# A security update may replace a setuid or setgid program of the base (passwd): the image has exactly the base's set of them, each
# with the base's owner, group and mode (security-deb.sh checks the .deb; this checks what the COPY laid over the base).
priv='find / -xdev -type f -perm /6000 -printf "%u:%g %m %p\n"'
want=$($c run --rm --user 0 --entrypoint sh "$DEBIAN_IMAGE" -c "$priv" | sort)
got=$($c run --rm --user 0 --entrypoint sh "localhost/vedette-scan-base:$tag" -c "$priv" | sort)
[ -n "$want" ] && [ "$got" = "$want" ] || fail "scan-base: the setuid/setgid files are not the base's: $(diff <(echo "$want") <(echo "$got") | tr '\n' ' ')"
ok "scan-base: the same $(echo "$got" | wc -l | tr -d ' ') setuid/setgid files as the base, each with its owner, group and mode"
# No trigger runs over those updates (security-deb.sh): every library the image's ld.so.cache names must be where a cache ldconfig
# regenerates in the image puts it (the files differ anyway: each names the ldconfig that wrote it; a library the cache lacks is
# found in the standard folders).
$c run --rm --user 0 --entrypoint sh "localhost/vedette-scan-base:$tag" -c 'ldconfig -X -C /tmp/ld.so.cache && ldconfig -p | grep " => " | sort >/tmp/shipped && ldconfig -p -C /tmp/ld.so.cache | grep " => " | sort >/tmp/now && [ -s /tmp/shipped ] && [ -z "$(comm -23 /tmp/shipped /tmp/now)" ]' ||
	fail "scan-base: /etc/ld.so.cache names a library that is not where ldconfig finds it in the image"
ok "scan-base: every library of /etc/ld.so.cache is where ldconfig regenerating the cache in the image finds it"
# The licences of the modules linked into nuclei, with the one recorded exception (censys-sdk-go, MIT per its README).
for f in /usr/local/share/vedette/licenses/nuclei-third-party-licenses /usr/share/doc/vedette/nuclei-third-party-licenses; do
	$c run --rm --entrypoint grep "localhost/vedette-scan-base:$tag" -q '^== github.com/projectdiscovery/nuclei/v3 (LICENSE.md)$' "$f" || fail "$f does not carry nuclei's own licence"
	$c run --rm --entrypoint grep "localhost/vedette-scan-base:$tag" -q '^== github.com/censys/censys-sdk-go v0.19.1 (MIT per the README' "$f" || fail "$f lacks censys-sdk-go"
done
nl=$($c run --rm --entrypoint grep "localhost/vedette-scan-base:$tag" -c '^== ' /usr/share/doc/vedette/nuclei-third-party-licenses)
ok "scan-base: nuclei-third-party-licenses holds $nl licence texts (censys-sdk-go: MIT per its README)"

mk scan-image
got=$($c run --rm --entrypoint nmap "localhost/vedette-scan-nmap:$tag" --version | head -1)
have=$(echo "$got" | sed -n 's/^Nmap version \([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
[ -n "$have" ] && [ "$(printf '%s\n%s\n' "$NMAP_MIN_VERSION" "$have" | sort -V | head -1)" = "$NMAP_MIN_VERSION" ] || fail "nmap --version '$got' is below the floor $NMAP_MIN_VERSION"
ok "on-box image: $got (floor $NMAP_MIN_VERSION)"

# core: the image embeds the interface. Run it with a tmpfs data folder and check by effect: GET / is HTML with the root element, and
# an asset that index.html names is 200 with an immutable cache header and a JavaScript type; an unknown asset is 404, not HTML.
mk core-image
cn=vedette-core-check-$$
trap 'cleanup; $c rm -f "$cn" >/dev/null 2>&1 || true; $c rmi -f "localhost/vedette-core:$tag" >/dev/null 2>&1 || true' EXIT
$c run -d --name "$cn" -p 127.0.0.1::8443 --tmpfs /var/lib/vedette:rw,mode=1777 "localhost/vedette-core:$tag" -listen 0.0.0.0:8443 -host-socket "" >/dev/null
port=$($c port "$cn" 8443/tcp | head -1 | sed 's/.*://')
# The pack folder is readable by core's user (65532): a 0755 folder of 0644 files, owned by root
packs=$($c export "$cn" | tar -tvf - opt/vedette/content/mitigation 2>/dev/null) || fail "core: no /opt/vedette/content/mitigation in the image"
grep -Eq '^drwxr-xr-x .*opt/vedette/content/mitigation/?$' <<<"$packs" || fail "core: the pack folder is not 0755: $packs"
bad=$(grep -v '/$' <<<"$packs" | grep -Ev '^-rw-r--r-- ' || true) # here-strings, no early-closing pipe under pipefail
[ -z "$bad" ] || fail "core: a pack file is not 0644: $bad"
ok "core: the signed pack folder is 0755 with 0644 files"
cget() { curl -sk --max-time 5 --resolve "localhost:$port:127.0.0.1" "$@"; }
page=
for _ in $(seq 1 30); do
	page=$(cget "https://localhost:$port/") && [ -n "$page" ] && break
	sleep 1
done
echo "$page" | grep -q '<div id="root"></div>' || fail "core: GET / is not the interface: $(echo "$page" | head -c 200)"
ok "core: GET / answers HTML with the root element"
asset=$(echo "$page" | grep -o '/assets/[A-Za-z0-9._-]*\.js' | head -1)
[ -n "$asset" ] || fail "core: index.html names no /assets/*.js"
hdr=$(cget -o /dev/null -D - "https://localhost:$port$asset" | tr -d '\r')
echo "$hdr" | head -1 | grep -q ' 200' || fail "core: $asset is not 200: $(echo "$hdr" | head -1)"
echo "$hdr" | grep -iq '^cache-control: public, max-age=31536000, immutable$' || fail "core: $asset has no immutable cache header: $hdr"
echo "$hdr" | grep -iq '^content-type: text/javascript' || fail "core: $asset is not served as JavaScript: $hdr"
ok "core: $asset is 200, immutable, text/javascript"
code=$(cget -o /dev/null -w '%{http_code}' "https://localhost:$port/assets/does-not-exist.js")
[ "$code" = 404 ] || fail "core: a missing asset answered $code, want 404"
ok "core: a missing asset is 404, not index.html"
