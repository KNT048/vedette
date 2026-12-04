#!/bin/sh
# Lays the Debian security updates of deploy/containers/security-debs.lock, each pinned by version and SHA-256, over the base image of
# DEBIAN_IMAGE, which still carries the vulnerable versions. Runs on the BUILD machine (a stage with --platform=$BUILDPLATFORM) for
# the TARGET architecture, so the target stage only COPYs the result and nothing runs on a foreign CPU. The same way
# distroless assembles its Debian layers: a .deb from snapshot.debian.org checked against a hash in a lock file, unpacked, no apt run.
#
#   security-deb.sh <lock file> <arch> <target dpkg status> <out rootfs>
#
# * the lock: one package per line, `<package> <source> <version> <snapshot> <sha256 amd64> <sha256 arm64>`, `#` comments and blank
#   lines allowed; every line is checked before anything else, a package may appear once;
# * before any download, for every line: the base must hold <package> for <arch> at an OLDER version (when a re-pin of DEBIAN_IMAGE
#   already carries the fix, the build fails and says how to retire the line, never a silent downgrade), and every package of the base
#   built from <source> must be in the lock (no half-updated source);
# * the .deb is http://deb.debian.org/debian-security/pool/... (deb.debian.org is the CDN of security.debian.org, the host the base's
#   own debian.sources names) and, once Debian drops it from there, the permanent copy at
#   http://snapshot.debian.org/archive/debian-security/<snapshot>/pool/... (plain http like apt: the integrity is the pinned SHA-256,
#   checked before anything reads the file; a download is capped at 64 MiB);
# * its control fields must be exactly <package> <version> <arch>; it may not have conffiles; every member must be a directory, a
#   regular file or a relative symlink (no "..", no absolute target) under ./usr, owned by root, with no setuid, setgid or sticky bit;
# * the files are unpacked with `dpkg-deb -x` (no maintainer script runs; a library's only one is the ldconfig trigger, and the soname
#   link is in the package);
# * <out>/var/lib/dpkg/status is the base's status with each package's stanza replaced by the new one (the packages are applied in
#   the order of the lock, each on the status the one before wrote; an empty lock gives the base's status unchanged), and
#   <out>/var/lib/dpkg/info gets every control member but `control` as <package>[:<arch>].<member> (`:<arch>` for Multi-Arch: same),
#   plus the .list, as dpkg writes them, so scanners, `dpkg -l`, `dpkg --verify` and the apt run of the on-box scan image see the
#   updates. ponytail: an info file of the base's version that the new version no longer ships stays (a COPY cannot delete).
set -eu
nl='
'
pkg=
die() { echo "security-deb: ${pkg:-?}: $*" >&2; exit 1; }
[ $# -eq 4 ] || { sed -n '7p' "$0" >&2; exit 2; }
lock=$1 arch=$2 status=$3 out=$4
for v in "$lock" "$arch" "$status" "$out"; do
	case $v in *"$nl"* | '') die "an argument is empty or holds a newline" ;; esac
done
case "$arch" in amd64 | arm64) ;; *) die "unsupported architecture '$arch'" ;; esac
[ -f "$lock" ] || die "no lock file $lock"
[ -f "$status" ] || die "no dpkg status $status"

# the lock, checked whole: the result is one line per package, `<package> <source> <version> <snapshot> <sha256 of this arch>`
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
entries=$work/entries
: >"$entries"
n=0
while IFS= read -r line || [ -n "$line" ]; do
	n=$((n + 1))
	case $line in '' | '#'*) continue ;; esac
	set -f
	# shellcheck disable=SC2086 # the fields, split on blanks (no globbing)
	set -- $line
	set +f
	[ $# -eq 6 ] || die "lock line $n: want 6 fields (package source version snapshot sha256-amd64 sha256-arm64), got $#"
	pkg=$1
	printf '%s' "$1" | grep -Eqx '[a-z0-9][a-z0-9.+-]*' || die "lock line $n: bad package name '$1'"
	printf '%s' "$2" | grep -Eqx '[a-z0-9][a-z0-9.+-]*' || die "lock line $n: bad source name '$2'"
	printf '%s' "$3" | grep -Eqx '([0-9]+:)?[A-Za-z0-9.+~-]+' || die "lock line $n: bad version '$3'"
	printf '%s' "$4" | grep -Eqx '[0-9]{8}T[0-9]{6}Z' || die "lock line $n: bad snapshot timestamp '$4'"
	printf '%s' "$5" | grep -Eqx '[0-9a-f]{64}' || die "lock line $n: bad amd64 SHA-256 '$5'"
	printf '%s' "$6" | grep -Eqx '[0-9a-f]{64}' || die "lock line $n: bad arm64 SHA-256 '$6'"
	awk -v p="$1" '$1 == p { found = 1 } END { exit !found }' "$entries" && die "lock line $n: the package is in the lock twice"
	if [ "$arch" = amd64 ]; then sha=$5; else sha=$6; fi
	printf '%s %s %s %s %s\n' "$1" "$2" "$3" "$4" "$sha" >>"$entries"
done <"$lock"
pkg=

# the base's stanza of a package (the Package line compared as a string, not a regex)
stanza() { awk -v RS= -v want="Package: $1" '{ n = split($0, l, "\n"); for (i = 1; i <= n; i++) if (l[i] == want) { print; exit } }' "$2"; }

# before any download: each package installed in the base, for this arch, at an older version; every package of its source in the lock
# shellcheck disable=SC2094 # the list is only read here, by the loop and by awk
while read -r pkg src ver snap sha <&3; do
	old=$(stanza "$pkg" "$status")
	[ -n "$old" ] || die "not in the base image's dpkg status"
	printf '%s\n' "$old" | grep -Fqx "Architecture: $arch" || die "the base's $pkg is not for $arch"
	have=$(printf '%s\n' "$old" | sed -n 's/^Version: //p')
	dpkg --compare-versions "$have" lt "$ver" ||
		die "the base already has $have (pinned $ver): DEBIAN_IMAGE carries the fix, so retire this update. Every place: (1) deploy/containers/security-debs.lock, the package's line; (2) THIRD_PARTY_NOTICES.md, the package's name in the base-images row and the honeypot Debian row"
	# the base's packages built from this source: Source names it (an optional version in brackets after it), or none and Package does
	sibs=$(awk -v RS= -v s="$src" '{
		p = ""; so = ""; n = split($0, l, "\n")
		for (i = 1; i <= n; i++) { if (l[i] ~ /^Package: /) p = substr(l[i], 10); if (l[i] ~ /^Source: /) { so = substr(l[i], 9); sub(/ .*/, "", so) } }
		if ((so != "" ? so : p) == s) print p
	}' "$status")
	for s in $sibs; do
		awk -v p="$s" '$1 == p { found = 1 } END { exit !found }' "$entries" ||
			die "the base also holds $s, built from $src, which the lock does not update: add its line too"
	done
done 3<"$entries"
pkg=

mkdir -p "$out/var/lib/dpkg/info"
cp "$status" "$work/status"
status=$work/status

# one package: the pinned .deb, checked, unpacked into $out, its stanza replacing the old one in $status
apply() {
	deb=$work/pkg.deb
	have=$(stanza "$pkg" "$status" | sed -n 's/^Version: //p')
	# at most 64 MiB (ulimit -f in 512-byte blocks: the http method that writes the file inherits it)
	case "$src" in lib?*) pool=$(printf '%s' "$src" | cut -c1-4) ;; *) pool=$(printf '%s' "$src" | cut -c1) ;; esac
	file="${pkg}_${ver#*:}_${arch}.deb"
	path="pool/updates/main/$pool/$src/$file"
	got=
	for url in "http://deb.debian.org/debian-security/$path" "http://snapshot.debian.org/archive/debian-security/$snap/$path"; do
		rm -f "$deb"
		if ! (ulimit -f 131072 && /usr/lib/apt/apt-helper download-file "$url" "$deb" "SHA256:$sha") >"$work/dl.log" 2>&1; then
			echo "security-deb: $pkg: $url failed:" >&2
			tail -n 5 "$work/dl.log" >&2
			continue
		fi
		if echo "$sha  $deb" | sha256sum -c - >/dev/null 2>&1; then got=$url; break; fi
		echo "security-deb: $pkg: $url is not the pinned SHA-256" >&2
	done
	[ -n "$got" ] || die "no source served $file with SHA-256 $sha"
	[ "$(dpkg-deb -f "$deb" Package)" = "$pkg" ] && [ "$(dpkg-deb -f "$deb" Version)" = "$ver" ] && [ "$(dpkg-deb -f "$deb" Architecture)" = "$arch" ] ||
		die "the .deb is not $pkg $ver $arch"
	ctl=$work/control
	rm -rf "$ctl"
	dpkg-deb -e "$deb" "$ctl"
	[ ! -s "$ctl/conffiles" ] || die "has conffiles, which this overlay does not handle"

	# every member: a directory, a regular file or a relative symlink, under ./usr, no "..", root-owned, no setuid/setgid/sticky bit.
	# Names are restricted to a plain character set, so the fields of `tar -tv` split cleanly: mode owner size date time name [-> target].
	bad=$(dpkg-deb --fsys-tarfile "$deb" | tar -tv | awk '
		function plain(p) { return p ~ /^[A-Za-z0-9._+~@:\/-]+$/ && p !~ /(^|\/)\.\.(\/|$)/ }
		{
			t = substr($1, 1, 1); ok = (t == "-" || t == "d") ? NF == 6 : (t == "l" && NF == 8 && $7 == "->")
			ok = ok && $1 !~ /[sStT]/ && $2 == "root/root" && plain($6) && ($6 == "./" || $6 ~ /^\.\/usr(\/|$)/)
			if (t == "l") ok = ok && plain($8) && $8 !~ /^\//
			if (!ok) print
		}')
	[ -z "$bad" ] || die "a member is not a plain root-owned directory, file or relative symlink under /usr: $bad"
	dpkg-deb -x "$deb" "$out"

	# the dpkg database: the info files dpkg would write (every control member but control, and the .list), and the status
	info="$pkg"
	[ "$(dpkg-deb -f "$deb" Multi-Arch)" = same ] && info="$pkg:$arch"
	for m in "$ctl"/*; do
		[ "${m##*/}" = control ] || cp "$m" "$out/var/lib/dpkg/info/$info.${m##*/}"
	done
	dpkg-deb --fsys-tarfile "$deb" | tar -t | sed 's#^\./#/#; s#/$##; s#^$#/.#' >"$out/var/lib/dpkg/info/$info.list"
	{
		awk -v RS= -v ORS='\n\n' -v want="Package: $pkg" '{ n = split($0, l, "\n"); for (i = 1; i <= n; i++) if (l[i] == want) next; print }' "$status"
		dpkg-deb -f "$deb" | sed '/^Package: /a Status: install ok installed'
		echo
	} >"$status.new"
	mv "$status.new" "$status"
	[ "$(stanza "$pkg" "$status" | sed -n 's/^Version: //p')" = "$ver" ] || die "the written dpkg status does not hold $pkg $ver"
	echo "security-deb: $pkg $have -> $ver ($arch) from $got"
}
# the loop reads the list on fd 3, so nothing in apply() can consume it
while read -r pkg src ver snap sha <&3; do apply; done 3<"$entries"
pkg=
cp "$status" "$out/var/lib/dpkg/status"
echo "security-deb: $(wc -l <"$entries" | tr -d ' ') update(s) laid over the base for $arch"
