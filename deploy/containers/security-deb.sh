#!/bin/sh
# Lays the Debian security updates of deploy/containers/security-debs.lock, each pinned by version and SHA-256, over the base image of
# DEBIAN_IMAGE, which still carries the vulnerable versions. Runs on the BUILD machine (a stage with --platform=$BUILDPLATFORM) for
# the TARGET architecture, so the target stage only COPYs the result and nothing runs on a foreign CPU. The same way
# distroless assembles its Debian layers: a .deb from snapshot.debian.org checked against a hash in a lock file, unpacked, no apt run.
#
#   security-deb.sh <lock file> <arch> <target base rootfs> <out rootfs>
#
# The base rootfs is the base image of the target architecture, only read (the Containerfiles bind-mount it): its dpkg status and info
# files, and the files outside /usr that a package also ships.
# * the lock: one package per line, `<package> <source> <version> <snapshot> <sha256 amd64> <sha256 arm64>`, `#` comments and blank
#   lines allowed; every line is checked before anything else, a package may appear once;
# * before any download, for every line: the base must hold <package> for <arch>, or for all architectures (then both hashes are the
#   one of its single .deb; otherwise they must differ), at an OLDER version (when a re-pin of DEBIAN_IMAGE already carries the fix,
#   the build fails and says how to retire the line, never a silent downgrade), and every package of the base built from <source>
#   must be in the lock (no half-updated source);
# * the .deb is http://deb.debian.org/debian-security/pool/... (deb.debian.org is the CDN of security.debian.org, the host the base's
#   own debian.sources names) and, once Debian drops it from there, the permanent copy at
#   http://snapshot.debian.org/archive/debian-security/<snapshot>/pool/... (plain http like apt: the integrity is the pinned SHA-256,
#   checked before anything reads the file; a download is capped at 64 MiB);
# * its control fields must be exactly <package> <version> and the base's architecture of it (<arch> or all); every member must be a
#   directory, a regular file or a relative symlink whose target, resolved from the link's folder, stays inside /usr, named without
#   "..", owned by root, with no setuid, setgid or sticky bit, and /usr itself a directory. One exception, again only what the base
#   already has: a regular file under /usr that is setuid, setgid or not owned by root:root (passwd's /usr/bin/passwd, chage) is taken
#   when the base has a regular file at that path with the same owner, group and mode, and the unpacked file has exactly those;
# * only what is under ./usr is laid over the base. A member outside ./usr must be what the base already has, so that dpkg would leave
#   it as it is: a directory the base has as a directory (not a symlink) with the same mode, or one of the package's conffiles. The
#   conffiles must be exactly the base's (the Conffiles of the package's stanza, without a flag such as obsolete), each a regular file
#   byte-identical to the base's file of the same mode; the status records the md5sum of each (dpkg's Conffiles field). Anything else
#   (a changed or new conffile, any other file or a symlink outside /usr) is refused;
# * no maintainer script runs: the package's preinst, postinst, prerm, postrm and config must be the base's own, byte for byte (the
#   ones that ran when the base was built; what their upgrade path would do is reviewed with the lock line), and no trigger is
#   processed (ldconfig: a library in the standard directories is found without the cache, and images-check and honeypot-check check
#   that every library the built image's cache names is where a cache ldconfig regenerates there puts it);
# * every path of the base's version (its .list) must be in the new version: a COPY cannot delete a file the new version drops;
# * the files are unpacked with `dpkg-deb -x` into a work folder, and its ./usr is copied into <out>;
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
lock=$1 arch=$2 base=$3 out=$4
for v in "$lock" "$arch" "$base" "$out"; do
	case $v in *"$nl"* | '') die "an argument is empty or holds a newline" ;; esac
done
case "$arch" in amd64 | arm64) ;; *) die "unsupported architecture '$arch'" ;; esac
[ -f "$lock" ] || die "no lock file $lock"
status=$base/var/lib/dpkg/status
[ -f "$status" ] || die "no dpkg status in the base rootfs $base"
export LC_ALL=C

# the lock, checked whole: the result is one line per package, `<package> <source> <version> <snapshot> <sha256 of this arch> <same>`
# (<same> is 1 when both hashes are equal: only right for a package for all architectures, checked against the base below)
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
	same=0
	[ "$5" = "$6" ] && same=1
	printf '%s %s %s %s %s %s\n' "$1" "$2" "$3" "$4" "$sha" "$same" >>"$entries"
done <"$lock"
pkg=

# the base's stanza of a package (the Package line compared as a string, not a regex)
stanza() { awk -v RS= -v want="Package: $1" '{ n = split($0, l, "\n"); for (i = 1; i <= n; i++) if (l[i] == want) { print; exit } }' "$2"; }

# before any download: each package installed in the base, for this arch, at an older version; every package of its source in the lock
# shellcheck disable=SC2094 # the list is only read here, by the loop and by awk
while read -r pkg src ver snap sha same <&3; do
	old=$(stanza "$pkg" "$status")
	[ -n "$old" ] || die "not in the base image's dpkg status"
	printf '%s\n' "$old" | grep -Fqx -e "Architecture: $arch" -e "Architecture: all" || die "the base's $pkg is not for $arch"
	# one .deb for all architectures has one hash; two architectures' .debs never share one (a hash pasted twice)
	if printf '%s\n' "$old" | grep -Fqx "Architecture: all"; then
		[ "$same" = 1 ] || die "the base's $pkg is for all architectures: its amd64 and arm64 hashes must be the same"
	else
		[ "$same" = 0 ] || die "the amd64 and arm64 hashes are the same, though the base's $pkg is for $arch only"
	fi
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

# one package: the pinned .deb, checked, its ./usr copied into $out, its stanza replacing the old one in $status
apply() {
	deb=$work/pkg.deb
	have=$(stanza "$pkg" "$status" | sed -n 's/^Version: //p')
	# the base's architecture of the package: <arch>, or all for an architecture-independent one (one .deb, the same hash for both)
	darch=$(stanza "$pkg" "$status" | sed -n 's/^Architecture: //p')
	# at most 64 MiB (ulimit -f in 512-byte blocks: the http method that writes the file inherits it)
	case "$src" in lib?*) pool=$(printf '%s' "$src" | cut -c1-4) ;; *) pool=$(printf '%s' "$src" | cut -c1) ;; esac
	file="${pkg}_${ver#*:}_${darch}.deb"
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
	[ "$(dpkg-deb -f "$deb" Package)" = "$pkg" ] && [ "$(dpkg-deb -f "$deb" Version)" = "$ver" ] && [ "$(dpkg-deb -f "$deb" Architecture)" = "$darch" ] ||
		die "the .deb is not $pkg $ver $darch"
	ctl=$work/control
	rm -rf "$ctl"
	dpkg-deb -e "$deb" "$ctl"
	info="$pkg"
	[ "$(dpkg-deb -f "$deb" Multi-Arch)" = same ] && info="$pkg:$arch"
	binfo=$base/var/lib/dpkg/info/$info
	[ -f "$binfo.list" ] || die "the base has no dpkg info file $info.list"

	# every member: a directory, a regular file or a relative symlink into /usr, no ".." in a name, root-owned, no setuid/setgid/sticky
	# bit; /usr a directory. Names are restricted to a plain character set, so the fields of `tar -tv` split cleanly: mode owner size date
	# time name [-> target]. Printed: `bad <line>`, or `<type> <mode> <path>` for a member outside ./usr (checked against the base below).
	# A regular file under ./usr that is setuid/setgid or not root:root (never sticky) goes to $work/priv, checked against the base below.
	: >"$work/priv"
	dpkg-deb --fsys-tarfile "$deb" | tar -tv | awk -v pf="$work/priv" '
		function chars(p) { return p ~ /^[A-Za-z0-9._+~@:\/-]+$/ }
		function plain(p) { return chars(p) && p !~ /(^|\/)\.\.(\/|$)/ }
		# the target of the link at <name>, resolved as text from the link folder, is /usr or below it
		function inusr(name, target,   dir, n, i, part, sp, top) {
			dir = name; sub(/\/[^\/]*$/, "", dir); n = split(dir "/" target, part, "/"); sp = 0
			for (i = 1; i <= n; i++) {
				if (part[i] == "" || part[i] == ".") continue
				if (part[i] == "..") { if (sp == 0) return 0; sp--; continue }
				if (++sp == 1) top = part[i]
			}
			return sp > 0 && top == "usr"
		}
		{
			t = substr($1, 1, 1); ok = (t == "-" || t == "d") ? NF == 6 : (t == "l" && NF == 8 && $7 == "->")
			priv = $1 ~ /[sS]/ || $2 != "root/root"
			ok = ok && $1 !~ /[tT]/ && plain($6) && $6 ~ /^\.\//
			if (priv) ok = ok && t == "-" && $6 ~ /^\.\/usr\//
			if (t == "l") ok = ok && chars($8) && $8 !~ /^\// && inusr($6, $8)
			if ($6 == "./usr" || $6 == "./usr/") ok = ok && t == "d"
			if (!ok) print "bad " $0
			else if (priv) print $1, $2, substr($6, 2) > pf
			else if ($6 != "./" && $6 !~ /^\.\/usr(\/|$)/) { p = substr($6, 2); sub(/\/$/, "", p); print t, $1, p }
		}' >"$work/members"
	bad=$(sed -n 's/^bad //p' "$work/members")
	[ -z "$bad" ] || die "a member is not a plain root-owned directory, file or relative symlink into /usr: $bad"
	x=$work/x
	rm -rf "$x"
	dpkg-deb -x "$deb" "$x"

	# a setuid, setgid or non-root:root file: the base has a regular file there with the same owner, group and mode, in the .deb's
	# header (names: this stage is the same Debian image, so its passwd and group name the base's ids alike) and once unpacked (numbers:
	# dpkg-deb -x as root keeps the owner and the setuid/setgid bits, and that is what the COPY lays over the base)
	while read -r mode owner p; do
		[ -f "$base$p" ] && [ ! -L "$base$p" ] || die "$p is setuid, setgid or not owned by root:root, and the base has no regular file there"
		[ "$mode $owner" = "$(stat -c '%A %U/%G' "$base$p")" ] ||
			die "$p is $mode $owner in the .deb, the base's is $(stat -c '%A %U/%G' "$base$p")"
		[ "$(stat -c '%u:%g %A' "$x$p")" = "$(stat -c '%u:%g %A' "$base$p")" ] ||
			die "$p unpacked as $(stat -c '%u:%g %A' "$x$p"), the base's is $(stat -c '%u:%g %A' "$base$p")"
	done <"$work/priv"

	# the conffiles: exactly the base's, each byte-identical to the base's file (dpkg would keep it; the overlay does not write it)
	: >"$work/conffiles"
	if [ -e "$ctl/conffiles" ]; then
		grep -Evqx '/[A-Za-z0-9._+~@:/-]+' "$ctl/conffiles" && die "a conffiles line is not a plain absolute path (a flag such as remove-on-upgrade is not handled)"
		grep -Eq '(^|/)\.\.(/|$)' "$ctl/conffiles" && die "a conffile path holds '..'"
		awk '{ print }' "$ctl/conffiles" >"$work/conffiles" # every line ends with a newline, the last one too
	fi
	stanza "$pkg" "$status" | awk '
		in_cf && /^ / { if (NF != 2 || $2 !~ /^[0-9a-f]{32}$/) bad = 1; print $1; next }
		{ in_cf = ($0 == "Conffiles:") }
		END { if (bad) print "bad" }' >"$work/oldcf"
	grep -qx bad "$work/oldcf" && die "the base's Conffiles of $pkg carry a flag (obsolete, remove-on-upgrade...), which this overlay does not handle"
	[ "$(sort "$work/conffiles")" = "$(sort "$work/oldcf")" ] ||
		die "its conffiles ($(tr '\n' ' ' <"$work/conffiles")) are not the base's ($(tr '\n' ' ' <"$work/oldcf")), which this overlay does not handle"
	: >"$work/cffield"
	while IFS= read -r cf; do
		[ -f "$x$cf" ] && [ ! -L "$x$cf" ] || die "the conffile $cf is not a regular file of the package"
		[ -f "$base$cf" ] && [ ! -L "$base$cf" ] || die "the base has no regular file $cf (a conffile of the package)"
		cmp -s "$x$cf" "$base$cf" || die "the conffile $cf differs from the base's, which this overlay does not handle"
		[ "$(stat -c %A "$x$cf")" = "$(stat -c %A "$base$cf")" ] || die "the conffile $cf has another mode than the base's"
		[ -s "$work/cffield" ] || echo "Conffiles:" >"$work/cffield"
		echo " $cf $(md5sum <"$x$cf" | cut -d' ' -f1)" >>"$work/cffield"
	done <"$work/conffiles"

	# outside ./usr: only a directory the base has, with the same mode, or a conffile (checked above)
	while read -r t mode p; do
		case $t in
		d)
			[ -d "$base$p" ] && [ ! -L "$base$p" ] || die "$p is outside /usr and not a directory of the base"
			[ "$(stat -c %A "$base$p")" = "$mode" ] || die "the directory $p is $mode, the base's is $(stat -c %A "$base$p")"
			;;
		-) grep -Fqx "$p" "$work/conffiles" || die "$p is a file outside /usr that is not a conffile" ;;
		*) die "$p is a symlink outside /usr" ;;
		esac
	done <"$work/members"

	# no maintainer script runs: they must be the ones the base ran, byte for byte
	for m in preinst postinst prerm postrm config; do
		if [ -e "$ctl/$m" ] || [ -e "$binfo.$m" ]; then
			cmp -s "$ctl/$m" "$binfo.$m" || die "its $m is not the base's $info.$m (a maintainer script this overlay would not run)"
		fi
	done

	# every path of the base's version is still in the new one (a COPY cannot delete a file)
	dpkg-deb --fsys-tarfile "$deb" | tar -t | sed 's#^\./#/#; s#/$##; s#^$#/.#' >"$work/list"
	sort -u "$work/list" >"$work/list.new"
	sort -u "$binfo.list" >"$work/list.old"
	gone=$(comm -23 "$work/list.old" "$work/list.new")
	[ -z "$gone" ] || die "the new version drops what the base's has, which a COPY cannot delete: $(echo "$gone" | tr '\n' ' ')"

	if [ -d "$x/usr" ]; then cp -a "$x/usr" "$out/"; fi
	rm -rf "$x"

	# the dpkg database: the info files dpkg would write (every control member but control, and the .list), and the status
	for m in "$ctl"/*; do
		[ "${m##*/}" = control ] || cp "$m" "$out/var/lib/dpkg/info/$info.${m##*/}"
	done
	cp "$work/list" "$out/var/lib/dpkg/info/$info.list"
	{
		awk -v RS= -v ORS='\n\n' -v want="Package: $pkg" '{ n = split($0, l, "\n"); for (i = 1; i <= n; i++) if (l[i] == want) next; print }' "$status"
		# dpkg writes Conffiles before Description
		dpkg-deb -f "$deb" | sed '/^Package: /a Status: install ok installed' | awk -v f="$work/cffield" '
			/^Description:/ && !done { while ((getline l < f) > 0) print l; done = 1 }
			{ print }
			END { if (!done) while ((getline l < f) > 0) print l }'
		echo
	} >"$status.new"
	mv "$status.new" "$status"
	[ "$(stanza "$pkg" "$status" | sed -n 's/^Version: //p')" = "$ver" ] || die "the written dpkg status does not hold $pkg $ver"
	echo "security-deb: $pkg $have -> $ver ($arch) from $got"
}
# the loop reads the list on fd 3, so nothing in apply() can consume it
while read -r pkg src ver snap sha _ <&3; do apply; done 3<"$entries"
pkg=
cp "$status" "$out/var/lib/dpkg/status"
echo "security-deb: $(wc -l <"$entries" | tr -d ' ') update(s) laid over the base for $arch"
