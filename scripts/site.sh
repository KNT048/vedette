#!/bin/sh
# Puts the GitHub Pages site together: the project page (site/) at BASE, the read-only demo (a `make demo-build` output) at
# BASE/demo/. Pages answers every unknown path with the 404.html at the top: that one is the demo's page, with a line in front that
# moves a link from before the demo had its own folder (BASE/findings) to the same page under BASE/demo/.
#   scripts/site.sh <base, e.g. /vedette/> <demo build folder> <out folder>
set -eu
base=$1 demo=$2 out=$3
case $base in /*/) ;; *) echo "base must start and end with /: $base" >&2; exit 2 ;; esac
[ -f "$demo/index.html" ] || { echo "no demo build in $demo" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)

rm -rf "$out"
mkdir -p "$out/img"
cp -R "$root/site/." "$out/"
cp "$root"/docs/images/*-dark.webp "$out/img/"
cp "$root/docs/brand/logo-horizontal-dark.svg" "$root/docs/brand/social-preview.png" "$root/web/public/favicon.svg" "$out/"
cp -R "$demo" "$out/demo"

# no "&" in it: awk's sub() reads one as the matched text
move="<script>(function(){var b='${base}',p=location.pathname;if(p.indexOf(b)===0){if(p.indexOf(b+'demo/')!==0)location.replace(b+'demo/'+p.slice(b.length)+location.search+location.hash)}})()</script>"
case $move in *'&'*) echo "the 404 script must not contain &" >&2; exit 1 ;; esac
awk -v s="$move" '!done && /<head>/ { sub(/<head>/, "<head>" s); done = 1 } { print }' "$out/demo/404.html" >"$out/404.html"
grep -q "location.replace" "$out/404.html" || { echo "404.html: no <head> in the demo page" >&2; exit 1; }
echo "site in $out"
