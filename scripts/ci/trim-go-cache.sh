#!/usr/bin/env bash
# trim-go-cache.sh <since-file> <dir>...: before a CI job saves its rolling cache, delete the entries this run did not use.
# Go's build cache (and golangci-lint's, a copy of it) moves an entry's modification time to now when it uses an entry whose time
# is more than an hour old, so every entry this run used is newer than an hour before the run started; <since-file> carries that
# moment (with ten minutes to spare). Everything older was not used: deleting it keeps the cache to what the next run needs. Without
# it each save carried every build since the first one (a go-test shard's cache grew to 3 GB), the six caches of one push to main
# filled the repository's 10 GB, and GitHub evicted the caches the next runs were about to restore, which then ran cold.
# An entry is a file "<xx>/<hash>-a" or "<xx>/<hash>-d", and since Go 1.24 a "-d" may be a directory holding a tool binary built by
# go tool, whose use moves the directory's time, not the binary's: so whole entries one level down are judged and deleted, as Go's
# own trim does, never a file inside one, a top-level file or the fuzz corpus. The module cache is not a build cache (read-only
# files, no use time) and is never passed here.
set -euo pipefail
since=${1:?usage: trim-go-cache.sh <since-file> <dir>...}
shift
[ -f "$since" ] || { echo "trim-go-cache: $since is missing: nothing trimmed" >&2; exit 0; }
for d in "$@"; do
  [ -d "$d" ] || continue
  before=$(du -sm "$d" | cut -f1)
  find "$d" -mindepth 2 -maxdepth 2 \( -name '*-a' -o -name '*-d' \) ! -newer "$since" -exec rm -rf -- {} +
  echo "trim-go-cache: $d ${before} MB -> $(du -sm "$d" | cut -f1) MB"
done
