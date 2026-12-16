#!/usr/bin/env bash
# trim-go-cache.sh <since-file> <dir>...: before a CI job saves its rolling cache, delete the entries this run did not use.
# Go's build cache (and golangci-lint's, a copy of it) moves an entry's modification time to now when it uses an entry whose time
# is more than an hour old, so every entry this run used is newer than an hour before the run started; <since-file> carries that
# moment (with ten minutes to spare). Everything older was not used: deleting it keeps the cache to what the next run needs. Without
# it each save carried every build since the first one (a go-test shard's cache grew to 3 GB), the six caches of one push to main
# filled the repository's 10 GB, and GitHub evicted the caches the next runs were about to restore, which then ran cold.
# Only the entry files under a cache's subdirectories are deleted, never its top-level files; the module cache is not a build
# cache (read-only files, no use time) and is never passed here.
set -euo pipefail
since=${1:?usage: trim-go-cache.sh <since-file> <dir>...}
shift
[ -f "$since" ] || { echo "trim-go-cache: $since is missing: nothing trimmed" >&2; exit 0; }
for d in "$@"; do
  [ -d "$d" ] || continue
  before=$(du -sm "$d" | cut -f1)
  find "$d" -mindepth 2 -type f ! -newer "$since" -delete
  echo "trim-go-cache: $d ${before} MB -> $(du -sm "$d" | cut -f1) MB"
done
