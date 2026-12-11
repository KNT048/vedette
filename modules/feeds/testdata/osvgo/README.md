The six GHSA-*.json and GO-*.json files here are records of OSV.dev's Go ecosystem
(https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip), as served on 2026-12-11, trimmed: each keeps its id, dates,
aliases, summary, affected packages with their ranges and database_specific fields, and its first two references; the long
details text and the other references were removed.

- GHSA-*.json: GitHub Advisory Database (https://github.com/github/advisory-database), (c) GitHub, Inc. and contributors, licensed
  CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).
- GO-*.json: Go Vulnerability Database (https://vuln.go.dev, https://github.com/golang/vulndb), (c) The Go Authors, data licensed
  CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).

Both via OSV.dev. Used only as test fixtures of modules/feeds (parseOSVGo). See THIRD_PARTY_NOTICES.md. The records of the module
example.com/acme the tests build are synthetic.
