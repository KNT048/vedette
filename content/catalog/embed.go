// Package catalogdata embeds the data files of the product catalog, which the web interface imports too:
// ONE data source for both sides (INV-12: knowledge about products is data, not code).
//
//   - curated.json: products small businesses use, by commercial name, in popularity order.
//   - kev-products.json: every vendor/product pair ever in CISA KEV (CC0), made by `pnpm fixtures`. It is a
//     stand-in until feeds supplies the live list through inventory.KEV.
package catalogdata

import "embed"

// Curated is curated.json.
//
//go:embed curated.json
var Curated []byte

// DeviceProducts is device-products.json: the products the short model names of model-aliases.json stand for ("iLO 4"), made by
// `make model-aliases` from NVD's CPE dictionary, in the shape of curated.json, so the product picker finds a device by the name it states
// whether or not an exploited list names it.
//
//go:embed device-products.json
var DeviceProducts []byte

// KEVProducts is kev-products.json.
//
//go:embed kev-products.json
var KEVProducts []byte

// Products is products/*.json, the product catalogue: per product the names each source gives it (package and program names,
// the CPE nmap prints, the names CVE records give it), its NVD CPE products, its exploited-list keys, version scheme (a
// core/versionscheme name), release trains and runtime family. Read only by core/productid.
//
//go:embed products/*.json
var Products embed.FS

// PlatformLimits is platform-limits.json: exploited CVEs that affect a product only on some platforms, read by findings.
//
//go:embed platform-limits.json
var PlatformLimits []byte

// NetworkOS is network-os.json: the OS a network device states over SNMP (or, on its vendor's card, in its own LLDP, CDP or MNDP
// announcement) as the NVD product the matcher compares, with its version scheme (#910), read by findings and core/productid.
//
//go:embed network-os.json
var NetworkOS []byte

// ESXiBuilds is esxi-builds.json: the ESXi build number of each 8.0 and 7.0 release, as NVD names it (version and update), read by
// core/versionscheme (the ESXi version scheme: a build's update train), which sensor-active asks to give a host's own statement
// the right CPE.
//
//go:embed esxi-builds.json
var ESXiBuilds []byte

// Notations is notations.json: the version notations of makers whose releases the generic comparison reads wrongly or not at all
// (D-Link's build "1.14B06", Check Point's Take, SonicWall's "-24sv", Tenda's region), one row each with the maker's page and test rows,
// read by core/versionscheme (notations.go).
//
//go:embed notations.json
var Notations []byte

// EndOfLife is end-of-life.json: the wordings by which an exploited list's entry states that the product it names is end of life (no
// fix will come), read by findings (endoflife.go): an exploited CVE whose rows list every version then opens a finding with the
// replacement as its fix, on a line without a version too.
//
//go:embed end-of-life.json
var EndOfLife []byte

// ReleaseLists is release-lists.json: the vendors whose own records list the last affected release of each release line, each with
// the page that states the practice, read by findings (releaselists.go).
//
//go:embed release-lists.json
var ReleaseLists []byte

// ModelAliases is model-aliases.json: the short names NVD's CPE dictionary titles give a device's firmware ("iLO 4" for
// integrated_lights-out_4), made by scripts/modelaliases, read by core/productid (MatchModelOf).
//
//go:embed model-aliases.json
var ModelAliases []byte

// ExploitAuthors is exploit-authors.json: the GitHub accounts whose proof-of-concept repositories pass the public-exploit quality rule
// on their own, read by feeds (the PoC-in-GitHub feed).
//
//go:embed exploit-authors.json
var ExploitAuthors []byte

// CWENames is cwe-names.json: the name of every weakness and grouping of MITRE's CWE List, read by feeds to name a CVE's weaknesses.
//
//go:embed cwe-names.json
var CWENames []byte

// BulletinSources is bulletin-sources.json: the device makers' security bulletins the project's feed tool reads (cmd/vedette-feed
// bulletins-fetch, bulletins-read, aggregate --bulletins-dir), its default list of sources.
//
//go:embed bulletin-sources.json
var BulletinSources []byte

// AdvisorySources is advisory-sources.json: the device makers' advisories the project's feed tool reads (cmd/vedette-feed
// advisories-fetch, aggregate --advisories-dir), its default list of sources: CSAF providers and bulletin pages saved by hand.
//
//go:embed advisory-sources.json
var AdvisorySources []byte

// LineSources is line-sources.json: the vendor sources that state per release line whether a CVE affects it, with how each is read
// (what a listed row states, what an unlisted line means), and the sources of line support, read by feeds.
//
//go:embed line-sources.json
var LineSources []byte

// DotnetParts is dotnet-parts.json: the part of .NET (runtime, ASP.NET Core, Windows Desktop runtime, SDK, a package an app brings) each
// package of Microsoft's .NET security announcements belongs to, read by feeds.
//
//go:embed dotnet-parts.json
var DotnetParts []byte

// UbuntuReleases is distro-info/ubuntu.csv: an unchanged copy of Debian's distro-info-data (ISC licence, THIRD_PARTY_NOTICES.md),
// the version, codename, creation, release and end-of-life days of every Ubuntu release, read by findings (the day each release was
// published).
//
//go:embed distro-info/ubuntu.csv
var UbuntuReleases []byte

// DebianReleases is distro-info/debian.csv, the same for every Debian release.
//
//go:embed distro-info/debian.csv
var DebianReleases []byte
