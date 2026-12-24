package api

// GET /v1/state/packages (docs/specs/host-api.md section 5): the Debian packages installed on the box, read with
// one fixed dpkg-query. Read-only, no lock, no audit line, like the other state reads. An older host answers
// 404 unknown_command; core then reports no packages for the box (the device page says so).

// Package is one installed package as dpkg lists it. Version is the full Debian version (epoch and revision kept);
// Source is the source package (dpkg prints the package's own name when it has no Source field), SourceVersion its version when it
// differs from Version (added later; an older host sends none).
type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Arch          string `json:"arch"`
	Source        string `json:"source"`
	SourceVersion string `json:"source_version,omitempty"`
	// Who built it (added later; an older host sends none of them): the domain of its Maintainer's address (never the name or the
	// address), the host of its Homepage, and the Origin label and host of the apt archive whose list holds this version ("" when
	// none does, or archives of different Origins do).
	MaintainerDomain string `json:"maintainer_domain,omitempty"`
	HomepageHost     string `json:"homepage_host,omitempty"`
	Archive          string `json:"archive,omitempty"`
	RepoHost         string `json:"repo_host,omitempty"`
}

// PackagesState is the body of GET /v1/state/packages: the packages whose files are on the box (dpkg status installed,
// triggers-awaited or triggers-pending), sorted by name and architecture. Never empty: a dpkg-query that lists no
// installed package is an error, so core never empties the box's list on a bad read.
type PackagesState struct {
	Packages []Package `json:"packages"`
}

// CodePackagesChanging (409) is GET /v1/state/packages while a package is half-installed, unpacked or half-configured: dpkg
// is in the middle of a change (or an interrupted one), so the list is no snapshot of the box. Retryable: core keeps the
// list it has and reads again at its next run.
const CodePackagesChanging = "packages_changing"

// MaxPackages bounds the list: a longer one is refused (500), not cut, so core never stores half a box.
const MaxPackages = 20000
