package communityfeed

import (
	"net/url"
	"path"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Who can write on a cited page. A page on a vendor's own domain is the vendor's word only where the vendor alone publishes: many
// vendor domains also carry what anyone writes (a forum, a question-and-answer site, a wiki, a bug tracker, a code forge where anyone
// can open an account, a file a customer uploads), and many sites host anyone's pages under their own name. The aggregator of the
// feed (cmd/vedette-feed: which page is the vendor's own domain, which page a receiving box may re-read) and the box (findings: a
// shared quote on the vendor's domain, a vendor's own CSAF or OpenVEX document) read these tables the same way.

// openSites are sites where anyone can publish (mailing-list archives, social networks, blogs, pastes, forums, file and page hosts,
// hosted help desks, wikis and intranets): the site and every host under it. A site whose subdomains are each one customer's is here
// when the Public Suffix List does not set them apart (x.atlassian.net, x.zendesk.com, x.cloudapp.azure.com have the platform's
// registrable domain).
var openSites = map[string]bool{
	// mailing-list archives, exploit and bounty sites
	"seclists.org": true, "openwall.com": true, "openwall.net": true, "marc.info": true, "mail-archive.com": true, "lkml.org": true,
	"spinics.net": true, "narkive.com": true, "packetstormsecurity.com": true, "exploit-db.com": true, "huntr.com": true,
	"huntr.dev": true, "hackerone.com": true, "bugcrowd.com": true,
	// social networks, chats, forums, blogs and pastes
	"twitter.com": true, "x.com": true, "youtube.com": true, "medium.com": true, "reddit.com": true, "stackoverflow.com": true,
	"stackexchange.com": true, "superuser.com": true, "serverfault.com": true, "askubuntu.com": true, "pastebin.com": true,
	"wordpress.com": true, "blogspot.com": true, "substack.com": true, "tumblr.com": true, "linkedin.com": true, "facebook.com": true,
	"bsky.app": true, "mastodon.social": true, "discord.com": true, "discord.gg": true, "t.me": true, "dev.to": true,
	"hashnode.dev": true, "news.ycombinator.com": true, "quora.com": true,
	// hosted documents, notebooks, forms, help desks and intranets of anyone
	"sites.google.com": true, "groups.google.com": true, "docs.google.com": true, "drive.google.com": true, "script.google.com": true,
	"colab.research.google.com": true, "googleusercontent.com": true, "storage.googleapis.com": true, "notion.so": true,
	"notion.site": true, "atlassian.net": true, "zendesk.com": true, "sharepoint.com": true, "gist.github.com": true,
	// page and file hosts whose customers' hosts share the platform's registrable domain
	"cloudapp.azure.com": true, "amazonaws.com": true, "sourceforge.io": true, "glitch.me": true, "surge.sh": true,
	"usercontent.google.com": true, "blog.naver.com": true, "cafe.naver.com": true, "disk.yandex.com": true, "disk.yandex.ru": true,
	"learningnetwork.cisco.com": true,
}

// openLabels are the first labels of hosts where a domain carries what anyone writes: public bug trackers, forums, community and
// question sites, wikis, code review, mailing-list archives (bugzilla.redhat.com, techcommunity.microsoft.com, wiki.debian.org).
var openLabels = map[string]bool{
	"bugzilla": true, "bugs": true, "bug": true, "issues": true, "issuetracker": true, "jira": true, "forum": true, "forums": true,
	"community": true, "communities": true, "techcommunity": true, "discuss": true, "discourse": true, "discussions": true,
	"discussion": true, "lists": true, "lore": true, "mailman": true, "groups": true, "answers": true, "ask": true, "qa": true,
	"feedback": true, "ideas": true, "wiki": true, "wikis": true, "cwiki": true, "review": true, "reviews": true, "gerrit": true,
	"codereview": true, "paste": true, "patchwork": true, "phabricator": true, "upload": true, "uploads": true, "feedbackportal": true,
	"zentalk": true, "trailblazer": true, "events": true, "marketplace": true, "addons": true, "extensions": true, "plugins": true,
	"apex": true, "express": true,
}

// openSegments are path segments of pages where anyone can write, on a vendor's domain or a code host: issues, pull or merge
// requests, discussions, questions and threads, wikis, snippets, forks, uploads and attachments, and commit pages, which carry
// anyone's comments.
var openSegments = map[string]bool{
	"issues": true, "issue": true, "pull": true, "pulls": true, "merge_requests": true, "discussions": true, "discussion": true,
	"wiki": true, "wikis": true, "_wiki": true, "commit": true, "comments": true, "forum": true, "forums": true, "show_bug.cgi": true,
	"tickets": true, "ticket": true, "bugs": true, "topic": true, "topics": true, "questions": true, "question": true, "thread": true,
	"threads": true, "answers": true, "t5": true, "snippets": true, "snippet": true, "fork": true, "forks": true, "uploads": true,
	"user-attachments": true, "attachment": true, "attachments": true, "attachment.cgi": true, "community": true, "communities": true,
	"profile": true, "profiles": true, "members": true, "reviews": true, "review": true, "message-id": true, "dashboards": true,
	"trailblazer-community": true, "sharing": true, "user": true, "users": true,
}

// tenantSites are sites of many projects, owners or packages, each under its own path (code hosts, package registries, file and model
// hosts): a page there is a project's own only under its project's path, its first n segments (the value: github.com/<owner>,
// npmjs.com/package/<name>). Keyed by the site; every host under it counts.
var tenantSites = map[string]int{
	"github.com": 1, "gitlab.com": 1, "bitbucket.org": 1, "codeberg.org": 1, "gitee.com": 1, "launchpad.net": 1, "pagure.io": 1,
	"sr.ht": 1, "notabug.org": 1, "framagit.org": 1, "gitea.com": 1, "huggingface.co": 1, "dev.azure.com": 1, "kaggle.com": 1,
	"githubusercontent.com": 1, "sourceforge.net": 2, "npmjs.com": 2, "pypi.org": 2, "rubygems.org": 2, "crates.io": 2,
	"packagist.org": 2, "nuget.org": 2, "hub.docker.com": 2, "wordpress.org": 2, "pkg.go.dev": 2, "drupal.org": 2, "metacpan.org": 2,
	"cdnjs.cloudflare.com": 3, "pretix.eu": 1, "hub.knime.com": 1, "apps.apple.com": 2, "podcasts.apple.com": 2, "apps.microsoft.com": 1,
}

// tenantLabels are the first labels of a project's or community's own code forge, where anyone can open an account and a project of
// their own (gitlab.gnome.org, salsa.debian.org, invent.kde.org): a site of many projects, one segment each.
var tenantLabels = map[string]bool{"gitlab": true, "salsa": true, "invent": true, "gitea": true, "forgejo": true, "codeberg": true}

// pageHost is the lower-case host of u and its path's segments, decoded, cleaned of dot segments and of ";" parameters, in lower
// case: what a server reads, so an escaped letter ("/%69ssues") or a parameter ("/issues;x") hides nothing. ok false when u does not
// parse, has no host, has a host that is not plain ASCII (an IDN host is written in its xn-- form; fullwidth letters are not a name),
// or a path that still holds an escape once decoded (a server that decodes twice would read something else) or a backslash (which
// some servers read as a slash).
func pageHost(u string) (host string, segs []string, ok bool) {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Hostname() == "" {
		return "", nil, false
	}
	host = strings.TrimSuffix(strings.ToLower(p.Hostname()), ".")
	for i := 0; i < len(host); i++ {
		if c := host[i]; c >= 0x80 || c <= ' ' {
			return "", nil, false
		}
	}
	if strings.ContainsAny(p.Path, "%\\") { // still escaped once decoded, or a backslash some servers read as a slash
		return "", nil, false
	}
	clean := path.Clean("/" + strings.ToLower(p.Path))
	for _, s := range strings.Split(strings.Trim(clean, "/"), "/") {
		s, _, _ = strings.Cut(s, ";")
		segs = append(segs, s)
	}
	return host, segs, true
}

// hostLabels are the labels of host left of its registrable domain (Public Suffix List, both sections): "eu" and "community" of
// eu.community.example.com; the host's first label when it has no registrable domain.
func hostLabels(host string) []string {
	dom, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || dom == host {
		first, _, _ := strings.Cut(host, ".")
		return []string{first}
	}
	return strings.Split(strings.TrimSuffix(host, "."+dom), ".")
}

// under says host is site or a host under it.
func under(host, site string) bool {
	return host == site || strings.HasSuffix(host, "."+site)
}

// siteOf is the entry of m that host is under (the longest), "" when none.
func siteOf[V any](m map[string]V, host string) string {
	for h := host; h != ""; {
		if _, ok := m[h]; ok {
			return h
		}
		_, rest, found := strings.Cut(h, ".")
		if !found {
			break
		}
		h = rest
	}
	return ""
}

// OpenToAnyone says anyone can publish or write on the page u: an address with a query (HasQuery), on a site of openSites, a host
// with an openLabel left of its registrable domain, or a path with an openSegment; true for an address pageHost refuses. A page on a site of many projects is not open by itself
// (Tenant says whose it is).
func OpenToAnyone(u string) bool {
	if HasQuery(u) {
		return true
	}
	return openPath(u)
}

// OpenApartFromQuery is OpenToAnyone of u without its query: for an address the vendor itself wrote whole, query included (a reference
// of its own CVE record: a document viewer's ?docId=), whose query no one else chose.
func OpenApartFromQuery(u string) bool {
	base, _, _ := strings.Cut(strings.TrimSpace(u), "?")
	return openPath(base)
}

// HasQuery says the address u has a query ("?", even empty): a search or error page on any site echoes what its query says, so
// whoever writes the address writes the page.
func HasQuery(u string) bool {
	p, err := url.Parse(strings.TrimSpace(u))
	return err != nil || p.RawQuery != "" || p.ForceQuery
}

// openPath is OpenToAnyone apart from the query.
func openPath(u string) bool {
	host, segs, ok := pageHost(u)
	if !ok {
		return true
	}
	if siteOf(openSites, host) != "" {
		return true
	}
	for _, l := range hostLabels(host) {
		if openLabels[l] {
			return true
		}
	}
	for _, s := range segs {
		if openSegments[s] {
			return true
		}
	}
	return false
}

// Tenant is the host of u and, on a site of many projects (tenantSites, tenantLabels), the path of its project in lower case
// ("bminor"; "package/bash"; "" when the address is shorter than that) and the project's name (the repository of a code host's owner
// when the address has one, else the last segment of the path: "bash"); ok false on any other site. Sourceforge's two paths of one
// project ("projects/x", "p/x") are one.
func Tenant(u string) (host, path, name string, ok bool) {
	host, segs, parsed := pageHost(u)
	if !parsed {
		return "", "", "", false
	}
	n := 0
	if s := siteOf(tenantSites, host); s != "" {
		n = tenantSites[s]
	} else if strings.Contains(host, ".") {
		for _, l := range hostLabels(host) {
			if tenantLabels[l] {
				n = 1
			}
		}
	}
	if n == 0 {
		return host, "", "", false
	}
	if len(segs) < n {
		return host, "", "", true
	}
	for _, s := range segs[:n] {
		if s == "" {
			return host, "", "", true
		}
	}
	if under(host, "sourceforge.net") && segs[0] == "projects" {
		segs[0] = "p"
	}
	name = segs[n-1]
	if n == 1 && len(segs) > 1 && segs[1] != "" && !strings.HasPrefix(segs[1], "-") {
		name = segs[1]
	}
	return host, strings.Join(segs[:n], "/"), name, true
}

// Site is a part of a host where an organization publishes: the host and the first segment of the path ("" for the whole host). It
// is drawn from an address the organization itself gives (its entry in the CVE Program's CNA list, a reference of a CVE record its own
// CNA wrote): https://www.ibm.com/support/pages/bulletin/ gives www.ibm.com under /support, https://securityadvisories.example.com/
// the whole host. A site is exact: another host of the same domain, or another first segment, is not part of it.
type Site struct {
	Host  string // lower-case ASCII host
	First string // the path's first segment, lower case; "" for the whole host
}

// SiteOf is the site of the address an organization gives (https or http only): its host, and its path's first segment when the
// path has one; ok false for any other address.
func SiteOf(u string) (Site, bool) {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Scheme != "https" && p.Scheme != "http" {
		return Site{}, false
	}
	host, segs, ok := pageHost(u)
	if !ok || !strings.Contains(host, ".") {
		return Site{}, false
	}
	return Site{Host: host, First: segs[0]}, true
}

// Holds says the page u is on the site: the same host and, unless the site is the whole host, the same first path segment.
func (s Site) Holds(u string) bool {
	host, segs, ok := pageHost(u)
	return ok && host == s.Host && (s.First == "" || segs[0] == s.First)
}

// forgeDenied are path segments of a project on a code host whose content is not the owner's own word, or is addressed by a commit
// any fork can make reachable through the project's address: comparisons, commit lists and pages, raw and blame views, refs (pull
// request heads), pulls.
var forgeDenied = map[string]bool{
	"compare": true, "commits": true, "commit": true, "raw": true, "blame": true, "refs": true, "pull": true, "pulls": true,
	"merge_requests": true,
}

// hexRef is a commit id, whole or short: a fork's commit is served under the parent project's address.
func hexRef(s string) bool {
	if len(s) < 7 || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// shortHex says a ref is all hexadecimal and at least 4 characters: a commit prefix (GitLab resolves 5 or 6 characters, and a merge
// request's commits from a fork live in the target project), never a branch or tag name read as one.
func shortHex(s string) bool {
	if len(s) < 4 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// OwnerWritten says the page u, on a site of many projects (Tenant), is what the project's owners wrote and only they can change:
// on a code host (a project of one owner segment) its root, its security advisories (security/advisories/...), a release
// (releases/tag/<tag>), or a file or directory at a named branch or tag (blob/<ref>/..., tree/<ref>/...; GitLab's "-/" first).
// Never a page addressed by a commit, which a fork can make reachable through the parent's address: a ref of 4 or more hexadecimal
// characters (shortHex: GitLab resolves 5-character prefixes), any segment of 7 to 40 (hexRef); nor a comparison, commits, a raw or
// blame view, refs or pulls, nor the raw file host. On a registry (more segments to the project), its pages unless one is a commit id
// or such a segment. false on any other site.
func OwnerWritten(u string) bool {
	host, segs, ok := pageHost(u)
	_, path, name, tenant := Tenant(u)
	if !ok || !tenant || path == "" || OpenToAnyone(u) {
		return false
	}
	n := len(strings.Split(path, "/"))
	rest := segs[n:]
	if n == 1 && len(rest) > 0 && rest[0] == name {
		rest = rest[1:] // the repository
	}
	for _, s := range rest {
		if forgeDenied[s] || hexRef(s) || strings.Contains(s, "...") {
			return false
		}
	}
	if n > 1 {
		return true
	}
	if siteOf(map[string]bool{"githubusercontent.com": true}, host) != "" {
		return false
	}
	if len(rest) > 0 && rest[0] == "-" {
		rest = rest[1:]
	}
	switch {
	case len(rest) == 0 || len(rest) == 1 && rest[0] == "":
		return true
	case rest[0] == "security":
		return len(rest) > 1 && rest[1] == "advisories"
	case rest[0] == "releases":
		return len(rest) > 2 && rest[1] == "tag"
	case rest[0] == "blob" || rest[0] == "tree":
		return len(rest) > 1 && rest[1] != "" && !shortHex(rest[1])
	}
	return false
}
