package communityfeed

import (
	"net/url"
	"strings"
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
}

// openLabels are the first labels of hosts where a domain carries what anyone writes: public bug trackers, forums, community and
// question sites, wikis, code review, mailing-list archives (bugzilla.redhat.com, techcommunity.microsoft.com, wiki.debian.org).
var openLabels = map[string]bool{
	"bugzilla": true, "bugs": true, "bug": true, "issues": true, "issuetracker": true, "jira": true, "forum": true, "forums": true,
	"community": true, "communities": true, "techcommunity": true, "discuss": true, "discourse": true, "discussions": true,
	"discussion": true, "lists": true, "lore": true, "mailman": true, "groups": true, "answers": true, "ask": true, "qa": true,
	"feedback": true, "ideas": true, "wiki": true, "wikis": true, "cwiki": true, "review": true, "reviews": true, "gerrit": true,
	"codereview": true, "paste": true,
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
	"profile": true, "profiles": true, "members": true,
}

// tenantSites are sites of many projects, owners or packages, each under its own path (code hosts, package registries, file and model
// hosts): a page there is a project's own only under its project's path, its first n segments (the value: github.com/<owner>,
// npmjs.com/package/<name>). Keyed by the site; every host under it counts.
var tenantSites = map[string]int{
	"github.com": 1, "gitlab.com": 1, "bitbucket.org": 1, "codeberg.org": 1, "gitee.com": 1, "launchpad.net": 1, "pagure.io": 1,
	"sr.ht": 1, "notabug.org": 1, "framagit.org": 1, "gitea.com": 1, "huggingface.co": 1, "dev.azure.com": 1, "kaggle.com": 1,
	"githubusercontent.com": 1, "sourceforge.net": 2, "npmjs.com": 2, "pypi.org": 2, "rubygems.org": 2, "crates.io": 2,
	"packagist.org": 2, "nuget.org": 2, "docker.com": 2, "wordpress.org": 2, "pkg.go.dev": 2,
}

// tenantLabels are the first labels of a project's or community's own code forge, where anyone can open an account and a project of
// their own (gitlab.gnome.org, salsa.debian.org, invent.kde.org): a site of many projects, one segment each.
var tenantLabels = map[string]bool{"gitlab": true, "salsa": true, "invent": true, "gitea": true, "forgejo": true, "codeberg": true}

// pageHost is the lower-case host of u without a final dot, and its path's segments in lower case; ok false when u does not parse or
// has no host.
func pageHost(u string) (host string, segs []string, ok bool) {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Hostname() == "" {
		return "", nil, false
	}
	host = strings.TrimSuffix(strings.ToLower(p.Hostname()), ".")
	return host, strings.Split(strings.Trim(strings.ToLower(p.EscapedPath()), "/"), "/"), true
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

// OpenToAnyone says anyone can publish or write on the page u: on a site of openSites, a host whose first label is an openLabel, or a
// path with an openSegment; true for an address that does not parse. A page on a site of many projects is not open by itself
// (Tenant says whose it is).
func OpenToAnyone(u string) bool {
	host, segs, ok := pageHost(u)
	if !ok {
		return true
	}
	label, _, _ := strings.Cut(host, ".")
	if siteOf(openSites, host) != "" || openLabels[label] {
		return true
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
	} else if label, _, _ := strings.Cut(host, "."); tenantLabels[label] && strings.Contains(host, ".") {
		n = 1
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
