package communityfeed

import "testing"

// A page anyone can write on is told by its site, its host's first label or a path segment, on whatever domain; a vendor's own
// advisory pages are not.
func TestOpenToAnyone(t *testing.T) {
	t.Parallel()
	for u, want := range map[string]bool{
		"https://learn.microsoft.com/en-us/answers/questions/1/x": true,
		"https://techcommunity.microsoft.com/t5/x/y/m-p/1":        true,
		"https://support.google.com/chrome/thread/123/x":          true,
		"https://support.mozilla.org/en-US/questions/123":         true,
		"https://www.ibm.com/mysupport/s/question/0D5x/y":         true,
		"https://wiki.debian.org/X":                               true,
		"https://gitlab.example.org/group/repo/-/snippets/1":      true,
		"https://github.com/o/r/wiki/Page":                        true,
		"https://bugzilla.redhat.com/attachment.cgi?id=1":         true,
		"https://x.westus.cloudapp.azure.com/p.html":              true,
		"https://x.atlassian.net/browse/X-1":                      true,
		"https://medium.com/@x/p":                                 true,
		"https://x.medium.com/p":                                  true,
		"https://drive.google.com/file/d/x/view":                  true,
		"https://news.ycombinator.com/item?id=1":                  true,
		"::not a url":                                             true,
		"https://eu.community.example.com/x":                      true,
		"https://github.com/o/r/%69ssues/1":                       true,
		"https://www.example.com/%63ommunity/x":                   true,
		"https://www.example.com/a/%2569ssues/1":                  true,
		"https://www.example.com/a/issues;x=1/1":                  true,
		"https://www.example.com/security/../questions/1":         true,
		"https://\uff54\uff45\uff43\uff48\uff43\uff4f\uff4d\uff4d\uff55\uff4e\uff49\uff54\uff59.example.com/x": true,
		"https://www.postgresql.org/message-id/x@example.com":                                                  true,
		"https://security.paloaltonetworks.com/CVE-2024-3400":                                                  false,
		"https://msrc.microsoft.com/update-guide/vulnerability/CVE-1":                                          false,
		"https://access.redhat.com/security/cve/CVE-2024-3094":                                                 false,
		"https://support.google.com/chrome/answer/95414":                                                       false,
		"https://github.com/o/r/blob/main/SECURITY.md":                                                         false,
		"https://ycombinator.com/companies":                                                                    false,
	} {
		if got := OpenToAnyone(u); got != want {
			t.Errorf("OpenToAnyone(%s) = %v, want %v", u, got, want)
		}
	}
}

// A site of many projects gives each page its project's path and name; a community's own forge counts as one by its host's label.
func TestTenant(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		u, host, path, name string
		ok                  bool
	}{
		{"https://github.com/bminor/bash/commit/1", "github.com", "bminor", "bash", true},
		{"https://raw.githubusercontent.com/bminor/bash/master/NEWS", "raw.githubusercontent.com", "bminor", "bash", true},
		{"https://github.com/bminor", "github.com", "bminor", "bminor", true},
		{"https://github.com/", "github.com", "", "", true},
		{"https://www.npmjs.com/package/left-pad", "www.npmjs.com", "package/left-pad", "left-pad", true},
		{"https://sourceforge.net/projects/bash/files/", "sourceforge.net", "p/bash", "bash", true},
		{"https://huggingface.co/attacker/r/blob/main/README.md", "huggingface.co", "attacker", "r", true},
		{"https://dev.azure.com/org/proj/_git/r", "dev.azure.com", "org", "proj", true},
		{"https://salsa.debian.org/debian/bash/-/raw/main/a", "salsa.debian.org", "debian", "bash", true},
		{"https://gitlab.gnome.org/GNOME/glib/-/blob/main/NEWS", "gitlab.gnome.org", "gnome", "glib", true},
		{"https://gitlab.gnome.org/GNOME/-/x", "gitlab.gnome.org", "gnome", "gnome", true},
		{"https://security.paloaltonetworks.com/CVE-2024-3400", "security.paloaltonetworks.com", "", "", false},
		{"https://gitlab", "gitlab", "", "", false},
	} {
		host, path, name, ok := Tenant(c.u)
		if host != c.host || path != c.path || name != c.name || ok != c.ok {
			t.Errorf("Tenant(%s) = %q %q %q %v, want %q %q %q %v", c.u, host, path, name, ok, c.host, c.path, c.name, c.ok)
		}
	}
}

// A site is one exact host and, unless it is the whole host, one first path segment, read as OpenToAnyone reads a path.
func TestSite(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		given string
		site  Site
		ok    bool
	}{
		{"https://www.ibm.com/support/pages/bulletin/", Site{"www.ibm.com", "support"}, true},
		{"https://securityadvisories.paloaltonetworks.com/", Site{"securityadvisories.paloaltonetworks.com", ""}, true},
		{"https://www.fortiguard.com/psirt", Site{"www.fortiguard.com", "psirt"}, true},
		{"mailto:psirt@example.com", Site{}, false},
		{"https://localhost/x", Site{}, false},
	} {
		if s, ok := SiteOf(c.given); s != c.site || ok != c.ok {
			t.Errorf("SiteOf(%s) = %v %v, want %v %v", c.given, s, ok, c.site, c.ok)
		}
	}
	ibm := Site{"www.ibm.com", "support"}
	for u, want := range map[string]bool{
		"https://www.ibm.com/support/pages/node/7145365": true,
		"https://WWW.IBM.COM/Support/pages/node/1":       true,
		"https://www.ibm.com/mysupport/s/question/1":     false,
		"https://www.ibm.com/support/../mysupport/x":     false,
		"https://www.ibm.com/%73upport/pages/node/1":     true,
		"https://ibm.com/support/pages/node/1":           false,
		"https://us.ibm.com/support/pages/node/1":        false,
	} {
		if got := ibm.Holds(u); got != want {
			t.Errorf("Holds(%s) = %v, want %v", u, got, want)
		}
	}
	if !(Site{Host: "securityadvisories.paloaltonetworks.com"}).Holds("https://securityadvisories.paloaltonetworks.com/CVE-2024-3400") {
		t.Error("the whole host does not hold its pages")
	}
}
