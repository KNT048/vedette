// Package wpcomponents is the table of the WordPress plugins and themes that exploited-vulnerability lists name: for a product as
// NVD's CPE names it (vendor, product and, where NVD states one, sw_edition), the folder it installs into under /wp-content and
// whether it is a plugin or a theme. The external scan asks a WordPress site for the public file of each folder (a plugin's
// readme.txt, a theme's style.css) to read its version. A product whose CVE references already name the folder (SlugFromRefs) needs
// no row; a product with no public file has a row of kind "none". Every row names a public page that shows the folder (Source).
package wpcomponents

import _ "embed"

//go:embed components.json
var data []byte

// Kinds of a row.
const (
	KindPlugin = "plugin"
	KindTheme  = "theme"
	KindNone   = "none" // looked up: the product has no public file to read (a paid plugin or theme sold elsewhere)
)

// Component is one row of the table.
type Component struct {
	Vendor    string `json:"cpe_vendor"`
	Product   string `json:"cpe_product"`
	SWEdition string `json:"sw_edition,omitempty"`
	Kind      string `json:"kind"`
	Slug      string `json:"slug,omitempty"`
	Source    string `json:"source"`
}

// Lookup returns the row of a CPE vendor, product and sw_edition ("" or "*" for none).
func Lookup(vendor, product, swEdition string) (Component, bool) {
	return Component{}, false // implemented in the table task
}

// SlugFromRefs reads the folder of a plugin or theme from a CVE's reference URLs (wordpress.org, the plugins Trac, Wordfence,
// Patchstack); ok is false when none names one or two name different folders.
func SlugFromRefs(urls []string) (kind, slug string, ok bool) {
	return "", "", false // implemented in the table task
}
