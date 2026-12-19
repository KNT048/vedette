//go:build !releasetestkeys

package release

// embeddedKeys: a production build has only the constants of keys.go.
func embeddedKeys() (active, backup, cosign string, testOnly bool) {
	return prodMinisignActive, prodMinisignBackup, prodCosign, false
}

// embeddedFeedKeys: a production build trusts the feed keys of keys.go for the feed files.
func embeddedFeedKeys() []string { return prodMinisignFeed }
