package productid

import "slices"

// PreReleaseChannel is the pre-release channel a name states beside the product's own name: a word of name ("google-chrome-beta",
// "Microsoft Edge Canary", "Example Browser Unstable") that names a channel a vendor ships builds on before a line's first stable
// release, when the product's own name does not hold that word ("Dev-C++" is no dev channel of itself). "" when name states none.
// Such a build's version may carry no pre-release word at all (a browser's beta "158.0.7380.5"), so the name is the only sign of it.
func PreReleaseChannel(name, product string) string {
	own := nameWords(product)
	for _, w := range nameWords(name) {
		if channelWords[w] && !slices.Contains(own, w) {
			return w
		}
	}
	return ""
}

// channelWords are the words vendors name their pre-release channels by.
var channelWords = map[string]bool{
	"alpha": true, "beta": true, "canary": true, "dev": true, "unstable": true, "nightly": true, "preview": true, "insider": true,
	"insiders": true, "aurora": true, "snapshot": true, "prerelease": true, "experimental": true,
}
