package capture

import "bytes"

// The kind of system a web request's User-Agent names, as one of six family tokens, and nothing else: no version (browsers freeze
// it: "Windows NT 10.0", "Mac OS X 10_15_7", "Android 10; K"), no browser, no device model. The tokens are written as the Recog
// fingerprints name the same systems (vendor and product, core/recog Render), so a family read here and one read from another text
// of the device never differ by spelling alone. System components come first (their agent names one system for sure); a browser
// string gives only its platform's family. A User-Agent no rule reads gives nothing.

// The family tokens.
const (
	uaWindows  = "Microsoft Windows"
	uaMacOS    = "Apple Mac OS X"
	uaIOS      = "Apple iOS"
	uaAndroid  = "Google Android"
	uaLinux    = "Linux"
	uaChromeOS = "Google Chrome OS"
)

// uaFamilies lists the tokens.
var uaFamilies = []string{uaWindows, uaMacOS, uaIOS, uaAndroid, uaLinux, uaChromeOS}

// uaRule is one rule: every word of all must be in the User-Agent (case as written), and one of any when any is not empty.
type uaRule struct {
	all    []string
	any    []string
	family string
}

// systemRules are the agents of system components: update and certificate clients, connectivity checks, package managers.
var systemRules = []uaRule{
	{all: []string{"Microsoft-CryptoAPI/"}, family: uaWindows},
	{all: []string{"Microsoft NCSI"}, family: uaWindows},
	{all: []string{"Windows-Update-Agent"}, family: uaWindows},
	{all: []string{"MICROSOFT_DEVICE_METADATA_RETRIEVAL_CLIENT"}, family: uaWindows},
	{all: []string{"Microsoft-Delivery-Optimization/"}, family: uaWindows},
	{all: []string{"APT-HTTP/"}, family: uaLinux}, // apt says "Debian" on Ubuntu too: the family only
	{all: []string{"libdnf"}, family: uaLinux},
	{all: []string{"dnf/"}, family: uaLinux},
	{all: []string{"ZYpp "}, family: uaLinux},
	{all: []string{"pacman/"}, family: uaLinux},
	// CFNetwork with Darwin is any Apple system: a Mac only when the agent says so, else nothing (iOS and macOS alike)
	{all: []string{"CFNetwork/", "Darwin/"}, any: []string{"Macintosh", "Mac OS X", "macOS"}, family: uaMacOS},
	{all: []string{"Dalvik/", "Android"}, family: uaAndroid},
	{all: []string{"okhttp/", "Android"}, family: uaAndroid},
}

// browserRules read a browser string's platform, in this order: iPhone and iPad say "like Mac OS X", Android and Chrome OS say Linux.
var browserRules = []uaRule{
	{all: []string{"Windows NT"}, family: uaWindows},
	{all: []string{"CrOS "}, family: uaChromeOS},
	{any: []string{"iPhone", "iPad"}, family: uaIOS},
	{all: []string{"Android"}, family: uaAndroid},
	{all: []string{"Macintosh"}, family: uaMacOS},
	{any: []string{"X11; Linux", "X11; Ubuntu", "X11; Fedora"}, family: uaLinux},
}

var mozilla = []byte("Mozilla/")

// uaFamily is the family token a User-Agent names, "" when no rule reads it.
func uaFamily(ua []byte) string {
	for _, r := range systemRules {
		if r.match(ua) {
			return r.family
		}
	}
	if !bytes.HasPrefix(ua, mozilla) {
		return ""
	}
	for _, r := range browserRules {
		if r.match(ua) {
			return r.family
		}
	}
	return ""
}

func (r uaRule) match(ua []byte) bool {
	for _, w := range r.all {
		if !bytes.Contains(ua, []byte(w)) {
			return false
		}
	}
	if len(r.any) == 0 {
		return true
	}
	for _, w := range r.any {
		if bytes.Contains(ua, []byte(w)) {
			return true
		}
	}
	return false
}
