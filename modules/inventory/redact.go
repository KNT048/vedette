package inventory

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Redaction of the texts devices say about themselves. What is kept of a text (inv_says.text) is what names the product, never what
// names the machine, its network, its place or its owner. The kept copy is the one a person's tools may later read and the one any
// feature that hands a device's text to someone else must use, so the rules are written for that standard, not only for the box:
// an address is masked wherever it stands unless its place says it is a version (versionQuad), public or private alike.
//
// Two shapes share the address rules (maskAddresses): redactBanner for a Server line (HTTP, RTSP, SSDP), where a label a fingerprint
// reads stays and its value becomes "-"; redactSays for a description (SNMP, LLDP, CDP) or an mDNS row, where a serial number goes with
// its label.

var (
	// serialWords opens a serial number: "SN", "S/N", "Serial", "Serial No.", "Serial Number", "SerialNum".
	serialWords = `(?:s/?n|serial(?: ?(?:no\.?|num(?:ber)?))?)`
	// serialSepRE: a serial marked by a separator ("SN: ABC123", "S/N#ABC", "SerialNum: 1").
	serialSepRE = regexp.MustCompile(`(?i)\b` + serialWords + `\s*[:#=]\s*[^\s;,]+`)
	// serialBareRE: a serial after the word alone ("S/N ABC123456", "Serial 01010101010"); only a token of 5 or more with a digit is one,
	// so "serial console" and "SN 5000 series" stay (serialToken).
	serialBareRE = regexp.MustCompile(`(?i)\b` + serialWords + `\s+([A-Za-z0-9][A-Za-z0-9-]{4,})`)
	pairRE       = regexp.MustCompile(`(?i)\b(?:ser|serial|sn|loc|location|uuid|mac|name|host(?:name)?)=[^;]*;?`)
	spacesRE     = regexp.MustCompile(`\s{2,}`)
	// unameRE is the shape of uname's output that net-snmp answers with ("FreeBSD gw.example.com 14.0 ..."): the second word is the
	// host name. It runs whether or not a fingerprint matched; a word that begins like a release ("5.4.0") is not a host name.
	unameRE   = regexp.MustCompile(`^(?i:(Linux|FreeBSD|OpenBSD|NetBSD|DragonFly|Darwin|SunOS|AIX|HP-UX|IRIX64?|pfSense|OPNsense|Windows)) ([^\s]+) `)
	digitsRE  = regexp.MustCompile(`[0-9]`)
	releaseRE = regexp.MustCompile(`^[0-9]+\.[0-9]`)
	// dottedQuadRE: a host name that is an address is a host name ("Linux 10.20.30.40 5.4.0 ..."), not a release
	dottedQuadRE = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$`)

	ipv4RE      = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)
	ipv6RE      = regexp.MustCompile(`(?i)\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b`)
	bannerMACRE = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b|\b[0-9a-f]{2}(?:-[0-9a-f]{2}){5}\b|\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b`)
	// hostRE: a name of two or more dot-separated labels that ends in a word of letters only (a version never does: "1.1.1f", "2.4.41"),
	// or a name under a private suffix.
	hostRE  = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.(?:[a-z]{2,24}|local|lan|home|internal|localdomain|corp|intranet)\b`)
	braceRE = regexp.MustCompile(`\{[^}]*\}`)
	// userAtRE: a mail address or a user at a host, with or without a dot in the host
	userAtRE = regexp.MustCompile(`[^\s@/:;,()<>"'\[\]]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?`)
	// revDNSRE: a name written the other way round is a software identifier ("com.hp.openview.Coda"), not a host.
	revDNSRE = regexp.MustCompile(`(?i)^(?:com|org|net|io|de|fr|uk|jp|cn|ch|nl|se|at|be|it|es|ru)\.[a-z0-9]`)
)

// redactSays drops serial numbers, locations, ids and the host name of a uname-style description from a text before it is kept, then
// masks addresses and host names (maskAddresses): the stored text keeps what names the product, never what names the machine or its place.
func redactSays(text string) string {
	t := pairRE.ReplaceAllString(text, "")
	t = serialSepRE.ReplaceAllString(t, "")
	t = serialBareRE.ReplaceAllStringFunc(t, func(m string) string {
		if digitsRE.MatchString(serialBareRE.FindStringSubmatch(m)[1]) {
			return ""
		}
		return m
	})
	if m := unameRE.FindStringSubmatchIndex(t); m != nil {
		if host := t[m[4]:m[5]]; host != "-" && (!releaseRE.MatchString(host) || dottedQuadRE.MatchString(host)) {
			t = t[:m[4]] + "-" + t[m[5]:]
		}
	}
	t = maskAddresses(t)
	t = spacesRE.ReplaceAllString(t, " ")
	return strings.TrimFunc(t, func(r rune) bool { return unicode.IsSpace(r) || r == ';' || r == ',' })
}

// redactBanner takes out of a Server line what names the machine or its network, never what names the product: addresses (IPv4, IPv6,
// MAC, an unseparated MAC), host names, serial numbers (the label stays, the value becomes "-") and the brace group some print servers
// fill with an id.
func redactBanner(t string) string {
	t = pairRE.ReplaceAllString(t, "") // ser=, loc=, uuid=, name=, host=: the pairs a text can carry
	t = braceRE.ReplaceAllString(t, "-")
	t = serialSepRE.ReplaceAllStringFunc(t, func(m string) string { // "Serial Number: AB12" -> "Serial Number: -": the label stays, the value goes
		i := strings.IndexAny(m, ":#=")
		return m[:i+1] + " -"
	})
	t = maskAddresses(t)
	t = serialBareRE.ReplaceAllStringFunc(t, func(m string) string { // "S/N ABC123456789" -> "S/N -" (only a token with a digit is a serial: "serial console" stays)
		if v := serialBareRE.FindStringSubmatch(m)[1]; digitsRE.MatchString(v) {
			return m[:len(m)-len(v)] + "-"
		}
		return m
	})
	return strings.TrimSpace(spacesRE.ReplaceAllString(t, " "))
}

// maskAddresses replaces by "-" what names a machine or its network in any kept text: a mail address or a user at a host
// ("admin@acme.net", "user@pc-anna", "user@10.0.0.7"), a MAC address written with separators or as 12
// hex digits alone ("010203040506", "_DEADBEEF0000"), an IPv6 address (one that parses as one), an IPv4 address that is not a version (maskIPv4) and a host name
// (maskHosts).
func maskAddresses(t string) string {
	t = userAtRE.ReplaceAllString(t, "-")
	t = bannerMACRE.ReplaceAllString(t, "-")
	t = maskBareMACs(t)
	t = ipv6RE.ReplaceAllStringFunc(t, func(m string) string { // a time ("23:10:59") has the shape too, and is no address
		if a, err := netip.ParseAddr(m); err == nil && a.Is6() {
			return "-"
		}
		return m
	})
	t = maskIPv4(t)
	return maskHosts(t)
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// maskBareMACs masks a run of exactly 12 hex digits between two characters that are not a letter or digit (an underscore and a dash
// are separators here: "UA/4.1.4.7430_010203040506", "MERCURY-00107F1ABAA0"): a MAC address written without separators. A run of
// decimal digits alone counts too: a MAC can be all digits.
func maskBareMACs(t string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(t); {
		if !isHex(t[i]) || (i > 0 && isAlnum(t[i-1])) {
			i++
			continue
		}
		j := i
		for j < len(t) && isHex(t[j]) {
			j++
		}
		if j-i == 12 && (j == len(t) || !isAlnum(t[j])) {
			b.WriteString(t[last:i])
			b.WriteString("-")
			last = j
		}
		i = j
	}
	if last == 0 {
		return t
	}
	b.WriteString(t[last:])
	return b.String()
}

// maskHosts masks a host name: a dotted word that ends in letters, unless it is a product or file name (looksLikeProduct), a name
// written the other way round ("com.hp.openview.Coda") or a word with a label of digits only, which is a version ("JBoss-4.0.4.GA",
// "Build 10.5.2.Z.EC").
func maskHosts(t string) string {
	return hostRE.ReplaceAllStringFunc(t, func(m string) string {
		if looksLikeProduct(m) || revDNSRE.MatchString(m) {
			return m
		}
		for _, l := range strings.Split(m, ".") {
			if l != "" && strings.Trim(l, "0123456789") == "" {
				return m
			}
		}
		return "-"
	})
}

// looksLikeProduct keeps a dotted word that is a product's name, not a host: two labels, the first beginning with an upper-case letter
// ("Node.js", "ASP.NET", "Mono.Net"). A name of three labels or more, or one that begins in lower case ("files.acme.net",
// "nas.contoso.io", "index.html"), is masked: a host's name can end in any of these suffixes.
func looksLikeProduct(m string) bool {
	first, rest, ok := strings.Cut(m, ".")
	return ok && !strings.Contains(rest, ".") && first != "" && first[0] >= 'A' && first[0] <= 'Z'
}

// maskIPv4 replaces by "-" every IPv4 address of a text that its place does not show to be a version (versionQuad). A dotted quad is
// one of four parts up to 255, not part of a longer dotted number ("1.2.3.4.5" and "4.3.20.11298" are versions and stay).
func maskIPv4(t string) string {
	var b strings.Builder
	last := 0
	for _, loc := range ipv4RE.FindAllStringIndex(t, -1) {
		from, to := loc[0], loc[1]
		if from > 0 && (isDigit(t[from-1]) || (t[from-1] == '.' && from > 1 && isDigit(t[from-2]))) {
			continue // the tail of a longer dotted number
		}
		if to < len(t) && (isDigit(t[to]) || t[to] == '.' && to+1 < len(t) && isDigit(t[to+1])) {
			continue // the head of a longer number
		}
		ip, err := netip.ParseAddr(t[from:to])
		if err != nil { // a part over 255, or a leading zero
			continue
		}
		if versionQuad(t, from, to, ip) {
			continue
		}
		b.WriteString(t[last:from])
		b.WriteString("-")
		last = to
	}
	if last == 0 {
		return t
	}
	b.WriteString(t[last:])
	return b.String()
}

// versionQuad says the dotted quad t[from:to] is a version by its place, never by its range:
//   - (i) it is glued to a letter ("v10.2.1.9", "Ver10.1.2.3"), or the token goes on after it with a letter ("10.2.1.9-57sv",
//     "2.6.22.9-91.fc7", "5.7.7.0_PD1");
//   - (ii) the token right before it, across one space, " : " or "/", is a version word, or (for a public address only, or for a
//     private one glued by "/" or " : ") a model token (a letter, a digit and an upper-case letter:
//     "GXP1610 1.0.4.152", "SIP-T46G 28.81.0.40", "snomD785/10.1.73.16", "Juniper WXC-500 : 5.7.7.0"; or a word with an underscore,
//     which no host name has: "smg_pa_sip 3.18.0.67"), a version word ("Version
//     10.1.2.3", "Firmware: 1.0.0.12", "$ProjectRevision: 4.0.2.38") or a software identifier written the other way round
//     ("com.hp.openview.bbc.LLBServer 2.6.8.1");
//   - (iii) it follows "/", "-" or "_" after a product word and is not a private, loopback, link-local or shared address
//     ("Boa/0.94.14.21", "Acme-Cam/1.2.3.4", "Citrix-3.2.5.9").
//
// A private, loopback, link-local or shared address after a space is always an address unless a version word stands before it
// ("DESKTOP-PC7 192.168.1.20", "WXC-500 192.168.0.1" and "B3 10.0.0.5" are masked; "snomD785/10.1.73.16", "WXC-500 : 10.1.2.3" and
// "firmware: 192.168.0.1" stay). Everything else is an address, public or private: "at 203.0.113.5", "see 192.168.1.5.", "proxy/192.168.1.5", "dev-192.168.1.5",
// "Server 10.0.0.1", and after "//", "@", "=" or ":". A host name before an address is lower case ("srv2 10.1.1.1") and the device's
// own names are masked before this runs, so neither keeps an address.
func versionQuad(t string, from, to int, ip netip.Addr) bool {
	private := privateAddr(ip)
	if from == 0 {
		return gluedAfter(t, to)
	}
	prev := t[from-1]
	if isLetter(prev) {
		return true
	}
	if gluedAfter(t, to) && (!private || prev != ' ') {
		return true
	}
	switch prev {
	case ' ', '/':
		if prev == '/' && from >= 2 && t[from-2] == '/' { // "//": a URL's host
			return false
		}
		e := from - 1
		colon := false
		if prev == ' ' && e > 0 && (t[e-1] == ':' || t[e-1] == ',') { // "Model : 1.2.3.4", "Model, 1.2.3.4"
			e--
			colon = t[e] == ':'
			if e > 0 && t[e-1] == ' ' {
				e--
			}
		}
		s := e
		for s > 0 && !strings.ContainsRune(" \t/([,;=@", rune(t[s-1])) {
			s--
		}
		tok := strings.TrimRight(t[s:e], ".:")
		if tok == "" {
			return false
		}
		if versionWord(tok) {
			return true
		}
		if private { // a private address after a space is an address: only "/" or " : " glues it to a model token
			return (prev == '/' || colon) && modelToken(tok)
		}
		if revDNSRE.MatchString(tok) || modelToken(tok) {
			return true
		}
		return prev == '/' && productWord(tok)
	case '-', '_':
		s := from - 1
		for s > 0 && !strings.ContainsRune(" \t/([,;=@:", rune(t[s-1])) {
			s--
		}
		return productWord(t[s:from-1]) && !private
	}
	return false
}

// modelToken is a token that holds a letter, a digit and an upper-case letter ("GXP1610", "snomD785"), or a software identifier with an
// underscore ("smg_pa_sip"), which no host name has.
func modelToken(tok string) bool {
	upper := strings.IndexFunc(tok, func(r rune) bool { return r >= 'A' && r <= 'Z' }) >= 0
	if upper && strings.ContainsAny(tok, "0123456789") {
		return true
	}
	return strings.Contains(tok, "_") && isLetter(tok[0])
}

// gluedAfter says the token goes on after t[:to] with a letter: directly ("1.2.3.4a") or after "-" or "_" ("10.2.1.9-57sv"), so the
// quad is the head of a version string. A second address after a dash ("10.0.0.1-10.0.0.9") is no letter.
func gluedAfter(t string, to int) bool {
	if to >= len(t) {
		return false
	}
	if isLetter(t[to]) {
		return true
	}
	if t[to] != '-' && t[to] != '_' {
		return false
	}
	for i := to + 1; i < len(t) && !strings.ContainsRune(" \t,;()[]\"'", rune(t[i])); i++ {
		if isLetter(t[i]) {
			return true
		}
	}
	return false
}

// versionWord says a token is a word a maker writes before a version ("Version", "Ver", "fw", "Firmware", "SoftwareVersion").
func versionWord(tok string) bool {
	w := strings.ToLower(strings.TrimLeft(tok, "$#*"))
	if versionWords[w] {
		return true
	}
	for _, x := range []string{"version", "revision", "release", "firmware", "build"} {
		if strings.HasSuffix(w, x) {
			return true
		}
	}
	return false
}

// versionWords are the words a maker writes before a version.
var versionWords = map[string]bool{
	"version": true, "ver": true, "v": true, "firmware": true, "fw": true, "build": true, "release": true, "rel": true, "rev": true,
	"revision": true, "software": true, "sw": true,
}

// networkWords are words that name a place in a network, not a product: an address after them is an address ("proxy/8.8.8.8").
var networkWords = map[string]bool{
	"proxy": true, "via": true, "from": true, "at": true, "to": true, "gw": true, "gateway": true, "host": true, "ip": true, "addr": true,
	"address": true, "server": true, "client": true, "peer": true, "src": true, "dst": true, "nat": true, "wan": true, "lan": true,
	"remote": true, "local": true, "dns": true, "ntp": true, "registrar": true, "outbound": true, "route": true, "relay": true,
}

// productWord is a word of letters (and "-", "_", "."), beginning with a letter, that is not a network word.
func productWord(tok string) bool {
	if len(tok) < 2 || !isLetter(tok[0]) || networkWords[strings.ToLower(tok)] {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if c := tok[i]; !isAlnum(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func privateAddr(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || (ip.As4()[0] == 100 && ip.As4()[1]&0xc0 == 64)
}

// ownNames are the names a device gave itself or was given, masked as whole words in every text of that device before it is kept: a
// switch puts its name at the start of its description ("office-sw1 RouterOS 7.25.2 ..."), a print server its host name in its
// Server line. A name that is a maker or product word ("MikroTik", the default name of a MikroTik) is no name of the machine and stays.
type ownNames struct {
	re  *regexp.Regexp // nil: no name to mask
	key string         // the names, to tell whether they changed between the read and the write
}

// minOwnName is the shortest name masked: a shorter one is a word of many texts ("ap", "sw").
const minOwnName = 3

// newOwnNames builds the mask of names (host names, a person's name for the device). A host name is masked whole and by its first label
// ("pc-anna.example.com" and "pc-anna"); a name that is, case aside, a maker of makers, one of products (the device's maker and model
// from any source) or a word of one of them, is not masked.
func newOwnNames(names, products []string, makers map[string]bool) ownNames {
	keep := map[string]bool{}
	for _, p := range products {
		p = strings.ToLower(strings.TrimSpace(p))
		keep[p] = true
		for _, w := range strings.FieldsFunc(p, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			keep[w] = true
		}
	}
	seen := map[string]bool{}
	var list []string
	add := func(n string) {
		n = strings.ToLower(strings.TrimSpace(n))
		if len(n) < minOwnName || seen[n] || keep[n] || makers[n] || strings.IndexFunc(n, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) < 0 {
			return
		}
		seen[n] = true
		list = append(list, n)
	}
	for _, n := range names {
		add(n)
		if i := strings.IndexByte(n, '.'); i > 0 && dottedQuadRE.FindString(n) == "" {
			add(n[:i])
		}
	}
	if len(list) == 0 {
		return ownNames{}
	}
	slices.SortFunc(list, func(a, b string) int { // the longest first: "pc-anna.example.com" before "pc-anna"
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	quoted := make([]string, len(list))
	for i, n := range list {
		quoted[i] = regexp.QuoteMeta(n)
	}
	return ownNames{
		re:  regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}_-])(` + strings.Join(quoted, "|") + `)(?:$|[^\p{L}\p{N}_-])`),
		key: strings.Join(list, "\x00"),
	}
}

// mask replaces every whole-word occurrence of a name by "-". A word ends at anything but a letter, a digit, "_" or "-": the name
// "office-sw1" is masked in "office-sw1.example.com" and "(office-sw1)", never inside "office-sw10".
func (n ownNames) mask(t string) string {
	if n.re == nil {
		return t
	}
	for range len(t) { // a match takes the boundary after it; the next name right after it is found in the next round
		loc := n.re.FindStringSubmatchIndex(t)
		if loc == nil {
			return t
		}
		t = t[:loc[2]] + "-" + t[loc[3]:]
	}
	return t
}
