package signature

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// The two readers that know no device's format, only words the makers share, for the kinds without rules of their own: the general reader
// (sign-ins) and the session reader (an address of the office network handed to a VPN session, and its end). Both ignore what a stranger
// chooses (deviceText), while user="anna" is a field.

// networkKinds are the source types (web/src/features/logs/kinds.ts) of firewalls, routers and VPN servers; switchKinds those of
// switches and access points. Hosts, storage, web, DNS, mail and intrusion detection are never read by the shared readers: their lines
// repeat what strangers send them.
var (
	networkKinds = []string{"fortigate", "sophos", "paloalto", "cisco-asa", "cisco-ftd", "cisco-ios", "meraki", "mikrotik", "pfsense", "opnsense",
		"sonicwall", "watchguard", "checkpoint", "juniper-srx", "huawei", "draytek", "ubiquiti", "zyxel", "omada", "ivanti", "netscaler", "openvpn-as"}
	switchKinds = []string{"cisco-switch", "aruba-cx", "hpe-procurve", "hpe-comware", "unifi"}
	otherKinds  = []string{"syslog-generic", "cef-leef"}

	generalKinds = kindSet(networkKinds, switchKinds, otherKinds)
	vpnKinds     = kindSet(networkKinds, otherKinds)
)

func kindSet(lists ...[]string) map[string]bool {
	m := map[string]bool{}
	for _, l := range lists {
		for _, k := range l {
			m[k] = true
		}
	}
	return m
}

// deviceText is what the device itself says in a line: no program that repeats what a client sent, no line of a web request (its path,
// referrer and browser are the client's), no web address or query string, and no quoted text that holds a space (a comment, a
// User-Agent: a stranger's sentence).
func deviceText(l *line) (string, bool) {
	if echoApps[strings.ToLower(l.env.App)] || strings.HasPrefix(l.env.App, "postfix/") || strings.Contains(l.text, "HTTP/") {
		return "", false
	}
	s, ok := unquoted(l.text)
	if !ok || !strings.ContainsAny(s, "/?") {
		return s, ok
	}
	words := strings.Split(s, " ")
	words = slices.DeleteFunc(words, func(w string) bool {
		return strings.Contains(w, "?") || strings.Contains(w, "://") || strings.Contains(w, ":/") || strings.Contains(w, "=/") ||
			strings.HasPrefix(strings.TrimLeft(w, `"'(<[`), "/")
	})
	return strings.Join(words, " "), true
}

// unquoted is the message without the quoted texts that hold a space or a tab; ok is false when a quote is not closed, so that no text
// can be told from a quoted one.
func unquoted(s string) (string, bool) {
	if strings.IndexByte(s, '"') < 0 {
		return s, true
	}
	if unbalancedQuotes(s) {
		return "", false
	}
	var b strings.Builder
	done := 0
	for i := strings.IndexByte(s, '"'); i < len(s); i++ {
		if s[i] != '"' || i > 0 && s[i-1] == '\\' {
			continue
		}
		end := closingQuote(s, i)
		if strings.ContainsAny(s[i+1:end], " \t") {
			b.WriteString(s[done : i+1])
			done = end
		}
		i = end
	}
	b.WriteString(s[done:])
	return b.String(), true
}

var (
	generalLits = []string{"sign", "logon", "login", "log in", "log-in", "logged in", "authentication", "password"}
	// An accepted sign-in is not said by a line that also speaks of a failure: "Invalid user logged in from ..." is a refusal whose user
	// name is "logged in".
	notAccepted = []string{"invalid", "illegal", "fail", "denied", "refused", "reject", "wrong", "incorrect", "unsuccessful", " not ",
		"bad password", "bad user", "unknown user", "no such", "not found", "mismatch", "authentication error"}
	// Programs whose lines repeat what a client sent, whatever kind of source relays them.
	echoApps = map[string]bool{"sshd": true, "sshd-session": true, "sudo": true, "su": true, "nginx": true, "apache": true, "apache2": true,
		"httpd": true, "postfix": true, "dovecot": true, "exim": true, "squid": true, "named": true, "dnsmasq": true}

	generalFail    = regexp.MustCompile(`(?i)\b(?:(?:sign[- ]?in|log[- ]?in|logon|authentication|password)\s+(?:was\s+)?(?:refused|failed|failure|rejected|denied|incorrect)|(?:failed|refused|rejected|invalid)\s+(?:sign[- ]?in|log[- ]?in|logon|password|authentication))\b`)
	generalOK      = regexp.MustCompile(`(?i)\b(?:(?:sign[- ]?in|log[- ]?in|logon|authentication)\s+(?:was\s+)?(?:accepted|succeeded|successful|success|allowed|ok)\b|(?:successful|accepted)\s+(?:sign[- ]?in|log[- ]?in|logon|authentication)\b|logged in\b|signed in\b)`)
	generalAccount = regexp.MustCompile(`(?i)\b(?:user(?:name)?|usrName|usr|account)(?:=|:\s*| )["']?([\w.\-@\\$]{1,64})["']?`)
	// What is quoted or assigned behind "user" or "account" is a name, and a name says nothing about the outcome: "user 'logged in'".
	namedValue   = regexp.MustCompile(`(?i)\b(user(?:name)?|usrName|usr|account)(?:(?:=|:\s*| )(?:"[^"]*"|'[^']*')|(?:=|:\s*)[\w.\-@\\$]+)`)
	generalVPN   = regexp.MustCompile(`(?i)\bvpn\b`)
	generalAdmin = regexp.MustCompile(`(?i)\b(?:web-)?admin\b(?:[^'@]|$)`)
	// ArubaOS opens a message with its number and "<name address>" of itself: that address is nobody who signs in.
	ownAddress = regexp.MustCompile(`^\s*<\d{6}> (?:<\d+> )?(?:<[A-Z]{4}> )?<[^<> ]* [0-9.]+>`)
)

// onlyAddress returns the one address of a text: none when it has none or more than one.
func onlyAddress(s string) (netip.Addr, bool) {
	var found netip.Addr
	n := 0
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			continue
		}
		j := i
		for j < len(s) && (isDigit(s[j]) || s[j] == '.') {
			j++
		}
		if run := strings.TrimRight(s[i:j], "."); strings.Count(run, ".") == 3 {
			if a, err := netip.ParseAddr(run); err == nil {
				found = a
				n++
			}
		}
		i = j - 1
	}
	if strings.Count(s, ":") > 1 {
		for _, w := range splitWords(s) {
			if strings.Count(w, ":") < 2 {
				continue
			}
			if i := strings.IndexByte(w, '='); i >= 0 {
				w = w[i+1:]
			}
			if a, ok := ParseAddr(w); ok && a.Is6() {
				found = a
				n++
			}
		}
	}
	return found, n == 1
}

// fromLiteral is where a pattern needs to start looking: a little before the first of its literals, so that it does not run over the
// whole line. low is text in ASCII lower case; false: none is there.
func fromLiteral(low string, lits []string, before int) (int, bool) {
	first := -1
	for _, l := range lits {
		if i := strings.Index(low, l); i >= 0 && (first < 0 || i < first) {
			first = i
		}
	}
	return max(first-before, 0), first >= 0
}

// lowerASCII lower-cases without moving any byte, so that a place in the result is a place in s.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// generalRead reads a sign-in said in common words: exactly one address, at most one account.
func generalRead(l *line, e *Event) {
	if !containsAny(l.lower(), generalLits) {
		return
	}
	text, ok := deviceText(l)
	if !ok {
		return
	}
	if strings.HasPrefix(strings.TrimSpace(text), "<") {
		text = ownAddress.ReplaceAllString(text, "")
	}
	from, ok := onlyAddress(text) // before the patterns: they cost far more, and a long line without one address is no sign-in
	if !ok || !Countable(from) {
		return
	}
	accepted := false
	if !generalFail.MatchString(text) {
		if !generalOK.MatchString(namedValue.ReplaceAllString(text, "$1")) || containsAny(strings.ToLower(text), notAccepted) {
			return
		}
		accepted = true
	}
	*e = Event{Type: EventSignin, OK: accepted, Class: ClassOther, From: from, General: true}
	if m := generalAccount.FindAllStringSubmatch(text, 2); len(m) == 1 {
		e.Account = plain(m[0][1], maxAccountRunes)
	}
	switch {
	case generalVPN.MatchString(text):
		e.Class = ClassVPN
	case generalAdmin.MatchString(text):
		e.Class = ClassAdmin
	}
}

// insideRE finds what looks like an IPv4 address; whether it is one, and of the office, is for netip to say.
var insideRE = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)

// InsideOf is the computer of the office a line is about, for a line that no reader takes anything from: the one private address in what
// a network device, or a device the box does not know, says itself (deviceText). Of several it is the one written behind a word for
// where something came from ("from=", "src="); none when that is not clear. It is good enough to tell two computers apart and to name
// one, never to make an event of.
func (s *Set) InsideOf(kind, raw string) netip.Addr {
	if !generalKinds[kind] {
		return netip.Addr{}
	}
	text, ok := deviceText(newLine(raw))
	if !ok {
		return netip.Addr{}
	}
	var all, from []netip.Addr
	for _, at := range insideRE.FindAllStringIndex(text, 64) {
		if at[0] > 0 && (isDigit(text[at[0]-1]) || text[at[0]-1] == '.') || at[1] < len(text) && isDigit(text[at[1]]) {
			continue
		}
		a, err := netip.ParseAddr(text[at[0]:at[1]])
		if err != nil || !a.IsPrivate() {
			continue
		}
		if !slices.Contains(all, a) {
			all = append(all, a)
		}
		key, eq := strings.CutSuffix(text[strings.LastIndexAny(text[:at[0]], " \t")+1:at[0]], "=")
		if eq && (key == "from" || remoteKeys[lowerKey(key)]) && !slices.Contains(from, a) {
			from = append(from, a)
		}
	}
	switch {
	case len(all) == 1:
		return all[0]
	case len(from) == 1:
		return from[0]
	}
	return netip.Addr{}
}

// assignPatterns are the ways of saying which address a session was given; each runs only on a line that has one of its literals.
var (
	assignStems = []string{"assign", "virtual", "tunnel", "framed", "private ip", "office", "leased", "pool returned"} // one scan for all the literals below
	outLits     = []string{"logged out", "logout", "log off", "logoff", "disconnect", "tunnel-down", "session ended", "session closed", "session terminated"}
	vpnLits     = []string{"vpn", "tunnel", "anyconnect", "globalprotect", "l2tp", "pptp", "sstp", "113019"}

	assignPatterns = []wordTest{
		words(`(?i)IPv4 Address <(\d{1,3}(?:\.\d{1,3}){3})>`, "ipv4 address <"),
		words(`(?i)\b(?:assigned(?:[ _\-](?:ip|address|ip[ _]address))?|virtual[ _]?(?:ip|address)(?: address)?|tunnel[ _]?ip|framed[\-_ ]ip(?:[\-_ ]address)?|private ip|office[ _]mode[ _]ip|leased[_ ]ip|client[ _]ip[ _]assigned)(?: is| of)?[ :=<"'\[]{1,4}(\d{1,3}(?:\.\d{1,3}){3})`,
			"assigned", "virtualip", "virtual ip", "virtual_ip", "virtualaddress", "virtual address", "virtual_address", "tunnelip", "tunnel ip", "tunnel_ip",
			"framed", "private ip", "office mode ip", "office_mode_ip", "leased ip", "leased_ip"),
		words(`(?i)(\d{1,3}(?:\.\d{1,3}){3})>? (?:was )?assigned\b`, "assigned"),
		words(`(?i)pool returned IPv4=(\d{1,3}(?:\.\d{1,3}){3})`, "pool returned"),
	}
	accountLits    = []string{"user", "usr", "uname"}
	sessionAccount = regexp.MustCompile(`(?i)\b(?:user(?:[ _]?name)?|usr|uname)(?:=| = |:\s*| <| ')\s*["']?([\w.\-@\\$]{1,64})`)
)

// sessionRead reads that a VPN session got an address of the office network, or ended, from a line that is nothing else.
func sessionRead(l *line, e *Event) {
	if e.Type != "" {
		return
	}
	low := l.lower()
	// A line that speaks of an end, even in quoted words, starts no session: a device writes the address of the one that ends. Nor does
	// one that speaks of a failure: the rest may be the name that was refused.
	ends := containsAny(low, outLits)
	assign := !ends && !containsAny(low, notAccepted) && containsAny(low, assignStems) && !strings.Contains(low, "dhcp") &&
		slices.ContainsFunc(assignPatterns, func(w wordTest) bool { return containsAny(low, w.lits) })
	out := ends && containsAny(low, vpnLits)
	if !assign && !out {
		return
	}
	text, ok := deviceText(l)
	if !ok {
		return
	}
	place := lowerASCII(text)
	account := func() string {
		if i, ok := fromLiteral(place, accountLits, 1); ok {
			if m := sessionAccount.FindStringSubmatch(text[i:]); m != nil {
				return plain(m[1], maxAccountRunes)
			}
		}
		return ""
	}
	if assign {
		for _, w := range assignPatterns {
			// One byte before the literal keeps the word boundary; an address written before it needs more.
			start, ok := fromLiteral(place, w.lits, 24)
			if !ok {
				continue
			}
			m := w.re.FindStringSubmatchIndex(text[start:])
			if m == nil {
				continue
			}
			from, to := start+m[2], start+m[3]
			a, err := netip.ParseAddr(text[from:to])
			if err != nil || !officeAddr(a) {
				continue
			}
			if name := account(); name != "" {
				*e = Event{Type: EventSession, Account: name, Assigned: a, General: true}
				if from, ok := onlyAddress(text[:from] + " " + text[to:]); ok && Countable(from) && !officeAddr(from) {
					e.From = from
				}
			}
			return
		}
	}
	if out && containsAny(place, outLits) && containsAny(place, vpnLits) {
		if name := account(); name != "" {
			*e = Event{Type: EventSignout, Account: name, General: true}
		}
	}
}
