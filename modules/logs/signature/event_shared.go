package signature

import (
	"net/netip"
	"regexp"
	"strings"
)

// The two readers that know no device's format, only words the makers share: the general reader (sign-ins of a kind without rules of its
// own) and the session reader (an address of the office network handed to a VPN session, and its end). Both ignore text inside quotes
// that holds a space: a User-Agent or a comment is a stranger's sentence, while user="anna" is a field.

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
	notAccepted = []string{"invalid", "illegal", "fail", "denied", "refused", "reject", "wrong", "incorrect", "unsuccessful", " not "}
	// Programs whose lines repeat what a client sent, whatever kind of source relays them.
	echoApps = map[string]bool{"sshd": true, "sshd-session": true, "sudo": true, "su": true, "nginx": true, "apache": true, "apache2": true,
		"httpd": true, "postfix": true, "dovecot": true, "exim": true, "squid": true, "named": true, "dnsmasq": true}

	generalFail    = regexp.MustCompile(`(?i)\b(?:(?:sign[- ]?in|log[- ]?in|logon|authentication|password)\s+(?:was\s+)?(?:refused|failed|failure|rejected|denied|incorrect)|(?:failed|refused|rejected|invalid)\s+(?:sign[- ]?in|log[- ]?in|logon|password|authentication))\b`)
	generalOK      = regexp.MustCompile(`(?i)\b(?:(?:sign[- ]?in|log[- ]?in|logon|authentication)\s+(?:was\s+)?(?:accepted|succeeded|successful|success|allowed|ok)\b|(?:successful|accepted)\s+(?:sign[- ]?in|log[- ]?in|logon|authentication)\b|logged in\b|signed in\b)`)
	generalAccount = regexp.MustCompile(`(?i)\b(?:user(?:name)?|usrName|usr|account)(?:=|:\s*| )["']?([\w.\-@\\$]{1,64})["']?`)
	generalVPN     = regexp.MustCompile(`(?i)\bvpn\b`)
	generalAdmin   = regexp.MustCompile(`(?i)\b(?:web-)?admin\b(?:[^'@]|$)`)
	anyIPv4        = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
)

// onlyAddress returns the one address of a text: none when it has none or more than one.
func onlyAddress(s string) (netip.Addr, bool) {
	var found netip.Addr
	n := 0
	for _, m := range anyIPv4.FindAllStringIndex(s, 4) {
		if m[0] > 0 && (isDigit(s[m[0]-1]) || s[m[0]-1] == '.') {
			continue
		}
		rest := strings.TrimLeft(s[m[1]:], ".")
		if m[1] < len(s) && isDigit(s[m[1]]) || rest != s[m[1]:] && rest != "" && isDigit(rest[0]) { // a longer dotted number
			continue
		}
		a, err := netip.ParseAddr(s[m[0]:m[1]])
		if err != nil {
			continue
		}
		found = a
		n++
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

// generalRead reads a sign-in said in common words: exactly one address, at most one account.
func generalRead(l *line, e *Event) {
	if echoApps[strings.ToLower(l.env.App)] || strings.HasPrefix(l.env.App, "postfix/") || !containsAny(l.lower(), generalLits) {
		return
	}
	text, ok := unquoted(l.text)
	if !ok {
		return
	}
	accepted := false
	if !generalFail.MatchString(text) {
		if !generalOK.MatchString(text) || containsAny(strings.ToLower(text), notAccepted) {
			return
		}
		accepted = true
	}
	from, ok := onlyAddress(text)
	if !ok || !Countable(from) {
		return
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

var (
	assignLits = []string{"assign", "virtual", "tunnel", "framed", "private ip", "office", "leased", "pool returned"}
	outLits    = []string{"logged out", "logout", "log off", "logoff", "disconnect", "tunnel-down", "session ended", "session closed", "session terminated"}
	vpnLits    = []string{"vpn", "tunnel", "anyconnect", "globalprotect", "l2tp", "pptp", "sstp", "113019"}

	assignPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)IPv4 Address <(\d{1,3}(?:\.\d{1,3}){3})>`),
		regexp.MustCompile(`(?i)\b(?:assigned(?:[ _\-](?:ip|address|ip[ _]address))?|virtual[ _]?(?:ip|address)(?: address)?|tunnel[ _]?ip|framed[\-_ ]ip(?:[\-_ ]address)?|private ip|office[ _]mode[ _]ip|leased[_ ]ip|client[ _]ip[ _]assigned)(?: is| of)?[ :=<"'\[]{1,4}(\d{1,3}(?:\.\d{1,3}){3})`),
		regexp.MustCompile(`(?i)(\d{1,3}(?:\.\d{1,3}){3})>? (?:was )?assigned\b`),
		regexp.MustCompile(`(?i)pool returned IPv4=(\d{1,3}(?:\.\d{1,3}){3})`),
	}
	sessionAccount = regexp.MustCompile(`(?i)\b(?:user(?:[ _]?name)?|usr|uname)(?:=| = |:\s*| <| ')\s*["']?([\w.\-@\\$]{1,64})`)
)

// sessionRead fills the address a VPN session was given into the sign-in a rule read, or gives the session or its end by itself.
func sessionRead(l *line, e *Event) {
	signin := e.Type == EventSignin && e.OK && !e.Assigned.IsValid()
	if e.Type != "" && !signin {
		return
	}
	low := l.lower()
	assign := containsAny(low, assignLits) && !strings.Contains(low, "dhcp")
	out := e.Type == "" && containsAny(low, outLits) && containsAny(low, vpnLits)
	if !assign && !out {
		return
	}
	text, ok := unquoted(l.text)
	if !ok {
		return
	}
	account := func() string {
		if m := sessionAccount.FindStringSubmatch(text); m != nil {
			return plain(m[1], maxAccountRunes)
		}
		return ""
	}
	if assign {
		for _, re := range assignPatterns {
			m := re.FindStringSubmatchIndex(text)
			if m == nil {
				continue
			}
			a, err := netip.ParseAddr(text[m[2]:m[3]])
			if err != nil || !officeAddr(a) {
				continue
			}
			switch name := account(); {
			case signin:
				e.Assigned = a
			case name != "":
				*e = Event{Type: EventSession, Account: name, Assigned: a, General: true}
				if from, ok := onlyAddress(text[:m[2]] + " " + text[m[3]:]); ok && Countable(from) && !officeAddr(from) {
					e.From = from
				}
			}
			return
		}
	}
	if out {
		if name := account(); name != "" {
			*e = Event{Type: EventSignout, Account: name, General: true}
		}
	}
}
