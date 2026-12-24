package capture

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

var (
	pemRE    = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]+-----.*?(-----END [A-Z ]+-----|$)`)
	urlRE    = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)
	emailRE  = regexp.MustCompile(`[^\s"'<>()\[\]{},;:=]+@[\p{L}\p{N}.-]+\.\p{L}{2,}`)
	authRE   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	namedRE  = regexp.MustCompile(`(?i)([a-z0-9_.-]*(?:password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key|community|authorization|cookie|credential|session|otp|setup[_-]code|recovery[_-]code)["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)`)
	opaqueRE = regexp.MustCompile(`[A-Za-z0-9_+=-]{20,}`)
	// recordIDRE is the box's own record ids, which a technical line may name.
	// The other shapes a secret takes in a command line, a header or a driver's message.
	headerRE   = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization["']?\s*[=:]\s*)(?:[a-z-]+[ \t]+)?[^\s,;"']+`)
	cookieRE   = regexp.MustCompile(`(?i)\b((?:set-)?cookie:\s*)[^\r\n]+`)
	shortRE    = regexp.MustCompile(`(?i)(\b(?:[a-z0-9]+[_.-])*(?:pass|pwd|psk)\\?["']?\s*[=:]\s*)(\\?"[^"]*"|'[^']*'|[^\s,;&]+)`)
	quotedRE   = regexp.MustCompile(`(?i)\b((?:password|passwd|pwd|passphrase|secret|token|community|api[_-]?key)(?:[ \t]+string)?[ \t]+)(\\"[^"]*"|"[^"]*"|'[^']*')`)
	flagRE     = regexp.MustCompile(`(?i)((?:^|[\s\[])(?:--?(?:password|passwd|pass|pwd|secret|token|api[_-]?key|community)|sshpass[ \t]+-p)(?:[= \t]+|))("[^"]*"|'[^']*'|[^\s\]]+)`)
	userRE     = regexp.MustCompile(`((?:^|\s)(?:-u|--user)[ \t]+[^\s:]+:)[^\s\]]+`)
	snmpRE     = regexp.MustCompile(`([ \t]-[cAX][ \t]+)("[^"]*"|'[^']*'|[^\s\]]+)`)
	loginRE    = regexp.MustCompile(`([A-Za-z0-9._-]+:)[^\s:@/"']+@([A-Za-z0-9])`)
	bareRE     = regexp.MustCompile(`(?i)\b(community(?:[ \t]+string)?[ \t]+)([^\s"',;:=\\]+)`)
	recordIDRE = regexp.MustCompile(`^(a|f|u|au|run|req|ses|inc|jr)-[a-z0-9]+$`)
)

const redacted = "[redacted]"

// communityWords follow "community" in the box's own messages (its community feed and detections), not in an SNMP setting.
var communityWords = map[string]bool{"feed": true, "feeds": true, "pack": true, "packs": true, "rules": true, "rule": true, "detections": true,
	"edition": true, "list": true, "update": true, "updates": true, "string": true, "is": true, "was": true}

// Scrub removes from s what a technical line must not keep: private keys, the credentials, query and long path parts of a URL,
// email addresses, values named like a secret, and any long string that looks like a key or a token.
func Scrub(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
	s = pemRE.ReplaceAllString(s, redacted)
	s = urlRE.ReplaceAllStringFunc(s, scrubURL)
	s = loginRE.ReplaceAllString(s, "${1}"+redacted+"@${2}")
	s = emailRE.ReplaceAllString(s, "[email]")
	s = authRE.ReplaceAllString(s, "$1 "+redacted)
	s = headerRE.ReplaceAllString(s, "${1}"+redacted)
	s = cookieRE.ReplaceAllString(s, "${1}"+redacted)
	s = flagRE.ReplaceAllString(s, "${1}"+redacted)
	s = userRE.ReplaceAllString(s, "${1}"+redacted)
	if strings.Contains(strings.ToLower(s), "snmp") {
		s = snmpRE.ReplaceAllString(s, "${1}"+redacted)
	}
	s = namedRE.ReplaceAllString(s, "${1}"+redacted)
	s = shortRE.ReplaceAllString(s, "${1}"+redacted)
	s = quotedRE.ReplaceAllString(s, "${1}"+redacted)
	s = bareRE.ReplaceAllStringFunc(s, func(m string) string {
		g := bareRE.FindStringSubmatch(m)
		if communityWords[strings.ToLower(g[2])] || strings.HasPrefix(g[2], "[") {
			return m
		}
		return g[1] + redacted
	})
	return opaqueRE.ReplaceAllStringFunc(s, func(w string) string {
		if opaque(w) {
			return redacted
		}
		return w
	})
}

// opaque: letters and digits mixed, or mixed case all through, with no word shape: what keys and tokens look like.
func opaque(w string) bool {
	if recordIDRE.MatchString(w) {
		return false
	}
	var digit, upper, lower bool
	for _, r := range w {
		digit = digit || unicode.IsDigit(r)
		upper = upper || unicode.IsUpper(r)
		lower = lower || unicode.IsLower(r)
	}
	return (digit && (upper || lower)) || (upper && lower && len(w) >= 32)
}

// scrubURL keeps the scheme, the host and the short parts of the path: a webhook or a link carries its secret in the path, the
// query or the user part.
func scrubURL(raw string) string {
	tail := ""
	for raw != "" && strings.ContainsRune(".,:;)]}", rune(raw[len(raw)-1])) {
		raw, tail = raw[:len(raw)-1], raw[len(raw)-1:]+tail
	}
	u, err := url.Parse(raw)
	if err != nil {
		scheme, _, _ := strings.Cut(raw, "://")
		return scheme + "://" + redacted + tail
	}
	parts := strings.Split(u.EscapedPath(), "/")
	for i, p := range parts {
		if len(p) >= 16 || (i > 0 && (parts[i-1] == "approve" || parts[i-1] == "blocklist" || parts[i-1] == "t")) {
			parts[i] = redacted
		}
	}
	return u.Scheme + "://" + u.Host + strings.Join(parts, "/") + tail
}
