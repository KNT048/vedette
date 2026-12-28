package logs

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Masking of log lines, for every line that is read on behalf of an AI model (and therefore may leave the box). A line is masked whole,
// before it is cut, counted, matched or grouped, so that a search cannot be used to guess what was hidden.
//
// It is best effort: it knows the places where devices and programs write secrets (a command line, a URL, a header, an SQL statement,
// key=value and JSON fields, configuration commands that were logged, and the shapes of keys and tokens), not every place a person can
// type one. Every line was written by a stranger, so the work is bounded: each rule starts at a fixed word, found by plain search, and
// its pattern (RE2, no backtracking) is anchored there. An ordinary line costs one lower-casing and a few searches.

// maskWord replaces what is hidden.
const maskWord = "[masked]"

type maskSpan struct{ start, end int }

// maskRule finds secrets that follow a fixed word.
type maskRule struct {
	anchor string         // the lower-case text the pattern starts with: the rule runs where it stands
	word   bool           // the anchor does not continue a word before it
	re     *regexp.Regexp // anchored (^); every group is a secret
	cased  bool           // matched against the line as written, not its lower-cased form
	gate   []string       // one of these must be in the line (lower case); nil: none needed
	tools  []string       // one of these must be named before the anchor in its command (lower case); nil: none needed
	leave  func(line string, start, end int) bool
}

// val is a value: a quoted text (a backslash escapes the next character), else the characters up to a space or a quote.
const val = `("(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|[^\s"']+)`

// sp is the space between the words of a command.
const sp = `[ \t]+`

func rule(anchor, pattern string) maskRule {
	return maskRule{anchor: anchor, word: true, re: regexp.MustCompile(`^` + pattern)}
}

// with runs a rule only in a line that holds one of the words.
func (r maskRule) with(gate ...string) maskRule { r.gate = gate; return r }

// after runs a rule only where one of the tools is named before in the same command: an intruder's line cannot switch it on for
// another command by naming the tool.
func (r maskRule) after(tools ...string) maskRule { r.gate, r.tools = tools, tools; return r }

// inWord lets the anchor stand inside a longer word.
func (r maskRule) inWord() maskRule { r.word = false; return r }

// asWritten matches the line with its capitals.
func (r maskRule) asWritten() maskRule { r.cased = true; return r }

// unless leaves a value alone that a rule found but that is no secret.
func (r maskRule) unless(f func(line string, start, end int) bool) maskRule { r.leave = f; return r }

// commandPrograms take a password after -p, attached or not.
var commandPrograms = []string{"mysql", "mariadb", "sshpass", "psexec", "paexec", "winexe", "mongo", "7z", "winrs", "rar a", "unrar",
	"netexec", "nxc ", "crackmapexec", "evil-winrm", "smbmap", "hydra ", "bloodhound", "doveadm"}

// userPrograms take user:password after -u, --user or -U.
var userPrograms = []string{"curl", "wget", "smbclient", "rpcclient", "winexe", "smbmap", "crackmapexec", "netexec", "nxc ", "http "}

// maskRules are the rules by their anchor, so that each word is searched for once.
var maskRules = byAnchor(append(buildMaskRules(), formRules()...))

type anchoredRules struct {
	anchor string
	rules  []maskRule
}

func byAnchor(rules []maskRule) []anchoredRules {
	var out []anchoredRules
	at := map[string]int{}
	for _, r := range rules {
		i, ok := at[r.anchor]
		if !ok {
			i = len(out)
			at[r.anchor] = i
			out = append(out, anchoredRules{anchor: r.anchor})
		}
		out[i].rules = append(out[i].rules, r)
	}
	return out
}

func buildMaskRules() []maskRule {
	out := []maskRule{
		// Headers.
		rule("authorization", `authorization["']?[ \t]*[:=][ \t]*["']?(?:(?:bearer|basic|token|apikey|api-key|ntlm|negotiate|sso-key|splunk)[ \t]+)?([^\s"',;]+)`).
			inWord().unless(notAToken),
		rule("bearer", `bearer[ \t]+([a-z0-9._~+/\-]{12,}=*)`),
		rule("basic", `basic[ \t]+([a-z0-9+/]{12,}={0,2})`).unless(plainWord),
		rule("cookie", `cookie:[ \t]*((?:[^;\s"']+;[ \t]*)*[^;\s"']+)`).inWord(),
		rule("x-", `x-[a-z-]*(?:api-?key|token|auth|secret)[a-z-]*:[ \t]*([^\s"',;]+)`),
		rule("response=", `response="?([a-f0-9]{16,})`).with("digest"),
		// A password in a URL, and tokens that are part of an address.
		rule("://", `://[^\s/:@"']*:([^\s/"']*)@`).inWord(),
		rule("://", `://([a-z0-9_\-]{16,})@`).inWord(),
		rule("hooks.slack.com/services/", `hooks\.slack\.com/services/[a-z0-9]+/[a-z0-9]+/([a-z0-9]+)`).inWord(),
		rule("bot", `bot([0-9]{6,12}:[a-z0-9_\-]{30,})`).inWord(),
		// Shapes that are a secret wherever they stand.
		rule("akia", `(AKIA[0-9A-Z]{16})`).asWritten(),
		rule("asia", `(ASIA[0-9A-Z]{16})`).asWritten(),
		rule("ghp_", `(ghp_[A-Za-z0-9]{20,})`).asWritten(),
		rule("gho_", `(gho_[A-Za-z0-9]{20,})`).asWritten(),
		rule("ghu_", `(ghu_[A-Za-z0-9]{20,})`).asWritten(),
		rule("ghs_", `(ghs_[A-Za-z0-9]{20,})`).asWritten(),
		rule("ghr_", `(ghr_[A-Za-z0-9]{20,})`).asWritten(),
		rule("github_pat_", `(github_pat_[A-Za-z0-9_]{20,})`).asWritten(),
		rule("glpat-", `(glpat-[A-Za-z0-9_\-]{16,})`).asWritten(),
		rule("xox", `(xox[abposr]-[A-Za-z0-9\-]{10,})`).asWritten(),
		rule("sk-", `(sk-[A-Za-z0-9_\-]{20,})`).asWritten(),
		rule("aiza", `(AIza[0-9A-Za-z_\-]{30,})`).asWritten(),
		rule("eyj", `(eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*)`).asWritten().inWord(),
		rule("$", `(\$(?:[15-9]|2[abxy]|y|gy|apr1|md5(?:,rounds=[0-9]+)?|sha1|sha256|sha512|argon2(?:id|i|d)|scrypt|pbkdf2[a-z0-9\-]*)\$[A-Za-z0-9./$+=,\-]{4,})`).asWritten().inWord(),
		rule("enc ", `ENC[ \t]+([A-Za-z0-9+/=]{16,})`).asWritten(),
		rule("-hashes", `-hashes[ \t]+([a-f0-9:]{32,})`),
		rule("-e", `-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)[ \t]+([a-z0-9+/=]{32,})`).after("powershell", "pwsh"),
		// SQL.
		rule("identified", `identified[ \t]+(?:with[ \t]+[^\s'"]+[ \t]+)?(?:by|as)[ \t]+(?:password[ \t]+)?`+val),
		rule("password", `password[ \t]*=?[ \t]*\(?[ \t]*n?'((?:[^'\\]|\\.)+)`).inWord(),
		rule("set password", `set password[^=]{0,120}=[ \t]*(?:password[ \t]*\([ \t]*)?`+val),
		rule("sp_addlogin", `sp_addlogin[ \t]+[^,]+,[ \t]*`+val),
		rule("sp_password", `sp_password[ \t]+[^,]+,[ \t]*`+val),
		// Command lines.
		rule("-", `--?(?:[a-z0-9_\-]*(?:password|passwd|passphrase|secret|token|apikey|api-key|api_key|psk|account-key|accountkey|access-key|secret-key|private-key|storage-key|auth-key|authkey)|pass|passin|passout|pwd|pw)(?:[ \t]*[=:][ \t]*|[ \t]+)`+val).
			with("pass", "pw", "secret", "token", "key", "psk").unless(notAFlagValue),
		rule("/", `/(?:(?:p|pw):|(?:pwd|pass|password|passwd|rp|secret)(?::|[ \t]+))`+val).with("/p:", "/pw:", "/pwd", "/pass", "/rp", "/secret").unless(notAValue),
		rule("net", `net1?(?:\.exe)?"?`+sp+`user`+sp+`(?:/\S+`+sp+`)*(?:"[^"]*"|[^\s/"]\S*)`+sp+`("[^"]*"?|[^\s/*"]\S*)`).unless(netUserProse),
		rule("net", `net1?(?:\.exe)?"?`+sp+`use`+sp+`(?:(?:[a-z]:|\*|lpt[0-9]:?)`+sp+`)?(?:"\\\\[^"]*"|\\\\\S+)(?:`+sp+`/[a-z]+(?::(?:"[^"]*"|[^\s"]+))?)*`+sp+`("[^"]*"?|[^\s/*"]\S*)`).unless(proseWord),
		rule("-p", `-p[ \t]*`+val).asWritten().after(commandPrograms...).unless(notAValue),
		rule("-p", `-P[ \t]*`+val).asWritten().after("sqlcmd", "bcp", "osql", "zip ", "mosquitto", "ipmitool").unless(notAValue), //nolint:misspell // the name of a program
		rule("-a", `-a[ \t]+`+val).asWritten().after("redis-cli").unless(notAValue),
		rule("-w", `-w[ \t]*`+val).asWritten().after("ldapsearch", "ldapmodify", "ldapadd", "ldapdelete", "ldappasswd", "ldapwhoami", "ldapcompare").unless(notAValue),
		rule("-s", `-s[ \t]*`+val).asWritten().after("ldappasswd").unless(notAValue),
		rule("-u", `-[uU](?:[ \t]*|=)["']?[\w.\\$@/\-]{1,64}[:%]([^\s"']+)`).asWritten().after(userPrograms...),
		rule("--user", `--user(?:[ \t]+|=)["']?[\w.\\$@/\-]{1,64}[:%]([^\s"']+)`).after(userPrograms...),
		rule("--proxy-user", `--proxy-user(?:[ \t]+|=)["']?[\w.\\$@/\-]{1,64}[:%]([^\s"']+)`),
		rule("htpasswd", `htpasswd(?:\.exe)?`+sp+`(?:-[a-z]+`+sp+`)*-[a-z]*b[a-z]*`+sp+`(?:-[a-z]+`+sp+`)*\S+`+sp+`\S+`+sp+val),
		rule("useradd", `useradd\b[^|;&]*?[ \t]-p[ \t]*`+val),
		rule("usermod", `usermod\b[^|;&]*?[ \t]-p[ \t]*`+val),
		rule("pass", `PASS[ \t]+([^\s"']+)`).asWritten().unless(notAfterQuote),
		rule("auth", `auth[ \t]+(?:plain|login)[ \t]+([a-z0-9+/=]{8,})`),
		// The switches may stand before the value.
		rule("convertto-securestring", `convertto-securestring(?:`+sp+`-[a-z]+)*`+sp+word).unless(notACommandValue),
		// Configuration commands of network devices, also in the middle of a line that says who ran them.
		rule("username", `username`+sp+`\S+(?:`+sp+`(?:privilege|role|group)`+sp+`\S+)*`+sp+`(?:password|secret)(?:`+sp+`level`+sp+`[0-9]+)?`+sp+`(?:[0-9]`+sp+`)?`+val),
		rule("enable", `enable`+sp+`(?:password|secret)(?:`+sp+`level`+sp+`[0-9]+)?`+sp+`(?:[0-9]`+sp+`)?`+val),
		rule("neighbor", `neighbor`+sp+`\S+`+sp+`password`+sp+`(?:[0-9]`+sp+`)?`+val),
		rule("password", `password`+sp+`(?:irreversible-cipher|cipher|simple|plain|clear)`+sp+val).inWord(),
		rule("plain-text-password", `plain-text-password(?:-value)?`+sp+val),
		rule("encrypted-password", `encrypted-password`+sp+val),
		rule("ip ospf authentication-key", `ip ospf authentication-key`+sp+`(?:[0-9]`+sp+`)?`+val),
		rule("snmp", `snmp(?:-server)?`+sp+`community(?:[ \t]*[=:][ \t]*|`+sp+`)`+val),
		rule("snmp-agent", `snmp-agent`+sp+`community`+sp+`(?:read|write)`+sp+`(?:(?:cipher|simple)`+sp+`)?`+val),
		rule("set", `set`+sp+`community(?:[ \t]*[=:][ \t]*|`+sp+`)`+val).unless(bgpCommunity),
		rule("community", `community[^\n]{0,80}?[ \t]name=`+val).inWord(),
		rule("community", `community`+sp+`("[^"]*"|[^\s{"]+)[ \t]*\{`).inWord(),
		rule("snmp-server", `snmp-server`+sp+`host`+sp+`\S+`+sp+`(?:vrf`+sp+`\S+`+sp+`)?(?:(?:traps|informs)`+sp+`)?(?:version`+sp+`(?:1|2c)`+sp+`)?`+val).unless(snmpHostWord),
		rule("snmp-server", `snmp-server`+sp+`host`+sp+`[^\n]*?[ \t]community`+sp+`(?:[0-9]`+sp+`)?`+val),
		rule("snmp-server", `snmp-server`+sp+`user`+sp+`[^\n]*?[ \t]auth`+sp+`(?:md5|sha[0-9\-]*)`+sp+val+
			`(?:`+sp+`priv`+sp+`(?:(?:3des|des|aes(?:-?[0-9]+)?)(?:`+sp+`[0-9]+)?`+sp+`)?`+val+`)?`),
		rule("tacacs", `tacacs(?:-server)?`+sp+`(?:host[ \t][^\n]*?[ \t])?key`+sp+`(?:[0-9]`+sp+`)?`+val),
		rule("radius", `radius(?:-server)?`+sp+`(?:host[ \t][^\n]*?[ \t])?key`+sp+`(?:[0-9]`+sp+`)?`+val),
		rule("set", `set`+sp+`(?:[a-z0-9]+-)*(?:password|passwd|passphrase|secret|psksecret|private-key|pre-shared-key|preshared-key|psk)`+sp+`(?:enc`+sp+`)?`+val).unless(sqlWord),
	}
	// ASA hashes, named by a word after them.
	for _, k := range []string{"password", "passwd", "secret"} {
		out = append(out, rule(k, k+sp+`([a-z0-9./+=$]{8,})`+sp+`(?:encrypted|pbkdf2|nt-encrypted)\b`).inWord())
	}
	// Type numbers ("password 7 0822455D0A16", "key 6 …"): after the words that only carry secrets any value, after "key" and "md5" one
	// that is long enough to be one.
	for _, k := range []string{"password", "secret", "passphrase", "key-string", "authentication-key", "auth-key", "message-digest-key"} {
		out = append(out, rule(k, k+sp+`[0-9]`+sp+`(?:(?:md5|sha1|sha256|sha512|hmac-sha\S*)`+sp+`(?:[0-9]`+sp+`)?)?`+val))
	}
	for _, k := range []string{"key", "md5"} {
		out = append(out, rule(k, k+sp+`[0-9]`+sp+`([^\s"']{6,})`))
	}
	for _, k := range []string{"authentication-key", "message-digest-key", "auth-key"} {
		out = append(out, rule(k, k+sp+`[0-9]+`+sp+`(?:md5|sha1|sha256|sha512|hmac-sha\S*)`+sp+`(?:[0-9]`+sp+`)?`+val))
	}
	// Pre-shared keys, after the words that say the value follows.
	for _, k := range [][2]string{{"psksecret", `psksecret`}, {"psk-secret", `psk-secret`}, {"key-string", `key-string`}, {"isakmp", `isakmp` + sp + `key`},
		{"pre-shared-key", `pre-?shared-?key` + sp + `(?:(?:address|hostname|remote|local)` + sp + `\S+` + sp + `key|(?:ascii-text|ascii|hex|text|enc|[0-9])(?:` + sp + `(?:ascii-text|ascii|hex|text|enc|[0-9]))*)`},
		{"ikev", `ikev[12]` + sp + `(?:[a-z\-]+` + sp + `)?pre-shared-key`}, {"wpa", `wpa2?-psk`}, {"psk", `psk` + sp + `(?:ascii|hex|enc)`}} {
		out = append(out, rule(k[0], k[1]+sp+`(?:(?:enc|ascii-text|ascii|hex|text|[0-9])`+sp+`)*`+val).inWord())
	}
	// A configuration command that a device logged: the word after password or secret is the value.
	for _, k := range []string{"password", "secret"} {
		out = append(out, rule(k, k+sp+`(?:[0-9]`+sp+`)?`+val).after("logged command", "executed the", "cmdline", "configuration command"))
	}
	// Fields written as name[value] (FortiGate cfgattr).
	for _, k := range []string{"password", "passwd", "psksecret", "secret", "private-key", "passphrase"} {
		out = append(out, rule(k, k+`\[(?:enc[ \t]+)?([^\]]*)\]`).inWord().unless(processTag))
	}
	// XML elements.
	out = append(out, rule("<", `<[a-z:_\-]*(?:password|passwd|secret|token|apikey|psk|passphrase|keymaterial)[a-z:_\-]*>([^<]+)<`).inWord())
	return out
}

// MaskLine returns line with the passwords, keys and tokens that it recognises replaced. It is best effort.
func MaskLine(line string) string {
	if line == "" {
		return line
	}
	low := lowerBytes(line)
	spans := secretSpans(line, low)
	spans = auditFields(line, low, spans)
	spans = keyRow(line, spans)
	return hideSpans(line, spans)
}

// secretSpans are the secrets that the rules, the names of fields and the key blocks find in a line.
func secretSpans(line, low string) []maskSpan {
	var spans []maskSpan
	pairs := pairsOf(low)
	var seps []separator
	split := false
	for _, a := range maskRules {
		if !pairs.mayHold(a.anchor) {
			continue
		}
		first := strings.Index(low, a.anchor)
		if first < 0 {
			continue
		}
		for i := range a.rules {
			if a.rules[i].tools != nil && !split {
				seps, split = separators(low), true
			}
			spans = a.rules[i].find(line, low, first, seps, spans)
		}
	}
	spans = keyBlocks(line, spans)
	spans = pipedSecureString(line, low, spans)
	return assignments(line, low, spans)
}

// pairSet says which pairs of neighbouring bytes a line holds: most anchors are not in a line, and one that has a pair the line lacks
// need not be searched for.
type pairSet [64]uint64

func pairOf(a, b byte) uint { return (uint(a)<<5 ^ uint(b)) & 4095 }

func pairsOf(s string) (p pairSet) {
	for i := 1; i < len(s); i++ {
		h := pairOf(s[i-1], s[i])
		p[h>>6] |= 1 << (h & 63)
	}
	return p
}

func (p *pairSet) mayHold(anchor string) bool {
	for i := 1; i < len(anchor); i++ {
		if h := pairOf(anchor[i-1], anchor[i]); p[h>>6]&(1<<(h&63)) == 0 {
			return false
		}
	}
	return true
}

// lowerBytes folds A-Z only and keeps every other byte, so that a position in the result is the same position in s.
func lowerBytes(s string) string {
	i := 0
	for i < len(s) && (s[i] < 'A' || s[i] > 'Z') {
		i++
	}
	if i == len(s) {
		return s
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		if c := b[i]; c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// maxTries is how often the pattern of one rule runs in one line: a line that repeats a word a thousand times costs no more. What
// stands behind the last try is hidden, because nothing has looked at it.
const maxTries = 64

// find runs one rule at every place of its anchor where it can match; first is where the anchor stands first.
func (r *maskRule) find(line, low string, first int, seps []separator, out []maskSpan) []maskSpan {
	if r.gate != nil && !slices.ContainsFunc(r.gate, func(w string) bool { return strings.Contains(low, w) }) {
		return out
	}
	text := low
	if r.cased {
		text = line
	}
	whole, ahead := wholeWords[r.anchor], aheadOf[r.anchor]
	var sc scope
	if r.tools != nil {
		sc = scopeOf(low, seps, r.tools)
	}
	for from, tries := first, 0; ; {
		i := strings.Index(low[from:], r.anchor)
		if i < 0 {
			break
		}
		i += from
		from = i + 1
		end := i + len(r.anchor)
		if r.word && i > 0 && isWordByte(low[i-1]) || whole && end < len(low) && isLetter(low[end]) || ahead != nil && !ahead(low, i) {
			continue
		}
		if r.tools != nil && !sc.toolBefore(i) {
			continue
		}
		if tries == maxTries {
			return append(out, maskSpan{i, len(line)})
		}
		tries++
		m := r.re.FindStringSubmatchIndex(text[i:])
		if m == nil {
			continue
		}
		for g := 2; g+1 < len(m); g += 2 {
			if a, b := m[g], m[g+1]; a >= 0 && b > a && !noSecret(low[i+a:i+b]) && (r.leave == nil || !r.leave(line, i+a, i+b)) {
				out = append(out, maskSpan{i + a, i + b})
			}
		}
		from = max(from, i+m[1])
	}
	return out
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// hideSpans writes line with the spans replaced. A span that holds nothing but what is already hidden is left, so that masking a masked
// line changes nothing.
func hideSpans(line string, spans []maskSpan) string {
	spans = slices.DeleteFunc(spans, func(x maskSpan) bool {
		v := line[x.start:x.end]
		return strings.HasPrefix(v, "[masked") || strings.Trim(strings.ReplaceAll(v, maskWord, ""), `"'[](){};,.=\ `) == ""
	})
	if len(spans) == 0 {
		return line
	}
	slices.SortFunc(spans, func(a, b maskSpan) int { return cmp.Compare(a.start, b.start) })
	var b strings.Builder
	last := 0
	for i := 0; i < len(spans); {
		x := spans[i]
		for i++; i < len(spans) && spans[i].start <= x.end; i++ {
			x.end = max(x.end, spans[i].end)
		}
		b.WriteString(line[last:x.start])
		b.WriteString(maskWord)
		last = x.end
	}
	b.WriteString(line[last:])
	return b.String()
}

// secretWords are what the name of a field holds when its value is a secret.
var secretWords = []string{"keymaterial", "password", "passwd", "passphrase", "passcode", "secret", "token", "apikey", "api_key", "api-key", "accesskey", "access_key",
	"access-key", "accountkey", "account_key", "account-key", "storagekey", "storage_key", "storage-key", "authkey", "auth_key", "auth-key", "privatekey", "private_key", "private-key", "presharedkey", "preshared_key", "preshared-key", "pre_shared_key", "pre-shared-key",
	"psk", "pwd", "credential", "community", "sshpass", "cookie"}

// secretStems are what every one of secretWords holds.
var secretStems = []string{"pass", "secret", "token", "key", "pwd", "psk", "credential", "community", "cookie"}

// notSecretEnds are what a name with such a word ends with when it says something about the secret, not the secret.
var notSecretEnds = []string{"type", "len", "length", "count", "age", "expired", "expires", "expiry", "policy", "changed", "change", "set", "status",
	"result", "required", "time", "date", "attempts", "failure", "failures", "method", "mode", "source", "url", "uri", "path", "file", "field",
	"complexity", "history", "flag", "flags", "name", "id", "reset", "enabled", "support", "server", "algorithm", "version", "info", "size",
	"lifetime", "prompt", "auth", "authentication", "handler", "manager", "provider"}

// urlSecrets are parameters of a URL that hold a secret, or a session that works like one, though their name alone says little.
var urlSecrets = map[string]int{"key": 1, "sig": 1, "signature": 1, "auth": 1, "session": 1, "sessionid": 1, "sid": 12, "jsessionid": 1,
	"phpsessid": 1, "ticket": 1, "code": 12, "jwt": 1, "otp": 1}

// secretName says whether a field of this name (lower case) holds a secret.
func secretName(k string) bool {
	k = strings.Trim(k, "-._")
	if k == "pass" || k == "pw" || strings.HasSuffix(k, "_pass") || strings.HasSuffix(k, "-pass") || strings.HasSuffix(k, ".pass") {
		return true
	}
	// Most names hold none of the words: a few searches say so.
	if !slices.ContainsFunc(secretStems, func(w string) bool { return strings.Contains(k, w) }) {
		return false
	}
	end := -1
	for _, w := range secretWords {
		if i := strings.LastIndex(k, w); i >= 0 {
			end = max(end, i+len(w))
		}
	}
	if end < 0 {
		return false
	}
	rest := strings.Trim(k[end:], "-._s0123456789")
	return rest == "" || !slices.ContainsFunc(notSecretEnds, func(s string) bool { return strings.HasSuffix(rest, s) })
}

func isKeyByte(c byte) bool {
	return isWordByte(c) || c == '-' || c == '.'
}

// assignments finds the values of name=value, name: value and "name":"value" whose name says it is a secret, the parameters of URLs
// included, also when the URL is written encoded.
func assignments(line, low string, out []maskSpan) []maskSpan {
	for i := 0; i < len(low); i++ {
		width := 1
		switch low[i] {
		case '=', ':':
		case '%':
			if !strings.HasPrefix(low[i:], "%3d") {
				continue
			}
			width = 3
		default:
			continue
		}
		if low[i] == ':' && i+1 < len(low) && low[i+1] == ':' {
			i++
			continue
		}
		// The name before the separator: past a space or two and the closing quote of a JSON name.
		j := i
		for n := 0; j > 0 && n < 2 && (low[j-1] == ' ' || low[j-1] == '\t'); n++ {
			j--
		}
		for j > 0 && (low[j-1] == '"' || low[j-1] == '\'' || low[j-1] == '\\') {
			j--
		}
		end := j
		for j > 0 && end-j < 64 && isKeyByte(low[j-1]) {
			j--
		}
		if j == end {
			continue
		}
		name, url := low[j:end], j > 0 && (low[j-1] == '?' || low[j-1] == '&' || low[j-1] == ';') || j >= 3 && (low[j-3:j] == "%3f" || low[j-3:j] == "%26")
		if len(name) > 2 && (name[0] == '2' || name[0] == '3') && j > 0 && low[j-1] == '%' { // %26name, %3Fname
			name, url = name[2:], true
		}
		least, inURL := 0, false
		if url {
			least, inURL = urlSecrets[name]
		}
		if !inURL && !secretName(name) {
			continue
		}
		if low[i] == ':' {
			// "pam_unix(passwd:chauthtok)" is a service and what it did, and "passwd: …" is the name of a program.
			if j > 0 && low[j-1] == '(' && i+1 < len(low) && low[i+1] != ' ' {
				continue
			}
			// "UI_CFG_AUDIT_SET_SECRET: …" is the name of a message.
			if name == "passwd" || name == "chpasswd" || name == "gpasswd" || name == "sshpass" || strings.Contains(name, "audit") {
				continue
			}
		}
		a, b := valueAt(line, i+width, url || width == 3)
		if b <= a || b-a < least || noSecret(low[a:b]) || name == "pwd" && line[a] == '/' || name == "oldpwd" && line[a] == '/' {
			continue
		}
		out = append(out, maskSpan{a, b})
	}
	return out
}

// valueAt is where the value that starts at i stands: quoted, to its closing quote; else to a space, to a quote that closes something,
// in a URL to the next parameter, elsewhere to a comma or semicolon that another name=value follows.
func valueAt(line string, i int, url bool) (start, end int) {
	for n := 0; i < len(line) && n < 2 && (line[i] == ' ' || line[i] == '\t'); n++ {
		i++
	}
	quote := ""
	switch {
	case strings.HasPrefix(line[i:], `\"`):
		quote = `\"`
	case i < len(line) && (line[i] == '"' || line[i] == '\''):
		quote = line[i : i+1]
	case strings.HasPrefix(line[i:], "N'"):
		quote, i = "'", i+1
	case strings.HasPrefix(line[i:], "ENC "):
		i += len("ENC ")
	}
	if quote != "" {
		i += len(quote)
		for k := i; k < len(line); k++ {
			if quote == `\"` {
				if strings.HasPrefix(line[k:], quote) {
					return i, k
				}
				continue
			}
			if line[k] == '\\' {
				k++
				continue
			}
			if line[k:k+1] == quote {
				return i, k
			}
		}
		return i, len(line)
	}
	for k := i; k < len(line); k++ {
		switch c := line[k]; c {
		case ' ', '\t':
			return i, k
		case '"', '\'':
			if closes(line, k+1) {
				return i, k
			}
		case '&', '#':
			if url || nextPair(line[k+1:]) {
				return i, k
			}
		case ';', ',', '|':
			if nextPair(line[k+1:]) || k+1 == len(line) || line[k+1] == ' ' {
				return i, k
			}
		case '%':
			if url && strings.HasPrefix(line[k:], "%26") {
				return i, k
			}
		case '<':
			return i, k
		}
	}
	return i, len(line)
}

// closes says whether a quote before position i ends a value: the line ends, or what follows is not part of a word.
func closes(line string, i int) bool {
	return i >= len(line) || strings.IndexByte(" \t,;})]&>=", line[i]) >= 0
}

var nextPairRE = regexp.MustCompile(`^[ \t]{0,2}[A-Za-z_][A-Za-z0-9_.\- ]{0,30}[=:]`)

func nextPair(s string) bool { return nextPairRE.MatchString(s[:min(len(s), 40)]) }

// noSecret says that a value (lower case) says nothing: a flag, a placeholder, a row of stars.
func noSecret(v string) bool {
	switch v {
	case "-", "yes", "no", "true", "false", "none", "null", "nil", "n/a", "na", "empty", "hidden", "<hidden>", "(hidden)", "[hidden]", "masked",
		"redacted", "<redacted>", "0", "1", "on", "off", "required", "enabled", "disabled", "(null)":
		return true
	}
	return strings.Trim(v, "*x•") == "" || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "[masked")
}

// plainWord leaves a word of prose: small letters only.
func plainWord(line string, a, b int) bool {
	return strings.Trim(line[a:b], "abcdefghijklmnopqrstuvwxyz") == ""
}

// notAToken leaves what follows "authorization:" when it is a word of a sentence or the start of a digest header.
func notAToken(line string, a, b int) bool {
	v := line[a:b]
	if strings.EqualFold(v, "digest") || strings.HasPrefix(strings.ToLower(v), "username") {
		return true
	}
	// Right after a scheme ("Bearer x") it is the credential, whatever it looks like.
	head := strings.ToLower(line[max(0, a-12):a])
	for _, s := range []string{"bearer ", "basic ", "token ", "apikey ", "api-key ", "ntlm ", "negotiate ", "sso-key ", "splunk "} {
		if strings.HasSuffix(head, s) {
			return false
		}
	}
	return len(v) < 12 || !strings.ContainsAny(v, "0123456789")
}

// nextArgument is what a value read from a quote that closes an argument of auditd looks like ("-p" a2="x"): auditFields reads those.
var nextArgument = regexp.MustCompile(`^["'] a[0-9]`)

var variableRE = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*\)?$`)

// notAValue leaves what follows a flag when it is another flag, a variable, a protocol or nothing.
func notAValue(line string, a, b int) bool {
	v := line[a:b]
	return strings.HasPrefix(v, "--") || strings.HasPrefix(v, "HTTP/") || nextArgument.MatchString(v) || len(v) == 2 && v[0] == '-' && isLetter(v[1]) || variableRE.MatchString(v) || noSecret(strings.ToLower(v))
}

// notAFlagValue is notAValue that also leaves the command in brackets which makes the value: it has rules of its own.
func notAFlagValue(line string, a, b int) bool {
	v := strings.ToLower(line[a:b])
	return strings.HasPrefix(v, "(convertto-") || strings.HasPrefix(v, "(read-host") || strings.HasPrefix(v, "(get-") || notAValue(line, a, b)
}

// notACommandValue is notAFlagValue for ConvertTo-SecureString, which a sentence may name too.
func notACommandValue(line string, a, b int) bool {
	return proseWord(line, a, b) || notAFlagValue(line, a, b)
}

// netUserProse leaves a sentence that only looks like "net user name password": a plain word that more words follow.
func netUserProse(line string, a, b int) bool {
	rest := strings.TrimLeft(line[b:], " \t")
	return plainWord(line, a, b) && rest != "" && strings.IndexByte("/&|>;\"'", rest[0]) < 0
}

// notAfterQuote runs the FTP command PASS only where a command is quoted or follows a colon.
func notAfterQuote(line string, a, _ int) bool {
	head := strings.TrimRight(line[:a], " \t")
	head = strings.TrimRight(strings.TrimSuffix(head, "PASS"), " \t")
	return head != "" && !strings.ContainsAny(head[len(head)-1:], `"':`)
}

var bgpValue = regexp.MustCompile(`(?i)^(?:[0-9]+(?::[0-9]+)*|no-export|no-export-subconfed|no-advertise|local-as|internet|none|additive|delete)$`)

func bgpCommunity(line string, a, b int) bool { return bgpValue.MatchString(line[a:b]) }

var snmpHostSkip = regexp.MustCompile(`(?i)^(?:version|community|udp-port|vrf|traps|informs|[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-f]*:[0-9a-f:.]*)$`)

func snmpHostWord(line string, a, b int) bool { return snmpHostSkip.MatchString(line[a:b]) }

// sqlWord leaves "set password for …" and "set password = …": the rules of SQL find their value.
func sqlWord(line string, a, b int) bool {
	return strings.EqualFold(line[a:b], "for") || line[a:b] == "="
}

// processTag leaves "passwd[1234]:", the number of a program in a syslog line.
func processTag(line string, a, b int) bool {
	return strings.Trim(line[a:b], "0123456789") == "" && b+1 < len(line) && line[b+1] == ':' || noSecret(strings.ToLower(line[a:b]))
}
