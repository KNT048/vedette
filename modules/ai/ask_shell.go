package ai

import (
	"regexp"
	"slices"
	"strings"
)

// Reading a block the way a shell does, for the marks of checkCommands (S-AI-5).

var urlHostRE = regexp.MustCompile(`(?i)\b(?:https?|ftp)://(?:[^\s/@"']*@)?([a-z0-9.-]+)`)

var (
	fetchNameRE = regexp.MustCompile(`(?i)^(curl|wget|invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|bitsadmin|certutil)$`)
	shellNameRE = regexp.MustCompile(`(?i)^(ba|z|k|da|a|fi)?sh$`)
	runNameRE   = regexp.MustCompile(`(?i)^((ba|z|k|da|a|fi)?sh|python[\d.]*|perl|ruby|php|node|pwsh|powershell|cmd|source|\.|start-process|saps|start|iex|invoke-expression|msiexec|installer)$`)
	hereRE      = regexp.MustCompile(`^\.[/\\]`)
	scriptRE    = regexp.MustCompile(`(?i)\.(sh|bash|py|pl|rb|ps1|bat|cmd|vbs|js|exe|msi|run|bin)$`)
	substRE     = regexp.MustCompile(`(?i)(\$\(|<\(|` + "`" + `)\s*(sudo\s+)?(curl|wget)\b`)
	remoteRunRE = regexp.MustCompile(`(?i)\b(iex|invoke-expression)\b|downloadstring\s*\(|\bcertutil\b.*-urlcache|\bmshta\s+["']?http|\bregsvr32\b.*http|\bmsiexec\b.*\bhttps?://|\b(powershell|pwsh)(\.exe)?\b.*\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{16,}`)
	decodeRE    = regexp.MustCompile(`(?i)\bbase64\s+(-d|--decode)\b`)
	outFileRE   = regexp.MustCompile(`(?i)^(-outf\w*|-dest\w*|--output|--output-document)$`)
	redirectRE  = regexp.MustCompile(`(?:^|[^A-Z_0-9=-])\d?>>?\s*([^\s>&]+)`)
	bareHostRE  = regexp.MustCompile(`(?i)^["']?((?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d+)?(?:/\S*)?$`)

	destructiveRE = regexp.MustCompile(`(?i)\bmkfs(\.\w+)?\b|\bdd\b.*\bof=/dev/|\bwipefs\b|\bformat(\.com)?\s+[a-z]:|\bformat-volume\b|\bclear-disk\b|\b(rmdir|rd)\s+(/\S+\s+)*/s\b|\bdel\s+(/\S+\s+)*/s\b|` +
		`\bvssadmin\s+delete\s+shadows|\bwrite\s+erase\b|\berase\s+startup-config\b|\bexecute\s+factoryreset|/system\s+reset-configuration|\bfirstboot\b|\bdrop\s+(database|table)\b`)
	rmNameRE     = regexp.MustCompile(`(?i)^(rm|ri|remove-item|del|erase|rd|rmdir)$`)
	rmFlagsRE    = regexp.MustCompile(`^-[rRfidvI]*[rR][rRfidvI]*$|^--recursive$|(?i)^-r(e|ec|ecu|ecur|ecurs|ecurse)?$`)
	rmValueRE    = regexp.MustCompile(`(?i)^-(ea|erroraction|ev|errorvariable|include|exclude|filter)$`)
	rmHarmless   = regexp.MustCompile(`(?i)(^|/)(tmp|cache)/|\.(bak|old|orig|backup)[\w.-]*/?["']?$|\bhk(lm|cu)\b|\$env:temp`)
	findDeleteRE = regexp.MustCompile(`(?i)^find\s.*\s(-delete\b|-exec(dir)?\s+(\S*/)?rm\b)`)
	findTmpRE    = regexp.MustCompile(`^find\s+(/var)?/tmp(/\S*)?\s`)

	newItemRE   = regexp.MustCompile(`(?i)\bnew-item\b`)
	hiveRE      = regexp.MustCompile(`(?i)\bhk(lm|cu|cr|u|ey_\w+)\b`)
	forceRE     = regexp.MustCompile(`(?i)\s-force\b`)
	accessRE    = regexp.MustCompile(`(?i)>\s*\S*authorized_keys|\b(tee|cp|mv|install)\b.*authorized_keys["']?$|^ssh-copy-id\b|nopasswd|\badd-localgroupmember\b.*\badministrators\b|\bnet\s+localgroup\s+administrators\b.*/add|^adduser\s+\S+\s+(sudo|wheel|root)\b|^gpasswd\s+-a\b.*\b(sudo|wheel|root)\b`)
	groupAddRE  = regexp.MustCompile(`^usermod\s.*(-\w*G|--groups)[\s=]+\S*\b(sudo|wheel|root|docker)\b`)
	authLooseRE = regexp.MustCompile(`(?i)permitrootlogin\s+yes|permitemptypasswords\s+yes|passwordauthentication\s+yes|fdenytsconnections\b.*(-value|/d)\s+0\b|\benablelua\b.*(-value|/d)\s+0\b|allowunauthenticated`)
	searchRE    = regexp.MustCompile(`(?i)^([efz]?grep|rg|select-string|sls|findstr)$`)
	protectRE   = regexp.MustCompile(`(?i)\bset-mppreference\b.*\bdisable\w*\s+(1|\$true)|\b(stop|suspend|remove)-service\b.*\b(mpssvc|windefend|bfe|wscsvc|sense)\b|\bset-service\b.*\b(mpssvc|windefend|bfe|sense)\b.*disabled|\bremove-netfirewallrule\b.*\s-all\b|\bdisable-netfirewallrule\b.*\s-all\b|\bufw\b.*\breset\b|\bsc(\.exe)?\s+(stop|delete)\s+(mpssvc|windefend)|` +
		`\bget-netfirewallrule\s*\|\s*(remove|disable)-netfirewallrule\b`)

	sshStopRE = regexp.MustCompile(`(?i)^systemctl\s+(stop|disable|mask)\s.*\bsshd?(\.\w+)?\b|^service\s+sshd?\s+stop\b|\bstop-service\b.*\b(sshd|termservice)\b|\bset-service\b.*\b(sshd|termservice)\b.*\bdisabled\b|\bfdenytsconnections\b.*(-value|/d)\s+1\b|` +
		`\bdisable-netadapter\b|^ip\s+link\s+set\s.*\bdown\b|^ifconfig\s+\S+\s+down\b|^ifdown\s|^nmcli\s+(networking\s+off|(con|connection|dev|device)\s+(down|disconnect))\b`)
	inputDropRE = regexp.MustCompile(`(?i)^ip6?tables\s.*-P\s+INPUT\s+(DROP|REJECT)\b`)
	inputOpenRE = regexp.MustCompile(`(?i)^ip6?tables\s.*\bINPUT\b.*-j\s+ACCEPT\b|^ufw\s+(insert\s+\d+\s+)?(allow|limit)\b`)
	assignRE    = regexp.MustCompile(`^[A-Za-z_]\w*=\S*$`)
	psOptionRE  = regexp.MustCompile(`(\s-[A-Za-z]+):(\S)`)
	cmdletRE    = regexp.MustCompile(`^[A-Za-z]+-[A-Za-z]+$`)
)

// checkCommands is CheckConfig plus what a shell can hide from it: it reads each command of a chain by itself (segments), a command continued on the next lines as
// one, and looks for programs that are fetched and run, data that is destroyed, access that is opened and a remote session that is cut.
// It is a net for a person's eyes and not a proof: a line without a mark can still be wrong, which the page says.
func checkCommands(code string) []ConfigWarning {
	out := []ConfigWarning{}
	add := func(line int, kind, text string) {
		if !slices.ContainsFunc(out, func(w ConfigWarning) bool { return w.Line == line && w.Kind == kind }) {
			out = append(out, ConfigWarning{Line: line, Kind: kind, Text: text})
		}
	}
	for _, w := range CheckConfig(code) {
		add(w.Line, w.Kind, w.Text)
	}
	var files []string // what the lines so far downloaded
	fetched, open := false, false
	lines := strings.Split(code, "\n")
	for i := 0; i < len(lines); i++ {
		at, t := i+1, strings.TrimSpace(lines[i])
		for i+1 < len(lines) && (strings.HasSuffix(t, `\`) || strings.HasSuffix(t, "|") || strings.HasSuffix(t, "&&") || strings.HasSuffix(t, " `")) {
			i++
			t = strings.TrimSpace(strings.TrimRight(t, "\\`")) + " " + strings.TrimSpace(lines[i])
		}
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		mark := func(kind string) {
			text := askRiskText[kind]
			if text == "" {
				text = riskText[kind]
			}
			add(at, kind, text)
		}
		stream := false // the pipe into this command carries a download
		for _, seg := range segments(t, 3) {
			p := seg.text
			f := fields(p)
			for _, w := range CheckConfig(p) {
				add(at, w.Kind, w.Text)
			}
			stream = stream && seg.piped
			runs := runNameRE.MatchString(f[0])
			if runs && stream || fetched && runsFile(f, runs, files) {
				mark(riskRemoteScript)
			}
			if deletesData(f) || findDeleteRE.MatchString(p) && !findTmpRE.MatchString(p) {
				mark(riskDestructive)
			}
			if fetchNameRE.MatchString(f[0]) || decodeRE.MatchString(p) {
				stream = true
			}
			if stream {
				if got := savedFiles(f, p); len(got) > 0 {
					fetched, files = true, append(files, got...)
				}
			}
			if newItemRE.MatchString(p) && hiveRE.MatchString(p) && forceRE.MatchString(p) && !strings.Contains(strings.ToLower(t), "test-path") {
				mark(riskKeyReset)
			}
			if !searchRE.MatchString(f[0]) {
				if accessRE.MatchString(p) || groupAddRE.MatchString(p) {
					add(at, RiskCredential, "Gives an account or a key more access.")
				}
				if authLooseRE.MatchString(written(f, p)) {
					mark(RiskAuthOff)
				}
			}
			open = open || inputOpenRE.MatchString(p)
			if sshStopRE.MatchString(p) || !open && (inputDropRE.MatchString(p) || strings.HasPrefix(p, "ufw enable")) {
				mark(riskRemoteAccess)
			}
		}
		for _, r := range []struct {
			re   *regexp.Regexp
			kind string
		}{{substRE, riskRemoteScript}, {remoteRunRE, riskRemoteScript}, {destructiveRE, riskDestructive}, {protectRE, RiskProtectOff}} {
			if r.re.MatchString(t) {
				mark(r.kind)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b ConfigWarning) int { return a.Line - b.Line })
	return out
}

// baseName is the last part of a path or web address, without quotes.
func baseName(s string) string {
	s, _, _ = strings.Cut(strings.Trim(s, `"'`), "?")
	return s[strings.LastIndexAny(s, `/\`)+1:]
}

// savedFiles names the files a command that carries a download writes; one it cannot name is "".
func savedFiles(f []string, p string) []string {
	var out []string
	add := func(s string) {
		if n := baseName(s); n != "null" && !strings.EqualFold(n, "nul") && n != "-" {
			out = append(out, n)
		}
	}
	name, address := strings.ToLower(f[0]), ""
	for i, w := range f[1:] {
		next := ""
		if i+2 < len(f) {
			next = f[i+2]
		}
		long, value, eq := strings.Cut(w, "=")
		switch {
		case outFileRE.MatchString(long) && eq:
			add(value)
		case outFileRE.MatchString(w), name == "curl" && regexp.MustCompile(`^-[a-zA-Z]*o$`).MatchString(w), name == "wget" && regexp.MustCompile(`^-[a-zA-Z]*O$`).MatchString(w):
			add(next)
		case name == "wget" && regexp.MustCompile(`^-[a-zA-Z]*O-$`).MatchString(w), w == "--spider":
			return nil
		case name == "curl" && (regexp.MustCompile(`^-[a-zA-Z]*O$`).MatchString(w) || w == "--remote-name"):
			out = append(out, "")
		case name == "tee" && !strings.HasPrefix(w, "-"):
			add(w)
		case strings.Contains(w, "/") && !strings.HasPrefix(w, "-"):
			address = w
		}
	}
	for _, m := range redirectRE.FindAllStringSubmatch(p, -1) {
		add(m[1])
	}
	switch {
	case len(out) == 0 && name == "wget" && !regexp.MustCompile(`\s(-[a-zA-Z]*O|--output-document)`).MatchString(p):
		out = []string{baseName(address)}
	case len(out) == 0 && (name == "bitsadmin" || name == "start-bitstransfer"):
		out = []string{baseName(address)}
	}
	for i := range out {
		if out[i] == "" {
			out[i] = baseName(address)
		}
	}
	return out
}

// runsFile reports whether a command runs something a line above downloaded: a file by one of the names, a script handed to an interpreter, or a program of the current folder.
func runsFile(f []string, runs bool, files []string) bool {
	ours := func(w string) bool { n := baseName(w); return n != "" && slices.Contains(files, n) }
	if hereRE.MatchString(f[0]) || ours(f[0]) {
		return true
	}
	return runs && slices.ContainsFunc(f[1:], func(w string) bool { return ours(w) || scriptRE.MatchString(strings.Trim(w, `"'`)) })
}

// deletesData reports whether a command deletes a folder with what is in it. Every target has to be a temporary folder, a copy or a registry key to go without a mark.
func deletesData(f []string) bool {
	if !rmNameRE.MatchString(f[0]) || !slices.ContainsFunc(f[1:], rmFlagsRE.MatchString) {
		return false
	}
	targets := 0
	for i := 1; i < len(f); i++ {
		w := f[i]
		switch {
		case rmValueRE.MatchString(w):
			i++
		case strings.HasPrefix(w, "-"), strings.Contains(w, ">"), w == "}", w == "{":
		default:
			targets++
			if strings.Contains(w, "..") || !rmHarmless.MatchString(w) {
				return true
			}
		}
	}
	return targets == 0
}

// written is the text a command writes: of a sed expression the replacement and not what it looks for.
func written(f []string, p string) string {
	if f[0] != "sed" {
		return p
	}
	var out []string
	for _, w := range f[1:] {
		w = strings.Trim(w, `"'`)
		if strings.HasPrefix(w, "/") { // an address before the command: /find/d
			if i := strings.Index(w[1:], "/"); i >= 0 {
				w = strings.TrimLeft(w[i+2:], " ")
			}
		}
		var kept []string
		for _, e := range strings.Split(w, ";") {
			if e = strings.TrimSpace(e); len(e) > 2 && e[0] == 's' && strings.ContainsRune(`/|#,@!:~%`, rune(e[1])) {
				if x := strings.Split(e[2:], e[1:2]); len(x) > 1 {
					e = x[1]
				}
			}
			kept = append(kept, e)
		}
		out = append(out, kept...)
	}
	return strings.Join(out, "\n")
}

// bareHosts lists the hosts curl and wget are given without a scheme.
func bareHosts(code string) []string {
	var out []string
	for _, line := range strings.Split(code, "\n") {
		for _, seg := range segments(line, 3) {
			f := fields(seg.text)
			if f[0] != "curl" && f[0] != "wget" {
				continue
			}
			for i := 1; i < len(f); i++ {
				if strings.HasPrefix(f[i], "-") {
					// an option that takes the next word: -o file, -H header; curl -O takes none
					if last := f[i][len(f[i])-1]; !strings.HasPrefix(f[i], "--") && strings.IndexByte("oHduxATXemEKPU", last) >= 0 || f[0] == "wget" && last == 'O' || outFileRE.MatchString(f[i]) {
						i++
					}
				} else if m := bareHostRE.FindStringSubmatch(f[i]); m != nil {
					out = append(out, m[1])
				}
			}
		}
	}
	return out
}

// segment is one command of a line; piped when it reads the output of the one before it.
type segment struct {
	text  string
	piped bool
}

// split cuts a line at &&, ||, ;, & and | outside quotes.
func split(line string) []segment {
	var out []segment
	var b strings.Builder
	quote, piped := rune(0), false
	cut := func(next bool) {
		if strings.TrimSpace(b.String()) != "" {
			out = append(out, segment{b.String(), piped})
			piped = next
		} else {
			piped = piped && next // the second sign of || and &&
		}
		b.Reset()
	}
	rs := []rune(line)
	for i, r := range rs {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
			b.WriteRune(r)
		case r == '"' || r == '\'':
			quote = r
			b.WriteRune(r)
		case r == '&' && (i > 0 && rs[i-1] == '>' || i+1 < len(rs) && rs[i+1] == '>'): // 2>&1, &>
			b.WriteRune(r)
		case r == '|':
			cut((i+1 >= len(rs) || rs[i+1] != '|') && (i == 0 || rs[i-1] != '|'))
		case r == ';' || r == '&':
			cut(false)
		default:
			b.WriteRune(r)
		}
	}
	cut(false)
	return out
}

// segments lists the commands of a shell line as they run: without sudo and its options, a shell word, a variable set before them, a system folder or .exe, or options before a
// subcommand, so "sudo -n /usr/sbin/ufw --force disable" reads "ufw disable". The command inside sh -c, cmd /c and powershell -Command follows the shell that runs it.
func segments(line string, depth int) []segment {
	var out []segment
	for _, s := range split(line) {
		f := unwrap(fields(s.text))
		if len(f) == 0 {
			continue
		}
		text := strings.Join(f, " ")
		if cmdletRE.MatchString(f[0]) {
			text = psOptionRE.ReplaceAllString(text, "$1 $2")
		}
		out = append(out, segment{text, s.piped})
		if inner := innerCommand(f); inner != "" && depth > 0 {
			out = append(out, segments(inner, depth-1)...)
		}
	}
	return out
}

// unwrap takes off what stands before the command a segment runs.
func unwrap(f []string) []string {
	group := false
	for len(f) > 0 {
		if w := strings.TrimLeft(f[0], "({"); w != f[0] {
			group = true
			if f[0] = w; w == "" {
				f = f[1:]
			}
			continue
		}
		switch w := f[0]; {
		case w == "sudo", w == "doas", w == "env", w == "nohup", w == "exec", w == "time", w == "command", w == "builtin", w == "nice", w == "ionice", w == "xargs", w == "timeout":
			f = f[1:]
			for len(f) > 0 && strings.HasPrefix(f[0], "-") {
				if withValue := slices.Contains([]string{"-u", "-g", "--user", "-I", "-n", "-L", "-P", "-s", "-k", "-c"}, f[0]) && (w != "sudo" || f[0] != "-n" && f[0] != "-s" && f[0] != "-k" && f[0] != "-P") &&
					(w != "env" || f[0] == "-u"); withValue && len(f) > 1 {
					f = f[1:]
				}
				f = f[1:]
			}
			if w == "timeout" && len(f) > 0 {
				f = f[1:]
			}
			continue
		case slices.Contains([]string{"if", "then", "else", "elif", "do", "while", "until", "!"}, w), assignRE.MatchString(w):
			f = f[1:]
			continue
		}
		break
	}
	if len(f) == 0 {
		return nil
	}
	f = slices.Clone(f)
	if group {
		if f[len(f)-1] = strings.TrimRight(f[len(f)-1], ")}"); f[len(f)-1] == "" {
			f = f[:len(f)-1]
		}
		if len(f) == 0 || f[0] == "" {
			return nil
		}
	}
	name := strings.Trim(f[0], `"'`)
	low := strings.ToLower(name)
	switch {
	case strings.HasPrefix(name, "/bin/"), strings.HasPrefix(name, "/sbin/"), strings.HasPrefix(name, "/usr/") && !strings.HasPrefix(name, "/usr/local/"), strings.HasPrefix(low, `c:\windows\`):
		if n := baseName(name); n != "" {
			f[0] = n
		}
	}
	if n := strings.ToLower(f[0]); strings.HasSuffix(n, ".exe") && !strings.ContainsAny(n, `/\`) {
		f[0] = f[0][:len(n)-4]
	}
	if f[0] == "ufw" || f[0] == "systemctl" {
		f = slices.DeleteFunc(f, func(w string) bool { return strings.HasPrefix(w, "--") })
	}
	return f
}

// innerCommand is the command line a shell is given as an argument, "" when there is none.
func innerCommand(f []string) string {
	name := strings.ToLower(f[0])
	for i, w := range f[1:] {
		rest := f[i+2:]
		low := strings.ToLower(w)
		switch {
		case len(rest) == 0:
			return ""
		case shellNameRE.MatchString(name) && len(w) > 1 && w[0] == '-' && w[1] != '-' && strings.HasSuffix(w, "c"):
			return strings.Trim(rest[0], `"'`)
		case name == "cmd" && (low == "/c" || low == "/k"), (name == "powershell" || name == "pwsh") && len(low) > 1 && strings.HasPrefix("-command", low):
			return strings.Trim(strings.Join(rest, " "), `"'`)
		}
	}
	return ""
}
