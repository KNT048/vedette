package logs

import (
	"slices"
	"strings"
)

// The command forms of administrators' tools (Windows, Linux, network devices, containers and clouds, database, mail and backup
// clients) that carry a password as a word of their own.

// snmpTools take a community after -c, and the keys of SNMPv3 after -A and -X. "snmpd" and "snmptrapd" read a file after -c.
var snmpTools = []string{"snmpwalk", "snmpget", "snmpbulk", "snmpset", "snmptrap ", "snmptable", "snmpstatus", "snmpinform", "snmpdelta", "snmpdf"}

// loginPrograms take the password of "login" after -p.
var loginPrograms = []string{"docker", "podman", "nerdctl", "buildah", "skopeo", "crane", "helm", "az", "oc", "cf"}

// stdinTargets read a password from what is piped into them.
const stdinTargets = `(?:(?:doas|ssh(?:[ \t]+-[a-z]+)*[ \t]+[^\s|;&\-][^\s|;&]*)[ \t]+)?(?:\S*/)?(?:` + sudoFlags + `[ \t]+(?:su\b|-[a-z]*[si]\b|chpasswd|passwd|smbpasswd)|chpasswd|passwd\b|smbpasswd|su\b|kinit\b|cryptsetup\b|[^|;&\n]{0,100}?\blogin\b[^|;&\n]{0,100}?[ \t]--(?:password-stdin|passwd-on-stdin))`

// sudoFlags is sudo with its flags, each with the word it may take ("-u root", "-p ”").
const sudoFlags = `sudo(?:[ \t]+-[a-z]+(?:[ \t]+(?:''|""|[a-z_][a-z0-9_]*))??)*`

// word is a value that is not a flag.
const word = `("(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|[^\s"'\-][^\s"']*)`

func formRules() []maskRule {
	out := []maskRule{
		// Windows.
		rule("key=", `key=`+val).after("netsh").unless(keyShown),
		rule("keymaterial=", `keymaterial=`+val).after("netsh").unless(keyShown),
		rule("/", `/(?:[a-z]+(?:password|pwd)|passwordd|passwordo|ntlm|rc4|aes128|aes256):`+val).inWord().with("password", "pwd:", "/ntlm:", "/rc4:", "/aes").unless(notAValue),
		rule("/", `/p[do]:`+val).after("netdom").unless(notAValue),
		rule("rasdial", `rasdial(?:\.exe)?"?`+sp+`(?:"[^"]*"|[^\s/"]+)`+sp+`(?:"[^"]*"|[^\s/"]+)`+sp+`("[^"]*"?|[^\s/*"]\S*)`).unless(proseWord),
		rule("networkcredential", `networkcredential[^\n]{0,20}?\([ \t]*(?:"[^"]*"|'[^']*'|\$\w+)[ \t]*,[ \t]*`+val).inWord().unless(notAValue),
		// Linux.
		rule("<<<", `<<<[ \t]*(?:"(?:[^"\n:]*:)?([^"\n]*)"|'(?:[^'\n:]*:)?([^'\n]*)'|(?:[^\s:"']+:)?([^\s"']+))`).inWord().unless(hereCommand),
		rule("openssl", `openssl(?:\.exe)?"?`+sp+`passwd(?:`+sp+`-salt`+sp+`\S+|`+sp+`-[a-z0-9]+)*`+sp+word).unless(proseWord),
		rule("openssl", `openssl(?:\.exe)?"?`+sp+`(?:enc|aes[a-z0-9\-]*)\b[^|;&\n]*?[ \t]-k`+sp+val).unless(notAValue),
		rule("-u", `-u[ \t]*["']?[\w.\\$@\-]{1,64},([^\s"']+)`).after("lftp"),
		rule("mysqladmin", `mysqladmin[^|;&\n]*?[ \t]password`+sp+val).unless(proseWord),
		rule("rman", `rman[^|;&\n]*?[ \t](?:target|catalog|auxiliary)`+sp+`[a-z0-9_.$#]+/([^\s@"']+)`),
		rule("rabbitmqctl", `rabbitmqctl[^|;&\n]*?[ \t](?:add_user|change_password|authenticate_user)`+sp+`\S+`+sp+val).unless(proseWord),
		rule("redis-cli", `redis-cli[^|;&\n]*?[ \t]auth(?:`+sp+`[^\s"'\-][^\s"']*)?`+sp+word).unless(proseWord),
		rule("requirepass", `requirepass`+sp+val).unless(proseWord),
		rule("wpa_passphrase", `wpa_passphrase`+sp+`(?:"[^"]*"|'[^']*'|\S+)`+sp+word).unless(proseWord),
		// Wi-Fi, VPN, SNMP.
		rule("nmcli", `nmcli[^|;&\n]*?[ \t](?:password|wifi-sec\.psk|802-11-wireless-security\.psk|802-1x\.password|vpn\.secrets)`+sp+val).unless(notAValue),
		rule("iwconfig", `iwconfig[^|;&\n]*?[ \t](?:key|enc)`+sp+`(?:s:)?`+val).unless(notAValue),
		rule("psk", `psk[ \t]+("(?:[^"\\]|\\.)*"|'[^'\\]*')`),
		rule("-c", `-c[ \t]*`+val).asWritten().after(snmpTools...).unless(notACommunity),
		rule("-a", `-A[ \t]*`+val).asWritten().after(snmpTools...).unless(notAValue),
		rule("-x", `-X[ \t]*`+val).asWritten().after(snmpTools...).unless(notAValue),
		// Settings written by name: the name says whether the value is a secret.
		rule("/d", `/d`+sp+val).after("reg add", "reg.exe add", `reg.exe" add`).unless(valueOfSecret(regValueName)),
		rule("-value", `-value`+sp+val).after("-itemproperty").unless(valueOfSecret(itemValueName)),
		rule("setx", `setx(?:\.exe)?"?(?:`+sp+`/m)?`+sp+`[a-z0-9_]*(?:password|passwd|secret|token|pwd|accountkey|account_key|storage_key|access_key|apikey|api_key)[a-z0-9_]*`+sp+val).unless(variableNoSecret),
		rule("/destkey:", `/destkey:`+val),
		rule("/sourcekey:", `/sourcekey:`+val),
		// Containers and clouds.
		rule("--creds", `--creds(?:[ \t]+|=)["']?[^\s:"']+:([^\s"']+)`),
		rule("--src-creds", `--src-creds(?:[ \t]+|=)["']?[^\s:"']+:([^\s"']+)`),
		rule("--dest-creds", `--dest-creds(?:[ \t]+|=)["']?[^\s:"']+:([^\s"']+)`),
		rule("configure", `configure`+sp+`set`+sp+`[a-z0-9_.\-]*(?:secret|token|password)[a-z0-9_.\-]*`+sp+val).after("aws").unless(notAValue),
		rule("keyvault", `keyvault`+sp+`secret`+sp+`set\b[^|;&\n]*?[ \t]--value(?:[ \t]+|=)`+val),
		rule("--from-literal", `--from-literal(?:[ \t]+|=)["']?[a-z0-9_.\-]+=`+val).after("secret"),
		rule("mc", `mc(?:\.exe)?`+sp+`(?:alias`+sp+`set|config`+sp+`host`+sp+`add)`+sp+`\S+`+sp+`\S+`+sp+`\S+`+sp+val),
		rule("vault", `vault(?:\.exe)?`+sp+`login(?:`+sp+`-\S+)*`+sp+word).unless(notAPassword),
		rule("rclone", `rclone`+sp+`obscure`+sp+word).unless(proseWord),
		rule("rclone", `rclone[^|;&\n]*?[ \t]pass(?:word2?)?`+sp+word).unless(proseWord),
		// Mail and backup.
		rule("-ap", `-ap`+sp+val).after("swaks").unless(notAValue),
		rule("-xp", `-xp`+sp+val).after("sendemail").unless(notAValue),
		rule("-pas", `-pas[a-z]*`+sp+val).after("gbak").unless(notAValue),
		rule("doveadm", `doveadm`+sp+`auth`+sp+`(?:test|login)(?:`+sp+`-[a-z]`+sp+`\S+)*`+sp+`\S+`+sp+val),
		// Network devices.
		rule("'key", `'key[ \t]+(?:[0-9][ \t]+)?([^\s']+)`).inWord().after("executed").unless(keyVerb),
		rule("command:", `command:[ \t]*key`+sp+`(?:[0-9]`+sp+`)?`+val).unless(keyVerb),
		rule("failover key", `failover key`+sp+`(?:(?:hex|[0-9])`+sp+`)?`+val).unless(proseWord),
		rule("ldap-login-password", `ldap-login-password`+sp+val),
		rule("server-private", `server-private[ \t][^\n]*?[ \t]key`+sp+`(?:[0-9]`+sp+`)?`+val),
		rule("wpa-passphrase", `wpa-passphrase`+sp+`(?:(?:ascii|[0-9])`+sp+`)?`+val).unless(proseWord),
		rule("shared-secret", `shared-secret`+sp+`(?:(?:hex|enc|[0-9])`+sp+`)?`+val).inWord().unless(proseWord),
		rule("set-key", `set-key`+sp+`(?:ascii|hex)`+sp+`(?:[0-9]`+sp+`)?`+val),
		rule("password", `password`+sp+`(?:(?:manager|operator)`+sp+`)?(?:user-name`+sp+`\S+`+sp+`)?plaintext`+sp+val).inWord().unless(proseWord),
		rule("rocommunity", `rocommunity6?`+sp+val).unless(proseWord),
		rule("rwcommunity", `rwcommunity6?`+sp+val).unless(proseWord),
	}
	for _, p := range loginPrograms {
		out = append(out, rule(p, p+`(?:\.exe)?"?(?:`+sp+`[^\s|;&]+){0,4}?`+sp+`login\b[^|;&\n]*?[ \t]-p(?:[ \t]+|=)?`+val).unless(notAValue))
	}
	// A password piped into a program that reads one.
	for _, p := range []string{"echo", "printf"} {
		out = append(out, rule(p, p+sp+`(?:-[ne]+`+sp+`)?["']?(?:[^\s"':|]+:)?([^"'|]+?)["']?[ \t]*\|[ \t]*`+stdinTargets).unless(pipedCommand))
	}
	// Oracle clients take user/password@database.
	for _, p := range []string{"sqlplus", "expdp", "impdp"} {
		out = append(out, rule(p, p+`(?:\.exe)?(?:`+sp+`-[a-z]+)*`+sp+`["']?[a-z0-9_.$#]+/([^\s@"']+)`))
	}
	// The scripts attackers and testers run against Windows take domain/user:password@host.
	for _, p := range []string{"exec.py", "secretsdump.py", "smbclient.py", "mssqlclient.py"} {
		out = append(out, rule(p, strings.ReplaceAll(p, ".", `\.`)+`[^|;&\n]*?[ \t]["']?(?:[a-z0-9_.\-]+/)?[a-z0-9_.$\-]+:([^\s"']+)@`).inWord())
	}
	return out
}

// proseWord leaves a sentence that only looks like a command: a word of small letters that more words follow.
func proseWord(line string, a, b int) bool {
	rest := strings.TrimLeft(line[b:], " \t")
	return plainWord(line, a, b) && len(rest) < len(line)-b && rest != "" && isLetter(rest[0])
}

// notAPassword also leaves a name=value argument.
func notAPassword(line string, a, b int) bool {
	return proseWord(line, a, b) || strings.Contains(line[a:b], "=") || notAValue(line, a, b)
}

// keyShown leaves "key=clear", which asks netsh to print the key and holds none.
func keyShown(line string, a, b int) bool {
	v := strings.ToLower(line[a:b])
	return v == "clear" || v == "absent" || noSecret(v)
}

// keyVerb leaves the words that follow "key" in a command which carries no key.
func keyVerb(line string, a, b int) bool {
	return slices.Contains([]string{"generate", "zeroize", "chain", "export", "import", "config-key", "pubkey-chain"}, strings.ToLower(line[a:b]))
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// The places of an anchor where a rule need not look: without these a line of tags, paths or variables would use up its looks.

// wholeWords are anchors that are not looked at where a letter follows: "network" is not "net".
var wholeWords = map[string]bool{}

func init() {
	for _, w := range []string{"net", "set", "key", "pass", "password", "passwd", "secret", "community", "auth", "echo", "printf", "basic",
		"bearer", "enable", "username", "neighbor", "radius", "tacacs", "snmp", "md5", "psk", "useradd", "usermod", "configure", "netsh",
		"nmcli", "openssl", "rclone", "vault", "rman", "mc"} {
		wholeWords[w] = true
	}
	for _, w := range loginPrograms {
		wholeWords[w] = true
	}
}

// aheadOf says, for an anchor that ordinary lines repeat, whether what follows it can be what its rules look for.
var aheadOf = map[string]func(low string, i int) bool{
	// A flag whose name holds a secret word.
	"-": func(low string, i int) bool {
		j := i
		for j < len(low) && j-i < 80 && (isKeyByte(low[j])) {
			j++
		}
		return slices.ContainsFunc([]string{"pass", "pw", "secret", "token", "key", "psk"}, func(w string) bool { return strings.Contains(low[i:j], w) })
	},
	// /p:x, /pwd x, /password:x and the longer names that end so.
	"/": func(low string, i int) bool {
		j := i + 1
		for j < len(low) && j-i < 48 && isWordByte(low[j]) {
			j++
		}
		name := low[i+1 : j]
		switch name {
		case "p", "pw", "pd", "po", "rp", "pass", "passwordd", "passwordo", "ntlm", "rc4", "aes128", "aes256":
			return true
		}
		return strings.HasSuffix(name, "pwd") || strings.HasSuffix(name, "password") || strings.HasSuffix(name, "passwd") || strings.HasSuffix(name, "secret")
	},
	// "/d value" of "reg add", not a path that starts so.
	"/d": func(low string, i int) bool { return i+2 < len(low) && (low[i+2] == ' ' || low[i+2] == '\t') },
	// A crypt hash.
	"$": func(low string, i int) bool {
		rest := low[i+1:]
		return slices.ContainsFunc([]string{"1$", "5$", "6$", "7$", "8$", "9$", "2a$", "2b$", "2x$", "2y$", "y$", "gy$", "apr1$", "md5$", "md5,",
			"sha1$", "sha256$", "sha512$", "argon2", "scrypt$", "pbkdf2"}, func(p string) bool { return strings.HasPrefix(rest, p) })
	},
	// An XML element whose name holds a secret word.
	"<": func(low string, i int) bool {
		j := i + 1
		for j < len(low) && j-i < 80 && (isKeyByte(low[j]) || low[j] == ':') {
			j++
		}
		return slices.ContainsFunc([]string{"password", "passwd", "secret", "token", "apikey", "psk", "passphrase", "keymaterial"},
			func(w string) bool { return strings.Contains(low[i:j], w) })
	},
}
