package logs

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// join keeps made-up secrets out of the source as one word, so that no scanner takes them for real ones.
func secretOf(parts ...string) string { return strings.Join(parts, "") }

// corpusLine is a line of the shape a device writes, what must be gone from it and what must stay.
type corpusLine struct {
	name, line string
	gone, keep []string
}

// maskCorpus is the corpus per kind of source. Every secret is made up.
func maskCorpus() []corpusLine {
	pw, pw2 := secretOf("Zq7", "Lmp4Xv"), secretOf("Wr9", "!Kd2@Hs")
	hex7 := strings.ToUpper(hex.EncodeToString([]byte("made-up7")))
	md5c := secretOf("$1$", "abCd$", "Zx9Qw3Er5Ty7Ui1Op2As4D")
	sha := secretOf("$6$", "saltsalt$", "Qw3Er5Ty7Ui1Op2As4Df6Gh8Jk0Lz")
	enc := base64.StdEncoding.EncodeToString([]byte("made-up-fortigate-secret-012345"))
	jwt := secretOf("eyJhbGciOiJIUzI1NiJ9.", "eyJzdWIiOiJtYWRlLXVwIn0.", "c2lnbmF0dXJlLW1hZGUtdXA")
	b64 := base64.StdEncoding.EncodeToString([]byte("svc:" + pw))
	ghp := secretOf("ghp", "_", "MadeUpTokenMadeUpTokenMadeUp123456")
	aws := secretOf("AKIA", "MADEUPMADEUP1234")
	sk := secretOf("sk-", "madeup-MadeUpMadeUpMadeUp0123456789")
	slack := secretOf("xox", "b-", "123456789012-123456789012-MadeUpMadeUpMadeUp")
	bot := secretOf("123456789", ":AA", "MadeUpMadeUpMadeUpMadeUpMadeUp123")
	pem := secretOf("-----BEGIN ", "RSA PRIVATE KEY-----#012MIIEowIBAAKCAQEAmadeup#012-----END ", "RSA PRIVATE KEY-----")
	ps := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("n\x00e\x00t\x00 \x00", 8)))
	return []corpusLine{
		// FortiGate
		{"forti cfgattr passwd", `<189>date=2026-12-10 logid="0100044547" cfgpath="system.admin" cfgobj="bob" cfgattr="password[` + pw + `]" msg="Add system.admin bob"`,
			[]string{pw}, []string{`cfgobj="bob"`, `msg="Add system.admin bob"`}},
		{"forti cfgattr passwd enc", `<189>logid="0100044547" cfgattr="accprofile[super_admin] passwd[ENC ` + enc + `]" msg="Add"`,
			[]string{enc}, []string{"accprofile[super_admin]"}},
		{"forti starred stays", `<189>logid="0100044547" cfgattr="accprofile[super_admin] password[*]" msg="Add system.admin backdoor"`,
			nil, []string{"password[*]", "super_admin"}},
		{"forti psksecret", `<189>cfgpath="vpn.ipsec.phase1-interface" cfgattr="psksecret[ENC ` + enc + `]proposal[aes256-sha256]"`,
			[]string{enc}, []string{"proposal[aes256-sha256]"}},
		{"forti set psksecret", `<189>msg="set psksecret ` + pw + `"`, []string{pw}, []string{"psksecret"}},
		// Cisco IOS "logged command"
		{"ios logged username secret", `<189>*Dec 10 01:00:00: %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:username bob secret 0 ` + pw,
			[]string{pw}, []string{"User:admin", "username bob secret 0"}},
		{"ios logged username password", `%PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:username bob privilege 15 password ` + pw,
			[]string{pw}, []string{"username bob privilege 15 password"}},
		{"ios logged enable", `%PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:enable secret 9 ` + md5c,
			[]string{md5c, "Zx9Qw3"}, []string{"enable secret 9"}},
		{"ios logged type 7", `logged command: password 7 ` + hex7, []string{hex7}, []string{"password 7"}},
		{"ios logged snmp", `logged command:snmp-server community ` + pw + ` RO 10`, []string{pw}, []string{"snmp-server community", "RO 10"}},
		{"ios logged tacacs", `logged command:tacacs-server host 10.1.1.1 key ` + pw, []string{pw}, []string{"tacacs-server host 10.1.1.1 key"}},
		{"ios logged isakmp", `logged command:crypto isakmp key ` + pw + ` address 203.0.113.9`, []string{pw}, []string{"address 203.0.113.9"}},
		{"ios logged snmp host", `logged command:snmp-server host 10.1.1.1 version 2c ` + pw, []string{pw}, []string{"version 2c"}},
		{"ios logged key-string", `logged command:key-string 7 ` + hex7, []string{hex7}, []string{"key-string"}},
		{"ios logged wpa", `logged command:wpa-psk ascii ` + pw, []string{pw}, []string{"wpa-psk ascii"}},
		// ASA
		{"asa cmd password", `%ASA-5-111008: User 'admin' executed the 'username bob password ` + pw + ` privilege 15' command.`,
			[]string{pw}, []string{"User 'admin'", "privilege 15"}},
		{"asa passwd encrypted", `%ASA-5-111008: User 'admin' executed the 'passwd 2KFQnbNIdI.2KYOU encrypted' command.`,
			[]string{"2KFQnbNIdI.2KYOU"}, []string{"encrypted"}},
		// MikroTik
		{"mikrotik user add", `system,info user added by admin: /user add name=bob password=` + pw + ` group=full`,
			[]string{pw}, []string{"name=bob", "group=full"}},
		{"mikrotik ppp secret", `ppp,info /ppp secret add name=vpn1 password="` + pw + ` x" service=l2tp`,
			[]string{pw}, []string{"name=vpn1", "service=l2tp"}},
		{"mikrotik snmp", `/snmp community add addresses=::/0 name=` + pw, []string{pw}, []string{"addresses=::/0"}},
		// Windows 4688 command lines
		{"windows net user add", `4688: A new process has been created. Process Command Line: net  user bob ` + pw + ` /add /domain`,
			[]string{pw}, []string{"net  user bob", "/add /domain"}},
		{"windows net user reset", `Process Command Line: "C:\Windows\system32\net1.exe" user administrator "` + pw + ` 1"`,
			[]string{pw}, []string{"administrator"}},
		{"windows net use", `Process Command Line: net use Z: \\FS01\data ` + pw + ` /user:ACME\bob`,
			[]string{pw}, []string{`\\FS01\data`, `/user:ACME\bob`}},
		{"windows schtasks", `Process Command Line: schtasks /create /tn upd /tr c:\t\u.exe /ru ACME\svc /rp ` + pw + ` /sc daily`,
			[]string{pw}, []string{"/tn upd", `/ru ACME\svc`, "/sc daily"}},
		{"windows cmdkey", `Process Command Line: cmdkey /generic:fs01 /user:bob /pass:` + pw, []string{pw}, []string{"/generic:fs01", "/user:bob"}},
		{"windows psexec", `Process Command Line: psexec \\pc-07 -u ACME\admin -p ` + pw + ` cmd`, []string{pw}, []string{`\\pc-07`, `-u ACME\admin`, "cmd"}},
		{"windows wmic", `Process Command Line: wmic /node:pc-07 /user:ACME\admin /password:` + pw + ` process list`, []string{pw}, []string{"/node:pc-07", "process list"}},
		{"windows powershell secure string", `Process Command Line: powershell -c "$p=ConvertTo-SecureString '` + pw + `' -AsPlainText -Force"`,
			[]string{pw}, []string{"ConvertTo-SecureString", "-AsPlainText"}},
		{"windows powershell password param", `Process Command Line: powershell New-LocalUser -Name x -AccountPassword ` + pw, []string{pw}, []string{"-Name x"}},
		{"windows powershell encoded", `Process Command Line: powershell.exe -nop -w hidden -enc ` + ps, []string{ps}, []string{"powershell.exe -nop -w hidden -enc"}},
		{"windows 7zip", `Process Command Line: 7z a -p` + pw + ` c:\t\x.7z c:\data`, []string{pw}, []string{`c:\data`}},
		{"windows sqlcmd", `Process Command Line: sqlcmd -S db01 -U sa -P ` + pw + ` -Q "select 1"`, []string{pw}, []string{"-S db01", "-U sa"}},
		// Linux: sudo, sshpass, mysql, chpasswd, curl, ldap, openssl
		{"sudo mysql", `sudo:      bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/mysql -u root -p` + pw + ` shop`,
			[]string{pw}, []string{"PWD=/home/bob", "USER=root", "-u root", "shop"}},
		{"sudo mysqldump separate", `COMMAND=/usr/bin/mysqldump --password ` + pw + ` shop`, []string{pw}, []string{"mysqldump", "shop"}},
		{"sudo sshpass", `COMMAND=/usr/bin/sshpass -p '` + pw2 + `' ssh -o StrictHostKeyChecking=no root@10.0.0.9`,
			[]string{pw2}, []string{"root@10.0.0.9", "StrictHostKeyChecking=no"}},
		{"sshpass env", `COMMAND=/usr/bin/env SSHPASS=` + pw + ` sshpass -e ssh bob@10.0.0.9`, []string{pw}, []string{"bob@10.0.0.9"}},
		{"sudo chpasswd", `COMMAND=/bin/sh -c echo 'bob:` + pw + `' | chpasswd`, []string{pw}, []string{"chpasswd"}},
		{"sudo stdin", `COMMAND=/bin/sh -c echo ` + pw + ` | sudo -S id`, []string{pw}, []string{"sudo -S id"}},
		{"sudo useradd hash", `COMMAND=/usr/sbin/useradd -m -p ` + sha + ` mallory`, []string{sha, "Qw3Er5"}, []string{"useradd", "mallory"}},
		{"curl user", `COMMAND=/usr/bin/curl -u svc:` + pw + ` https://api.example.com/v1`, []string{pw}, []string{"-u svc:", "api.example.com"}},
		{"curl user quoted", `bash history: curl --user "svc:` + pw2 + `" https://api.example.com`, []string{pw2}, []string{"api.example.com"}},
		{"smbclient", `COMMAND=/usr/bin/smbclient //fs01/data -U 'bob%` + pw + `'`, []string{pw}, []string{"//fs01/data"}},
		{"ldapsearch", `COMMAND=/usr/bin/ldapsearch -x -D cn=admin,dc=acme -w ` + pw + ` -b dc=acme`, []string{pw}, []string{"cn=admin,dc=acme", "-b dc=acme"}},
		{"redis-cli", `COMMAND=/usr/bin/redis-cli -a ` + pw + ` ping`, []string{pw}, []string{"ping"}},
		{"htpasswd", `COMMAND=/usr/bin/htpasswd -b /etc/nginx/.htpasswd bob ` + pw, []string{pw}, []string{"bob"}},
		{"openssl passin", `COMMAND=/usr/bin/openssl rsa -in k.pem -passin pass:` + pw, []string{pw}, []string{"-in k.pem"}},
		{"auditd execve", `type=EXECVE msg=audit(1797000000.1:9): argc=3 a0="mysql" a1="-uroot" a2="-p` + pw + `"`, []string{pw}, []string{`a1="-uroot"`}},
		{"env assignment", `cron[22]: (root) CMD (PGPASSWORD=` + pw + ` pg_dump shop > /backup/shop.sql)`, []string{pw}, []string{"pg_dump shop"}},
		{"api key flag", `COMMAND=/opt/tool sync --api-key ` + sk + ` --verbose`, []string{sk}, []string{"sync", "--verbose"}},
		// URLs with tokens (web servers, proxies, DNS filters)
		{"nginx query token", `10.0.0.5 - - "GET /reset?token=` + pw + `&user=bob HTTP/1.1" 200 12`, []string{pw}, []string{"user=bob", "HTTP/1.1", "10.0.0.5"}},
		{"nginx query pwd", `"GET /login.php?user=bob&pwd=` + pw2 + ` HTTP/1.1" 401`, []string{pw2}, []string{"user=bob", "401"}},
		{"nginx api_key", `"POST /api?api_key=` + pw + `&x=1 HTTP/1.1" 200`, []string{pw}, []string{"x=1"}},
		{"nginx signed url", `"GET /f/a.zip?expires=1&sig=` + pw + ` HTTP/1.1" 200`, []string{pw}, []string{"expires=1", "a.zip"}},
		{"nginx oauth code", `"GET /cb?code=` + pw + pw + `&state=xyz HTTP/1.1" 302`, []string{pw + pw}, []string{"state=xyz"}},
		{"nginx session path", `"GET /app;jsessionid=` + pw + pw + ` HTTP/1.1" 200`, []string{pw + pw}, []string{"/app;jsessionid="}},
		{"proxy userinfo", `squid: TCP_MISS/200 GET ftp://backup:` + pw + `@ftp.example.com/x.tar - DIRECT`, []string{pw}, []string{"ftp://backup:", "@ftp.example.com/x.tar"}},
		{"proxy userinfo with at", `CONNECT http://bob:p@ss` + pw + `@10.0.0.3:8080/`, []string{pw, "p@ss"}, []string{"@10.0.0.3:8080"}},
		{"git token url", `COMMAND=/usr/bin/git clone https://` + ghp + `@github.com/acme/app.git`, []string{ghp}, []string{"github.com/acme/app.git"}},
		{"slack webhook", `proxy POST https://hooks.slack.com/services/T00000000/B00000000/` + pw + pw, []string{pw + pw}, []string{"hooks.slack.com/services"}},
		{"telegram bot", `GET https://api.telegram.org/bot` + bot + `/sendMessage`, []string{bot}, []string{"api.telegram.org", "/sendMessage"}},
		// Headers
		{"authorization bearer", `waf: blocked request header "Authorization: Bearer ` + jwt + `" from 203.0.113.9`, []string{jwt}, []string{"Authorization: Bearer", "from 203.0.113.9"}},
		{"authorization basic", `headers={Authorization: Basic ` + b64 + `, Host: x}`, []string{b64}, []string{"Basic", "Host: x"}},
		{"authorization opaque", `authorization=Token ` + pw + pw + ` status=401`, []string{pw + pw}, []string{"status=401"}},
		{"authorization digest", `Authorization: Digest username="bob", realm="x", response="` + hex7 + hex7 + `"`, []string{hex7}, []string{`username="bob"`}},
		{"cookie header", `"GET / HTTP/1.1" 200 "Cookie: sessionid=` + pw + `; csrftoken=` + pw2 + `" "curl/8"`, []string{pw, pw2}, []string{`"curl/8"`, "Cookie:"}},
		{"set-cookie", `Set-Cookie: PHPSESSID=` + pw + `; path=/`, []string{pw}, []string{"Set-Cookie:"}},
		{"x-api-key header", `X-Api-Key: ` + pw + ` GET /v1/users`, []string{pw}, []string{"GET /v1/users"}},
		// SQL
		{"mysql identified by", `general log: CREATE USER 'bob'@'%' IDENTIFIED BY '` + pw + `'`, []string{pw}, []string{"CREATE USER 'bob'@'%'"}},
		{"mysql native plugin", `ALTER USER bob IDENTIFIED WITH mysql_native_password BY "` + pw + `"`, []string{pw}, []string{"ALTER USER bob"}},
		{"mysql set password", `SET PASSWORD FOR 'bob'@'localhost' = '` + pw + `'`, []string{pw}, []string{"SET PASSWORD FOR"}},
		{"mysql password function", `SET PASSWORD = PASSWORD('` + pw + `')`, []string{pw}, nil},
		{"postgres", `postgres[1]: statement: CREATE ROLE bob WITH LOGIN PASSWORD '` + pw + `';`, []string{pw}, []string{"CREATE ROLE bob"}},
		{"mssql", `CREATE LOGIN bob WITH PASSWORD = N'` + pw + `', CHECK_POLICY = OFF`, []string{pw}, []string{"CHECK_POLICY = OFF"}},
		{"odbc", `conn="Server=db01;Database=shop;Uid=sa;Pwd=` + pw + `;Encrypt=yes"`, []string{pw}, []string{"Server=db01", "Encrypt=yes"}},
		// Keys in any form
		{"json", `{"user":"bob","password":"` + pw + `","ok":false}`, []string{pw}, []string{`"user":"bob"`, `"ok":false`}},
		{"json escaped inside", `msg="body {\"client_secret\":\"` + pw + `\"}"`, []string{pw}, []string{"client_secret"}},
		{"json access token", `{"access_token":"` + jwt + `","token_type":"bearer"}`, []string{jwt}, []string{`"token_type":"bearer"`}},
		{"xml", `<auth><user>bob</user><password>` + pw + `</password></auth>`, []string{pw}, []string{"<user>bob</user>"}},
		{"colon", `radius: user bob password: ` + pw + ` rejected`, []string{pw}, []string{"rejected"}},
		{"url encoded", `"GET /?next=%2Flogin%3Fpassword%3D` + pw + ` HTTP/1.1"`, []string{pw}, []string{"HTTP/1.1"}},
		{"cef", `CEF:0|Acme|App|1|100|Login|5|suser=bob password=` + pw + ` src=10.0.0.5`, []string{pw}, []string{"suser=bob", "src=10.0.0.5"}},
		{"ftp pass", `vsftpd: [pid 2] FTP command: Client "203.0.113.9", "PASS ` + pw + `"`, []string{pw}, []string{"203.0.113.9"}},
		{"smtp auth", `smtpd: AUTH PLAIN ` + b64, []string{b64}, []string{"AUTH PLAIN"}},
		// Shapes without a name beside them
		{"jwt bare", `app: got ` + jwt + ` from client`, []string{jwt}, []string{"from client"}},
		{"private key", `sshd: stored ` + pem, []string{"MIIEowIBAAKCAQEA"}, []string{"sshd: stored"}},
		{"private key cut", `app: key=-----BEGIN ` + `OPENSSH PRIVATE KEY-----b3BlbnNzaC1rZXktdjEAAAAA`, []string{"b3BlbnNzaC1r"}, []string{"app:"}},
		{"crypt hash", `audit: root:` + sha + `:19000:0:99999:7:::`, []string{sha, "Qw3Er5"}, []string{"root:"}},
		{"aws key", `tool: using ` + aws + ` for upload`, []string{aws}, []string{"for upload"}},
		{"slack token", `bot started with ` + slack, []string{slack}, []string{"bot started"}},
		{"ntlm hashes", `Process Command Line: wmiexec.py -hashes aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 admin@10.0.0.7`,
			[]string{"31d6cfe0d16ae931b73c59d7e0c089c0"}, []string{"admin@10.0.0.7"}},
		// passwords with characters that end nothing
		{"symbols", `login failed password=` + secretOf("a;b,c", "&d#e") + ` from 10.0.0.1`, []string{"a;b,c", "d#e"}, []string{"from 10.0.0.1"}},
		{"quote inside", `password='` + secretOf("it\\'s", "Secret9") + `' user=bob`, []string{"Secret9"}, []string{"user=bob"}},
	}
}

func TestMaskLineHidesEverySecretOfTheCorpusAndKeepsTheRest(t *testing.T) {
	t.Parallel()
	for _, c := range maskCorpus() {
		got := MaskLine(c.line)
		for _, s := range c.gone {
			if strings.Contains(got, s) {
				t.Errorf("%s: %q survives in %q", c.name, s, got)
			}
		}
		for _, s := range c.keep {
			if !strings.Contains(got, s) {
				t.Errorf("%s: %q is lost in %q", c.name, s, got)
			}
		}
		if len(c.gone) == 0 && got != c.line {
			t.Errorf("%s: changed to %q", c.name, got)
		}
		if again := MaskLine(got); again != got {
			t.Errorf("%s: masking twice changes %q to %q", c.name, got, again)
		}
	}
}

// Ordinary lines of the kinds of source the box reads, which hold the words that mark a secret or the flags that carry one.
func TestMaskLineLeavesOrdinaryLinesAlone(t *testing.T) {
	t.Parallel()
	for _, line := range []string{
		"sshd[9]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2",
		"sshd[9]: Accepted publickey for bob from 10.0.0.5 port 50000 ssh2: RSA SHA256:n3M8uKqX0pQ",
		"sshd[9]: Accepted password for bob from 10.0.0.5 port 50000 ssh2",
		"pam_unix(passwd:chauthtok): password changed for bob",
		"passwd[1234]: pam_unix(passwd:chauthtok): password changed for bob",
		"sudo:      bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update",
		"COMMAND=/usr/bin/ssh -p 2222 bob@10.0.0.9",
		"COMMAND=/usr/bin/docker run -p 80:80 nginx",
		"COMMAND=/bin/mkdir -p /var/lib/x",
		"sudo -u postgres psql -p 5432",
		`<189>date=2026-12-10 logid="0000000013" type="traffic" srcip=10.0.0.5 dstip=203.0.113.9 sessionid=81234 policyid=7 action="accept"`,
		`<189>logid="0100032001" logdesc="Admin login successful" user="admin" ui="https(203.0.113.9)" action="login" status="success"`,
		`<134>1 1797292825.8 MX68 flows src=10.9.2.22 dst=157.200.199.113 mac=40:C2:9A:11:22:33 protocol=tcp sport=46471 dport=443 pattern: allow all`,
		"An account was successfully logged on. Subject: Security ID: S-1-0-0 Logon Type: 3 Key Length: 0 Token Elevation Type: %%1936",
		"4724: An attempt was made to reset an account's password. Target Account: Account Name: bob",
		"Password Last Set: 12/10/2026 Password Expired: %%1797 User Account Control: 0x210",
		"filterlog[81]: 5,,,1000000103,em0,match,pass,in,4,0x0,,64,0,0,DF,6,tcp,60,10.0.0.5,203.0.113.9,50000,443",
		"named[1]: client 10.0.0.5#5353: query: secret.example.com IN A +",
		"squid: TCP_MISS/200 512 GET https://example.com/password-reset - HIER_DIRECT/93.184.216.34",
		`"GET /password/reset?step=2 HTTP/1.1" 200`,
		`"GET /search?q=key&code=404 HTTP/1.1" 404`,
		"systemd[1]: Started Daily apt download activities.",
		"kernel: [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb SRC=203.0.113.9 DST=10.0.0.5 PROTO=TCP SPT=5000 DPT=22",
		"%ASA-6-302013: Built inbound TCP connection 9 for outside:203.0.113.9/5000 (203.0.113.9/5000) to inside:10.0.0.5/22",
		"openvpn[3]: bob/203.0.113.9:5000 MULTI: primary virtual IP for bob: 10.8.0.6",
		"password_age=30 password_policy=default token_type=bearer secret_name=db-admin",
		"error: maximum authentication attempts exceeded for root from 203.0.113.9 port 5000 ssh2 [preauth]",
		"snmpd[2]: Connection from UDP: [10.0.0.2]:161->[10.0.0.1]:161",
		"The net user interface was reloaded.",
		"curl -u +%H:%M date",
		"srx mgd[4296]: UI_CFG_AUDIT_SET_SECRET: User 'temp-msp' set: [system login user netpartner authentication encrypted-password]",
	} {
		if got := MaskLine(line); got != line {
			t.Errorf("changed:\n  %q\n  %q", line, got)
		}
	}
}

// The synthetic sites of the replay, when they are there: ordinary traffic stays readable.
func TestMaskLineKeepsSyntheticSitesReadable(t *testing.T) {
	dir := os.Getenv("VEDETTE_SITES")
	if dir == "" {
		t.Skip("VEDETTE_SITES names no folder of synthetic sites")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*", "lines.tsv"))
	if len(files) == 0 {
		t.Skip("no lines.tsv under VEDETTE_SITES")
	}
	total, changed := 0, 0
	seen := map[string]int{}
	for _, f := range files {
		raw, err := os.ReadFile(f) //nolint:gosec // the folder whoever runs the measurement names
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range strings.Split(string(raw), "\n") {
			col := strings.SplitN(row, "\t", 6) // number, time, source, kind, sender, line
			if len(col) < 6 {
				continue
			}
			total++
			if got := MaskLine(col[5]); got != col[5] {
				changed++
				if seen[col[2]] < 3 {
					seen[col[2]]++
					t.Logf("%s:\n  %s\n  %s", col[2], col[5], got)
				}
			}
		}
	}
	t.Logf("%d of %d lines changed", changed, total)
	if total == 0 || changed*200 > total {
		t.Errorf("%d of %d ordinary lines changed: more than one in 200", changed, total)
	}
}

func BenchmarkMaskLine(b *testing.B) {
	lines := []string{
		`<189>date=2026-12-10 time=01:01:20 devname="FG-A" devid="FG80FTK22091472" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.0.0.5 srcport=51000 dstip=203.0.113.9 dstport=443 sessionid=81234 proto=6 action="close" policyid=7 service="HTTPS" sentbyte=1200 rcvdbyte=3400`,
		"sshd[9]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2",
		`<14>Dec 14 19:02:56 FS01 Microsoft-Windows-Security-Auditing[687]: 4663: An attempt was made to access an object.    Subject:   Security ID:  S-1-5-21-3623811015-3361044348-30300820-1729   Account Name:  kendra   Account Domain:  BOOKS   Logon ID:  0x48AC23    Object:   Object Server:  Security   Object Type:  File   Object Name:  E:\Data\HR\drawing_0359.pdf    Access Request Information:   Accesses:  ReadData`,
		`10.0.0.5 - - "GET /reset?token=abcdef&user=bob HTTP/1.1" 200 12 "-" "Mozilla/5.0"`,
	}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		MaskLine(lines[i%len(lines)])
	}
}

func FuzzMaskLine(f *testing.F) {
	for _, c := range maskCorpus() {
		f.Add(c.line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		got := MaskLine(line)
		if len(got) > len(line)+len(maskWord)*(len(line)+1) {
			t.Fatalf("grew too much: %q -> %q", line, got)
		}
	})
}
