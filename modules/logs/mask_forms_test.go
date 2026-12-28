package logs

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// formCorpus are the ways administrators type a password into a command or a configuration line. Every secret is made up.
func formCorpus() []struct{ name, line string } {
	pw := secretOf("Zq7", "Lmp4Xv")
	f := func(name, line string) struct{ name, line string } {
		return struct{ name, line string }{name, strings.ReplaceAll(line, "§", pw)}
	}
	return []struct{ name, line string }{
		// Windows
		f("net use user first", `net use \\FS01\data /user:ACME\bob §`),
		f("net use drive, options", `net use Z: \\FS01\data /persistent:no /user:ACME\bob §`),
		f("net use quoted share", `net use "\\FS01\my data" /u:bob §`),
		f("netsh key", `netsh wlan set hostednetwork mode=allow ssid=lab key=§`),
		f("netsh keyMaterial", `netsh wlan set profileparameter name=office keyMaterial=§`),
		f("keyMaterial xml", `<sharedKey><keyType>passPhrase</keyType><keyMaterial>§</keyMaterial></sharedKey>`),
		f("securestring flag first", `New-ADUser x -AccountPassword (ConvertTo-SecureString -AsPlainText "§" -Force)`),
		f("securestring -String", `ConvertTo-SecureString -AsPlainText -Force -String §`),
		f("securestring piped", `$s = "§" | ConvertTo-SecureString -AsPlainText -Force`),
		f("netdom", `netdom join pc7 /domain:acme /userd:admin /passwordd:§`),
		f("netdom short", `netdom join pc7 /domain:acme /ud:admin /pd:§`),
		f("sqlpackage", `sqlpackage /Action:Export /SourcePassword:§ /SourceUser:sa`),
		f("mimikatz", `sekurlsa::pth /user:admin /domain:acme /ntlm:§`),
		f("rasdial", `rasdial "Office VPN" bob §`),
		f("network credential", `$c = [System.Net.NetworkCredential]::new("bob", "§")`),
		f("impacket", `psexec.py acme/admin:§@10.0.0.7 cmd.exe`),
		f("secretsdump", `secretsdump.py admin:§@10.0.0.7`),
		f("netexec", `nxc smb 10.0.0.0/24 -u admin -p §`),
		f("evil-winrm", `evil-winrm -i 10.0.0.7 -u admin -p §`),
		// Linux
		f("chpasswd here-string", `chpasswd <<< 'bob:§'`),
		f("passwd stdin here-string", `passwd --stdin bob <<< §`),
		f("openssl passwd", `openssl passwd -6 §`),
		f("openssl passwd salt", `openssl passwd -1 -salt abc §`),
		f("openssl enc -k", `openssl enc -aes-256-cbc -in a -out b -k §`),
		f("printf smbpasswd", `printf '§\n§\n' | smbpasswd -s -a bob`),
		f("echo su", `echo § | su -`),
		f("echo passwd", `echo -e "§\n§" | passwd bob`),
		f("echo sudo -k -S", `echo § | sudo -k -S id`),
		f("echo docker stdin", `echo § | docker login -u bob --password-stdin`),
		f("winexe slash", `winexe -U 'DOM/admin%§' //10.0.0.7 cmd`),
		f("lftp", `lftp -u bob,§ sftp://files.example.com`),
		f("mysqladmin", `mysqladmin -u root password '§'`),
		f("sqlplus", `sqlplus system/§@ORCL`),
		f("rman", `rman target sys/§@ORCL`),
		f("rabbitmq", `rabbitmqctl add_user bob §`),
		f("redis auth", `redis-cli -h 10.0.0.2 AUTH §`),
		f("redis requirepass", `redis-cli config set requirepass §`),
		f("wpa_passphrase", `wpa_passphrase office-wifi §`),
		// Wi-Fi, VPN
		f("nmcli", `nmcli dev wifi connect office password §`),
		f("nmcli psk", `nmcli con modify office wifi-sec.psk §`),
		f("iwconfig", `iwconfig wlan0 essid office key s:§`),
		f("strongswan psk", `ipsec.secrets line: %any : PSK "§"`),
		// SNMP, management boards
		f("snmpwalk", `snmpwalk -v2c -c § 10.0.0.2 system`),
		f("snmpwalk attached", `snmpbulkwalk -v1 -c§ 10.0.0.2`),
		f("snmp v3", `snmpget -v3 -l authPriv -u monitor -a SHA -A § -x AES -X § 10.0.0.2 sysDescr.0`),
		f("rocommunity", `snmpd.conf: rocommunity § 10.0.0.0/24`),
		f("ipmitool", `ipmitool -I lanplus -H 10.0.0.9 -U admin -P § chassis status`),
		// Containers and clouds
		f("docker login", `docker login -u bob -p § registry.example.com`),
		f("podman login", `podman login registry.example.com --username bob -p=§`),
		f("helm registry login", `helm registry login r.example.com -u bob -p §`),
		f("az login", `az login --service-principal -u app -p § --tenant t1`),
		f("skopeo creds", `skopeo copy --src-creds bob:§ docker://a/b dir:/tmp/x`),
		f("aws configure", `aws configure set aws_secret_access_key §`),
		f("az keyvault", `az keyvault secret set --vault-name kv --name db --value §`),
		f("kubectl literal", `kubectl create secret generic db --from-literal=key=§`),
		f("mc alias", `mc alias set store https://s3.example.com AKIDEXAMPLE §`),
		f("vault login", `vault login §`),
		f("rclone obscure", `rclone obscure §`),
		f("rclone pass", `rclone config create nas sftp host 10.0.0.3 user bob pass §`),
		// Mail, backup
		f("swaks", `swaks --to a@example.com --auth-user bob -ap §`),
		f("sendemail", `sendemail -f a@example.com -xu bob -xp §`),
		f("doveadm auth", `doveadm auth test bob §`),
		f("doveadm pw", `doveadm pw -s SHA512-CRYPT -p §`),
		f("gbak", `gbak -b -user sysdba -pas § shop.fdb shop.fbk`),
		// Network devices
		f("asa key", `%ASA-5-111010: User 'admin', running 'CLI' from IP 10.0.0.5, executed 'key §'`),
		f("asa failover key", `%ASA-5-111010: User 'admin', running 'CLI' from IP 10.0.0.5, executed 'failover key §'`),
		f("ios logged key", `%PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:key §`),
		f("asa ldap password", `executed the 'ldap-login-password §' command`),
		f("server-private", `server-private 10.0.0.4 auth-port 1812 key §`),
		f("aruba wpa", `wpa-passphrase §`),
		f("shared-secret", `set vpn ipsec shared-secret §`),
		f("cisco wlan", `security wpa psk set-key ascii 0 §`),
		f("hp password", `password manager user-name admin plaintext §`),
	}
}

func TestMaskLineHidesThePasswordOfEveryCommandForm(t *testing.T) {
	t.Parallel()
	for _, c := range formCorpus() {
		got := MaskLine(c.line)
		if strings.Contains(got, secretOf("Zq7", "Lmp4Xv")) {
			t.Errorf("%s: the secret survives in %q", c.name, got)
		}
		if again := MaskLine(got); again != got {
			t.Errorf("%s: masking twice changes %q to %q", c.name, got, again)
		}
	}
}

// plainCommands look like the forms above and hold no secret.
var plainCommands = []string{
	`mysql -u root -p -e "select 1"`,
	`net use \\FS01\data was disconnected`,
	`echo "$PW" | passwd --stdin bob`,
	`ConvertTo-SecureString (Get-Content c:\p.txt) -Key $k`,
	"ssh -p 2222 bob@10.0.0.9",
	"scp -P 2222 a.txt bob@10.0.0.9:/tmp",
	"docker run -p 80:80 -p 443:443 nginx",
	"docker login -u bob registry.example.com",
	"docker login registry.example.com --username bob --password-stdin",
	"podman ps -a --format json",
	"helm upgrade -i web ./chart -f values.yaml",
	"az login --use-device-code",
	"oc get pods -n shop",
	`net use`,
	`net use \\FS01\data`,
	`net use Z: \\FS01\data /persistent:yes`,
	`net use Z: \\FS01\data /user:ACME\bob`,
	`net use \\FS01\data /user:ACME\bob *`,
	`net use \\FS01\data /user:ACME\bob /persistent:no`,
	`net use * /delete /y`,
	`net view \\FS01`,
	`netsh wlan show profile name=office key=clear`,
	`netsh wlan show profiles`,
	`netsh advfirewall firewall add rule name=web dir=in action=allow protocol=TCP localport=80`,
	`netdom query /domain:acme fsmo`,
	`rasdial /disconnect`,
	`rasdial "Office VPN" /disconnect`,
	`Get-ADUser bob -Properties PasswordLastSet`,
	`ConvertTo-SecureString was called by the script block`,
	`Get-Content list.txt | ConvertTo-Json`,
	`"GET /api/key=value/list HTTP/1.1" 200`,
	`"GET /static/key=1/app.js HTTP/1.1" 304`,
	`the community forum announced a new release of the community edition`,
	`Community support is available on weekdays`,
	`route-map out permit 10 set community 65000:100 additive`,
	`snmpd -LOw -u Debian-snmp -p /run/snmpd.pid -c /etc/snmp/snmpd.conf`,
	`snmpwalk timed out waiting for 10.0.0.2`,
	`bash -c "uptime"`,
	`gcc -c main.c -o main.o`,
	`curl -k -s -o /dev/null https://10.0.0.2/`,
	`wget -c https://example.com/a.iso`,
	`openssl x509 -in cert.pem -noout -dates`,
	`openssl passwd command was run by bob`,
	`openssl enc -d -aes-256-cbc -in a -kfile /etc/backup.key`,
	`echo done | tee /var/log/job.log`,
	`echo hello | sudo tee /etc/motd`,
	`printf 'a b c\n' | sort`,
	`echo y | apt-get install nginx`,
	`su - bob -c id`,
	`lftp -c "open sftp://files.example.com; ls"`,
	`sort -u -t, -k2 users.csv`,
	`mysqladmin -u root status`,
	`mysql -h db01 -P 3306 -u app shop`,
	`sqlplus /nolog`,
	`rman target /`,
	`rabbitmqctl list_users`,
	`redis-cli -h 10.0.0.2 ping`,
	`nmcli dev wifi list`,
	`nmcli con show office`,
	`iwconfig wlan0 essid office`,
	`ipmitool -I lanplus -H 10.0.0.9 -U admin -f /root/.ipmipw chassis status`,
	`vault login failed for user bob`,
	`vault login -method=ldap username=bob`,
	`vault status`,
	`rclone copy /data nas:backup --progress`,
	`mc ls store/bucket`,
	`aws configure set region eu-west-1`,
	`az keyvault secret list --vault-name kv`,
	`kubectl create configmap app --from-literal=mode=prod`,
	`skopeo inspect docker://docker.io/library/nginx`,
	`failover key was changed by admin`,
	`IKE shared-secret mismatch with the peer 203.0.113.9`,
	`key chain EIGRP`,
	`executed 'show running-config'`,
	`%PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:key chain OSPF`,
	`psexec.py was quarantined on host pc-07`,
	`mailer.py sent mailto:bob@example.com`,
	`sha256 4f1c2a9e0b7d6c5a3f8e1d2c4b6a7980e1f2a3b4c5d6e7f8091a2b3c4d5e6f70 matched`,
	`SHA-256 = 4F1C2A9E0B7D6C5A3F8E1D2C4B6A7980E1F2A3B4C5D6E7F8091A2B3C4D5E6F70`,
	`"GET /assets/application-4f1c2a9e0b7d6c5a3f8e1d2c4b6a7980.js HTTP/1.1" 200`,
	`opened /srv/share/Accounting/Reports/2026/Quarter4/Summary/final.xlsx`,
	`java -server -Xms1g -Xmx1g -Dfile.encoding=UTF-8 -Da=1 -Db=2 -Dc=3 -Dd=4 -De=5 -Df=6 -Dg=7 -Dh=8 -Di=9 -Dj=10 -Dk=11 -Dl=12 -Dm=13 -Dn=14 -Do=15 -jar app.jar`,
	`7045: service 11111111-2222-3333-4444-555555555555 of host a-b-c-d-e-f-g-h-i-j-k-l-m-n-o-p-q.example.com started`,
	`type=SYSCALL msg=audit(1797000000.1:9): arch=c000003e syscall=59 a0=55d5c5a4 a1=7ffd1234 a2=0 comm="ls" exe="/usr/bin/ls"`,
	`type=PROCTITLE msg=audit(1797000000.1:9): proctitle=6C73002D6C61002F746D70`,
	`type=EXECVE msg=audit(1797000000.1:9): argc=3 a0="ssh" a1="-p" a2="2222"`,
}

func TestMaskLineLeavesTheCommandsThatOnlyLookAlikeAlone(t *testing.T) {
	t.Parallel()
	if len(plainCommands) < 60 {
		t.Fatalf("%d lines", len(plainCommands))
	}
	for _, line := range plainCommands {
		if got := MaskLine(line); got != line {
			t.Errorf("changed:\n  %q\n  %q", line, got)
		}
	}
}

// Words that hold the start of a flag must not use up the looks of a rule before the flag itself.
func TestMaskLineFindsTheFlagBehindManyOfItsFirstCharacter(t *testing.T) {
	t.Parallel()
	pw := secretOf("Zq7", "Lmp4Xv")
	for name, head := range map[string]string{
		"guids":       strings.Repeat("11111111-2222-3333-4444-555555555555 ", 4),
		"dashed host": "a-b-c-d-e-f-g-h-i-j-k-l-m-n-o-p-q-r-s.example.com ",
		"many flags":  strings.Repeat("--verbose ", 40),
		"many dashes": strings.Repeat("- ", 200),
		"many $":      strings.Repeat("$a; ", 200),
		"many tries":  strings.Repeat("--password-file /x ", 200),
	} {
		if got := MaskLine(head + "tool --password " + pw + " run"); strings.Contains(got, pw) {
			t.Errorf("%s: the secret survives", name)
		}
	}
}

// The work of one line is bounded whatever it repeats: a line of 8 KiB of the words the rules start at.
func TestMaskLineStaysBoundedOnALineOfAnchors(t *testing.T) {
	t.Parallel()
	anchors := []string{"-", "-p", "--pass", "$", "password ", "snmp-server host ", "useradd ", "community ", "net use ", "docker login ", "<<< ", "://", "x-",
		"-----BEGIN ", "convertto-securestring ", "nmcli ", "a0=41 ", "cmd=4141 "}
	start := time.Now()
	for _, a := range anchors {
		line := "mysql snmpwalk chpasswd type=EXECVE " + strings.Repeat(a, 8<<10/len(a))
		got := MaskLine(line)
		MaskLine(got)
	}
	// Far above what bounded work takes on any machine; work that grows with the square of the line takes minutes.
	if d := time.Since(start); d > time.Minute {
		t.Errorf("%v", d)
	}
}

func hexOf(s string) string { return strings.ToUpper(hex.EncodeToString([]byte(s))) }

func TestMaskLineHidesPasswordsAuditdWroteInHex(t *testing.T) {
	t.Parallel()
	pw := secretOf("Zq7", "Lmp4Xv")
	nul := func(args ...string) string { return hexOf(strings.Join(args, "\x00")) }
	head := "type=USER_CMD msg=audit(1797000000.1:9): pid=1 uid=0 msg='cwd=\"/root\" "
	for name, c := range map[string]struct {
		line, hidden string
		keep         []string
	}{
		"sudo cmd":    {head + "cmd=" + hexOf("mysql -u root -p"+pw+" shop") + " terminal=pts/0 res=success'", hexOf(pw), []string{"cmd=[masked] terminal=pts/0"}},
		"proctitle":   {"type=PROCTITLE msg=audit(1.1:9): proctitle=" + nul("mysql", "-uroot", "-p"+pw), hexOf(pw), []string{"proctitle=[masked]"}},
		"execve":      {`type=EXECVE msg=audit(1.1:9): argc=2 a0="tool" a1=` + hexOf("--password="+pw+" x"), hexOf(pw), []string{`a0="tool" a1=[masked]`}},
		"execve ctx":  {`type=EXECVE msg=audit(1.1:9): argc=3 a0="mysql" a1="-uroot" a2=` + hexOf("-p"+pw+" !"), hexOf(pw), []string{`a1="-uroot" a2=[masked]`}},
		"flag apart":  {`type=EXECVE msg=audit(1.1:9): argc=3 a0="tool" a1="--password" a2="` + pw + `"`, pw, []string{`a1="--password" a2="[masked]"`}},
		"sshpass":     {`type=EXECVE msg=audit(1.1:9): argc=4 a0="sshpass" a1="-p" a2=` + hexOf(pw+" x") + ` a3="ssh"`, hexOf(pw), []string{`a3="ssh"`}},
		"kernel form": {"audit: type=1327 audit(1.1:9): proctitle=" + nul("sshpass", "-p", pw, "ssh"), hexOf(pw), []string{"proctitle=[masked]"}},
		"tty":         {"type=USER_TTY msg=audit(1.1:9): pid=1 data=" + hexOf("export PGPASSWORD="+pw+"\r"), hexOf(pw), []string{"data=[masked]"}},
	} {
		got := MaskLine(c.line)
		if strings.Contains(got, c.hidden) {
			t.Errorf("%s: the secret survives in %q", name, got)
		}
		for _, k := range c.keep {
			if !strings.Contains(got, k) {
				t.Errorf("%s: %q is lost in %q", name, k, got)
			}
		}
		if strings.Contains(got, "mysql -u") {
			t.Errorf("%s: decoded words were added: %q", name, got)
		}
		if again := MaskLine(got); again != got {
			t.Errorf("%s: masking twice changes %q to %q", name, got, again)
		}
	}
}

func TestMaskLineHidesARowOfAKeyBlockLoggedLineByLine(t *testing.T) {
	t.Parallel()
	row := func(n int) string { return secretOf("MIIEow", strings.Repeat("aB3+/x", 20))[:n] }
	for _, line := range []string{
		"Dec 14 10:00:00 web1 app[3]: " + row(64),
		"Dec 14 10:00:00 web1 app[3]:\t" + row(76),
		row(64),
		`app: chunk="` + row(64) + `"`,
		"L3 14:00:00 web1: " + row(64),
	} {
		if got := MaskLine(line); strings.Contains(got, "MIIEow") || !strings.Contains(got, maskWord) {
			t.Errorf("a key row survives: %q", got)
		}
	}
	for _, line := range []string{"app: " + row(63), "app: " + row(65), "app: " + strings.ToLower(row(64)), "app: " + row(64) + " loaded"} {
		if got := MaskLine(line); got != line {
			t.Errorf("changed: %q", got)
		}
	}
}

// Every private key header the scanner of the AI module recognises after it normalised the text.
func TestMaskLineRecognisesAKeyHeaderHoweverItIsSpaced(t *testing.T) {
	t.Parallel()
	body := secretOf("b3BlbnNz", "aC1rZXktdjEAAAAA")
	head := func(s string) string { return "ua=" + s + body }
	for name, line := range map[string]string{
		"plain":        head("-----BEGIN " + "PRIVATE KEY-----"),
		"nbsp":         head("-----BEGIN PRIVATE\u00a0" + "KEY-----"),
		"thin space":   head("-----BEGIN\u2009RSA PRIVATE KEY-----"),
		"zero width":   head("-----BEGIN PRIV\u200bATE " + "KEY-----"),
		"full width":   head("-----ＢＥＧＩＮ " + "PRIVATE KEY-----"),
		"long dashes":  head("\u2014\u2014\u2014\u2014\u2014BEGIN " + "PRIVATE KEY-----"),
		"lower case":   head("-----begin " + "private key-----"),
		"after decoys": head(strings.Repeat("-----begin ", 70) + "-----BEGIN " + "PRIVATE KEY-----"),
	} {
		got := MaskLine(line)
		if strings.Contains(got, body) {
			t.Errorf("%s: the key survives in %q", name, got)
		}
		if again := MaskLine(got); again != got {
			t.Errorf("%s: masking twice changes %q to %q", name, got, again)
		}
	}
}
