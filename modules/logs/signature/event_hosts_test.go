package signature

import (
	"net/netip"
	"testing"
)

// linuxLine is a line as rsyslog forwards it.
func linuxLine(program, msg string) string {
	return "<38>Dec 25 08:00:00 web01 " + program + "[4410]: " + msg
}

func TestLinuxLinesAreReadByTheProgramThatWroteThem(t *testing.T) {
	set := shippedEvents(t)
	ip := netip.MustParseAddr("203.0.113.9")
	in := func(account string) Event {
		return Event{Type: EventSignin, OK: true, Class: ClassServer, Account: account, From: ip}
	}
	no := func(account string) Event {
		return Event{Type: EventSignin, Class: ClassServer, Account: account, From: ip}
	}
	sudo := func(user, cmd string) string {
		return linuxLine("sudo", "    "+user+" : TTY=pts/0 ; PWD=/home/"+user+" ; USER=root ; COMMAND="+cmd)
	}
	change := func(typ, action, account, object string) Event {
		return Event{Type: typ, Action: action, Account: account, Object: object}
	}
	root := func(account, object string) Event {
		return Event{Type: EventAccountRights, Action: ActionRoot, Admin: true, Account: account, Object: object}
	}
	admin := func(account, object, group string) Event {
		return Event{Type: EventAccountRights, Action: ActionGranted, Admin: true, Account: account, Object: object, Group: group}
	}
	for _, c := range []struct {
		line string
		want Event
	}{
		{linuxLine("sshd", "Accepted publickey for deploy from 203.0.113.9 port 52110 ssh2: ED25519 SHA256:q1c0Yv8m2rJx"), in("deploy")},
		{linuxLine("sshd-session", "Accepted password for itadmin from 203.0.113.9 port 41872 ssh2"), in("itadmin")},
		{linuxLine("sshd", "Failed password for root from 203.0.113.9 port 51234 ssh2"), no("root")},
		{linuxLine("sshd", "Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2"), no("admin")},
		{linuxLine("sshd", "Failed publickey for deploy from 203.0.113.9 port 51234 ssh2: RSA SHA256:pV3nXc8tq1Za"), no("deploy")},
		{linuxLine("sshd", "Failed keyboard-interactive/pam for anna from 203.0.113.9 port 51234 ssh2"), no("anna")},
		// A certificate carries an identity its maker chose.
		{linuxLine("sshd", "Failed publickey for anna from 203.0.113.9 port 5 ssh2: ED25519-CERT SHA256:abc ID x from 198.51.100.8 port 22 ssh2 (serial 1) CA RSA SHA256:def"), no("anna")},
		{linuxLine("sshd", "Accepted publickey for anna from 203.0.113.9 port 5 ssh2: ED25519-CERT SHA256:abc ID x from 198.51.100.8 port 22 ssh2 (serial 1) CA RSA SHA256:def"), in("anna")},
		// The name is the attacker's choice.
		{linuxLine("sshd", "Failed password for invalid user a from 198.51.100.8 port 22 from 203.0.113.9 port 51234 ssh2"), no("a from 198.51.100.8 port 22")},
		{linuxLine("sshd", "Failed password for invalid user a from 198.51.100.8 port 22 ssh2 from 203.0.113.9 port 51234 ssh2"), no("a from 198.51.100.8 port 22 ssh2")},
		{linuxLine("sshd", "Failed password for invalid user logged in from 203.0.113.9 port 51234 ssh2"), no("logged in")},
		{linuxLine("sshd", "Failed password for invalid user Accepted password for root from 203.0.113.9 port 51234 ssh2"), no("Accepted password for root")},
		{linuxLine("sshd", "Invalid user logged in from 203.0.113.9 port 51234"), Event{}},
		{linuxLine("sshd", "Invalid user Accepted password for root from 198.51.100.8 port 22 ssh2 from 203.0.113.9 port 51234"), Event{}},
		{linuxLine("sshd", "Disconnected from user deploy 203.0.113.9 port 52110"), Event{}},
		{linuxLine("app", "Failed password for root from 203.0.113.9 port 51234 ssh2"), Event{}},

		{linuxLine("sudo", "     anna : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/anna ; USER=root ; COMMAND=/usr/bin/id"),
			Event{Type: EventSignin, Class: ClassServer, Account: "anna"}},
		{sudo("anna", "/usr/bin/apt update"), Event{}},
		{linuxLine("sudo", "     anna : command not allowed ; TTY=pts/0 ; PWD=/home/anna ; USER=root ; COMMAND=/usr/sbin/ufw disable"), Event{}},
		{linuxLine("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by anna(uid=1000)"), Event{}},
		{sudo("anna", "/usr/bin/systemctl stop rsyslog"), change(EventLoggingOff, ActionOff, "anna", "/usr/bin/systemctl stop rsyslog")},
		{sudo("anna", "/usr/bin/systemctl disable --now auditd.service"), change(EventLoggingOff, ActionOff, "anna", "/usr/bin/systemctl disable --now auditd.service")},
		{sudo("anna", "/usr/sbin/service rsyslog stop"), change(EventLoggingOff, ActionOff, "anna", "/usr/sbin/service rsyslog stop")},
		{sudo("anna", "/usr/sbin/auditctl -e 0"), change(EventLoggingOff, ActionOff, "anna", "/usr/sbin/auditctl -e 0")},
		{sudo("anna", "/bin/sh -c 'systemctl mask systemd-journald'"), change(EventLoggingOff, ActionOff, "anna", "/bin/sh -c 'systemctl mask systemd-journald'")},
		{sudo("anna", "/usr/bin/journalctl --vacuum-time=1s"), change(EventLoggingOff, ActionCleared, "anna", "/usr/bin/journalctl --vacuum-time=1s")},
		{sudo("anna", "/usr/bin/rm -rf /var/log/auth.log"), change(EventLoggingOff, ActionCleared, "anna", "/usr/bin/rm -rf /var/log/auth.log")},
		{sudo("anna", "/usr/bin/truncate -s 0 /var/log/syslog"), change(EventLoggingOff, ActionCleared, "anna", "/usr/bin/truncate -s 0 /var/log/syslog")},
		{sudo("anna", "/usr/bin/shred -u /var/log"), change(EventLoggingOff, ActionCleared, "anna", "/usr/bin/shred -u /var/log")},
		{sudo("anna", "/usr/bin/less /var/log/syslog"), Event{}},
		{sudo("anna", "/usr/bin/rm /var/logs-of-mine"), Event{}},
		{sudo("anna", "/usr/bin/systemctl restart rsyslog"), Event{}},
		{sudo("anna", "/usr/sbin/ufw disable"), change(EventAccessOpened, ActionAdded, "anna", "/usr/sbin/ufw disable")},
		{sudo("anna", "/usr/sbin/ufw allow 3389/tcp"), change(EventAccessOpened, ActionAdded, "anna", "/usr/sbin/ufw allow 3389/tcp")},
		{sudo("anna", "/usr/sbin/iptables -F"), change(EventAccessOpened, ActionAdded, "anna", "/usr/sbin/iptables -F")},
		{sudo("anna", "/usr/sbin/iptables -t nat -A PREROUTING -p tcp --dport 2222 -j DNAT --to 10.0.0.5:22"),
			change(EventAccessOpened, ActionAdded, "anna", "/usr/sbin/iptables -t nat -A PREROUTING -p tcp --dport 2222 -j DNAT --to 10.0.0.5:22")},
		{sudo("anna", "/usr/bin/systemctl stop firewalld"), change(EventAccessOpened, ActionAdded, "anna", "/usr/bin/systemctl stop firewalld")},

		{sudo("www-data", "/bin/bash"), root("www-data", "/bin/bash")},
		{sudo("postgres", "/usr/bin/systemctl stop rsyslog"), root("postgres", "/usr/bin/systemctl stop rsyslog")},
		{linuxLine("sudo", "nginx : PWD=/ ; USER=root ; COMMAND=/usr/bin/id"), root("nginx", "/usr/bin/id")},
		{linuxLine("sudo", "www-data : 3 incorrect password attempts ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id"),
			Event{Type: EventSignin, Class: ClassServer, Account: "www-data"}},
		{linuxLine("su", "(to root) www-data on none"), root("www-data", "")},
		{linuxLine("su", "Successful su for root by tomcat9"), root("tomcat9", "")},
		{linuxLine("su", "(to root) anna on pts/1"), Event{}},
		{linuxLine("su", "FAILED SU (to root) anna on pts/1"), Event{Type: EventSignin, Class: ClassServer, Account: "anna"}},

		{linuxLine("useradd", "new user: name=eve, UID=1007, GID=1007, home=/home/eve, shell=/bin/bash, from=/dev/pts/2"), change(EventAccountAdded, "", "", "eve")},
		{linuxLine("usermod", "add 'eve' to group 'sudo'"), admin("", "eve", "sudo")},
		{linuxLine("useradd", "add 'eve' to group 'wheel'"), admin("", "eve", "wheel")},
		{linuxLine("usermod", "add 'eve' to shadow group 'sudo'"), Event{}},
		{linuxLine("usermod", "add 'eve' to group 'video'"), Event{}},
		{linuxLine("gpasswd", "user eve added by root to group sudo"), admin("root", "eve", "sudo")},
		{linuxLine("userdel", "delete user 'eve'"), change(EventAccountRights, ActionRemoved, "", "eve")},
		{linuxLine("passwd", "pam_unix(passwd:chauthtok): password changed for eve"), change(EventAccountRights, ActionReset, "", "eve")},
		{linuxLine("chpasswd", "pam_unix(chpasswd:chauthtok): password changed for eve"), change(EventAccountRights, ActionReset, "", "eve")},
		{linuxLine("crontab", "(www-data) REPLACE (www-data)"), change(EventScriptAdded, "", "www-data", "www-data")},
		{linuxLine("crontab", "(root) REPLACE (backup)"), change(EventScriptAdded, "", "root", "backup")},
		{linuxLine("crontab", "(www-data) BEGIN EDIT (www-data)"), Event{}},

		// A restart and a reboot write these too: they are kept for the diary and are no alarm.
		{linuxLine("systemd", "Stopped rsyslog.service - System Logging Service."), change(EventSettings, "", "", "Stopped rsyslog.service - System Logging Service")},
		{linuxLine("systemd", "Stopped System Logging Service."), change(EventSettings, "", "", "Stopped System Logging Service")},
		{linuxLine("systemd", "Stopped auditd.service - Security Auditing Service."), change(EventSettings, "", "", "Stopped auditd.service - Security Auditing Service")},
		{linuxLine("systemd", "Stopped systemd-journald.service - Journal Service."), change(EventSettings, "", "", "Stopped systemd-journald.service - Journal Service")},
		{linuxLine("systemd", "Stopped nginx.service - A high performance web server."), Event{}},
		{linuxLine("auditd", "The audit daemon is exiting."), change(EventSettings, "", "", "The audit daemon is exiting")},

		{linuxLine("openvpn", "bob/203.0.113.9:51234 MULTI_sva: pool returned IPv4=10.8.0.6, IPv6=(Not enabled)"),
			Event{Type: EventSignin, OK: true, Class: ClassVPN, Account: "bob", From: ip, Assigned: netip.MustParseAddr("10.8.0.6")}},
		{linuxLine("ovpn-server", "bob/udp4:203.0.113.9:51234 MULTI_sva: pool returned IPv4=10.8.0.6, IPv6=(Not enabled)"),
			Event{Type: EventSignin, OK: true, Class: ClassVPN, Account: "bob", From: ip, Assigned: netip.MustParseAddr("10.8.0.6")}},
		{linuxLine("openvpn", "203.0.113.9:51234 TLS Auth Error: Auth Username/Password verification failed for peer"), Event{Type: EventSignin, Class: ClassVPN, From: ip}},
		{linuxLine("openvpn", "udp4:203.0.113.9:51234 SENT CONTROL [UNDEF]: 'AUTH_FAILED' (status=1)"), Event{}},
	} {
		for _, kind := range []string{"linux-rsyslog", "linux-journald"} {
			if got := set.Of(kind, c.line).Event; got != c.want {
				t.Errorf("%s %q:\n got %+v\nwant %+v", kind, c.line, got, c.want)
			}
		}
	}
	if set.Reads("linux-rsyslog") != ReadsChanges || set.Reads("windows") != ReadsChanges {
		t.Error("what is read by kind")
	}
}

// A Linux machine that was added as another kind of device, or as "other device", is still read: by the program that wrote the line.
func TestALinuxMachineIsReadWhateverItWasAddedAs(t *testing.T) {
	set := shippedEvents(t)
	attacker := netip.MustParseAddr("203.0.113.9")
	for _, kind := range []string{"syslog-generic", "cef-leef", "pihole", "nginx", "wazuh", "synology", "windows", "no-such-kind"} {
		for msg, want := range map[string]Event{
			"Failed password for root from 203.0.113.9 port 41000 ssh2":   {Type: EventSignin, Class: ClassServer, Account: "root", From: attacker},
			"Accepted password for root from 203.0.113.9 port 41000 ssh2": {Type: EventSignin, OK: true, Class: ClassServer, Account: "root", From: attacker},
		} {
			if got := set.Of(kind, linuxLine("sshd", msg)).Event; got != want {
				t.Errorf("%s %q: %+v", kind, msg, got)
			}
			// the same words from a program that repeats what a visitor sent are nobody's sign-in
			for _, program := range []string{"nginx", "app: sshd", "webapp"} {
				if got := set.Of(kind, linuxLine(program, msg)).Event; got.OK {
					t.Errorf("%s, %s says %q: %+v", kind, program, msg, got)
				}
			}
		}
		if got := set.Of(kind, linuxLine("sudo", "    anna : TTY=pts/0 ; PWD=/home/anna ; USER=root ; COMMAND=/usr/sbin/ufw disable")).Event; got.Type != EventAccessOpened {
			t.Errorf("%s sudo: %+v", kind, got)
		}
	}
}
