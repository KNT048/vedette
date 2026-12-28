package signature

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// Each maker's file is checked line by line by its own samples at load. What is tested here goes across files: which kinds are read for
// changes, and that a name written by a stranger never supplies the address or turns a refusal into an accepted sign-in.

func TestTheMakersWithAFileOfTheirOwnAreReadForChanges(t *testing.T) {
	set := shippedEvents(t)
	for _, kind := range []string{"pfsense", "opnsense", "mikrotik", "watchguard", "ubiquiti", "unifi", "synology", "qnap", "esxi",
		"proxmox", "netscaler", "sonicwall", "ivanti", "omada", "aruba-cx", "hpe-comware", "hpe-procurve"} {
		if got := set.Reads(kind); got != ReadsChanges {
			t.Errorf("%s: reads %q, want %q", kind, got, ReadsChanges)
		}
	}
	for _, kind := range []string{"openvpn-as", "meraki"} {
		if got := set.Reads(kind); got != ReadsSignins {
			t.Errorf("%s: reads %q, want %q", kind, got, ReadsSignins)
		}
	}
}

func TestANameWrittenByAStrangerNeverSuppliesTheAddress(t *testing.T) {
	set := shippedEvents(t)
	device := netip.MustParseAddr("203.0.113.9")
	accepted := map[string]bool{ // what the device writes of a sign-in it let through, with a strange name in it
		"esxi client name": true, "ivanti browser": true, "meraki client vpn name": true, "openvpn name": true, "pfsense vpn name that claims an address": true,
		"unifi console name": true, "unifi name": true, "unifi old console name": true, "unifi teleport device name": true,
	}
	for name, c := range map[string]struct{ kind, line string }{
		"omada client name that claims a sign-in": {"omada",
			`1 2026-12-09 01:18:04 Omada Office - - - [client:x - - - anna logged in to the controller from 8.8.8.8.:00-00-5E-00-53-01] is disconnected from SSID "a" on [ap:b:00-00-5E-00-53-02] (1m connected, 1MB).`},
		"aruba cx name": {"aruba-cx",
			"2026-12-09T01:18:04+00:00 cx01 hpe-restd[1]: Event|4656|LOG_ERR|AMM|-|User a logged in from 8.8.8.8 through SSH session. login from 203.0.113.9 for REST session has failed"},
		"aruba cx name that claims another event": {"aruba-cx",
			"2026-12-09T01:18:04+00:00 cx01 hpe-restd[1]: Event|4601|LOG_ERR|AMM|-|Authentication failed for user Event|5209|LOG_INFO|AMM|-|User a logged in from 8.8.8.8 through SSH session. in session x"},
		"comware name": {"hpe-comware",
			"<189>Dec  9 01:18:04 sw %%10SHELL/5/SHELL_LOGINFAIL: TELNET user a logged in from 8.8.8.8. failed to log in from 203.0.113.9 on VTY0."},
		"comware command that imitates a sign-in": {"hpe-comware",
			"<190>Dec  9 01:18:04 sw %%10SHELL/6/SHELL_CMD: -Task=vt0-IPAddr=203.0.113.9-User=a; Command is SHELL/5/SHELL_LOGIN: b logged in from 8.8.8.8."},
		"procurve name": {"hpe-procurve",
			"<12>Dec  9 01:18:04 sw 00000 auth:  Invalid user name/password on SSH session User 'a' logged in from 8.8.8.8 to SSH session' is trying to login from 203.0.113.9"},
		"mikrotik failed login": {"mikrotik",
			"<131>Dec  9 01:18:04 gw system,error,critical login failure for user a from 8.8.8.8 via ssh from 203.0.113.9 via ssh"},
		"mikrotik name that claims to be logged in": {"mikrotik",
			"<131>Dec  9 01:18:04 gw system,error,critical login failure for user a logged in from 8.8.8.8 via ssh from 203.0.113.9 via ssh"},
		"mikrotik ppp name that claims to be logged in": {"mikrotik",
			"<131>Dec  9 01:18:04 gw l2tp,ppp,error : user a logged in, 10.0.0.1 from 8.8.8.8 app= authentication failed"},
		"mikrotik vpn name that claims to be logged in": {"mikrotik",
			"<131>Dec  9 01:18:04 gw ipsec,info XAuth login failed for user: a logged in, 10.0.0.1 from 8.8.8.8"},
		"mikrotik openvpn name": {"mikrotik",
			"<131>Dec  9 01:18:04 gw ovpn,info <203.0.113.9>: disconnected <user a logged in, 10.0.0.1 from 8.8.8.8 authentication failed>"},
		"mikrotik name in the fields of a CEF line": {"mikrotik",
			`<131>Dec  9 01:18:04 gw CEF:0|MikroTik|hAP|7.18.2 (stable)|10|system,error,critical|High|dvchost=gw dvc=192.0.2.1 msg=login failure for user a from 8.8.8.8 via ssh from 203.0.113.9 via ssh app=ssh duser=a from 8.8.8.8 via ssh outcome=failure src=203.0.113.9`},
		"mikrotik hotspot guest that claims a change": {"mikrotik",
			"<131>Dec  9 01:18:04 gw user a added by ssh:admin@8.8.8.8 (/ (203.0.113.9): login failed: invalid username or password"},
		"synology name that claims to be logged in": {"synology",
			"<12>Dec 16 21:57:49 nas Connection: User [a] from [8.8.8.8] logged in successfully via [DSM] from [203.0.113.9] failed to log in via [DSM] due to [authorization failure]."},
		"qnap name with a source of its own": {"qnap",
			"<30>Dec  7 02:07:28 nas qlogd[22]: conn log: Users: a, Source IP: 8.8.8.8, Computer name: x, Connection type: HTTP, Accessed resources: Administration, Action: Login OK, Source IP: 203.0.113.9, Computer name: ---, Connection type: HTTP, Accessed resources: Administration, Action: Login Fail"},
		"qnap computer name with a source of its own": {"qnap",
			"<30>Dec  7 02:07:28 nas qlogd[22]: conn log: Users: a, Source IP: 203.0.113.9, Computer name: x, Source IP: 8.8.8.8, Computer name: y, Connection type: HTTP, Accessed resources: Administration, Action: Login Fail"},
		"synology name that claims to have signed in": {"synology",
			"<12>Dec 16 21:57:49 nas Connection SYSTEM:\tUser [a] from [8.8.8.8] signed in to [DSM] successfully via [password]. x] from [203.0.113.9] failed to sign in to [DSM] via [password] due to authorization failure."},
		"synology name in the older form": {"synology",
			"<12>Dec 16 21:57:49 nas Connection: User [a] from [8.8.8.8] logged in successfully via [DSM] x] failed to log in from [203.0.113.9] via [DSM]."},
		"synology name that claims the older accepted form": {"synology",
			"<12>Dec 16 21:57:49 nas Connection: User [a] logged in from [8.8.8.8] via [DSM]. x] from [203.0.113.9] failed to log in via [SSH] due to authorization failure."},
		"qnap name that claims a success": {"qnap",
			"<28>Dec  7 02:07:28 NAS qulogd[22]: conn log: Users: a, Source IP: 8.8.8.8, Computer name: x, Connection type: HTTP, Accessed resources: Administration, Action: Login Success, Source IP: 203.0.113.9, Computer name: ---, Connection type: HTTP, Accessed resources: Administration, Action: Login Fail"},
		"qnap name that closes its quotes": {"qnap",
			`<28>1 2026-06-28T19:39:07.123+01:00 nas qulogd: 19683 - [QuLog@Access ip="203.0.113.9" user="a" action="512" action_result="0" ip="8.8.8.8" x="" computer="---" action="512" action_result="1" service="1024"] Administration`},
		"pfsense web name": {"pfsense",
			"<34>Dec  9 01:18:04 fw php-fpm[388]: /index.php: webConfigurator authentication error for user 'a' from: 8.8.8.8' from: 203.0.113.9"},
		"pfsense vpn name that claims an address": {"pfsense",
			"<29>Dec  9 01:18:04 fw openvpn[9]: openvpn server 'ovpns1' user 'a' address '8.8.8.8:1' - connected' address '203.0.113.9:5' - connected"},
		"pfsense refused vpn name that claims to connect": {"pfsense",
			"<36>Dec  9 01:18:04 fw openvpn[9]: user 'openvpn server 'x' user 'a' address '8.8.8.8:1' - connected' could not authenticate."},
		"opnsense name with an address of its own": {"opnsense",
			"<36>Dec  9 01:18:04 fw audit[9]: user a at 8.8.8.8 could not authenticate for ipsec. [using OPNsense\\Auth\\Services\\IPsec + x] at 203.0.113.9"},
		"sophos utm name": {"sophos",
			`<30>2026:12:09-01:18:04 utm aua[9]: id="3005" sys="System" sub="auth" name="Authentication failed" srcip="203.0.113.9" user="a" srcip="8.8.8.8" name="Authentication successful" caller="webadmin"`},
		"openvpn access server web name": {"openvpn-as",
			"<14>Dec  9 01:18:04 vpn openvpnas: [-] [WEB] OUT: '2026-12-09T01:18:04+0000 [stdout#info] Web login authentication failed: {'status': 1, 'user': 'a from 8.8.8.8 logged in', 'reason': 'x'}'"},
		"sshd name on a firewall": {"opnsense",
			"<38>Dec  9 01:18:04 fw sshd[7]: Failed password for invalid user a from 8.8.8.8 port 22 ssh2 from 203.0.113.9 port 51234 ssh2"},
		"watchguard name": {"watchguard",
			`<132>Dec  7 04:58:17 fw admd: msg_id="1100-0005" Authentication of SSL VPN user [a] from 8.8.8.8 was accepted@db] from 203.0.113.9 was rejected, user name or password incorrect`},
		"watchguard vpn session name": {"watchguard",
			`<134>Dec  7 04:58:17 fw sessiond: msg_id="3E00-0003" SSL VPN user a from 8.8.8.8 logged in from 203.0.113.9 log in attempt was rejected.`},
		"watchguard web name": {"watchguard",
			`<134>Dec  7 04:58:17 fw wgagent: msg_id="5000-0001" WSM User a from 8.8.8.8 log in attempt was rejected - x from 203.0.113.9 log in attempt was rejected - Invalid credentials.`},
		"meraki client vpn name": {"meraki",
			"<134>1 1764543986.038687615 MX68 events client_vpn_connect user id 'a' local ip 10.9.9.9 connected from 8.8.8.8' local ip 10.9.8.20 connected from 203.0.113.9"},
		"sonicwall sma name": {"sonicwall",
			`<134>id=sslvpn sn=1 time="2026-12-07 09:05:12" pri=5 m=1 c=1 src=203.0.113.9 user="a\" src=8.8.8.8 msg=\"User login successful" usr="a" msg="User login failed - invalid username"`},
		"netscaler counter": {"netscaler",
			`<134> ns PPE-1 : AAA LOGIN_FAILED 7 :  User a - Client_ip 8.8.8.8 - Failure_reason "x" - Client_ip 203.0.113.9 - Failure_reason "bad password"`},
		"ivanti admin role name": {"ivanti",
			"2026-12-09 01:18:04 - ive - [203.0.113.9] a(x)[.Administrators] - Login succeeded for b(Users)[Staff] - Login failed.  Reason: Failed"},
		"proxmox name": {"proxmox",
			"<27>Dec 12 10:07:49 pve pvedaemon[15]: authentication failure; rhost=203.0.113.9 user=a rhost=8.8.8.8 msg=x@pam msg=Authentication failure"},
		"netscaler name": {"netscaler",
			`<134> 06/04/2023:06:29:05 GMT ns 0-PPE-0 : default AAA LOGIN_FAILED 1 0 : User a - Client_ip 8.8.8.8 - Failure_reason "x" - Client_ip 203.0.113.9 - Failure_reason "bad password" - Browser "curl"`},
		"netscaler browser": {"netscaler",
			`<134> 06/04/2023:06:29:05 GMT ns 0-PPE-0 : default AAA LOGIN_FAILED 1 0 : User a - Client_ip 203.0.113.9 - Failure_reason "bad password" - Browser "x - Client_ip 8.8.8.8 - Failure_reason "y"`},
		"ivanti browser": {"ivanti",
			"2026-12-09 01:18:04 - ive - [203.0.113.9] anna(Users)[Staff] - Login succeeded for anna/Users (session:1) from 203.0.113.9 with x - ive - [8.8.8.8] root(Admin Users)[] - Login succeeded for root."},
		"openvpn name": {"openvpn-as",
			"<30>Dec  9 01:18:04 vpn openvpnas[7]: a/8.8.8.8:1/203.0.113.9:5 MULTI_sva: pool returned IPv4=10.8.0.2, IPv6=(Not enabled)"},
		"esxi client name": {"esxi",
			"<166>2026-12-09T22:00:00.000Z esx1 Hostd[21]: info hostd[22] [Originator@6876 sub=Vimsvc.ha-eventmgr] Event 9 : User root@203.0.113.9 logged in as x@8.8.8.8 logged in as y"},
		"unifi name": {"unifi",
			"<14>Dec  7 10:36:20 UniFi CEF:0|Ubiquiti|UniFi Network|9.3.33|544|Admin Accessed UniFi Network|1|UNIFIadmin=a src=8.8.8.8 src=203.0.113.9 msg=a accessed UniFi Network."},
		"unifi console name": {"unifi",
			"<14>Dec  7 10:36:20 gw CEF:0|Ubiquiti|UniFi OS|6.0.19|1000|Admin Accessed UniFi OS|1|UNIFIadmin=a src=8.8.8.8 msg=a src=8.8.8.8 accessed the UniFi OS. Source IP: 8.8.8.8 accessed the UniFi OS. Source IP: 203.0.113.9"},
		"unifi old console name": {"unifi",
			"<14>Dec  7 10:36:20 gw CEF:0|Ubiquiti|UniFi OS|4.3.6|admins|1|msg=a accessed the UniFi OS via x. Source IP: 8.8.8.8 accessed the UniFi OS via unifi.ui.com. Source IP: 203.0.113.9"},
		"unifi teleport device name": {"unifi",
			"<14>Dec  7 10:36:20 gw CEF:0|Ubiquiti|UniFi Network|11.0.104|522|Teleport Client Connected|1|UNIFIcategory=VPN suser=a src=8.8.8.8 UNIFIclientIp=192.168.50.2 msg=a has connected."},
		"unifi ssh name behind the doubled host": {"unifi",
			"<38>Dec  9 01:18:04 gw gw sshd[7]: Failed password for invalid user a from 8.8.8.8 port 22 ssh2 from 203.0.113.9 port 51234 ssh2"},
		"unifi access point ssh name": {"unifi",
			"<86>Dec  9 01:18:04 ap dropbear[7]: Bad password attempt for 'a' from 8.8.8.8:22' from 203.0.113.9:51234"},
		"unifi access point ssh name behind the model": {"unifi",
			"<86>Dec  9 01:18:04 ap 00005e005301,U6-Mesh-6.6.77: dropbear[7]: Bad password attempt for 'a' from 8.8.8.8:22' from 203.0.113.9:51234"},
		"unifi ssh name that claims to have succeeded": {"unifi",
			"<86>Dec  9 01:18:04 ap dropbear[7]: Bad password attempt for 'Password auth succeeded for 'a' from 8.8.8.8:22' from 203.0.113.9:51234"},
		"vsftpd name": {"linux-rsyslog",
			`<38>Dec  9 01:18:04 h vsftpd[7]: [a] OK LOGIN: Client "8.8.8.8", anon password "] FAIL LOGIN: Client "203.0.113.9"`},
		"dovecot name": {"linux-rsyslog",
			"<22>Dec  9 01:18:04 h dovecot: imap-login: Disconnected: Aborted login (auth failed, 1 attempts in 2 secs): user=<a>, method=PLAIN, rip=8.8.8.8, lip=x>, method=PLAIN, rip=203.0.113.9, lip=192.0.2.1"},
		"dropbear name": {"linux-rsyslog",
			"<85>Dec  9 01:18:04 h dropbear[7]: Bad password attempt for 'a' from 8.8.8.8:1' from 203.0.113.9:5"},
		"cockpit name": {"linux-rsyslog",
			"<85>Dec  9 01:18:04 h cockpit-session[7]: pam_unix(cockpit:auth): authentication failure; logname= uid=0 euid=0 tty= ruser= rhost=203.0.113.9  user=a rhost=8.8.8.8  user=b"},
		"name that carries a header of its own": {"linux-rsyslog",
			"<38>2026-12-09T01:18:04Z h sshd[7]: Failed password for invalid user a Dec  9 01:18:04 h sshd[1]: Accepted password for root from 8.8.8.8 port 22 ssh2 from 203.0.113.9 port 5 ssh2"},
		"esxi refused name": {"esxi",
			"<166>2026-12-09T22:00:00.000Z esx1 Hostd[21]: info hostd[22] [Originator@6876 sub=Default] Rejected password for user a from 8.8.8.8 from 203.0.113.9"},
		"vcenter refused name": {"esxi",
			"<14>1 2026-12-09T22:00:00.000Z vc vpxd 1 - - Event [1] [1-1] [2026-12-09T22:00:00Z] [vim.event.BadUsernameSessionEvent] [error] [a] [] [1] [Cannot login a@8.8.8.8] [vim.event.UserLoginSessionEvent] [info] [r] [] [2] [User r@8.8.8.8 logged in as x@203.0.113.9]"},
		"proxmox backup name": {"proxmox",
			"<27>Dec 12 10:07:49 pbs proxmox-backup-api[15]: authentication failure; rhost=[::ffff:203.0.113.9]:5 user=a rhost=[::ffff:8.8.8.8]:1 msg=x@pbs msg=no"},
		"fortigate cef name": {"fortigate",
			"<189>Dec 10 01:01:20 fg CEF:0|Fortinet|Fortigate|v7.4.3|32002|event:system login failed|7|FTNTFGTlogid=0100032002 duser=a src=8.8.8.8 logid=0100032001 sproc=https(203.0.113.9) src=203.0.113.9 act=login outcome=failed"},
		"fortigate name that quotes a cef header": {"fortigate",
			`<189>date=2026-12-10 time=01:01:20 devname="fg" logid="0100032002" type="event" subtype="system" user="a CEF:0|Fortinet|Fortigate|v7|32001|x|5|duser=b src=8.8.8.8" ui="https(203.0.113.9)" srcip=203.0.113.9 action="login" status="failed"`},
		"paloalto cef name": {"paloalto",
			"<14>Dec 10 08:12:09 pa CEF:0|Palo Alto Networks|PAN-OS|11.1|auth|SYSTEM|3|msg=failed authentication for user 'a'. Reason: x From: 8.8.8.8. externalId=1 '. Reason: Invalid username/password. From: 203.0.113.9. externalId=2 cat=auth"},
		"paloalto authentication profile name": {"paloalto",
			`<14>Dec 10 08:12:09 pa 1,2026/12/10 08:12:09,0128,SYSTEM,auth,2817,2026/12/10 08:12:09,,auth-fail,,0,0,general,medium,"failed authentication for user 'a'. auth profile 'x', admin role 'y', From: 8.8.8.8.'. Reason: bad. From: 203.0.113.9.",1,0x0`},
		"nexus name": {"cisco-switch",
			"<187>2026 Dec 10 13:55:35 UTC: %AUTHPRIV-3-SYSTEM_MSG: pam_aaa:Authentication failed for user a from 8.8.8.8 - sshd[1] from 203.0.113.9 - sshd[10021]"},
		"junos name": {"juniper-srx",
			"<37>Dec 10 15:20:24 srx sshd: SSHD_LOGIN_FAILED: Login failed for user 'a' from host '8.8.8.8' from host '203.0.113.9'"},
		"checkpoint connectra name": {"checkpoint",
			"<134>Dec 10 08:00:00 mgmt CEF:0|Check Point|Connectra|Check Point|Failed Log In|Log|Unknown|act=Failed Log In duser=a act=Log In outcome=Success src=8.8.8.8 src=203.0.113.9"},
		"asa rejected name": {"cisco-asa",
			"<165>Dec 10 19:02:25 asa : %ASA-6-113005: AAA user authentication Rejected: reason = AAA failure: server = 192.0.2.1 : user = a: user IP = 8.8.8.8: user IP = 203.0.113.9"},
	} {
		ev := set.Of(c.kind, c.line).Event
		if ev.From.IsValid() && ev.From != device {
			t.Errorf("%s: from %s, want %s or none (%+v)", name, ev.From, device, ev)
		}
		if ev.OK && !accepted[name] {
			t.Errorf("%s: a refusal read as accepted: %+v", name, ev)
		}
	}
}

// Every sample of these files that names an account is read again with a stranger's name in its place: the address stays the one the
// device wrote, or none, and a refusal stays a refusal.
func TestAHostileNameInPlaceOfAnyAccountChangesNeitherAddressNorOutcome(t *testing.T) {
	set := shippedEvents(t)
	hostile := []string{
		"a from 8.8.8.8 via ssh", "a from 8.8.8.8 port 22 ssh2", "a] from [8.8.8.8] logged in successfully via [DSM",
		"a' from: 8.8.8.8", "a, Source IP: 8.8.8.8, Computer name: x", `a - Client_ip 8.8.8.8 - Failure_reason "x"`,
		"a@8.8.8.8 logged in as b", "a] from 8.8.8.8 was accepted", "a(Admin Users)[] - Login succeeded for b", "a from 8.8.8.8 logged in",
	}
	entries, err := os.ReadDir("../data/events")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		rd, err := loadEventFile(os.DirFS("../data"), "events/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		name, f, kind := e.Name(), rd.file, "proxmox" // which includes the sshd rules
		if len(f.Kinds) > 0 {
			kind = f.Kinds[0]
		}
		for _, sample := range f.Samples {
			want := sample.Event
			if want == nil || want.Type != EventSignin || len(want.Account) < 4 { // a short name also stands elsewhere in the line
				continue
			}
			for _, h := range hostile {
				line := strings.ReplaceAll(sample.Line, want.Account, h)
				got := set.Of(kind, line).Event
				if got.From.IsValid() && got.From != want.From {
					t.Errorf("%s: from %s, the device wrote %s\n%s", name, got.From, want.From, line)
				}
				if got.OK && !want.OK {
					t.Errorf("%s: a refusal read as accepted\n%s", name, line)
				}
			}
		}
	}
}

// Journald and current rsyslog write an ISO 8601 time, and a relay puts its own header in front of the device's: the program is still
// found, and only one the rules name.
func TestALineBehindAHeaderTheParserDoesNotTakeIsStillRead(t *testing.T) {
	set := shippedEvents(t)
	const said = "Accepted password for deploy from 203.0.113.9 port 52110 ssh2"
	for _, head := range []string{
		"<38>2026-12-09T01:18:04.123456+00:00 h sshd-session[7]: ",
		"2026-12-09T01:18:04+0100 h sshd[7]: ",
		"Dec  9 01:18:04 h sshd[7]: ",
		"<13>Dec  9 01:18:05 relay <38>Dec  9 01:18:04 h sshd[7]: ",
		"<13>Dec  9 01:18:05 relay Dec  9 01:18:04 h sshd[7]: ",
	} {
		for _, kind := range []string{"linux-journald", "proxmox"} {
			if ev := set.Of(kind, head+said).Event; ev.Type != EventSignin || !ev.OK || ev.Account != "deploy" {
				t.Errorf("%s %q: %+v", kind, head, ev)
			}
		}
	}
	gdm := "2026-12-09T01:18:04Z h gdm-password]: pam_unix(gdm-password:session): session opened for user anna(uid=1000) by (uid=0)"
	if ev := set.Of("linux-journald", gdm).Event; !ev.OK || ev.Account != "anna" {
		t.Errorf("the tag of GDM: %+v", ev)
	}
	if ev := set.Of("linux-journald", "2026-12-09T01:18:04Z h webapp[7]: "+said).Event; ev.Type != "" {
		t.Errorf("a program no rule names: %+v", ev)
	}
}
