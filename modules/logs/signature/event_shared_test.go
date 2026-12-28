package signature

import (
	"net/netip"
	"testing"
)

// generalSet has no event rules of any kind: only the shared readers.
func generalSet(t *testing.T) *Set { return shippedEvents(t) }

func TestTheSharedReadersDoNotBelieveHostileLines(t *testing.T) {
	set := generalSet(t)
	lines := []string{
		`Invalid user logged in from 45.9.1.1 port 51234`,
		`<38>Dec 25 08:00:00 h sshd[1]: Invalid user logged in from 45.9.1.1 port 51234`,
		`45.9.1.1 - - [25/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "login successful user=admin"`,
		`45.9.1.1 - - [25/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "login failed"`,
		`<14>Dec 25 08:00:00 h nginx: login successful user=admin from 45.9.1.1`,
		`<14>Dec 25 08:00:00 h app: user a from 8.8.8.8 login failed from 45.9.1.1`,
		`<14>Dec 25 08:00:00 h app: "unbalanced login successful user=admin from 45.9.1.1`,
		`<14>Dec 25 08:00:00 h app: user bob not logged in from 45.9.1.1`,
	}
	for _, kind := range []string{"syslog-generic", "cef-leef", "apache", "linux-rsyslog"} {
		for _, line := range lines {
			e := set.Of(kind, line).Event
			if e.Type == EventSignin && e.OK {
				t.Errorf("%s: accepted sign-in from %q: %+v", kind, line, e)
			}
		}
	}
	for _, kind := range []string{"apache", "linux-rsyslog", "windows", "squid", "bind", "postfix", "suricata", "synology"} {
		if e := set.Of(kind, `<14>Dec 25 08:00:00 h app: login failed for user bob from 45.9.1.1`).Event; e.Type != "" {
			t.Errorf("%s: the general reader ran: %+v", kind, e)
		}
	}
}

// Whom a line of an unknown maker is about: the one computer of the office that the device itself names, never one in a stranger's words.
func TestTheComputerALineOfAnUnknownDeviceIsAbout(t *testing.T) {
	set := generalSet(t)
	for line, want := range map[string]string{
		`<134>Dec 15 15:12:00 gw edgewall: cat=flow act=carried way=lan>wan proto=tcp from=10.30.10.23:50211 to=34.249.201.17:443 policy="lan-out"`: "10.30.10.23",
		`<133>Dec 16 15:22:00 gw edgewall: cat=tunnel act=raised peer="lotte-laptop" from=49.228.116.84:43649 inner=10.30.90.2 proto=wireguard`:     "10.30.90.2",
		`<134>Dec 16 15:50:40 gw edgewall: cat=flow way=vpn>lan from=10.30.90.2:33574 to=10.30.10.5:445`:                                            "10.30.90.2",
		`<134>Dec 16 15:50:40 gw fw: PASS outside:34.2.2.2/443 inside:10.30.10.5/51000`:                                                             "10.30.10.5",
		`<134>Dec 16 15:50:40 gw fw: PASS 10.30.90.2 10.30.10.5`:                                                                                    "", // two, and nothing says which
		`<134>Dec 16 15:50:40 gw fw: PASS 34.2.2.2 -> 45.9.1.1`:                                                                                     "",
		`<134>Dec 16 15:50:40 gw fw: rule changed comment="was for 10.0.0.5 last year"`:                                                             "",
		`<134>Dec 16 15:50:40 gw fw: "unbalanced from=10.0.0.5`:                                                                                     "",
		`45.9.1.1 - - [25/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "from=10.0.0.5"`:                                                     "",
		`<134>Dec 16 15:50:40 gw nginx: from=10.0.0.5`:                                                                                              "",
		`<134>Dec 16 15:50:40 gw fw: firmware 110.0.0.52.7`:                                                                                         "",
	} {
		got := ""
		if a := set.InsideOf("syslog-generic", line); a.IsValid() {
			got = a.String()
		}
		if got != want {
			t.Errorf("%q, want %q: %s", got, want, line)
		}
	}
	// Hosts and servers repeat what strangers send them.
	for _, kind := range []string{"linux-rsyslog", "apache", "windows", "qnap"} {
		if a := set.InsideOf(kind, `<14>Dec 25 08:00:00 h app: from=10.0.0.5`); a.IsValid() {
			t.Errorf("%s: %v", kind, a)
		}
	}
}

func TestTheGeneralReaderReadsSignInsInWordsTheMakersShare(t *testing.T) {
	set := generalSet(t)
	from := netip.MustParseAddr("45.9.1.1")
	for line, want := range map[string]Event{
		`<14>Dec 25 08:00:00 h app: Login failed for user bob from 45.9.1.1`:                                                                    {Type: EventSignin, Class: ClassOther, Account: "bob", From: from, General: true},
		`<14>Dec 25 08:00:00 h app: user="bob" admin login successful srcip="45.9.1.1"`:                                                         {Type: EventSignin, OK: true, Class: ClassAdmin, Account: "bob", From: from, General: true},
		`<14>Dec 25 08:00:00 h app: VPN authentication succeeded, user=bob 45.9.1.1`:                                                            {Type: EventSignin, OK: true, Class: ClassVPN, Account: "bob", From: from, General: true},
		`<14>Dec 25 08:00:00 h app: wrong password: invalid login from 45.9.1.1`:                                                                {Type: EventSignin, Class: ClassOther, From: from, General: true},
		`<14>Dec 25 08:00:00 h app: login failed from 45.9.1.1 to 10.0.0.1`:                                                                     {},
		`<14>Dec 25 08:00:00 h app: login failed for user bob`:                                                                                  {},
		`<14>Dec 25 08:00:00 h app: login failed from 127.0.0.1`:                                                                                {},
		`<14>Dec 25 08:00:00 h app: settings saved by 45.9.1.1`:                                                                                 {},
		`<14>Dec 25 08:00:00 h <133006> <6069> <ERRS> <ctl01 10.33.17.8>  User admin Failed Authentication (Processing USER_REQUEST on UserDB)`: {},
	} {
		if got := set.Of("syslog-generic", line).Event; got != want {
			t.Errorf("%q: %+v", line, got)
		}
	}
	if set.Reads("syslog-generic") != ReadsSignins || set.Reads("draytek") != ReadsSignins || set.Reads("apache") != ReadsNone || set.Reads("linux-rsyslog") != ReadsChanges {
		t.Error("what is read by kind")
	}
}

func TestTheSessionReaderReadsAnAddressHandedOutAndTheEndOfASession(t *testing.T) {
	set := generalSet(t)
	pool := netip.MustParseAddr("10.81.234.6")
	for line, want := range map[string]Event{
		`<166>x: %ASA-4-722051: Group <g> User <bob> IP <45.9.1.1> IPv4 Address <10.81.234.6> assigned`: {Type: EventSession, Account: "bob", Assigned: pool, From: netip.MustParseAddr("45.9.1.1"), General: true},
		`<14>x: virtual ip 10.81.234.6 for user=bob`:                                                    {Type: EventSession, Account: "bob", Assigned: pool, General: true},
		`<14>x: SSL VPN tunnel-down user=bob`:                                                           {Type: EventSignout, Account: "bob", General: true},
		`<14>x: VPN user 'bob' disconnected`:                                                            {Type: EventSignout, Account: "bob", General: true},
		`<14>x: DHCP assigned address 10.81.234.6 to user=bob`:                                          {},
		`<14>x: virtual ip 8.8.8.8 for user=bob`:                                                        {},
		`<14>x: virtual ip 10.81.234.6`:                                                                 {},
		`<14>x: client disconnected user=bob`:                                                           {},
		`<14>x: user_name=bob leased_ip="10.81.234.6" message="SSL VPN user 'bob' disconnected"`:        {},
		`<14>x: request "assigned address 10.81.234.6 user=bob" denied`:                                 {},
	} {
		if got := set.Of("zyxel", line).Event; got != want {
			t.Errorf("%q: %+v", line, got)
		}
	}
	if e := set.Of("linux-rsyslog", `<14>x: VPN user 'bob' disconnected`).Event; e.Type != "" {
		t.Errorf("a Linux host is no subject of the session reader: %+v", e)
	}
}

// A kind with rules of its own is read by them alone: its web log lines and the addresses in them are a visitor's words.
func TestAWebAddressIsNeverASessionOrASignOut(t *testing.T) {
	set := generalSet(t)
	lines := []string{
		`<134>1 1764543986.0 MX84 urls src=192.168.1.5:63735 dst=69.58.188.40:80 mac=00:00:5E:00:53:01 request: GET http://evil.example/vpn/a?user=ceo&assigned=10.0.0.9`,
		`<134>1 1764543986.0 MX84 urls src=192.168.1.5:63735 dst=69.58.188.40:80 request: GET http://evil.example/vpn/logout?user=admin`,
		`<164>Dec 25 2026 10:00:00 asa : %ASA-5-304001: 192.168.1.5 Accessed URL 69.58.188.40:/vpn/logout?user=admin&assigned=10.0.0.9`,
		`<14>Dec 25 08:00:00 h nginx: 45.9.1.1 - - [25/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 12 "http://x.example/vpn?user=ceo&assigned=10.0.0.9" "x"`,
		`<14>Dec 25 08:00:00 h app: blocked url=/vpn/logout?user=admin from 45.9.1.1`,
		`<14>Dec 25 08:00:00 h app: blocked http://x.example/vpn/logout user=admin`,
		`<14>Dec 25 08:00:00 h app: 45.9.1.1 GET "/vpn?user=ceo&assigned=10.0.0.9" HTTP/1.1`,
	}
	for _, kind := range []string{"meraki", "cisco-asa", "sonicwall", "pfsense", "syslog-generic", "cef-leef", "huawei", "zyxel", "draytek", "omada"} {
		for _, line := range lines {
			if e := set.Of(kind, line).Event; e.Type == EventSession || e.Type == EventSignout || e.Assigned.IsValid() {
				t.Errorf("%s: %+v from %q", kind, e, line)
			}
		}
	}
}

func TestARefusalIsNotAcceptedBecauseOfItsName(t *testing.T) {
	set := generalSet(t)
	for _, line := range []string{
		`web: Bad password for user 'logged in' from 45.9.1.1`,
		`web: Authentication for user 'signed in' did not work from 45.9.1.1`,
		`web: user="logged in" rejected-by-policy 45.9.1.1`,
		`web: Unknown user x signed in from 45.9.1.1`,
		`web: Authentication error: no such user admin logged in from 45.9.1.1`,
		`web: password mismatch, login ok for nobody 45.9.1.1`,
		`web: account=login-ok 45.9.1.1 authentication`,
	} {
		for _, kind := range []string{"syslog-generic", "draytek", "zyxel", "omada"} {
			if e := set.Of(kind, `<14>Dec 25 08:00:00 h `+line).Event; e.Type == EventSignin && e.OK {
				t.Errorf("%s: accepted from %q: %+v", kind, line, e)
			}
		}
	}
	got := set.Of("zyxel", `<14>Dec 25 08:00:00 h web: Admin user 'anna' logged in from 45.9.1.1`).Event
	if got.Type != EventSignin || !got.OK || got.Account != "anna" {
		t.Errorf("an accepted one: %+v", got)
	}
}

func TestAChangeIsNamedByTheWordsOfItsObject(t *testing.T) {
	for object, want := range map[string]Event{
		"Access rule comment changed":       {Type: EventSettings},
		"configuration backup downloaded":   {Type: EventConfigExported},
		"Syslog server 10.0.0.1 deleted":    {Type: EventLoggingOff, Action: ActionRemoved},
		"logging host 10.0.0.1 added":       {Type: EventLoggingOff, Action: ActionAdded},
		"remote logging disabled":           {Type: EventLoggingOff, Action: ActionOff},
		"log server changed":                {Type: EventLoggingOff, Action: ActionChanged},
		"DNS server changed":                {Type: EventMgmtChanged, Action: ActionDNS},
		"SSH access enabled":                {Type: EventMgmtChanged, Action: ActionManage},
		"Scheduler nightly added":           {Type: EventScriptAdded},
		"Scheduler nightly removed":         {Type: EventSettings},
		"Port forwarding rule added":        {Type: EventAccessOpened, Action: ActionAdded},
		"Edit firewall.vip mail":            {Type: EventAccessOpened, Action: ActionChanged},
		"set: [security nat destination x]": {Type: EventAccessOpened},
		"port forward deleted":              {Type: EventSettings},
		"user account bob added":            {Type: EventAccountAdded, Admin: true},
		"DHCP static lease added":           {Type: EventSettings},
		"Address object Printer-2 modified": {Type: EventSettings},
	} {
		e := Event{Type: EventSettings, Object: object}
		changeType(&e)
		want.Object = object
		if e != want {
			t.Errorf("%q: %+v", object, e)
		}
	}
}
