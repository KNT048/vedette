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

func TestTheGeneralReaderReadsSignInsInWordsTheMakersShare(t *testing.T) {
	set := generalSet(t)
	from := netip.MustParseAddr("45.9.1.1")
	for line, want := range map[string]Event{
		`<14>Dec 25 08:00:00 h app: Login failed for user bob from 45.9.1.1`:            {Type: EventSignin, Class: ClassOther, Account: "bob", From: from, General: true},
		`<14>Dec 25 08:00:00 h app: user="bob" admin login successful srcip="45.9.1.1"`: {Type: EventSignin, OK: true, Class: ClassAdmin, Account: "bob", From: from, General: true},
		`<14>Dec 25 08:00:00 h app: VPN authentication succeeded, user=bob 45.9.1.1`:    {Type: EventSignin, OK: true, Class: ClassVPN, Account: "bob", From: from, General: true},
		`<14>Dec 25 08:00:00 h app: wrong password: invalid login from 45.9.1.1`:        {Type: EventSignin, Class: ClassOther, From: from, General: true},
		`<14>Dec 25 08:00:00 h app: login failed from 45.9.1.1 to 10.0.0.1`:             {},
		`<14>Dec 25 08:00:00 h app: login failed for user bob`:                          {},
		`<14>Dec 25 08:00:00 h app: login failed from 127.0.0.1`:                        {},
		`<14>Dec 25 08:00:00 h app: settings saved by 45.9.1.1`:                         {},
	} {
		if got := set.Of("syslog-generic", line).Event; got != want {
			t.Errorf("%q: %+v", line, got)
		}
	}
	if set.Reads("syslog-generic") != ReadsSignins || set.Reads("aruba-cx") != ReadsSignins || set.Reads("apache") != ReadsNone || set.Reads("linux-rsyslog") != ReadsChanges {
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
