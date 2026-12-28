package signature

import (
	"encoding/json"
	"io/fs"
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
		"proxmox", "netscaler"} {
		if got := set.Reads(kind); got != ReadsChanges {
			t.Errorf("%s: reads %q, want %q", kind, got, ReadsChanges)
		}
	}
	for _, kind := range []string{"openvpn-as", "ivanti"} {
		if got := set.Reads(kind); got != ReadsSignins {
			t.Errorf("%s: reads %q, want %q", kind, got, ReadsSignins)
		}
	}
	// No public description of these formats could be confirmed: the general reader reads their sign-ins.
	for _, kind := range []string{"omada", "aruba-cx", "hpe-procurve", "hpe-comware"} {
		if got := set.Reads(kind); got != ReadsSignins {
			t.Errorf("%s: reads %q, want %q", kind, got, ReadsSignins)
		}
	}
}

func TestANameWrittenByAStrangerNeverSuppliesTheAddress(t *testing.T) {
	set := shippedEvents(t)
	device := netip.MustParseAddr("203.0.113.9")
	for name, c := range map[string]struct{ kind, line string }{
		"mikrotik failed login": {"mikrotik",
			"<131>Dec  9 01:18:04 gw system,error,critical login failure for user a from 8.8.8.8 via ssh from 203.0.113.9 via ssh"},
		"mikrotik name that claims to be logged in": {"mikrotik",
			"<131>Dec  9 01:18:04 gw system,error,critical login failure for user a logged in from 8.8.8.8 via ssh from 203.0.113.9 via ssh"},
		"synology name that claims to be logged in": {"synology",
			"<12>Dec 16 21:57:49 nas Connection: User [a] from [8.8.8.8] logged in successfully via [DSM] from [203.0.113.9] failed to log in via [DSM] due to [authorization failure]."},
		"qnap name with a source of its own": {"qnap",
			"<30>Dec  7 02:07:28 nas qlogd[22]: conn log: Users: a, Source IP: 8.8.8.8, Computer name: x, Connection type: HTTP, Accessed resources: Administration, Action: Login OK, Source IP: 203.0.113.9, Computer name: ---, Connection type: HTTP, Accessed resources: Administration, Action: Login Fail"},
		"qnap computer name with a source of its own": {"qnap",
			"<30>Dec  7 02:07:28 nas qlogd[22]: conn log: Users: a, Source IP: 203.0.113.9, Computer name: x, Source IP: 8.8.8.8, Computer name: y, Connection type: HTTP, Accessed resources: Administration, Action: Login Fail"},
		"pfsense web name": {"pfsense",
			"<34>Dec  9 01:18:04 fw php-fpm[388]: /index.php: webConfigurator authentication error for user 'a' from: 8.8.8.8' from: 203.0.113.9"},
		"sshd name on a firewall": {"opnsense",
			"<38>Dec  9 01:18:04 fw sshd[7]: Failed password for invalid user a from 8.8.8.8 port 22 ssh2 from 203.0.113.9 port 51234 ssh2"},
		"watchguard name": {"watchguard",
			`<132>Dec  7 04:58:17 fw admd: msg_id="1100-0005" Authentication of SSL VPN user [a] from 8.8.8.8 was accepted@db] from 203.0.113.9 was rejected, user name or password incorrect`},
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
	} {
		ev := set.Of(c.kind, c.line).Event
		if ev.From.IsValid() && ev.From != device {
			t.Errorf("%s: from %s, want %s or none (%+v)", name, ev.From, device, ev)
		}
		refused := name != "ivanti browser" && name != "openvpn name" && name != "esxi client name" && name != "unifi name"
		if refused && ev.OK {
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
	for _, name := range []string{"sshd", "openvpn-as", "pfsense", "mikrotik", "watchguard", "unifi", "synology", "qnap", "esxi", "proxmox",
		"netscaler", "ivanti"} {
		raw, err := fs.ReadFile(os.DirFS("../data/events"), name+".json")
		if err != nil {
			t.Fatal(err)
		}
		var f EventFile
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatal(err)
		}
		var kind string
		if len(f.Kinds) > 0 {
			kind = f.Kinds[0]
		} else {
			kind = "proxmox" // includes the sshd rules
		}
		for _, sample := range f.Samples {
			want := sample.Event
			if want == nil || len(want.Account) < 3 { // one or two letters also stand elsewhere in the line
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
