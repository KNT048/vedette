package observe_test

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/observe"
)

func TestValidSourceAndField(t *testing.T) {
	for _, s := range []observe.Source{observe.Manual, observe.Agent, observe.SNMP, observe.Nmap, observe.Scan, observe.Passive} {
		if !observe.ValidSource(s) {
			t.Errorf("source %q should be valid", s)
		}
	}
	for _, s := range []observe.Source{"", "MANUAL", "telepathy"} {
		if observe.ValidSource(s) {
			t.Errorf("source %q should be invalid", s)
		}
	}
	for _, f := range []observe.Field{observe.Hostname, observe.MAC, observe.Vendor, observe.Model, observe.OS, observe.Kind} {
		if !observe.ValidField(f) {
			t.Errorf("field %q should be valid", f)
		}
	}
	if observe.ValidField("ip") || observe.ValidField("") {
		t.Error("ip is a hint, not a field")
	}
	for _, f := range []observe.Field{observe.SelfIP, observe.StatedIP, observe.IntendedIP} {
		if !observe.ValidField(f) || !observe.AddressField(f) {
			t.Errorf("field %q should be a valid address claim", f)
		}
	}
	if observe.AddressField(observe.Hostname) || observe.AddressField(observe.MAC) {
		t.Error("an attribute is no address claim")
	}
}

// One rule for the value of an address claim, on the sensor's side and the inventory's: an address a host can hold.
func TestClaimableAddr(t *testing.T) {
	for v, want := range map[string]bool{
		"192.168.10.5": true, "10.0.0.1": true, "100.64.1.2": true, "203.0.113.7": true,
		"169.254.10.20": false, "169.254.0.1": false, "0.1.2.3": false, "127.0.0.1": false, "224.0.0.251": false,
		"239.255.255.250": false, "255.255.255.255": false, "240.0.0.1": false, "0.0.0.0": false,
		"::ffff:192.168.10.5": false, "fe80::1": false, "2001:db8::1": false,
	} {
		if got := observe.ClaimableAddr(netip.MustParseAddr(v)); got != want {
			t.Errorf("%s: %v, want %v", v, got, want)
		}
	}
}

// ErrRejected carries the index of the refused item and still lets errors.Is see the reason.
func TestErrRejectedCarriesTheIndexAndTheReason(t *testing.T) {
	t.Parallel()
	reason := errors.New("value must be printable")
	err := fmt.Errorf("record: %w", &observe.ErrRejected{Index: 7, Err: reason})
	var rej *observe.ErrRejected
	if !errors.As(err, &rej) || rej.Index != 7 || !errors.Is(err, reason) {
		t.Errorf("err = %v", err)
	}
	if rej.Error() != reason.Error() {
		t.Errorf("message %q", rej.Error())
	}
}

// An ErrRejected without a reason prints (sensor-passive logs every refusal it gets from a Sink).
func TestErrRejectedWithoutReasonPrints(t *testing.T) {
	t.Parallel()
	if got := (&observe.ErrRejected{Index: 1}).Error(); got == "" {
		t.Error("empty message")
	}
}

// The kind of an agent's OS, from its platform (a new report) or from the OS text the inventory stored (the upgrade path); both
// give the same kind for the same system.
func TestAgentKind(t *testing.T) {
	for _, c := range []struct{ platform, name, stored, want string }{
		{"ubuntu", "Ubuntu", "Ubuntu 26.04 LTS (Resolute Raccoon)", "server"},
		{"debian", "Debian GNU/Linux", "Debian GNU/Linux 12 (bookworm)", "server"},
		{"rhel", "Red Hat Enterprise Linux", "Red Hat Enterprise Linux 9.4 (Plow)", "server"},
		{"ol", "Oracle Linux Server", "Oracle Linux Server 9.4", "server"},
		{"sles", "SLES", "SLES 15-SP5", "server"},
		{"windows", "Microsoft Windows Server 2022 Datacenter", "Microsoft Windows Server 2022 Datacenter 10.0.20348 build 20348", "server"},
		{"windows", "Microsoft Windows 11 Pro", "Microsoft Windows 11 Pro 10.0.22631 build 22631", "pc"},
		{"darwin", "macOS", "macOS 15.1", "pc"},
		{"linuxmint", "Linux Mint", "Linux Mint 22", ""},
		{"", "", "", ""},
	} {
		if got := observe.AgentKind(c.platform, c.name); got != c.want {
			t.Errorf("AgentKind(%q, %q) = %q, want %q", c.platform, c.name, got, c.want)
		}
		if got := observe.AgentKindOfOS(c.stored); got != c.want {
			t.Errorf("AgentKindOfOS(%q) = %q, want %q", c.stored, got, c.want)
		}
	}
	for _, os := range []string{"Ubuntusomething 1", "Debianish", "openSUSE Leap 15.6"} {
		if got := observe.AgentKindOfOS(os); got != "" {
			t.Errorf("AgentKindOfOS(%q) = %q, want none", os, got)
		}
	}
}

// The source package of an rpm row is kept only as a package name: what a source rpm can name, case kept; anything else (a space, a
// quote, a path, a control character, more than 100 characters) is dropped, and the rest of the metadata stays.
func TestCleanKeepsOnlyASourcePackageName(t *testing.T) {
	for in, want := range map[string]string{
		"rpm": "rpm", "python3.9": "python3.9", "NetworkManager": "NetworkManager", "libstdc++": "libstdc++", "perl-Errno": "perl-Errno",
		"": "", "(none)": "", "a b": "", "-rpm": "", ".rpm": "", "rpm\x00": "", `rpm"`: "", "../rpm": "", "rpm\n": "", "jane@example.com": "",
		strings.Repeat("a", 100): strings.Repeat("a", 100), strings.Repeat("a", 101): "",
	} {
		m := observe.PkgMeta{Vendor: "Rocky Enterprise Software Foundation", SourcePackage: in}.Clean()
		if m.SourcePackage != want || m.Vendor != "Rocky Enterprise Software Foundation" {
			t.Errorf("Clean of source package %q kept %+v, want %q", in, m, want)
		}
	}
	if !(observe.PkgMeta{SourcePackage: "a b"}).Clean().IsZero() || (observe.PkgMeta{SourcePackage: "rpm"}).Clean().IsZero() {
		t.Error("a metadata of only a source package is zero exactly when its name is dropped")
	}
}
