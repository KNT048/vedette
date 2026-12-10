package agentintake

import (
	"strings"
	"testing"
)

// products maps a package list to "display=vendor product version" lines, in the mapper's order.
func apkProducts(t *testing.T, table string, rows ...row) map[string]string {
	t.Helper()
	items, _ := mapPackages(map[string][]row{table: rows}, maxRows)
	got := map[string]string{}
	for _, it := range items {
		got[it.Display] = it.Vendor + " " + it.Product + " " + it.Version
	}
	return got
}

func apk(name, origin, version string) row {
	return row{"name": name, "version": version, "origin": origin}
}

// A binary_only product is the one binary package the catalogue names. The packages built from the same source and release join its
// row, as the siblings of any catalogue product do, when the machine has the named package: one program, one row, one finding for one
// flaw of the source.
func TestMapPackages_BinaryOnlySiblingsJoinTheNamedPackage(t *testing.T) {
	t.Parallel()
	got := apkProducts(t, "apk_packages", apk("frr", "frr", "10.5.3-r1"), apk("frr-openrc", "frr", "10.5.3-r1"), apk("frr-doc", "frr", "10.5.3-r1"),
		apk("frr-pythontools", "frr", "10.5.3-r1"))
	if len(got) != 1 || got["frr"] != "frrouting frr 10.5.3" {
		t.Errorf("frr with its siblings = %v, want one row frr", got)
	}
}

// Without the named package the siblings keep their own names: a machine that has the library alone gets no identity, and so none of
// the daemon's flaws; and a sibling of another release is not the same program.
func TestMapPackages_BinaryOnlySiblingsAloneOrOfAnotherReleaseStayUnnamed(t *testing.T) {
	t.Parallel()
	got := apkProducts(t, "apk_packages", apk("frr-openrc", "frr", "10.5.3-r1"), apk("kea-libs", "kea", "3.0.0-r0"),
		apk("unbound-libs", "unbound", "1.24.0-r0"))
	for name, line := range got {
		if strings.HasPrefix(line, "frrouting ") || strings.HasPrefix(line, "isc ") || strings.HasPrefix(line, "nlnetlabs ") {
			t.Errorf("%s = %q: a sibling without the named package got the program's identity", name, line)
		}
	}
	if len(got) == 0 {
		t.Fatal("no rows")
	}
	other := apkProducts(t, "apk_packages", apk("frr", "frr", "10.5.3-r1"), apk("frr-openrc", "frr", "10.5.2-r0"))
	if other["frr"] != "frrouting frr 10.5.3" || strings.HasPrefix(other["frr-openrc"], "frrouting") {
		t.Errorf("a sibling of another release = %v", other)
	}
}

// A binary_only product is an Alpine entry: the same package name on Debian, Ubuntu, Red Hat or Arch may be other software (Debian's
// loki is a genetics program), so a deb, rpm or Arch package of that name gets no identity.
func TestMapPackages_BinaryOnlyProductIsAlpineOnly(t *testing.T) {
	t.Parallel()
	if got := apkProducts(t, "apk_packages", apk("loki", "loki", "3.5.9-r0")); got["loki"] != "grafana loki 3.5.9" {
		t.Fatalf("Alpine loki = %v", got)
	}
	deb := apkProducts(t, "deb_packages", row{"name": "loki", "version": "2.4.7.4-12", "source": "loki"})
	if strings.HasPrefix(deb["loki"], "grafana ") {
		t.Errorf("Debian loki = %q", deb["loki"])
	}
	rpm := apkProducts(t, "rpm_packages", row{"name": "loki", "version": "2.4.7.4", "release": "1"})
	if strings.HasPrefix(rpm["loki"], "grafana ") {
		t.Errorf("rpm loki = %q", rpm["loki"])
	}
	arch := apkProducts(t, "pacman_packages", row{"name": "loki", "version": "2.4.7.4-1"})
	if strings.HasPrefix(arch["loki"], "grafana ") {
		t.Errorf("Arch loki = %q", arch["loki"])
	}
	for _, table := range []string{"deb_packages", "rpm_packages", "pacman_packages"} {
		got := apkProducts(t, table, row{"name": "frr", "version": "10.5.3-1", "release": "1"})
		if strings.HasPrefix(got["frr"], "frrouting ") {
			t.Errorf("%s frr = %q", table, got["frr"])
		}
	}
}

// Alpine's rekor package is the client (rekor-cli); its server is rekor-server, which the CVE records are about. The client alone is
// not the server; with the server of the same release it joins the server's row like any sibling.
func TestMapPackages_RekorServerIsTheProgramNotTheClient(t *testing.T) {
	t.Parallel()
	if got := apkProducts(t, "apk_packages", apk("rekor", "rekor", "1.4.2-r6")); strings.HasPrefix(got["rekor"], "sigstore ") || len(got) != 1 {
		t.Errorf("the rekor client alone = %v: it is not the server", got)
	}
	if got := apkProducts(t, "apk_packages", apk("rekor-server", "rekor", "1.4.2-r6")); len(got) != 1 || got["rekor"] != "sigstore rekor 1.4.2" {
		t.Errorf("rekor-server alone = %v", got)
	}
	if got := apkProducts(t, "apk_packages", apk("rekor", "rekor", "1.4.2-r6"), apk("rekor-server", "rekor", "1.4.2-r6")); len(got) != 1 {
		t.Errorf("client and server = %v, want one row", got)
	}
}

// A binary_only product found by a package of its own name: the kea daemons, a program without a source sibling, an entry without
// the flag that still spreads to the packages of its source.
func TestMapPackages_BinaryOnlyOwnNameAndPlainEntriesUnchanged(t *testing.T) {
	t.Parallel()
	got := apkProducts(t, "apk_packages", apk("kea-dhcp4", "kea", "3.0.0-r0"), apk("iperf3", "iperf3", "3.19.1-r1"),
		apk("iperf3-openrc", "iperf3", "3.19.1-r1"), apk("openssh-doc", "openssh", "10.2_p1-r1"))
	if got["kea"] != "isc kea 3.0.0" {
		t.Errorf("kea-dhcp4 = %v, want the program kea", got)
	}
	if len(got) != 3 {
		t.Errorf("rows = %v, want kea, iperf3 (one row: iperf3 has no flag, its sibling spreads) and OpenSSH", got)
	}
}
