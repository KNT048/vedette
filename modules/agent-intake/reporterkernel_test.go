package agentintake_test

import (
	"testing"
	"time"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/modules/inventory"
)

// software is the device's software rows as findings reads them.
func (w *world) software() []inventory.MatchSoftware {
	w.t.Helper()
	d, ok := w.device(peerA)
	if !ok {
		w.t.Fatal("no device")
	}
	in, _, err := w.inv.MatchInput(w.t.Context(), d.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	return in.Software
}

// The Kernel row of an apk or pacman list is the installed package the reporter's kernel_info names (the owner of the running kernel's
// modules), at the release that runs: Alpine and Arch keep one kernel per flavour, so after an upgrade the package is newer than the
// kernel the machine runs until it restarts. The shapes are the reporter's on a real Alpine 3.23 router and on Arch Linux.
func TestReporter_KernelOfAnApkOrPacmanListIsTheRunningRelease(t *testing.T) {
	apk := func(name, version, origin string) map[string]string {
		return map[string]string{"name": name, "version": version, "arch": "x86_64", "origin": origin}
	}
	pac := func(name, version string) map[string]string {
		return map[string]string{"name": name, "version": version, "arch": "x86_64"}
	}
	alpine := snap("os_version", map[string]string{"name": "Alpine Linux", "version": "3.23.2", "platform": "alpine", "arch": "x86_64"})
	arch := snap("os_version", map[string]string{"name": "Arch Linux", "version": "rolling", "platform": "arch", "arch": "x86_64"})
	kernel := func(uname, pkg string) map[string]any {
		return snap("kernel_info", map[string]string{"version": uname, "package": pkg})
	}
	type step struct {
		events []map[string]any
		kernel string // the Kernel row's version, "" for none
		named  []string
	}
	cases := []struct {
		name, platform string
		steps          []step
	}{
		{"alpine-router", "alpine", []step{
			{[]map[string]any{alpine, kernel("6.18.63-0-lts", "linux-lts"), snap("apk_packages", apk("linux-lts", "6.18.63-r0", "linux-lts"),
				apk("linux-firmware-none", "20251125-r0", "linux-firmware"), apk("openssh-server", "10.2_p1-r1", "openssh"))},
				"6.18.63", []string{"linux-firmware-none", "OpenSSH"}},
			// apk upgraded the kernel package, the machine still runs the old kernel: the upgrade removed its modules, so the reporter
			// names no owner; the package it named for the release that still runs stays the Kernel row
			{[]map[string]any{alpine, kernel("6.18.63-0-lts", ""), snap("apk_packages", apk("linux-lts", "6.18.70-r0", "linux-lts"),
				apk("openssh-server", "10.2_p1-r1", "openssh"))}, "6.18.63", nil},
			// restarted
			{[]map[string]any{alpine, kernel("6.18.70-0-lts", "linux-lts"), snap("apk_packages", apk("linux-lts", "6.18.70-r0", "linux-lts"),
				apk("openssh-server", "10.2_p1-r1", "openssh"))}, "6.18.70", nil},
		}},
		{"arch", "arch", []step{
			{[]map[string]any{arch, kernel("6.12.0-arch1-1", "linux"), snap("pacman_packages", pac("linux", "6.12.0.arch1-1"), pac("linux-lts", "6.6.63-1"),
				pac("linux-firmware", "20251111.abc-1"), pac("openssh", "10.2p1-1"))}, "6.12.0", []string{"linux-lts", "linux-firmware", "OpenSSH"}},
			// pacman upgraded linux, not restarted
			{[]map[string]any{arch, kernel("6.12.0-arch1-1", ""), snap("pacman_packages", pac("linux", "6.12.9.arch1-1"), pac("linux-lts", "6.6.63-1"))},
				"6.12.0", []string{"linux-lts"}},
			// restarted into the LTS kernel installed beside it
			{[]map[string]any{arch, kernel("6.6.63-1-lts", "linux-lts"), snap("pacman_packages", pac("linux", "6.12.9.arch1-1"), pac("linux-lts", "6.6.63-1"))},
				"6.6.63", []string{"linux"}},
			// restarted into a kernel no package owns any more: no Kernel row
			{[]map[string]any{arch, kernel("6.12.9-arch1-1", ""), snap("pacman_packages", pac("linux", "6.12.9.arch1-1"), pac("linux-lts", "6.6.63-1"))},
				"", []string{"linux", "linux-lts"}},
		}},
		// A container or LXC guest runs the host's kernel, which no package of its own owns: no Kernel row, the list as before.
		{"container", "alpine", []step{
			{[]map[string]any{alpine, kernel("6.8.0-45-generic", ""), snap("apk_packages", apk("openssh-server", "10.2_p1-r1", "openssh"))}, "", []string{"OpenSSH"}},
		}},
		// A package the list does not hold, or a release that is no kernel release, is no Kernel row: the package keeps its own name.
		{"not in the list", "alpine", []step{
			{[]map[string]any{alpine, kernel("6.18.63-0-virt", "linux-virt"), snap("apk_packages", apk("linux-lts", "6.18.63-r0", "linux-lts"))}, "", []string{"linux-lts"}},
		}},
		{"not a kernel release", "alpine", []step{
			{[]map[string]any{alpine, kernel("lts", "linux-lts"), snap("apk_packages", apk("linux-lts", "6.18.63-r0", "linux-lts"))}, "", []string{"linux-lts"}},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			_, secret := w.token("srv", 7)
			key := w.enrollReporter(secret, c.name, c.platform)
			for i, st := range c.steps {
				if i > 0 {
					w.clock.Advance(6 * time.Minute) // past the source window of the last list
				}
				w.reporterConfig(key, "2")
				events := append([]map[string]any{snap("interfaces", ifaceRow(macA, peerA))}, st.events...)
				if r := w.post("/intake/osquery/log", peerA, logBody(key, events...)); r.code != 200 || r.invalid() {
					t.Fatalf("step %d: %d %s", i, r.code, r.raw)
				}
				var kernels []inventory.MatchSoftware
				products := map[string]bool{}
				for _, s := range w.software() {
					products[s.Product] = true
					if s.Vendor == "Linux" && s.Product == "Kernel" {
						kernels = append(kernels, s)
					}
				}
				switch {
				case st.kernel == "" && len(kernels) != 0:
					t.Fatalf("step %d: a Kernel row %+v", i, kernels)
				case st.kernel != "" && (len(kernels) != 1 || kernels[0].Version != st.kernel || kernels[0].PkgVersion != "" || kernels[0].PkgSource != "" ||
					kernels[0].Packaged || kernels[0].PkgOrigin != observe.OriginUpstream):
					t.Fatalf("step %d: Kernel rows %+v, want one at %s, the upstream release that runs (no package release)", i, kernels, st.kernel)
				case st.kernel != "" && (products["linux-lts"] && c.platform == "alpine" || products["linux"] && st.kernel == "6.12.0"):
					t.Fatalf("step %d: the kernel package is listed under its own name too: %v", i, products)
				}
				for _, p := range st.named {
					if !products[p] {
						t.Errorf("step %d: %s is not listed (%v)", i, p, products)
					}
				}
			}
		})
	}
}

// A package reporter from version 2 fetches its config and sends kernel_info with each list, so a Debian list that keeps two kernels
// waits for a usable running kernel the way osquery's does (kernelComing): a release that is no kernel release guesses nothing; the
// next run's valid one gives the Kernel row of the running image.
func TestReporter_AListWaitsForTheRunningKernelLikeOsquery(t *testing.T) {
	images := snap("deb_packages",
		map[string]string{"name": "linux-image-6.12.48+deb13-amd64", "version": "6.12.48-1", "arch": "amd64", "source": "linux-signed-amd64 (6.12.48+1)"},
		map[string]string{"name": "linux-image-6.12.57+deb13-amd64", "version": "6.12.57-1", "arch": "amd64", "source": "linux-signed-amd64 (6.12.57+1)"},
		map[string]string{"name": "openssh-server", "version": "1:10.0p1-7+deb13u1", "arch": "amd64", "source": "openssh"})
	w := newWorld(t)
	_, secret := w.token("srv", 7)
	key := w.enrollReporter(secret, "deb-arm32", "debian")
	w.reporterConfig(key, "2")
	w.post("/intake/osquery/log", peerA, logBody(key, snap("interfaces", ifaceRow(macA, peerA)), snap("kernel_info", map[string]string{"version": "unknown", "package": ""}), images))
	if rows := w.rows(); len(rows) != 0 {
		t.Fatalf("a list with two kernels and no usable running one was taken: %v", rows)
	}
	if iv := w.reporterConfig(key, "2"); iv["kernel_info"] != 60 || iv["deb_packages"] != 60 {
		t.Fatalf("the next run is not asked again: %v", iv)
	}
	w.clock.Advance(5 * time.Minute)
	w.post("/intake/osquery/log", peerA, logBody(key, snap("interfaces", ifaceRow(macA, peerA)),
		snap("kernel_info", map[string]string{"version": "6.12.48+deb13-amd64", "package": "linux-image-6.12.48+deb13-amd64"}), images))
	if got := w.kernelRows(); len(got) != 1 || got[0] != "6.12.48-1" {
		t.Fatalf("Kernel rows %v, want the running 6.12.48-1", got)
	}
}
