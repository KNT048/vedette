package agentintake_test

import (
	"testing"
	"time"
)

// rows is the device's software rows: vendor|product -> full version (else the version).
func (w *world) rows() map[string]string {
	w.t.Helper()
	d, ok := w.device(peerA)
	if !ok {
		w.t.Fatal("no device")
	}
	in, _, err := w.inv.MatchInput(w.t.Context(), d.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	out := map[string]string{}
	for _, s := range in.Software {
		out[s.Vendor+"|"+s.Product] = s.PkgVersion
		if s.PkgVersion == "" {
			out[s.Vendor+"|"+s.Product] = s.Version
		}
	}
	return out
}

// kernelRows is the device's Kernel rows by full version.
func (w *world) kernelRows() []string {
	w.t.Helper()
	d, ok := w.device(peerA)
	if !ok {
		w.t.Fatal("no device")
	}
	in, _, err := w.inv.MatchInput(w.t.Context(), d.ID)
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, s := range in.Software {
		if s.Vendor == "Linux" && s.Product == "Kernel" {
			out = append(out, s.PkgVersion)
		}
	}
	return out
}

// A software list is built from facts that come in their own requests: the running kernel (kernel_info) and the Windows release with its
// update revision (os_revision). A list never guesses a fact that is on its way, and a fact that changes without a list makes config ask
// for the list again at once (a refresh), so the device's rows follow the machine within minutes, in whatever order the answers come.
func TestContract_SoftwareFollowsItsFactsInAnyOrder(t *testing.T) {
	images := func(extra ...map[string]string) map[string]any {
		rows := append([]map[string]string{
			{"name": "linux-image-7.0.0-30-generic", "version": "7.0.0-30.30", "arch": "amd64", "source": "linux-signed"},
			{"name": "linux-image-7.0.0-44-generic", "version": "7.0.0-44.44", "arch": "amd64", "source": "linux-signed"},
			{"name": "linux-image-generic", "version": "7.0.0-44.44", "arch": "amd64", "source": "linux-meta"},
			{"name": "openssl", "version": "3.0.13-0ubuntu3.5", "arch": "amd64", "source": "openssl"},
		}, extra...)
		return snap("deb_packages", rows...)
	}
	kernel := func(rel string) map[string]any { return snap("kernel_info", map[string]string{"version": rel}) }
	iface := func() map[string]any { return snap("interfaces", ifaceRow(macA, peerA)) }
	enrol := func(t *testing.T) (*world, string) {
		w := newWorld(t)
		_, secret := w.token("srv", 7)
		return w, w.enroll(secret, "srv01", peerA)
	}
	want := func(t *testing.T, w *world, kernels ...string) {
		t.Helper()
		got := w.kernelRows()
		if len(got) != len(kernels) || len(got) == 1 && got[0] != kernels[0] {
			t.Fatalf("Kernel rows %v, want %v", got, kernels)
		}
	}

	t.Run("1 a new machine's list before its kernel: no guessed Kernel row, then the running one", func(t *testing.T) {
		w, key := enrol(t)
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), images()))
		if rows := w.rows(); len(rows) != 0 {
			t.Fatalf("the list waits for the running kernel, whole: %v", rows)
		}
		if iv := w.intervals(key); iv["kernel_info"] != 60 || iv["deb_packages"] != 60 {
			t.Fatalf("kernel_info %v, deb_packages %v: want both every minute until the kernel comes", iv["kernel_info"], iv["deb_packages"])
		}
		w.clock.Advance(time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, kernel("7.0.0-44-generic")))
		w.clock.Advance(time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, images()))
		want(t, w, "7.0.0-44.44")
		if iv := w.intervals(key); iv["deb_packages"] != 3600 || iv["kernel_info"] != 3600 {
			t.Fatalf("refreshed: deb_packages %v, kernel_info %v, want the hourly schedule", iv["deb_packages"], iv["kernel_info"])
		}
	})
	t.Run("2 a restart into a new kernel: the list is asked for at once", func(t *testing.T) {
		w, key := enrol(t)
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), kernel("7.0.0-30-generic"), images()))
		want(t, w, "7.0.0-30.30")
		w.clock.Advance(3 * time.Hour)
		if iv := w.intervals(key); iv["deb_packages"] != 3600 {
			t.Fatalf("settled: deb_packages %v", iv["deb_packages"])
		}
		w.post("/intake/osquery/log", peerA, logBody(key, kernel("7.0.0-44-generic")))
		if iv := w.intervals(key); iv["deb_packages"] != 60 || iv["kernel_info"] != 3600 {
			t.Fatalf("restarted: deb_packages %v, kernel_info %v, want the list refreshed, not the kernel", iv["deb_packages"], iv["kernel_info"])
		}
		w.clock.Advance(2 * time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, images()))
		want(t, w, "7.0.0-44.44")
		if iv := w.intervals(key); iv["deb_packages"] != 3600 {
			t.Fatal("the list built with the new kernel did not end the refresh")
		}
	})
	t.Run("3 a new Windows machine's programs before its revision: the Windows row comes with the refresh", func(t *testing.T) {
		w := newWorld(t)
		_, secret := w.token("pc", 7)
		key := w.enroll(secret, "pc-01", peerA)
		osv := snap("os_version", map[string]string{"name": "Microsoft Windows 11 Pro", "version": "10.0.22631", "major": "10", "minor": "0", "build": "22631", "platform": "windows", "arch": "64-bit"})
		progs := snap("programs", map[string]string{"name": "7-Zip 24.08 (x64)", "version": "24.08", "publisher": "Igor Pavlov"})
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), osv, progs))
		for k := range w.rows() {
			if len(k) > 18 && k[:18] == "microsoft|Windows " {
				t.Fatalf("a Windows row without its revision: %v", w.rows())
			}
		}
		w.clock.Advance(time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, snap("os_revision", map[string]string{"name": "Microsoft Windows 11 Pro", "version": "10.0.22631", "revision": "4460", "arch": "64-bit"})))
		if iv := w.intervals(key); iv["programs"] != 60 {
			t.Fatalf("the revision came after the programs: programs every %v s, want a refresh", iv["programs"])
		}
		w.clock.Advance(5 * time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, progs))
		if got := w.softwareRow("microsoft", "Windows"); got != "10.0.22631.4460" {
			t.Fatalf("Windows row %s", got)
		}
	})
	t.Run("4 a monthly Windows update: the new revision asks for the programs at once", func(t *testing.T) {
		w := newWorld(t)
		_, secret := w.token("pc", 7)
		key := w.enroll(secret, "pc-01", peerA)
		osv := snap("os_version", map[string]string{"name": "Microsoft Windows 11 Pro", "version": "10.0.22631", "major": "10", "minor": "0", "build": "22631", "platform": "windows", "arch": "64-bit"})
		progs := snap("programs", map[string]string{"name": "7-Zip 24.08 (x64)", "version": "24.08", "publisher": "Igor Pavlov"})
		rev := func(r string) map[string]any {
			return snap("os_revision", map[string]string{"name": "Microsoft Windows 11 Pro", "version": "10.0.22631", "revision": r, "arch": "64-bit"})
		}
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), osv, rev("4460"), progs))
		w.clock.Advance(30 * 24 * time.Hour)
		w.post("/intake/osquery/log", peerA, logBody(key, rev("4890")))
		if iv := w.intervals(key); iv["programs"] != 60 {
			t.Fatalf("updated: programs every %v s, want a refresh", iv["programs"])
		}
		w.clock.Advance(2 * time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, progs))
		if got := w.softwareRow("microsoft", "Windows"); got != "10.0.22631.4890" {
			t.Fatalf("Windows row %s", got)
		}
		if iv := w.intervals(key); iv["programs"] != 3600 {
			t.Fatal("the programs built with the new revision did not end the refresh")
		}
	})
	t.Run("a new kernel with a list the source window drops: the refresh opens", func(t *testing.T) {
		w, key := enrol(t)
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), kernel("7.0.0-30-generic"), images()))
		w.clock.Advance(3 * time.Hour)
		w.post("/intake/osquery/log", peerA, logBody(key, images()))
		w.clock.Advance(time.Minute) // a restart: the kernel and a list together, within the source window of the last list
		w.post("/intake/osquery/log", peerA, logBody(key, kernel("7.0.0-44-generic"), images()))
		want(t, w, "7.0.0-30.30")
		if iv := w.intervals(key); iv["deb_packages"] != 60 {
			t.Fatalf("deb_packages every %v s: the list was dropped, a refresh must ask again", iv["deb_packages"])
		}
		w.clock.Advance(5 * time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, images()))
		want(t, w, "7.0.0-44.44")
	})
	t.Run("an agent enrolled again on a device keeps the device's rows while its kernel comes", func(t *testing.T) {
		w := newWorld(t)
		_, secret := w.token("srv", 7)
		key := w.enroll(secret, "srv01", peerA)
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), kernel("7.0.0-44-generic"), images()))
		w.clock.Advance(2 * time.Hour)
		key2 := w.enroll(secret, "srv01", peerA) // osquery reinstalled: a new node, young, no kernel yet
		w.post("/intake/osquery/log", peerA, logBody(key2, iface(), images()))
		want(t, w, "7.0.0-44.44")
		w.clock.Advance(time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key2, kernel("7.0.0-44-generic")))
		w.clock.Advance(5 * time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key2, images()))
		want(t, w, "7.0.0-44.44")
	})
	t.Run("the package reporter sends no kernel: never waited for", func(t *testing.T) {
		w := newWorld(t)
		_, secret := w.token("srv", 7)
		body := enrollBody(secret, "reporter-host")
		delete(body["host_details"].(map[string]any), "osquery_info")
		r := w.post("/intake/osquery/enroll", peerA, body)
		key, _ := r.body["node_key"].(string)
		if r.code != 200 || key == "" {
			t.Fatalf("enroll: %d %s", r.code, r.raw)
		}
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), images()))
		want(t, w, "7.0.0-30.30")
	})
	t.Run("5 no kernel by the end of the first report: the lowest, as before", func(t *testing.T) {
		w, key := enrol(t)
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), images()))
		w.clock.Advance(61 * time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), images()))
		want(t, w, "7.0.0-30.30")
	})
	t.Run("the kernel with the list: nothing to refresh", func(t *testing.T) {
		w, key := enrol(t)
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), kernel("7.0.0-44-generic"), images()))
		want(t, w, "7.0.0-44.44")
		w.clock.Advance(61 * time.Minute)
		if iv := w.intervals(key); iv["deb_packages"] != 3600 {
			t.Fatalf("deb_packages %v", iv["deb_packages"])
		}
	})
	t.Run("one kernel installed: nothing to choose, its row at once", func(t *testing.T) {
		w, key := enrol(t)
		one := snap("deb_packages", map[string]string{"name": "linux-image-7.0.0-44-generic", "version": "7.0.0-44.44", "arch": "amd64", "source": "linux-signed"})
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), one))
		want(t, w, "7.0.0-44.44")
	})
	t.Run("a refresh no list answers ends by itself", func(t *testing.T) {
		w, key := enrol(t)
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), kernel("7.0.0-30-generic"), images()))
		w.clock.Advance(3 * time.Hour)
		w.post("/intake/osquery/log", peerA, logBody(key, kernel("7.0.0-44-generic")))
		w.clock.Advance(16 * time.Minute)
		if iv := w.intervals(key); iv["deb_packages"] != 3600 {
			t.Fatalf("deb_packages %v after the window", iv["deb_packages"])
		}
	})
	t.Run("rpm: kernel-core builds the same way", func(t *testing.T) {
		w, key := enrol(t)
		rpms := snap("rpm_packages",
			map[string]string{"name": "kernel-core", "version": "5.14.0", "release": "503.11.1.el9_5", "arch": "x86_64", "epoch": "", "vendor": "Rocky Enterprise Software Foundation"},
			map[string]string{"name": "kernel-core", "version": "5.14.0", "release": "570.12.1.el9_6", "arch": "x86_64", "epoch": "", "vendor": "Rocky Enterprise Software Foundation"})
		w.post("/intake/osquery/log", peerA, logBody(key, iface(), rpms))
		if rows := w.rows(); len(rows) != 0 {
			t.Fatalf("the list waits for the running kernel: %v", rows)
		}
		w.clock.Advance(time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, kernel("5.14.0-570.12.1.el9_6.x86_64")))
		w.clock.Advance(5 * time.Minute)
		w.post("/intake/osquery/log", peerA, logBody(key, rpms))
		want(t, w, "0:5.14.0-570.12.1.el9_6")
	})
}
