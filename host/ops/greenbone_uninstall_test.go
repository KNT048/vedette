package ops_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knt048/vedette/host/ops"
)

// uninstallSection is install.sh from its uninstall heading to the mode switch.
func uninstallSection(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	i := strings.Index(s, "\n# ---- uninstall ---")
	j := strings.Index(s, "\ncase $MODE in\n")
	if i < 0 || j < i || !strings.Contains(s[i:j], "\ndo_uninstall() {\n") {
		t.Fatal("install.sh has no uninstall section ending before the mode switch")
	}
	return s[i:j]
}

// The uninstall removes what it can name and never empties podman: a prune or a reset would take other people's volumes. OpenVAS is
// removed by remove_openvas alone, before podman_stays looks at what is left, and never with --keep-data.
func TestInstallSh_UninstallNeverWipesPodman(t *testing.T) {
	t.Parallel()
	section := uninstallSection(t)
	for _, banned := range []string{"volume prune", "system prune", "image prune", "container prune", "network prune", "system reset", "volume rm -f", "compose down"} {
		if strings.Contains(strings.ToLower(section), banned) {
			t.Errorf("the uninstall section of install.sh names %q", banned)
		}
	}
	call := `if [ -z "$KEEP_DATA" ] && have podman; then remove_openvas; fi`
	do := installShFunc(t, "do_uninstall")
	at := strings.Index(do, call)
	if at < 0 || strings.Count(section, "remove_openvas;") != 1 {
		t.Fatalf("do_uninstall does not call remove_openvas exactly once as %q", call)
	}
	if stays := strings.Index(do, "\n\tpodman_stays\n"); stays < at {
		t.Error("remove_openvas runs after podman_stays: podman would stay for an OpenVAS that is gone")
	}
	if own := strings.Index(do, "\t\tremove_images\n"); own < 0 || own > at {
		t.Error("remove_openvas runs before Vedette's own volumes and images are gone: a slow removal would leave them")
	}
}

// A full uninstall removes the OpenVAS that vedette-host installed and no other one. The project's name is Greenbone's own, so
// a project that was here before looks the same: any container without Vedette's label, any volume older than vedette-host's own first
// start of OpenVAS, no trace that vedette-host ran one, or a podman that does not answer, and the whole of it stays.
func TestInstallSh_UninstallRemovesOnlyTheOpenVASVedetteInstalled(t *testing.T) {
	t.Parallel()
	const (
		project = "greenbone-community-edition"
		hostApt = "Commandline: /usr/bin/apt-get "
	)
	all := []string{
		"rm -f -v -t 5 c1 c2", "volume rm " + project + "_vt_data_vol", "volume rm " + project + "_psql_data_vol",
		"network rm " + project + "_default", "rmi -f i1",
	}
	for name, tc := range map[string]struct {
		ctrs, vols string // "id label" and "name unix-time" lines; "-" is no label
		noFolder   bool   // vedette-host never ran OpenVAS here
		noBirth    bool   // the file system does not say when a folder was made
		dockerd    bool
		fails      string // the podman command that fails
		user       string // a container of someone else that uses what is asked about
		marker     string // greenbone-provider.installed
		history    string // apt's history
		installed  string
		want       []string // podman's changes; nil: none
		wantKept   bool
		wantAsked  string
	}{
		"Vedette's": {want: all, marker: "docker-compose-v2\n", wantAsked: "docker-compose-v2\n"},
		"Vedette's, installed by a release that left no note": {want: all, wantAsked: "docker-compose-v2\n",
			history: hostApt + strings.Join(ops.GBAptInstallArgv("docker-compose-v2"), " ") + "\n"},
		"the provider is the administrator's":  {want: all, history: "Commandline: apt install docker-compose-v2\n"},
		"the provider serves a Docker engine":  {want: all, marker: "docker-compose-v2\n", installed: "docker.io\ndocker-compose-v2\n"},
		"volumes without a container":          {ctrs: "none", wantKept: true},
		"a container without the label":        {ctrs: "c1 vedette-host\nc2 -\n", wantKept: true},
		"a volume older than Vedette's use":    {vols: project + "_vt_data_vol 2000\n" + project + "_psql_data_vol 999\n", wantKept: true},
		"a volume whose age podman cannot say": {vols: project + "_vt_data_vol <nil>\n", wantKept: true},
		"no trace of vedette-host's OpenVAS":   {noFolder: true, wantKept: true},
		"the time of the first start is lost":  {noBirth: true, wantKept: true},
		"podman does not list containers":      {fails: "ps -aq"},
		"podman does not list volumes":         {fails: "volume ls"},
		"podman does not show a container":     {fails: "container inspect", wantKept: true},
		"podman does not show a volume":        {fails: "volume inspect", wantKept: true},
		"a Docker engine of another package":   {want: all, marker: "docker-compose-v2\n", dockerd: true},
		"no OpenVAS at all":                    {ctrs: "none", vols: "none", noFolder: true},
		"the images serve another project":     {user: "their-gvmd", want: all[:3]},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir, host, state := t.TempDir(), t.TempDir(), t.TempDir()
			or := func(v, def string) string {
				if v == "none" {
					return ""
				}
				if v == "" {
					return def
				}
				return v
			}
			files := map[string]string{
				filepath.Join(dir, "ctrs"):             or(tc.ctrs, "c1 vedette-host\nc2 vedette-host\n"),
				filepath.Join(dir, "vols"):             or(tc.vols, project+"_vt_data_vol 2000\n"+project+"_psql_data_vol 1000\n"),
				filepath.Join(dir, "users"):            tc.user,
				filepath.Join(dir, "installed"):        or(tc.installed, "docker-compose-v2\n"),
				filepath.Join(dir, "history.log"):      tc.history,
				filepath.Join(state, "asked-packages"): "",
				// i2 has a name of the administrator's too
				filepath.Join(dir, "images"): "i1 registry.community.greenbone.net/community/gvmd\ni1 registry.community.greenbone.net/community/gvmd\n" +
					"i2 registry.community.greenbone.net/community/pg-gvm\ni2 localhost/mine\ni3 docker.io/library/nginx\n",
			}
			if tc.marker != "" {
				files[filepath.Join(host, "greenbone-provider.installed")] = tc.marker
			}
			for p, v := range files {
				if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.noFolder {
				if err := os.Mkdir(filepath.Join(host, "greenbone"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			fakeProgram(t, dir, "dpkg-query", fakeDpkgQuery)
			birth := "1000"
			if tc.noBirth {
				birth = "0"
			}
			fakeProgram(t, dir, "stat", `[ "$2 $3" = "%W $HOST_STATE/greenbone" ] && echo `+birth+"\n")
			if tc.dockerd {
				fakeProgram(t, dir, "dockerd", "")
			}
			fakeProgram(t, dir, "zcat", `[ "$1" = -f ] && cat "$2"`+"\n")
			fakeProgram(t, dir, "podman", `last=; for a in "$@"; do last=$a; done
[ "$1 $2" != "$FAILS" ] || exit 125
case "$1 $2" in
"ps -aq") [ "$last" = label=com.docker.compose.project=greenbone-community-edition ] || exit 1; awk '{ print $1 }' "$FAKE/ctrs" ;;
"ps -a") [ "$last" != "{{.Names}}" ] || case "$4" in ancestor=i[0-9]full | network=*) cat "$FAKE/users" ;; esac ;;
"image inspect") echo "sha256:${last}full" ;;
"volume ls") [ "$last" = label=com.docker.compose.project=greenbone-community-edition ] || exit 1; awk '{ print $1 }' "$FAKE/vols" ;;
"container inspect") awk -v c="$last" '$1 == c && $2 != "-" { print $2 }' "$FAKE/ctrs" ;;
"volume inspect") awk -v v="$last" '$1 == v { print $2 }' "$FAKE/vols" ;;
"network exists") ;;
"images --format") cat "$FAKE/images" ;;
"rm -f" | "volume rm" | "network rm" | "rmi -f") echo "$*" >>"$FAKE/calls" ;;
*) exit 1 ;;
esac
`)
			out, err := runInstallShFns(t, dir,
				[]string{"FAKE=" + dir, "STATE=" + state, "HOST_STATE=" + host, "TMP=" + t.TempDir(), "FAILS=" + tc.fails, "PM_LIMIT=",
					"OV_PROJECT=" + project, "APT_HISTORY=" + filepath.Join(dir, "history.log")},
				[]string{"remove_openvas", "openvas_is_ours", "openvas_by_hand", "openvas_provider", "pm", "others_use", "remove_ours", "rmi_ours", "add_line"},
				// the machine that runs the test may have a Docker engine of its own
				installShLine(t, "installed_pkg")+"have() { [ -x \"$FAKE/$1\" ]; }\nremove_openvas\n")
			if err != nil {
				t.Fatalf("remove_openvas: %v\n%s", err, out)
			}
			raw, _ := os.ReadFile(filepath.Join(dir, "calls")) //nolint:gosec // G304: a file of the test's own temp dir
			if calls := strings.TrimSpace(string(raw)); calls != strings.Join(tc.want, "\n") {
				t.Errorf("podman was told\n%s\nwant\n%s\n%s", calls, strings.Join(tc.want, "\n"), out)
			}
			if kept := strings.Contains(out, "kept OpenVAS with its data"); kept != tc.wantKept {
				t.Errorf("says it is kept: %v, want %v\n%s", kept, tc.wantKept, out)
			}
			if tc.fails != "" && !strings.Contains(out, "podman rm -f -v $(podman ps -aq") {
				t.Errorf("does not say how to delete it by hand:\n%s", out)
			}
			for _, list := range []string{"asked-packages", "installed-by-us"} {
				got, _ := os.ReadFile(filepath.Join(state, list)) //nolint:gosec // G304: a file of the test's own temp dir
				if string(got) != tc.wantAsked {
					t.Errorf("%s %q, want %q", list, got, tc.wantAsked)
				}
			}
		})
	}
}

// review r1 L5: the uninstall disables podman.socket only when vedette-host's marker says vedette-host enabled it.
func TestInstallSh_UninstallDisablesPodmanSocketOnlyWhenVedetteEnabledIt(t *testing.T) {
	t.Parallel()
	for _, marked := range []bool{true, false} {
		dir, host := t.TempDir(), t.TempDir()
		if marked {
			if err := os.WriteFile(filepath.Join(host, "greenbone-podman-socket.enabled"), []byte("x\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		fakeProgram(t, dir, "systemctl", `echo "$*" >>"$FAKE/calls"`+"\n")
		out, err := runInstallShFns(t, dir, []string{"FAKE=" + dir, "HOST_STATE=" + host}, []string{"remove_podman_socket"}, "remove_podman_socket")
		if err != nil {
			t.Fatalf("remove_podman_socket: %v\n%s", err, out)
		}
		calls, _ := os.ReadFile(filepath.Join(dir, "calls")) //nolint:gosec // G304: a file of the test's own temp dir
		if want := map[bool]string{true: "disable --now podman.socket\n", false: ""}[marked]; string(calls) != want {
			t.Errorf("marker %v: systemctl calls %q, want %q", marked, calls, want)
		}
		if _, err := os.Stat(filepath.Join(host, "greenbone-podman-socket.enabled")); err == nil {
			t.Errorf("marker %v: the marker is still there", marked)
		}
	}
}
