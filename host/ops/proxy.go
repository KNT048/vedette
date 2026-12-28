package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/server"
)

// The box's proxy (spec 6.20). Files, all root's own:
//
//	<state>/proxy.json    the settings, 0600
//	<state>/proxy.env     the same as environment variables for the units below, 0600
//	<state>/proxy-ca/     the company's certificate authority, for podman (SSL_CERT_DIR adds a folder to the system's authorities)
//	/etc/systemd/system/<unit>.d/50-vedette-proxy.conf   names proxy.env for the distribution's units that download by themselves
//
// The variables go to podman pull and podman build and to apt-get only (proxyEnv), and to the units of proxyUnits. They are never put in
// containers.conf: podman hands the proxy variables of its own process to every container it creates, so the honeypot and the scanners
// would get the password. apt's own Acquire::http::Proxy, when the administrator set one, wins over them.
const (
	proxyFile   = "proxy.json"
	proxyEnv    = "proxy.env"
	proxyCADir  = "proxy-ca"
	proxyCAName = "proxy.pem"
	proxyDropIn = "50-vedette-proxy.conf"
)

// proxyUnits are the units of the distribution that download by themselves: the podman API docker-compose uses for OpenVAS, and the
// distribution's daily package lists and security updates.
var proxyUnits = []string{"podman.service", "apt-daily.service", "apt-daily-upgrade.service"}

// ReadProxy reads the proxy stored under stateDir; none is the zero value.
func ReadProxy(stateDir string) (api.ProxySettings, error) {
	var p api.ProxySettings
	raw, err := os.ReadFile(filepath.Join(stateDir, proxyFile)) //nolint:gosec // a constant name in the host's own state directory
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, fmt.Errorf("ops: read the proxy: %w", err)
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return api.ProxySettings{}, errors.New("ops: the stored proxy is not valid JSON")
	}
	if field, _ := p.Check(); field != "" {
		return api.ProxySettings{}, fmt.Errorf("ops: the stored proxy is not valid (%s)", field)
	}
	return p, nil
}

// WriteProxy stores the proxy (or, for the zero value, removes it) under stateDir, and its drop-ins under root. The caller reloads
// systemd. It is also what `vedette-host -set-proxy` runs for install.sh.
func WriteProxy(stateDir, root string, p api.ProxySettings) error {
	if field, why := p.Check(); field != "" {
		return errors.New(why)
	}
	at := func(name string) string { return filepath.Join(stateDir, name) }
	if !p.On() {
		if err := proxyDropIns(root, stateDir, false); err != nil {
			return err
		}
		for _, f := range []string{proxyFile, proxyEnv, filepath.Join(proxyCADir, proxyCAName)} {
			if err := os.Remove(at(f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("ops: remove the proxy: %w", err)
			}
		}
		return nil
	}
	raw, err := json.Marshal(p) //nolint:gosec // G117: the file that keeps it, root's own, 0600
	if err != nil {
		return fmt.Errorf("ops: encode the proxy: %w", err)
	}
	if err := os.MkdirAll(at(proxyCADir), 0o700); err != nil {
		return fmt.Errorf("ops: make the certificate folder: %w", err)
	}
	ca := at(filepath.Join(proxyCADir, proxyCAName))
	if p.CAPEM == "" {
		if err := os.Remove(ca); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("ops: remove the certificate: %w", err)
		}
	} else if err := writeFileAtomic(ca, []byte(p.CAPEM), 0o600); err != nil {
		return err
	}
	var env strings.Builder
	env.WriteString("# Written by Vedette (Settings, Internet access). Changes are overwritten.\n")
	for _, kv := range proxyVars(stateDir, p) { // percent-encoded: no quote, backslash or space inside
		k, v, _ := strings.Cut(kv, "=")
		env.WriteString(k + `="` + v + "\"\n")
	}
	if err := writeFileAtomic(at(proxyEnv), []byte(env.String()), 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(at(proxyFile), raw, 0o600); err != nil {
		return err
	}
	return proxyDropIns(root, stateDir, true)
}

// proxyVars are the variables of a program that goes through p.
func proxyVars(stateDir string, p api.ProxySettings) []string {
	if !p.On() {
		return nil
	}
	out := []string{"http_proxy=" + p.URL(), "https_proxy=" + p.URL(), "no_proxy=" + p.NoProxy()}
	if p.CAPEM != "" {
		out = append(out, "SSL_CERT_DIR="+filepath.Join(stateDir, proxyCADir))
	}
	return out
}

func proxyDropIns(root, stateDir string, on bool) error {
	for _, u := range proxyUnits {
		dir := filepath.Join(root, "etc/systemd/system", u+".d")
		file := filepath.Join(dir, proxyDropIn)
		if !on {
			if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("ops: remove %s: %w", proxyDropIn, err)
			}
			_ = os.Remove(dir) // only when nothing else is in it
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // systemd's own folder mode; the file holds no secret
			return fmt.Errorf("ops: make %s: %w", dir, err)
		}
		// "-": a unit still starts when the file is gone
		text := "# Written by Vedette (Settings, Internet access); removed with the proxy or with Vedette.\n[Service]\nEnvironmentFile=-" + filepath.Join(stateDir, proxyEnv) + "\n"
		if err := writeFileAtomic(file, []byte(text), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// proxyEnvOf is the vexec.Binary.ProxyEnv of podman and apt-get: the variables of the proxy stored now, for a command that downloads.
// A proxy file that cannot be read gives none: the download then fails and says so, and nothing else stops.
func proxyEnvOf(stateDir string, downloads func(args []string) bool) func(args []string) []string {
	return func(args []string) []string {
		if !downloads(args) {
			return nil
		}
		p, err := ReadProxy(stateDir)
		if err != nil {
			return nil
		}
		return proxyVars(stateDir, p)
	}
}

func podmanDownloads(args []string) bool {
	return len(args) > 0 && (args[0] == "pull" || args[0] == "build")
}

func aptDownloads([]string) bool { return true }

// readProxy is GET /v1/state/proxy.
func (o *Ops) readProxy(context.Context) (any, error) { return ReadProxy(o.cfg.StateDir) }

// ReleaseProxy takes the proxy away from the distribution's units when the package is removed; the proxy itself is kept data, and the next
// start of a reinstalled host gives it back (proxyAtStart). systemd is reloaded by the package.
func (o *Ops) ReleaseProxy() error { return proxyDropIns(o.d.Root, o.cfg.StateDir, false) }

// proxyAtStart puts the drop-ins back when a proxy is kept from an earlier install (--uninstall --keep-data removes them).
func (o *Ops) proxyAtStart(ctx context.Context) {
	p, err := ReadProxy(o.cfg.StateDir)
	if err != nil {
		o.log.ErrorContext(ctx, "the stored proxy cannot be used", "error", err.Error())
		return
	}
	if !p.On() {
		return
	}
	if _, err := os.Stat(o.path(filepath.Join("etc/systemd/system", proxyUnits[0]+".d", proxyDropIn))); err == nil {
		return
	}
	if err := proxyDropIns(o.d.Root, o.cfg.StateDir, true); err != nil {
		o.log.ErrorContext(ctx, "the proxy could not be given to the system's own downloads", "error", err.Error())
		return
	}
	if _, _, err := o.exec(ctx, binSystemctl, "daemon-reload"); err != nil {
		o.log.ErrorContext(ctx, "systemd was not reloaded for the proxy", "error", err.Error())
	}
}

// cmdProxySet is proxy.set (spec 6.20).
func (o *Ops) cmdProxySet() server.Command {
	return server.Define(server.Spec[api.ProxySetArgs]{
		// Not a write command, as os.timezone.set: it touches only its own files, which no other command writes, so a person can correct
		// the proxy while a download that hangs on the wrong one still runs.
		Name: api.CmdProxySet, Write: false, Timeout: time.Minute,
		Validate: func(a *api.ProxySetArgs) error {
			if field, why := a.Check(); field != "" {
				return server.Invalid(field, why)
			}
			return nil
		},
		Run: func(ctx context.Context, rc *server.RunContext, a api.ProxySetArgs) (any, error) {
			o.proxyMu.Lock()
			defer o.proxyMu.Unlock()
			p := a.ProxySettings
			if p.On() {
				p.ChangedAt = o.d.Now().UTC()
			}
			if err := WriteProxy(o.cfg.StateDir, o.d.Root, p); err != nil {
				o.log.ErrorContext(ctx, "proxy.set failed", "error", err.Error())
				return nil, fail("write_failed", "The proxy could not be saved on the box.")
			}
			if _, code, err := o.exec(ctx, binSystemctl, "daemon-reload"); err != nil {
				return nil, err
			} else if code != 0 {
				return nil, fail("write_failed", "The proxy is saved, but systemd did not reload its units.")
			}
			rc.Log(map[bool]string{true: "Downloads of the system helper go through the proxy", false: "Downloads of the system helper are direct"}[p.On()])
			return api.ProxySetResult{On: p.On()}, nil
		},
	})
}
