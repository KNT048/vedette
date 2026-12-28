package core_test

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/outproxy"
	"github.com/knt048/vedette/core/server"
	"github.com/knt048/vedette/host/api"
	hostclient "github.com/knt048/vedette/host/client"
	"github.com/knt048/vedette/modules/core"
)

// proxyHost is vedette-host's side of the proxy: one stored value.
type proxyHost struct {
	p    api.ProxySettings
	err  error // of StateProxy
	sets []api.ProxySetArgs
}

func (h *proxyHost) StateProxy(context.Context) (api.ProxySettings, error) { return h.p, h.err }
func (h *proxyHost) ProxySet(_ context.Context, a api.ProxySetArgs, _, actor string) (api.Run, error) {
	h.sets = append(h.sets, a)
	h.p = a.ProxySettings
	h.p.ChangedAt = time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	return api.Run{RunID: "rn_1", Status: api.StatusSucceeded}, nil
}
func (h *proxyHost) GetRun(context.Context, string) (api.Run, error) {
	return api.Run{}, errors.New("not asked")
}
func (h *proxyHost) Events(context.Context, string, uint64) *hostclient.Stream { return nil }

type internetEnv struct {
	*osEnv
	h       *proxyHost
	in      *core.InternetHandlers
	router  *outproxy.Router
	changed int
	ctx     context.Context
}

func newInternetEnv(t *testing.T) *internetEnv {
	t.Helper()
	e := &internetEnv{osEnv: newOSEnv(t, osOpts{}), h: &proxyHost{}, router: outproxy.New(nil)}
	in, err := core.NewInternetHandlers(core.InternetConfig{DB: e.env.DB, Audit: e.env.Audit, Log: slog.New(slog.DiscardHandler), Router: e.router, Host: e.h,
		Sites: func(context.Context) ([]core.InternetSite, error) {
			return []core.InternetSite{{Host: "a.example", Use: "A"}, {Host: "b.example", Use: "B"}}, nil
		},
		Changed: func(context.Context) { e.changed++ }})
	if err != nil {
		t.Fatal(err)
	}
	e.in = in
	e.ctx = server.WithPrincipal(t.Context(), server.Principal{ID: "u1", Email: "admin@example.com"})
	return e
}

func req(host string, port int, user string, password *string) *oas.CorePutCoreInternetReq {
	r := &oas.CorePutCoreInternetReq{On: true, Host: host, Port: port, Username: user, Bypass: []string{}}
	if password != nil {
		r.Password = oas.NewOptString(*password)
	}
	return r
}

func code(err error) string {
	if ae, ok := apierr.As(err); ok {
		return ae.Code
	}
	return ""
}

// Saving gives the proxy to the host and to the box's own connections, asks the waiting sources to try again, and is audited without
// the password; the answer never holds it.
func TestInternet_SaveChangeRemove(t *testing.T) {
	t.Parallel()
	e := newInternetEnv(t)
	pw := "hunter2-secret"
	r := req(" proxy.example ", 3128, "box", &pw)
	r.Bypass = []string{"*.Corp.example", " 10.0.0.0/8", "", "corp.example"}
	got, err := e.in.CorePutCoreInternet(e.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if !got.On || got.Host != "proxy.example" || !got.PasswordSaved || strings.Join(got.Bypass, " ") != "corp.example 10.0.0.0/8" || got.ChangedBy.Value != "admin@example.com" {
		t.Fatalf("%+v", got)
	}
	if c := e.router.Current(); c.Host != "proxy.example" || c.Password.Reveal() != pw || e.changed != 1 {
		t.Fatalf("router %s, changed %d", c.Host, e.changed)
	}
	if len(e.h.sets[0].PasswordSalt) != 32 {
		t.Errorf("no salt beside the password")
	}
	// the same again: nothing changes, nothing is audited twice, the password stays without being sent
	if _, err := e.in.CorePutCoreInternet(e.ctx, req("proxy.example", 3128, "box", nil)); err != nil {
		t.Fatal(err)
	}
	if e.h.p.Password != pw {
		t.Error("the saved password was lost")
	}
	// a saved password is never sent to another proxy
	for _, other := range []*oas.CorePutCoreInternetReq{req("evil.example", 3128, "box", nil), req("proxy.example", 8080, "box", nil), req("proxy.example", 3128, "root", nil)} {
		if _, err := e.in.CorePutCoreInternet(e.ctx, other); code(err) != core.CodePasswordRequired {
			t.Errorf("%s:%d %s: %v", other.Host, other.Port, other.Username, err)
		}
	}
	if _, err := e.in.CorePutCoreInternet(e.ctx, req("http://x", 3128, "", nil)); code(err) != core.CodeInternetInvalid {
		t.Errorf("a wrong address: %v", err)
	}
	got, err = e.in.CorePutCoreInternet(e.ctx, &oas.CorePutCoreInternetReq{On: false, Bypass: []string{}})
	if err != nil || got.On || got.PasswordSaved || e.router.Current().On() {
		t.Fatalf("removed: %+v, %v", got, err)
	}
	if n := e.env.Count(t, "SELECT count(*) FROM core_audit WHERE action = 'core.proxy_set'"); n != 2 { // the bypass list changed at the second save
		t.Errorf("%d audit rows of a set proxy", n)
	}
	if n := e.env.Count(t, "SELECT count(*) FROM core_audit WHERE action = 'core.proxy_removed' AND target = 'proxy.example:3128'"); n != 1 {
		t.Errorf("%d audit rows of the removal", n)
	}
	if n := e.env.Count(t, "SELECT count(*) FROM core_audit WHERE detail LIKE '%hunter2%' OR target LIKE '%hunter2%'"); n != 0 {
		t.Error("the audit log holds the password")
	}
}

// What install.sh stored counts from the start; a host that cannot keep a proxy, or none, says so.
func TestInternet_TheHostHoldsIt(t *testing.T) {
	t.Parallel()
	e := newInternetEnv(t)
	e.h.p = api.ProxySettings{Host: "10.0.0.5", Port: 3128, ChangedBy: "install.sh"}
	if changed, err := e.in.Load(t.Context()); err != nil || !changed || e.router.Current().Host != "10.0.0.5" {
		t.Fatalf("changed %v, %v", changed, err)
	}
	if changed, err := e.in.Load(t.Context()); err != nil || changed {
		t.Fatalf("the same again: changed %v, %v", changed, err)
	}
	e.h.err = errors.New("busy")
	if _, err := e.in.CoreGetCoreInternet(e.ctx); code(err) != core.CodeHostUnreachable || e.router.Current().Host != "10.0.0.5" {
		t.Fatalf("a host that does not answer: %v; the proxy in use must stay", err)
	}
	e.h.err = &hostclient.Error{Status: http.StatusNotFound, Code: api.CodeUnknownCommand}
	got, err := e.in.CoreGetCoreInternet(e.ctx)
	if err != nil || got.Available {
		t.Fatalf("an older host: %+v, %v", got, err)
	}
	e.h.err = errors.Join(hostclient.ErrUnreachable, fs.ErrNotExist)
	if _, err := e.in.CorePutCoreInternet(e.ctx, req("proxy.example", 3128, "", nil)); code(err) != core.CodeNotAppliance {
		t.Fatalf("no host: %v", err)
	}
}

// A proxy that is itself the problem is told once: the other sites are not asked, or a wrong password would be tried again and again
// and lock the account.
func TestInternet_TestNamesOneCause(t *testing.T) {
	t.Parallel()
	e := newInternetEnv(t)
	got, err := e.in.CorePostCoreInternetTest(e.ctx, &oas.CorePostCoreInternetTestReq{On: true, Host: "127.0.0.1", Port: 3128, Bypass: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Ok || got.Cause.Null || string(got.Cause.Value.Code) != outproxy.CodeAddress || len(got.Sites) != 0 {
		t.Fatalf("%+v", got)
	}
	if len(e.h.sets) != 0 || e.router.Current().On() {
		t.Error("a test saved the settings")
	}
}
