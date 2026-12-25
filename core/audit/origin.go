package audit

import (
	"context"
	"net/netip"
)

// Via is how an action reached the box.
type Via string

// The ways in. ViaSystem is the box acting by itself (a job or a schedule).
const (
	ViaWeb      Via = "web"      // a signed-in browser, password sign-in
	ViaSSO      Via = "sso"      // a signed-in browser, single sign-on
	ViaToken    Via = "token"    // an API token
	ViaMCP      Via = "mcp"      // the MCP server
	ViaApproval Via = "approval" // an answer on a chat channel
	ViaCLI      Via = "cli"      // the command line on the box
	ViaSystem   Via = "system"
)

// Origin is where an action came from. It is set once where a request enters and travels in the context; a run stores it so
// that what the run does later keeps the origin of who asked.
type Origin struct {
	IP      netip.Addr // the peer of the connection; the zero Addr when there is none or it is unknown
	Via     Via
	Session string // the session id, never its token; empty without a session
}

type originKey struct{}

// WithOrigin returns ctx carrying o.
func WithOrigin(ctx context.Context, o Origin) context.Context {
	return context.WithValue(ctx, originKey{}, o)
}

// OriginFrom returns the origin in ctx, and false when nothing set one.
func OriginFrom(ctx context.Context) (Origin, bool) {
	o, ok := ctx.Value(originKey{}).(Origin)
	return o, ok
}
