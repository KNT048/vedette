package channel

import (
	"net/http"
	"net/netip"

	"github.com/knt048/vedette/core/outproxy"
)

// OutboundClient is the client of the messaging services (Telegram, Slack, Zalo) and of the token services of Microsoft and Google: every
// one a public site written in the product, so it goes through the box's proxy when one is set. Without
// a proxy it connects as http.DefaultTransport does (a WebSocket request speaks HTTP/1.1 by itself).
func OutboundClient(via *outproxy.Router) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone() //nolint:forcetypeassert // the standard library's own type
	c := NewHTTPClient()
	c.Transport = via.Wrap(t, outproxy.Always(outproxy.Written))
	return c
}

// OutboundWebhookClient is the client of the generic webhook: a webhook on the Internet goes through the box's proxy when one is set, one
// inside the network is reached directly, under the address rules of webhookClient.
func OutboundWebhookClient(via *outproxy.Router, box func() ([]netip.Addr, bool), self func() []netip.Addr) *http.Client {
	c := webhookClient(false, box, self)
	c.Transport = via.Wrap(c.Transport.(*http.Transport), outproxy.Always(outproxy.Typed)) //nolint:forcetypeassert // webhookClient's own transport
	return c
}
