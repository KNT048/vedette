package logs

import (
	"testing"
	"time"
)

func TestZZReviewPoolAddressHandedOn(t *testing.T) {
	e, src, gate, p := vpnEnv(t)
	// an attacker on the VPN adds an administrator: an incident
	e.tunnel(gate, "mallory", outsider, vpnPool)
	e.ingest(src, fortiNewAdmin("mallory", vpnPool, "x"))
	e.storyStep()
	t.Log("attack:", p.last(t).Story, p.last(t).Level, p.last(t).Title)
	// minutes later the address is bob's, whose computer uploads; then carol gets it
	e.advance(5 * time.Minute)
	e.tunnel(gate, "bob", "198.51.100.66", vpnPool)
	e.storyStep()
	e.advance(5 * time.Minute)
	ref := e.sent(src, fortiUpload(vpnPool, "1.1.1.1"))
	e.storyStep()
	e.advance(5 * time.Minute)
	e.tunnel(gate, "carol", "192.0.2.44", vpnPool)
	e.storyStep()
	got := e.notice(finding("run-1", "data_leaving", "high", ref))
	e.storyStep()
	v := p.last(t)
	t.Logf("bob's upload: %+v", got)
	t.Log("told:", v.Story, v.Level, v.Account, v.Address, v.Title)
	for _, s := range v.Steps {
		t.Log("  step:", s.Text)
	}
}
