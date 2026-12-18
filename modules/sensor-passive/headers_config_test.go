package sensorpassive_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/internal/jsonstrict"
)

// oldConfig is the config a sensor from before the header reader decodes, strictly: it refuses any field it does not know.
type oldConfig struct {
	Interface string `json:"interface"`
	Span      bool   `json:"span"`
	Extract   struct {
		DNS   bool `json:"dns"`
		SNI   bool `json:"sni"`
		HTTP  bool `json:"http"`
		Flows bool `json:"flows"`
	} `json:"extract"`
	Filters []sensorlink.Filter `json:"filters"`
}

// The header switch goes only to a sensor whose heartbeat said it reads headers: an older sensor (no such field) gets the config it
// knows, field for field, and keeps capturing; a newer one gets the switch on as the admin set it.
func TestHeadersSwitchOnlyToASensorThatSaidIt(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false)
	e.setInterface("eth1", true) // the first beat is an older sensor's: no headers field
	ctx := t.Context()
	rep, err := e.svc.Config(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rep.Config)
	if err != nil {
		t.Fatal(err)
	}
	var old oldConfig
	if err := jsonstrict.Decode(raw, &old); err != nil || strings.Contains(string(raw), "headers") || !old.Span || !old.Extract.Flows {
		t.Fatalf("an older sensor cannot read its config %s: %v", raw, err)
	}
	newer := &sensorlink.PassiveHeartbeat{Version: "1.3.0", Interfaces: []sensorlink.HeartbeatIface{
		{Name: "eth0", MAC: "02:00:00:00:00:01", Link: true, IPv4: []string{"192.168.10.2/24"}}, {Name: "eth1", MAC: "02:00:00:00:00:02", Link: true, IPv4: []string{}}},
		Drops: map[string]int64{}, Headers: true}
	if _, err := e.svc.PassiveHeartbeat(ctx, newer); err != nil {
		t.Fatal(err)
	}
	rep2, err := e.svc.Config(ctx, 0, rep.ETag) // the capability changed the config: answered at once
	if err != nil || rep2.NotModified || !rep2.Config.Extract.Headers {
		t.Fatalf("a newer sensor's config %+v %v", rep2, err)
	}
}
