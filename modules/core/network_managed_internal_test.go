package core

import (
	"context"
	"log/slog"
	"testing"

	"github.com/knt048/vedette/host/api"
)

// A box whose management card ifupdown or NetworkManager holds in a shape the host carries (the host's state "tool") is changeable
// like a box the host's own file sets: Box network shows the form (no unmanaged in the page), PUT management goes to the host, and
// the reason names the tool. The host's own unmanaged stays set for an older core, which keeps refusing.
func TestManagementByToolIsChangeable(t *testing.T) {
	t.Parallel()
	v2 := &api.NetConsent{V: 2}
	tool := api.NetState{Consent: v2, Unmanaged: &api.NetUnmanaged{Reason: api.NetUnmanagedIfupdown, Files: []string{}},
		Management: &api.NetManagement{State: api.NetManagementTool, Reason: api.NetShapeIfupdown, Detail: "enp1s0", Files: []string{"/etc/network/interfaces"}}}
	cases := []struct {
		name       string
		st         api.NetState
		state      string
		changeable bool
	}{
		{"tool", tool, managedChangeable, true},
		{"own file", api.NetState{Consent: v2, Management: &api.NetManagement{State: api.NetManagementOwnFile}}, managedChangeable, true},
		{"recorded ifupdown", api.NetState{Consent: v2, Unmanaged: tool.Unmanaged, Management: &api.NetManagement{State: api.NetManagementRecorded, Reason: api.NetShapeIfupdownOption}}, managedRecorded, false},
		{"left", api.NetState{Consent: v2, Unmanaged: &api.NetUnmanaged{Reason: api.NetUnmanagedLeft}, Management: &api.NetManagement{State: api.NetManagementLeft}}, managedLeft, false},
		{"tool before the box agreed", api.NetState{Unmanaged: tool.Unmanaged, Management: tool.Management}, managedNone, true},
	}
	for _, c := range cases {
		if got := managedState(c.st); got != c.state {
			t.Errorf("%s: state %q, want %q", c.name, got, c.state)
		}
		if got := managementChangeable(c.st); got != c.changeable {
			t.Errorf("%s: changeable %v, want %v", c.name, got, c.changeable)
		}
	}
	v := managedViewOf(tool)
	if v == nil || v.State != managedChangeable || v.Reason == nil || *v.Reason != api.NetShapeIfupdown || v.Detail == nil || *v.Detail != "enp1s0" {
		t.Fatalf("view %+v", v)
	}
	if !managementByTool(tool) || managementByTool(api.NetState{Management: &api.NetManagement{State: api.NetManagementOwnFile}}) {
		t.Fatal("managementByTool")
	}
}

// dns_not_settable of the host (the box's /etc/resolv.conf sets its DNS servers) reaches the page as 412 with the host's sentence.
func TestHostDNSNotSettableIsPassedOn(t *testing.T) {
	t.Parallel()
	e := mapHostCode(context.Background(), slog.Default(), api.CodeDNSNotSettable, "the host's sentence", 0)
	if e.Status != 412 || e.Code != CodeDNSNotSettable || e.Message != "the host's sentence" {
		t.Fatalf("mapped %+v", e)
	}
}
