package core

import (
	"testing"
	"time"

	"github.com/knt048/vedette/host/api"
)

func osState(status, reason, since, card string) api.NetState {
	return api.NetState{SpanOS: &api.NetSpanOS{Status: status, Reason: reason, Since: since, Card: card, MAC: "02:00:00:00:00:02"},
		Interfaces: []api.NetInterface{{Name: "eth1", Kind: "ether"}}}
}

func TestUpkeepViewSaysOneThing(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	ts := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339) }
	on, off := SpanSettings{Enabled: true}, SpanSettings{}
	refused := func(code string) spanUpkeep {
		return spanUpkeep{Proposal: &spanProposal{Card: "eth1", Result: proposalRefused, Code: code}}
	}
	none := func() api.NetState { return osState(api.NetSpanOSNone, "", "", "") }
	withBlock := func(code string) api.NetState {
		st := none()
		st.Interfaces[0].SpanBlock = code
		return st
	}
	cases := []struct {
		name                   string
		st                     api.NetState
		sp                     SpanSettings
		saved                  string
		up                     spanUpkeep
		status, reason, action string // status "" = null
	}{
		{"older host or managed box", api.NetState{}, on, "eth1", spanUpkeep{}, "", "", ""},
		{"nothing to enforce, SPAN off", none(), off, "eth1", spanUpkeep{}, "", "", ""},
		{"nothing to enforce, no card", none(), on, "", spanUpkeep{}, "", "", ""},
		{"restoring", none(), on, "eth1", spanUpkeep{}, "restoring", "", ""},
		{"asked, host has not looked", none(), on, "eth1", spanUpkeep{Proposal: &spanProposal{Card: "eth1", Result: proposalDone}}, "", "", ""},
		{"restoring a card saved earlier than the record", none(), on, "eth1", spanUpkeep{Proposal: &spanProposal{Card: "eth2", Result: proposalDone}}, "restoring", "", ""},
		{"card not in the box", none(), on, "eth1", refused(upkeepIfaceUnknown), "card_missing", "", "choose_card"},
		{"undone", none(), on, "eth1", refused(CodeSpanNotApplied), "blocked", "not_applied", "reapply"},
		{"card cannot be it now", withBlock(api.SpanBlockDefaultRoute), on, "eth1", refused(CodeSpanCardInUse), "blocked", "default_route", "choose_card"},
		{"the host could not be reached", none(), on, "eth1", refused(upkeepHostError), "blocked", "host_error", "reapply"},
		{"refused for another reason", none(), on, "eth1", refused("odd_code"), "blocked", "not_applied", "reapply"},
		{"ok", osState(api.NetSpanOSOK, "", ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "ok", "", ""},
		{"healed a minute ago", osState(api.NetSpanOSHealed, "", ts(time.Minute), "eth1"), on, "eth1", spanUpkeep{}, "healed", "", ""},
		{"healed two days ago", osState(api.NetSpanOSHealed, "", ts(48*time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "ok", "", ""},
		{"host says card missing", osState(api.NetSpanOSCardMissing, "", ts(time.Hour), ""), on, "eth1", spanUpkeep{}, "card_missing", "", "choose_card"},
		{"undone by the host", osState(api.NetSpanOSBlocked, "not_applied", ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "not_applied", "reapply"},
		{"a card that cannot be it", osState(api.NetSpanOSBlocked, api.SpanBlockMember, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "member", "choose_card"},
		{"edited by hand", osState(api.NetSpanOSBlocked, "edited", ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "edited", ""},
		{"newer file", osState(api.NetSpanOSBlocked, "newer_file", ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "newer_file", ""},
		{"network manager", osState(api.NetSpanOSBlocked, api.SpanBlockNetworkManager, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "network_manager", ""},
		{"no networkd", osState(api.NetSpanOSBlocked, api.SpanBlockNoNetworkd, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "no_networkd", ""},
		{"released", osState(api.NetSpanOSReleased, "", ts(time.Hour), ""), on, "eth1", spanUpkeep{}, "released", "", "manage_again"},
		{"role vm", osState(api.NetSpanOSBlocked, api.SpanBlockRoleVM, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "role_vm", "use_anyway"},
		{"role container", osState(api.NetSpanOSBlocked, api.SpanBlockRoleContainer, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "role_container", "use_anyway"},
		{"needs a choice", osState(api.NetSpanOSBlocked, api.NetSpanReasonNeedsChoice, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "needs_choice", "reapply"},
		{"refused: needs a choice", none(), on, "eth1", refused(CodeSpanNeedsChoice), "blocked", "needs_choice", "reapply"},
		{"no consent", osState(api.NetSpanOSBlocked, api.NetSpanReasonConsent, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "consent", ""},
		{"no reference", osState(api.NetSpanOSBlocked, api.NetSpanReasonNoReference, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "no_reference", ""},
		{"owner unknown", osState(api.NetSpanOSBlocked, api.NetSpanReasonOwnerUnknown, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "owner_unknown", ""},
		{"rule ineffective", osState(api.NetSpanOSBlocked, api.NetSpanReasonRuleIneffective, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "rule_ineffective", ""},
		{"configured elsewhere", osState(api.NetSpanOSBlocked, api.SpanBlockConfigured, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "configured", "choose_card"},
		{"no hardware address", osState(api.NetSpanOSBlocked, api.NetSpanReasonNoHWAddress, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "no_hw_address", "choose_card"},
		{"management", osState(api.NetSpanOSBlocked, api.NetSpanReasonManagement, ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "blocked", "management", "choose_card"},
		{"contested", osState(api.NetSpanOSContested, "", ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "contested", "", "take_back"},
		{"has an address", osState(api.NetSpanOSHasAddress, "", ts(time.Hour), "eth1"), on, "eth1", spanUpkeep{}, "has_address", "", "choose_card"},
	}
	for _, c := range cases {
		v := upkeepView(c.st, c.sp, c.saved, c.up, now)
		if c.status == "" {
			if v != nil {
				t.Errorf("%s: %+v, want null", c.name, v)
			}
			continue
		}
		if v == nil {
			t.Errorf("%s: null, want %s", c.name, c.status)
			continue
		}
		reason, action := "", ""
		if v.Reason != nil {
			reason = *v.Reason
		}
		if v.Action != nil {
			action = *v.Action
		}
		if v.Status != c.status || reason != c.reason || action != c.action {
			t.Errorf("%s: %s/%s/%s, want %s/%s/%s", c.name, v.Status, reason, action, c.status, c.reason, c.action)
		}
	}
}

func TestUpkeepEpisodesWriteOneRowEach(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var up spanUpkeep
	look := func(at time.Duration, status, reason, since string) []string {
		var rows upkeepRows
		episodes(api.NetSpanOS{Status: status, Reason: reason, Since: since, Card: "eth1"}, &up, now.Add(at), &rows)
		var out []string
		for _, r := range rows {
			out = append(out, r.Action)
		}
		return out
	}
	want := func(got []string, w ...string) {
		t.Helper()
		if len(got) != len(w) || (len(w) == 1 && got[0] != w[0]) {
			t.Fatalf("rows %v, want %v", got, w)
		}
	}
	want(look(0, api.NetSpanOSOK, "", "a")) // first sight of a quiet box: nothing to tell
	want(look(time.Minute, api.NetSpanOSHealed, "", "b"), "network.span_healed")
	want(look(time.Minute+10*time.Second, api.NetSpanOSHealed, "", "b"))
	want(look(2*time.Minute, api.NetSpanOSHealed, "", "c")) // since moved at a second repair, under ten minutes
	want(look(13*time.Minute, api.NetSpanOSHealed, "", "d"), "network.span_healed")
	// An undone repair: one row, the same ten-minute rule.
	want(look(14*time.Minute, api.NetSpanOSBlocked, "not_applied", "e"), "network.span_heal_undone")
	want(look(14*time.Minute+10*time.Second, api.NetSpanOSBlocked, "not_applied", "e"))
	want(look(15*time.Minute, api.NetSpanOSBlocked, "not_applied", "f"))
	want(look(26*time.Minute, api.NetSpanOSBlocked, "not_applied", "g"), "network.span_heal_undone")
	// A host that stopped: once for the episode.
	want(look(27*time.Minute, api.NetSpanOSContested, "", "h"), "network.span_contested")
	want(look(28*time.Minute, api.NetSpanOSContested, "", "h"))
	// A card that is missing is told only after a minute, and once.
	want(look(30*time.Minute, api.NetSpanOSCardMissing, "", "i"))
	want(look(30*time.Minute+30*time.Second, api.NetSpanOSCardMissing, "", "i"))
	want(look(31*time.Minute+5*time.Second, api.NetSpanOSCardMissing, "", "i"), "network.span_card_missing")
	want(look(40*time.Minute, api.NetSpanOSCardMissing, "", "i"))
	// A card missing for under a minute and then back is never told.
	want(look(41*time.Minute, api.NetSpanOSCardMissing, "", "j"))
	want(look(41*time.Minute+20*time.Second, api.NetSpanOSOK, "", "k"))
	want(look(45*time.Minute, api.NetSpanOSOK, "", "k"))
}

func TestUpkeepMayProposeOncePerCard(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	listed := api.NetState{Interfaces: []api.NetInterface{{Name: "eth1", Kind: "ether"}}}
	absent := api.NetState{}
	if !(spanUpkeep{}).mayPropose("eth1", listed, now) {
		t.Error("no record: it may propose")
	}
	done := spanUpkeep{Proposal: &spanProposal{Card: "eth1", Result: proposalDone}}
	if done.mayPropose("eth1", listed, now) || !done.mayPropose("eth2", listed, now) {
		t.Error("a done record stops a second proposal of the same card only")
	}
	gone := spanUpkeep{Proposal: &spanProposal{Card: "eth1", Result: proposalRefused, Code: upkeepIfaceUnknown}}
	if gone.mayPropose("eth1", absent, now) || !gone.mayPropose("eth1", listed, now) {
		t.Error("a card that was missing is proposed again only when it is listed")
	}
	down := spanUpkeep{Proposal: &spanProposal{Card: "eth1", Result: proposalRefused, Code: upkeepHostError, At: now.Add(-time.Minute)}}
	if down.mayPropose("eth1", listed, now) || !down.mayPropose("eth1", listed, now.Add(10*time.Minute)) {
		t.Error("a host_error is asked again, slowly: not within ten minutes, then yes")
	}
	no := spanUpkeep{Proposal: &spanProposal{Card: "eth1", Result: proposalRefused, Code: CodeSpanCardInUse}}
	if no.mayPropose("eth1", listed, now) {
		t.Error("a refusal of the host is never asked again")
	}
}
