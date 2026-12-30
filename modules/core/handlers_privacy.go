package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/go-faster/jx"

	"github.com/knt048/vedette/core/api/apijson"
	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
)

// PrivacyFacts answers the "is it set up" questions of the Privacy page that belong to other modules or are not
// stored by core yet. Core must not read their tables, so the binary supplies this port (cmd/vedette). A nil port,
// or a module without a backend yet, gives the truth of today: no AI provider, default NTP servers, no OIDC issuer,
// no connections.
type PrivacyFacts interface {
	AIConfigured(ctx context.Context) bool   // flow 3: a provider is configured
	NTPPublic(ctx context.Context) bool      // flow 10: time requests leave the LAN
	OIDCConfigured(ctx context.Context) bool // flow 11: an issuer is configured
	// ConnectionsConfigured: flow 12, at least one enabled connection exists, so requests may go to the
	// address an administrator typed. Core stores the connections itself from slice 13b-4; until then the binary says false.
	ConnectionsConfigured(ctx context.Context) bool
	// WazuhConnected: flow 14, a Wazuh server is saved in agent-intake, so the box pulls from it while the module is on.
	WazuhConnected(ctx context.Context) bool
}

// The update check is on when absent from the stored setting. The anonymous signal is never on: nothing sends
// it, so whatever an older box stored, the answer is off, and a request to turn it on is refused (CodeTelemetryUnavailable).
func (p privacySetting) updateCheck() bool { return p.UpdateCheck == nil || *p.UpdateCheck }
func (p privacySetting) telemetry() bool   { return false }

// CodeTelemetryUnavailable is the 400 of a PATCH /core/privacy that turns the anonymous signal on (API_CONVENTIONS 3.3).
const CodeTelemetryUnavailable = "telemetry_unavailable"

func (h *APIHandlers) privacySetting(ctx context.Context, q *coredb.Queries) (privacySetting, error) {
	var p privacySetting
	raw, err := q.GetSetting(ctx, keyPrivacy)
	if isNoRows(err) {
		return p, nil
	}
	if err != nil {
		return p, fmt.Errorf("core: read setting %s: %w", keyPrivacy, err)
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return p, fmt.Errorf("core: setting %s is not valid: %w", keyPrivacy, err)
	}
	return p, nil
}

func (h *APIHandlers) privacyFlows(ctx context.Context, p privacySetting) []oas.CoreGetCorePrivacyOKFlowsItem {
	aiConf, ntpPub, oidcConf, connConf, wazuh := false, true, false, false, false
	if h.facts != nil {
		aiConf, ntpPub, oidcConf, connConf = h.facts.AIConfigured(ctx), h.facts.NTPPublic(ctx), h.facts.OIDCConfigured(ctx), h.facts.ConnectionsConfigured(ctx)
		wazuh = h.facts.WazuhConnected(ctx)
	}
	relay, _ := relayOf(p, DefaultRelayURL)
	state := func(on bool) oas.CoreGetCorePrivacyOKFlowsItemState {
		if on {
			return oas.CoreGetCorePrivacyOKFlowsItemStateOn
		}
		return oas.CoreGetCorePrivacyOKFlowsItemStateOff
	}
	cond := func(on bool) oas.CoreGetCorePrivacyOKFlowsItemState {
		if on {
			return oas.CoreGetCorePrivacyOKFlowsItemStateConditional
		}
		return oas.CoreGetCorePrivacyOKFlowsItemStateOff
	}
	const (
		sw = oas.CoreGetCorePrivacyOKFlowsItemControlSwitch
		rs = oas.CoreGetCorePrivacyOKFlowsItemControlReason
	)
	ai := aiConf && h.reg.Enabled("ai")
	always := oas.CoreGetCorePrivacyOKFlowsItemStateConditional
	return []oas.CoreGetCorePrivacyOKFlowsItem{
		{ID: 1, State: oas.CoreGetCorePrivacyOKFlowsItemStateOn, Control: rs},
		{ID: 2, State: state(p.telemetry()), Control: sw},
		{ID: 3, State: state(ai), Control: rs, Configured: oas.NewOptBool(ai)},
		{ID: 5, State: always, Control: rs},
		{ID: 6, State: state(p.updateCheck()), Control: sw},
		{ID: 7, State: always, Control: rs},
		{ID: 8, State: cond(h.reg.Enabled("ai")), Control: rs},
		{ID: 9, State: state(h.reg.Enabled("exposure")), Control: rs},
		// A container-only install sets no time source: the container keeps the clock of the machine that runs it (S-CORE-4).
		{ID: 10, State: state(ntpPub && !h.reg.ContainerOnly()), Control: rs},
		{ID: 11, State: cond(h.reg.Enabled("auth-oidc") && oidcConf), Control: rs},
		{ID: 12, State: state(connConf), Control: rs}, // core cannot be turned off, so there is no module condition
		// The box sends nothing itself; an agent the administrator connects reads by token, and where it sends that is its own business
		{ID: 13, State: cond(h.reg.Enabled("mcp-server")), Control: rs},
		// The pull runs only while agent-intake is on and a Wazuh server is saved; disconnect or turn the module off to stop it
		{ID: 14, State: state(wazuh && h.reg.Enabled("agent-intake")), Control: rs},
		// Greenbone's own containers download its images and feed only while an administrator has it enabled in External
		// exposure, whether the module is on or not; the binary answers through an optional GreenboneEnabled on PrivacyFacts (no answer: off)
		{ID: 16, State: state(greenboneOn(ctx, h.facts)), Control: rs},
		// Shared research (community.go): sending needs the switch and a relay address (relayOf: an administrator's, else the built-in
		// one), receiving its own switch; both run only while findings is on
		{ID: 17, State: state(h.reg.Enabled("findings") && (p.communityShare() && relay != "" || p.communityFeed())), Control: sw},
	}
}

// communityJSON is the Privacy page's community object, built once for GET and PATCH.
func (h *APIHandlers) communityJSON(ctx context.Context, p privacySetting) (oas.CoreGetCorePrivacyOKCommunity, error) {
	v, err := communityViewOf(ctx, h.db, p)
	if err != nil {
		return oas.CoreGetCorePrivacyOKCommunity{}, err
	}
	out := oas.CoreGetCorePrivacyOKCommunity{Share: v.Share, Feed: v.Feed, RelayURL: v.Relay, RelayDefault: v.RelayBuiltIn, RelayBuiltin: DefaultRelayURL,
		NextDue:        oas.NilDateTime{Null: true},
		LastSubmission: oas.NilCoreGetCorePrivacyOKCommunityLastSubmission{Null: true}, LastFeed: oas.NilCoreGetCorePrivacyOKCommunityLastFeed{Null: true},
		LastIdentitySubmission: oas.NilCoreGetCorePrivacyOKCommunityLastIdentitySubmission{Null: true},
		IdentityFeed:           oas.NilCoreGetCorePrivacyOKCommunityIdentityFeed{Null: true},
		LastNamesSubmission:    oas.NilCoreGetCorePrivacyOKCommunityLastNamesSubmission{Null: true},
		Example:                oas.CoreGetCorePrivacyOKCommunityExample{}, ExampleIdentity: oas.CoreGetCorePrivacyOKCommunityExampleIdentity{}}
	if !v.NextDue.IsZero() {
		out.NextDue = oas.NewNilDateTime(v.NextDue)
	}
	nilText := func(s string) oas.NilString {
		if s == "" {
			return oas.NilString{Null: true}
		}
		return oas.NewNilString(s)
	}
	if l := v.Last; l != nil {
		out.LastSubmission = oas.NewNilCoreGetCorePrivacyOKCommunityLastSubmission(oas.CoreGetCorePrivacyOKCommunityLastSubmission{At: l.At,
			Status: oas.CoreGetCorePrivacyOKCommunityLastSubmissionStatus(l.Status), Items: l.Items, Accepted: l.Accepted, Rejected: l.Rejected, Message: nilText(l.Message)})
	}
	if f := v.FeedRec; f != nil {
		out.LastFeed = oas.NewNilCoreGetCorePrivacyOKCommunityLastFeed(oas.CoreGetCorePrivacyOKCommunityLastFeed{At: f.At, Version: nilText(f.Version),
			Items: f.Items, Matched: f.Matched, Error: nilText(f.Error)})
	}
	if l := v.IdentityLast; l != nil {
		out.LastIdentitySubmission = oas.NewNilCoreGetCorePrivacyOKCommunityLastIdentitySubmission(oas.CoreGetCorePrivacyOKCommunityLastIdentitySubmission{
			At: l.At, Status: oas.CoreGetCorePrivacyOKCommunityLastIdentitySubmissionStatus(l.Status), Items: l.Items, Accepted: l.Accepted,
			Rejected: l.Rejected, Message: nilText(l.Message)})
	}
	if f := v.IdentityFeed; f != nil {
		out.IdentityFeed = oas.NewNilCoreGetCorePrivacyOKCommunityIdentityFeed(oas.CoreGetCorePrivacyOKCommunityIdentityFeed{At: f.At,
			Version: nilText(f.Version), Items: f.Items, Matched: f.Matched, Error: nilText(f.Error)})
	}
	if l := v.NamesLast; l != nil {
		out.LastNamesSubmission = oas.NewNilCoreGetCorePrivacyOKCommunityLastNamesSubmission(oas.CoreGetCorePrivacyOKCommunityLastNamesSubmission{
			At: l.At, Status: oas.CoreGetCorePrivacyOKCommunityLastNamesSubmissionStatus(l.Status), Items: l.Items, Accepted: l.Accepted,
			Rejected: l.Rejected, Message: nilText(l.Message)})
	}
	if err := rawObject(CommunityExample(), out.Example); err != nil {
		return out, err
	}
	if err := rawObject(CommunityIdentityExample(), out.ExampleIdentity); err != nil {
		return out, err
	}
	return out, nil
}

// rawObject puts the JSON object of v into out, key by key.
func rawObject[M ~map[string]jx.Raw](v any, out M) error {
	m, err := apijson.Into[map[string]json.RawMessage](v)
	if err != nil {
		return err
	}
	for k, raw := range *m {
		out[k] = jx.Raw(raw)
	}
	return nil
}

// greenboneOn is flow 16's state: on while Greenbone is enabled. Core does not read exposure's tables; the binary's
// PrivacyFacts may answer it, and a binary that does not (no Greenbone wired, so nothing can be enabled) means off.
func greenboneOn(ctx context.Context, f PrivacyFacts) bool {
	g, ok := f.(interface{ GreenboneEnabled(context.Context) bool })
	return ok && g.GreenboneEnabled(ctx)
}

// privacyView builds the answer of GET and PATCH /core/privacy. The anonymous signal is never sent, so
// last_sent is null and the payload is empty whatever the switch says.
func (h *APIHandlers) privacyView(ctx context.Context, p privacySetting) (*oas.CoreGetCorePrivacyOK, error) {
	community, err := h.communityJSON(ctx, p)
	if err != nil {
		return nil, err
	}
	return &oas.CoreGetCorePrivacyOK{
		Flows:       h.privacyFlows(ctx, p),
		Telemetry:   oas.CoreGetCorePrivacyOKTelemetry{Enabled: p.telemetry(), LastSent: oas.NilDateTime{Null: true}, Payload: oas.CoreGetCorePrivacyOKTelemetryPayload{}},
		UpdateCheck: p.updateCheck(),
		Community:   community,
	}, nil
}

// CoreGetCorePrivacy implements GET /core/privacy (viewer).
func (h *APIHandlers) CoreGetCorePrivacy(ctx context.Context) (*oas.CoreGetCorePrivacyOK, error) {
	p, err := h.privacySetting(ctx, coredb.New(h.db.Reader()))
	if err != nil {
		return nil, err
	}
	return h.privacyView(ctx, p)
}

// CorePatchCorePrivacy implements PATCH /core/privacy (admin): turns the two switches on or off; an absent
// field is left alone. One audit row per switch in the body.
func (h *APIHandlers) CorePatchCorePrivacy(ctx context.Context, req *oas.CorePatchCorePrivacyReq) (*oas.CorePatchCorePrivacyOK, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	var p privacySetting
	if v, ok := req.Telemetry.Get(); ok && v { // refused before anything is read or written
		return nil, apierr.New(400, CodeTelemetryUnavailable, "This version of Vedette does not send an anonymous signal, so it cannot be turned on.")
	}
	relay, hasR := req.CommunityRelayURL.Get()
	if hasR {
		var ok bool
		if relay, ok = RelayURL(relay); !ok {
			return nil, apierr.New(400, CodeRelayURL, "The relay address must be an https address on a public name (port 443), with no user name, query or fragment.")
		}
	}
	err = h.db.Write(ctx, func(tx *sql.Tx) error {
		if err := h.auth.CheckAdmin(ctx, tx, c.ID, c.SessionID); err != nil {
			return err
		}
		q := coredb.New(tx)
		cur, err := h.privacySetting(ctx, q)
		if err != nil {
			return err
		}
		_, hasT := req.Telemetry.Get()
		_, hasU := req.UpdateCheck.Get()
		_, hasS := req.CommunityShare.Get()
		_, hasF := req.CommunityFeed.Get()
		if !hasT && !hasU && !hasS && !hasF && !hasR { // nothing to change: no write, no audit row
			p = cur
			return nil
		}
		onOff := map[bool]string{true: "on", false: "off"}
		if v, ok := req.Telemetry.Get(); ok {
			cur.Telemetry = &v
			if err := h.audit.Append(ctx, tx, audit.Entry{User: c.Email, Action: "privacy.telemetry", Target: "anonymous signal", Detail: onOff[v]}); err != nil {
				return err
			}
		}
		if v, ok := req.UpdateCheck.Get(); ok {
			cur.UpdateCheck = &v
			if err := h.audit.Append(ctx, tx, audit.Entry{User: c.Email, Action: "privacy.update_check", Target: "update check", Detail: onOff[v]}); err != nil {
				return err
			}
		}
		if v, ok := req.CommunityShare.Get(); ok {
			cur.CommunityShare = &v
			if err := h.audit.Append(ctx, tx, audit.Entry{User: c.Email, Action: "privacy.community_share", Target: "shared research", Detail: onOff[v]}); err != nil {
				return err
			}
		}
		if v, ok := req.CommunityFeed.Get(); ok {
			cur.CommunityFeed = &v
			if err := h.audit.Append(ctx, tx, audit.Entry{User: c.Email, Action: "privacy.community_feed", Target: "shared research feed", Detail: onOff[v]}); err != nil {
				return err
			}
			if !v { // switching receiving off accepts a held release at once (community.go forgetFeedGuards)
				if err := forgetFeedGuards(ctx, q, store.FormatTS(h.now()), c.Email); err != nil {
					return err
				}
			}
		}
		if hasR && relay != cur.CommunityRelay {
			cur.CommunityRelay = relay
			detail := "relay address cleared"
			if relay == "" && DefaultRelayURL != "" {
				detail = "back to the built-in relay address"
			}
			if relay != "" {
				detail = "relay address " + relay
			}
			if err := h.audit.Append(ctx, tx, audit.Entry{User: c.Email, Action: "privacy.community_relay", Target: "shared research", Detail: detail}); err != nil {
				return err
			}
		}
		b, err := json.Marshal(cur)
		if err != nil {
			return fmt.Errorf("core: encode setting %s: %w", keyPrivacy, err)
		}
		if err := q.UpsertSetting(ctx, coredb.UpsertSettingParams{Key: keyPrivacy, Value: string(b), UpdatedAt: store.FormatTS(h.now()), UpdatedBy: c.Email}); err != nil {
			return fmt.Errorf("core: write setting %s: %w", keyPrivacy, err)
		}
		p = cur
		return nil
	})
	if err != nil {
		return nil, err
	}
	v, err := h.privacyView(ctx, p)
	if err != nil {
		return nil, err
	}
	return apijson.Into[oas.CorePatchCorePrivacyOK](v) // the PATCH answer is the GET answer
}
