package core

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/host/api"
)

// What Vedette does with the box's own connection (S-CORE-8): the host's management state, its record of the box's network files,
// what changed since, and Restore and Keep of them. Install, update and the host's start change no network file; a person changes
// the management card in Box network where the host's own file sets it (changeable), and elsewhere Vedette keeps a record of the
// files and leaves them as they are (recorded).

// Box network states (GET /core/network managed.state, GET /core/setup/modules box_network).
const (
	managedChangeable = "changeable"
	managedRecorded   = "recorded"
	managedLeft       = "left"
	managedNone       = "none"
)

// netManagedView is GET /core/network managed.
type netManagedView struct {
	State   string          `json:"state"`
	Reason  *string         `json:"reason"`
	Detail  *string         `json:"detail"`
	Files   []string        `json:"files"`
	Record  *netRecordView  `json:"record"`
	Changed *netChangedView `json:"changed"`
	// DNSFixed: /etc/resolv.conf sets the box's DNS servers (the host's dns_fixed); a change keeps them.
	DNSFixed bool `json:"dns_fixed"`
}

type netRecordView struct {
	At         string `json:"at"`
	Files      int    `json:"files"`
	Truncated  bool   `json:"truncated"`
	Connection bool   `json:"connection"`
}

type netChangedView struct {
	Files      []netChangedFileView `json:"files"`
	Restorable bool                 `json:"restorable"`
	Why        *string              `json:"why"`
	Expected   string               `json:"expected"`
	Found      string               `json:"found"`
}

type netChangedFileView struct {
	Path    string `json:"path"`
	Change  string `json:"change"`
	Restore string `json:"restore"`
}

// managedState is the Box network state of a host's answer; "" for a host too old to say.
func managedState(st api.NetState) string {
	m := st.Management
	switch {
	case m == nil:
		return ""
	case m.State == api.NetManagementLeft:
		return managedLeft
	case st.Consent == nil || st.Consent.V < 2:
		return managedNone
	case m.State == api.NetManagementOwnFile, m.State == api.NetManagementTool:
		return managedChangeable
	}
	return managedRecorded
}

// managedViewOf is managed of GET /core/network; nil for a host too old to say.
func managedViewOf(st api.NetState) *netManagedView {
	s := managedState(st)
	if s == "" {
		return nil
	}
	m := st.Management
	v := &netManagedView{State: s, Files: append([]string{}, m.Files...), Reason: strOrNil(m.Reason), Detail: strOrNil(m.Detail), DNSFixed: dnsFixed(st)}
	if r := m.Record; r != nil {
		v.Record = &netRecordView{At: r.At, Files: r.Files, Truncated: r.Truncated, Connection: r.Connection}
	}
	if c := m.Changed; c != nil && s != managedNone {
		cv := &netChangedView{Files: []netChangedFileView{}, Restorable: c.Restorable, Why: strOrNil(c.Why), Expected: c.Expected, Found: c.Found}
		for _, f := range c.Files {
			cv.Files = append(cv.Files, netChangedFileView{Path: f.Path, Change: f.Change, Restore: f.Restore})
		}
		v.Changed = cv
	}
	return v
}

// BoxNetwork is box_network of GET /core/setup/modules: changeable, recorded or left; ok=false without a host, with a host too old to
// say, or on a box that has not agreed. It names no card and no address (the endpoint is public while setup is open).
func (h *NetworkHandlers) BoxNetwork(ctx context.Context) (string, bool) {
	if h == nil || h.host == nil {
		return "", false
	}
	st, err := h.state(store.Detach(ctx), false)
	if err != nil {
		return "", false
	}
	switch s := managedState(st); s {
	case managedChangeable, managedRecorded, managedLeft:
		return s, true
	}
	return "", false
}

// noteChanged writes one audit row per set of network files that differ from the record (by its digest, kept in the upkeep record):
// the paths only, never a byte of a file.
func (h *NetworkHandlers) noteChanged(ctx context.Context, st api.NetState) {
	if st.Management == nil || st.Management.Changed == nil || managedState(st) == managedNone {
		return
	}
	c := st.Management.Changed
	up := h.loadUpkeep(ctx)
	if up.ChangedTold == c.Found {
		return
	}
	up.ChangedTold = c.Found
	if err := h.db.Write(ctx, func(tx *sql.Tx) error {
		if err := h.audit.Append(ctx, tx, audit.Entry{User: "system", Action: "network.changed_outside", Target: "Box network",
			Detail: changedDetail(c)}); err != nil {
			return err
		}
		return putSettingTx(ctx, tx, keyNetSpanUpkeep, up, h.now(), "system")
	}); err != nil {
		h.log.WarnContext(ctx, "core: could not keep the record of changed network files", "error", err)
	}
}

// changedDetail names the changed files and how each changed.
func changedDetail(c *api.NetChanged) string {
	parts := make([]string, 0, len(c.Files))
	for _, f := range c.Files {
		parts = append(parts, f.Path+" ("+f.Change+")")
	}
	return fmt.Sprintf("%d network files differ from what Vedette recorded: %s", len(c.Files), strings.Join(parts, ", "))
}

// ---- POST /core/network/recorded/restore and /keep ----

// CorePostCoreNetworkRecordedRestore implements POST /core/network/recorded/restore (admin): the host writes the recorded network files
// back, keeping a copy of each file it replaces or removes. Nothing is applied or restarted. The digests are the page's own view,
// passed on as they came, so a second tab cannot restore over files that changed since.
func (h *NetworkHandlers) CorePostCoreNetworkRecordedRestore(ctx context.Context, req *oas.CorePostCoreNetworkRecordedRestoreReq) (*oas.CorePostCoreNetworkRecordedRestoreOK, error) {
	v, err := h.recorded(ctx, "network.files_restored", func(ctx context.Context, id, actor string) (api.Run, error) {
		return h.host.NetRecordedRestore(ctx, req.Expected, req.Found, id, actor)
	})
	if err != nil {
		return nil, err
	}
	return asOAS[oas.CorePostCoreNetworkRecordedRestoreOK](v)
}

// CorePostCoreNetworkRecordedKeep implements POST /core/network/recorded/keep (admin): the host records the files as they are now.
func (h *NetworkHandlers) CorePostCoreNetworkRecordedKeep(ctx context.Context, req *oas.CorePostCoreNetworkRecordedKeepReq) (*oas.CorePostCoreNetworkRecordedKeepOK, error) {
	v, err := h.recorded(ctx, "network.files_kept", func(ctx context.Context, id, actor string) (api.Run, error) {
		return h.host.NetRecordedKeep(ctx, req.Found, id, actor)
	})
	if err != nil {
		return nil, err
	}
	return asOAS[oas.CorePostCoreNetworkRecordedKeepOK](v)
}

// recorded is the common part: admin, one change at a time, nothing while a change waits, one audit row naming the files, the host's
// run, then the page as it is now.
func (h *NetworkHandlers) recorded(ctx context.Context, action string, call func(ctx context.Context, id, actor string) (api.Run, error)) (netView, error) {
	c, err := callerOf(ctx, h.auth)
	if err != nil {
		return netView{}, err
	}
	if err := h.needHost(); err != nil {
		return netView{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	st, err := h.state(ctx, true)
	if err != nil {
		return netView{}, err
	}
	if st.Pending != nil {
		return netView{}, errChangePending()
	}
	detail := "no difference found"
	if m := st.Management; m != nil && m.Changed != nil {
		detail = changedDetail(m.Changed)
	}
	err = h.act(ctx, c, action, "network files", detail, func(ctx context.Context, id, actor string) error {
		run, err := call(ctx, id, actor)
		if err != nil {
			return h.restoreErr(ctx, err)
		}
		_, err = waitRun(ctx, h.log, h.host, run, netConfirmLimit)
		return err
	})
	if err != nil {
		return netView{}, err
	}
	return h.view(ctx, true)
}
