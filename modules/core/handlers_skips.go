package core

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store/coredb"
)

// The prompts an administrator skipped, kept on the box for everyone: {"<key>": "<when>"}. Only optional prompts have a key;
// a security warning never gets one.
const (
	keySkippedNotices = "core_skipped_notices"
	maxSkippedNotices = 200
)

var skipKeyRe = regexp.MustCompile(`^(alert_channel|os_upgrade:[A-Za-z0-9 ().,_-]{1,80}|ai_budget:[A-Za-z0-9_-]{1,64}:\d{4}-\d{2}-\d{2})$`)

func skippedNotices(ctx context.Context, q *coredb.Queries) (map[string]string, error) {
	out := map[string]string{}
	raw, err := q.GetSetting(ctx, keySkippedNotices)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("core: read setting %s: %w", keySkippedNotices, err)
	}
	return out, unmarshalSetting(keySkippedNotices, raw, &out)
}

func skippedView(m map[string]string) []string {
	return append([]string{}, slices.Sorted(maps.Keys(m))...)
}

// CoreGetCoreSkips implements GET /core/skips (viewer).
func (h *APIHandlers) CoreGetCoreSkips(ctx context.Context) (*oas.CoreGetCoreSkipsOK, error) {
	m, err := skippedNotices(ctx, coredb.New(h.db.Reader()))
	if err != nil {
		return nil, err
	}
	return &oas.CoreGetCoreSkipsOK{Keys: skippedView(m)}, nil
}

// CorePostCoreSkips implements POST /core/skips (admin): skips a prompt, or brings it back.
func (h *APIHandlers) CorePostCoreSkips(ctx context.Context, req *oas.CorePostCoreSkipsReq) (*oas.CorePostCoreSkipsOK, error) {
	c, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !skipKeyRe.MatchString(req.Key) {
		return nil, apierr.New(400, "invalid_key", "This prompt cannot be skipped.")
	}
	var m map[string]string
	err = h.db.Write(ctx, func(tx *sql.Tx) error {
		if err := h.auth.CheckAdmin(ctx, tx, c.ID, c.SessionID); err != nil {
			return err
		}
		var err error
		if m, err = skippedNotices(ctx, coredb.New(tx)); err != nil {
			return err
		}
		// a skipped budget warning ends with its month: drop the ones whose renewal day has passed
		today := h.now().UTC().Format(time.DateOnly)
		maps.DeleteFunc(m, func(k, _ string) bool {
			return strings.HasPrefix(k, "ai_budget:") && k[len(k)-len(time.DateOnly):] < today
		})
		if _, was := m[req.Key]; was == req.Skip { // already so: no write, no audit row
			return nil
		}
		action := "core.notice_unskipped"
		if req.Skip {
			action = "core.notice_skipped"
			if len(m) >= maxSkippedNotices {
				return apierr.New(409, "too_many", "Too many prompts are skipped.")
			}
			m[req.Key] = h.now().UTC().Format(time.RFC3339)
		} else {
			delete(m, req.Key)
		}
		if err := putSettingTx(ctx, tx, keySkippedNotices, m, h.now(), c.Email); err != nil {
			return err
		}
		return h.audit.Append(ctx, tx, audit.Entry{User: c.Email, Action: action, Target: req.Key})
	})
	if err != nil {
		return nil, err
	}
	return &oas.CorePostCoreSkipsOK{Keys: skippedView(m)}, nil
}
