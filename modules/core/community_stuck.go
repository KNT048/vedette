package core

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/communityfeed"
	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/coredb"
)

// The names the box cannot place (PRIVACY.md flow 17), sent with the shared research and under its switch: at most once a day, only
// names never sent before and first seen at least stuckWait ago, sealed for the project's feed run (communityfeed.SealNames) with no
// contributor id and no version of anything. The box keeps hashes of what it saw and sent, never the names.

// stuckWait is how long after a name was first found stuck it may leave: time for a person to switch sharing off.
const stuckWait = 72 * time.Hour

// keyStuckNames is the core_setting key of what was seen and sent.
const keyStuckNames = "core_community_stuck"

// maxStuckSent bounds the hashes of sent names kept; past it the oldest go (such a name may be sent once more).
const maxStuckSent = 20_000

type stuckState struct {
	Seen map[string]time.Time `json:"seen,omitempty"` // hash -> first found stuck
	Sent map[string]time.Time `json:"sent,omitempty"` // hash -> sent
}

func stuckHash(n communityfeed.StuckName) string {
	sum := sha256.Sum256([]byte(n.Publisher + "\x00" + n.Name + "\x00" + n.Why))
	return hex.EncodeToString(sum[:16])
}

// shareStuck is the daily look at the names the box cannot place, and the submission of those whose wait is over.
func (m *Community) shareStuck(ctx context.Context, s *communityState, relay string, now time.Time) error {
	names, ready, err := m.c.Source.StuckNames(ctx)
	if err != nil || !ready {
		return err // not ready (just started): no look, so that no name's wait starts again
	}
	var st stuckState
	if err := loadSettingJSON(ctx, m.c.DB, keyStuckNames, &st); err != nil {
		return err
	}
	seen := make(map[string]time.Time, len(names))
	if st.Sent == nil {
		st.Sent = map[string]time.Time{}
	}
	var due []communityfeed.StuckName
	for _, n := range names {
		h := stuckHash(n)
		if _, ok := st.Sent[h]; ok {
			continue
		}
		first, ok := st.Seen[h]
		if !ok {
			first = now
		}
		seen[h] = first
		if now.Sub(first) >= stuckWait {
			due = append(due, n)
		}
	}
	st.Seen = seen // a name that is no longer stuck waits afresh if it comes back
	body, sent, err := communityfeed.SealNames(m.namesKey, due, m.c.Rand)
	if err != nil {
		return err
	}
	s.StuckAttempt = now
	var entry *audit.Entry
	if len(sent) > 0 {
		rec := m.post(ctx, relay+"/v1/submit-names", body, len(sent))
		if rec.code == http.StatusNotFound {
			rec = submitRecord{Status: SubmitNotTaken, Message: "This relay does not take program names; the box offers them again tomorrow."}
		}
		rec.At, rec.Items = now, len(sent)
		s.StuckLast = &rec
		if rec.Status == SubmitSent || rec.Status == SubmitRefused {
			for _, n := range sent {
				h := stuckHash(n)
				st.Sent[h] = now
				delete(st.Seen, h)
			}
		}
		if rec.Status != SubmitNotTaken {
			entry = &audit.Entry{User: "system", Action: "privacy.community_submit", Target: "program names",
				Detail: fmt.Sprintf("%s: %d program names, sealed for the feed run", rec.Status, rec.Items)}
		}
	}
	if over := len(st.Sent) - maxStuckSent; over > 0 {
		old := slices.SortedFunc(maps.Keys(st.Sent), func(a, b string) int { return st.Sent[a].Compare(st.Sent[b]) })
		for _, h := range old[:over] {
			delete(st.Sent, h)
		}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := m.c.DB.Write(ctx, func(tx *sql.Tx) error {
		return coredb.New(tx).UpsertSetting(ctx, coredb.UpsertSettingParams{Key: keyStuckNames, Value: string(b), UpdatedAt: store.FormatTS(m.c.Clock()),
			UpdatedBy: "system"})
	}); err != nil {
		return err
	}
	return m.save(ctx, *s, entry)
}
