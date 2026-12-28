package logs

// "These lines look like FortiGate": a device declared as one without a reader may be one the box has rules for. That is found by the
// rules themselves, before a model is asked, and a person decides.

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/knt048/vedette/core/store"
)

// A device type is suggested when its own rules read at least likeLines of a source's lines, and likeTimes as many as the rules of any
// other type: makers write much the same words here and there, so a few lines say nothing.
const (
	likeEvery = 7 * 24 * time.Hour
	likeRead  = 2000 // of the source's newest lines
	likeLines = 10
	likeTimes = 3
)

// lookLike compares the lines of each source that is due with the rules of the known device types: once a week, when it has enough lines.
func (s *Service) lookLike(ctx context.Context) error {
	sources, err := s.loadSources(ctx)
	if err != nil {
		return err
	}
	pol, err := s.policies(ctx)
	if err != nil {
		return err
	}
	learned, err := s.learnedByID(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	for _, src := range sources {
		row := learned[src.ID]
		if !s.sigs.Unwritten(src.Kind) || !pol[src.ID].SaveLines || row.lookedAt > store.FormatTS(now.Add(-likeEvery)) {
			continue
		}
		if _, enough, err := s.heard(ctx, src.ID); err != nil {
			return err
		} else if !enough {
			continue
		}
		like, err := s.likeKind(ctx, src)
		if err != nil {
			return err
		}
		// A UDP source takes lines over TCP as well; a type that cannot send as this source does is no help.
		if like == row.notLike || src.Proto == "tls" && !slices.Contains(kinds[like].Protos, "tls") {
			like = ""
		}
		if err := s.cfg.Config.Write(ctx, func(tx *sql.Tx) error {
			// Of a source that is still declared with this type.
			_, err := tx.ExecContext(ctx, `INSERT INTO logs_learned (source_id, like_kind, looked_at) SELECT id, ?2, ?3 FROM logs_sources WHERE id = ?1 AND kind = ?4
				ON CONFLICT (source_id) DO UPDATE SET like_kind = ?2, looked_at = ?3`, src.ID, like, store.FormatTS(now), src.Kind)
			return err
		}); err != nil {
			return fmt.Errorf("logs: noting what lines look like: %w", err)
		}
	}
	return nil
}

// likeKind is the device type the lines of a source look like, "" for none.
func (s *Service) likeKind(ctx context.Context, src sourceRow) (string, error) {
	lines, err := s.newestLines(ctx, `source_id = ?`, likeRead, src.ID)
	if err != nil {
		return "", err
	}
	texts := make([]string, len(lines))
	for i, l := range lines {
		texts[i] = l.text
	}
	return s.likeOf(ctx, src.Kind, texts)
}

// likeOf is the device type that lines of a source of this kind look like, "" for none.
func (s *Service) likeOf(ctx context.Context, kind string, lines []string) (string, error) {
	// What a source of this kind reads already (the programs any machine may run) says nothing about its maker.
	unread := make([]string, 0, len(lines))
	for _, l := range lines {
		if !s.read(kind, l).Read {
			unread = append(unread, l)
		}
	}
	best, like, second := 0, "", 0
	for _, kinds := range s.sigs.Readers() {
		n := 0
		for _, l := range unread {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			if s.sigs.OwnReads(kinds[0], l) {
				n++
			}
		}
		if n > best {
			best, like, second = n, kinds[0], best
		} else {
			second = max(second, n)
		}
	}
	if best < likeLines || best < likeTimes*second {
		return "", nil
	}
	return like, nil
}
