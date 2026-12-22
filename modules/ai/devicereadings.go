package ai

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/knt048/vedette/content/devicetypes"
	"github.com/knt048/vedette/core/store"
)

// The readings the box keeps of device texts (CONTRACT INV-6f): one per text, by the SHA-256 the inventory keys the text by, in
// ai_setting under "device:" and the first 32 hex digits of the hash (a key holds at most 40 characters; 128 bits tell every text of a
// box apart, and a reading is served only for the full hash it was kept under). The inventory decides when a text is asked again (its
// candidates changed, a reading of nothing after 30 days) and forgets the readings of texts no device keeps any more; nothing here
// calls the AI.

// KeptDeviceReading is the reading the box keeps of one device text.
type KeptDeviceReading struct {
	Hash       string    `json:"hash"` // the SHA-256 of the text, 64 lower-case hex digits
	Set        string    `json:"set"`  // the candidates it was read with, as the caller names them
	At         time.Time `json:"at"`   // when the AI answered
	CannotTell bool      `json:"cannot_tell,omitempty"`
	Maker      string    `json:"maker,omitempty"`
	Model      string    `json:"model,omitempty"`
	Version    string    `json:"version,omitempty"`
	Product    string    `json:"product,omitempty"`  // the chosen candidate's "vendor:product", "" for none
	Type       string    `json:"type,omitempty"`     // of a profile: the device type
	CouldBe    []string  `json:"could_be,omitempty"` // of a profile: the other types it may be
	Confidence string    `json:"confidence"`
}

// keptTypesMax is the most other types a reading of a profile keeps.
const keptTypesMax = 8

// deviceKeyPrefix starts the ai_setting key of a kept reading.
const deviceKeyPrefix = "device:"

// deviceKey is the ai_setting key of the reading of the text with hash h, false when h is no SHA-256 in hex.
func deviceKey(h string) (string, bool) {
	if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
		return "", false
	}
	return deviceKeyPrefix + h[:32], true
}

// check makes r a reading the box keeps: plain text within the caps, a confidence of the enum, nothing beside cannot_tell.
func (r *KeptDeviceReading) check() error {
	if _, ok := deviceKey(r.Hash); !ok {
		return errors.New("ai: a kept device reading needs the text's hash")
	}
	r.Maker, r.Model, r.Version, r.Product = plainText(r.Maker), plainText(r.Model), plainText(r.Version), plainText(r.Product)
	for _, f := range []struct{ name, v string }{{"maker", r.Maker}, {"model", r.Model}, {"version", r.Version}, {"set", r.Set}} {
		if err := capRunes(f.name, f.v, deviceValueMax); err != nil {
			return err
		}
	}
	if err := capRunes("product", r.Product, 400); err != nil {
		return err
	}
	if err := oneOf("confidence", r.Confidence, "high", "medium", "low"); err != nil {
		return err
	}
	if len(r.CouldBe) > keptTypesMax {
		return errors.New("ai: a kept device reading names too many other types")
	}
	for _, t := range append([]string{r.Type}, r.CouldBe...) {
		if t != "" && !devicetypes.Valid(t) {
			return errors.New("ai: a kept device reading names a type the inventory does not have")
		}
	}
	if r.CannotTell && (r.Type != "" || r.Maker != "" || r.Model != "" || r.Version != "" || r.Product != "") {
		return errors.New("ai: a kept device reading says cannot tell with values")
	}
	r.At = r.At.UTC()
	return nil
}

// devicePage is how many keys one read of the kept readings asks for.
const devicePage = 500

// DeviceReadings is the kept reading of each text, by hash (a text with none is absent).
func (s *Service) DeviceReadings(ctx context.Context, hashes []string) (map[string]KeptDeviceReading, error) {
	out := map[string]KeptDeviceReading{}
	var keys []any
	asked := map[string]bool{}
	for _, h := range hashes {
		if k, ok := deviceKey(h); ok && !asked[h] {
			asked[h] = true
			keys = append(keys, k)
		}
	}
	for start := 0; start < len(keys); start += devicePage {
		page := keys[start:min(start+devicePage, len(keys))]
		rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT value FROM ai_setting WHERE key IN (`+strings.TrimSuffix(strings.Repeat("?,", len(page)), ",")+`)`, page...)
		if err != nil {
			return nil, fmt.Errorf("ai: read kept device readings: %w", err)
		}
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("ai: read kept device readings: %w", err)
			}
			var r KeptDeviceReading
			if json.Unmarshal([]byte(raw), &r) != nil || r.check() != nil || !asked[r.Hash] {
				continue // a row this release cannot read is asked again; a reading is served only for the full hash it was kept under
			}
			out[r.Hash] = r
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, fmt.Errorf("ai: read kept device readings: %w", err)
		}
	}
	return out, nil
}

// KeepDeviceReadings keeps each reading in place of the text's earlier one, in one write.
func (s *Service) KeepDeviceReadings(ctx context.Context, rs []KeptDeviceReading) error {
	if len(rs) == 0 {
		return nil
	}
	type row struct{ key, value string }
	list := make([]row, 0, len(rs))
	for _, r := range rs {
		if err := r.check(); err != nil {
			return err
		}
		k, _ := deviceKey(r.Hash)
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		list = append(list, row{k, string(b)})
	}
	now := store.FormatTS(s.cfg.Clock())
	return s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, r := range list {
			if _, err := tx.ExecContext(ctx, `INSERT INTO ai_setting (key, value, updated_at, updated_by) VALUES (?, ?, ?, 'system')
				ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`, r.key, r.value, now); err != nil {
				return fmt.Errorf("ai: keep a device reading: %w", err)
			}
		}
		return nil
	})
}

// ForgetDeviceReadings deletes the kept readings of every text whose hash is not in keep (the texts some device still keeps). It
// returns how many went.
func (s *Service) ForgetDeviceReadings(ctx context.Context, keep []string) (int, error) {
	held := map[string]bool{}
	for _, h := range keep {
		if k, ok := deviceKey(h); ok {
			held[k] = true
		}
	}
	rows, err := s.cfg.DB.Reader().QueryContext(ctx, `SELECT key, value FROM ai_setting WHERE substr(key, 1, ?) = ?`, len(deviceKeyPrefix), deviceKeyPrefix)
	if err != nil {
		return 0, fmt.Errorf("ai: read kept device readings: %w", err)
	}
	var gone, hashes []string
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if !held[k] {
			gone = append(gone, k)
			var r KeptDeviceReading
			if json.Unmarshal([]byte(v), &r) == nil && r.Hash != "" {
				hashes = append(hashes, r.Hash)
			}
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil || len(gone) == 0 {
		return 0, err
	}
	err = s.cfg.DB.Write(ctx, func(tx *sql.Tx) error {
		for _, k := range gone {
			if _, err := tx.ExecContext(ctx, `DELETE FROM ai_setting WHERE key = ?`, k); err != nil {
				return fmt.Errorf("ai: forget a device reading: %w", err)
			}
		}
		// the text's questions go with its reading: a text that comes back is a new question, not an answer the box lost
		return forgetAsk(ctx, tx, AskDeviceText, hashes)
	})
	return len(gone), err
}
