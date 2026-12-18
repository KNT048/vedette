package sensoractive

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
)

// The texts a device said in its SNMP answer (its description and its object id) go to the inventory as says rows, read there against
// the Recog fingerprints to offer a person a suggestion (inventory INV-65). Never an observation: what a person sees as "Likely: ..."
// has changed nothing about the device. Only an answer from the read address of a device (recordSNMP) is handed over.

// saysMaxAge is how old a stored answer may be and still be handed over: the inventory's retention of a text (30 days).
const saysMaxAge = 30 * 24 * time.Hour

// storedAnswer is the JSON kept of an answer (sa_snmp_device.answer): the cleaned values, the says text of the description (its leading
// whole lines, descrSays) and whether that text was cut. An answer stored before the says text existed has neither or only the flag:
// its cleaned description is handed over, and without the flag a description of 199 characters or more counts as cut (the cleaning
// trims a space off a cut text).
type storedAnswer struct {
	sensorlink.SNMPValues
	Cut       *bool  `json:"cut,omitempty"`
	SaysDescr string `json:"says_descr,omitempty"`
}

func (a storedAnswer) cut() bool {
	if a.Cut != nil {
		return *a.Cut
	}
	return utf8.RuneCountInString(a.SysDescr) >= maxSNMPText-1
}

// descrSays is the says text of a device's description: its leading whole lines (observe.SaysLines), so that a description of several
// lines (Cisco IOS: product and version first, then support, copyright and build lines, about 240 bytes) keeps its first lines instead
// of being cut in the middle of one. Only a first line too long on its own is cut: the cleaned description is then handed over marked
// cut, and the inventory neither keeps nor reads it.
func descrSays(raw string) (text string, cut bool) {
	if text, cut := observe.SaysLines(raw); !cut {
		return text, false
	}
	return cleanSNMP(raw), true
}

// saysOf are the says rows of one answer of the device asset, heard at at: its object id and descr, the says text of its description.
// A cut description reaches the inventory marked cut and is not kept there: a version past the cut is never read.
func saysOf(asset string, v sensorlink.SNMPValues, at time.Time, descr string, cut bool) []observe.Says {
	f := identifySNMP(v)
	var out []observe.Says
	for _, x := range []struct {
		kind observe.SaysKind
		text string
	}{{observe.SaysSysObjID, f.SysObjectID}, {observe.SaysSysDescr, descr}} {
		if x.text != "" {
			out = append(out, observe.Says{Role: observe.SaysFromSNMP, Kind: x.kind, Device: asset, Text: x.text, HeardAt: at, Cut: cut && x.kind == observe.SaysSysDescr})
		}
	}
	return out
}

// saySNMP hands the texts of an answer over; descr and cut are the says text of its description (descrSays).
func (s *Service) saySNMP(ctx context.Context, asset string, v sensorlink.SNMPValues, at string, descr string, cut bool) error {
	if s.says == nil {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		t = s.clock()
	}
	if say := saysOf(asset, v, t, descr, cut); len(say) > 0 {
		if err := s.says.RecordSays(ctx, say); err != nil {
			return fmt.Errorf("sensoractive: recording what a device said: %w", err)
		}
	}
	return nil
}

// handSaysBack hands the stored SNMP answers over again once after an upgrade changed the fingerprint data (or the first time the
// box runs this): the inventory says whether its readings of source "snmp" are of another revision. Idempotent (a text heard again
// only moves its time), so an interrupted run starts over. A failure is logged and tried again by the next Tick.
func (s *Service) handSaysBack(ctx context.Context) {
	if s.says == nil {
		return
	}
	need, err := s.says.RecogPassNeeded(ctx, "snmp")
	if err != nil || !need {
		if err != nil {
			s.log.WarnContext(ctx, "sensoractive: could not ask whether stored SNMP answers are to be read again", "error", err)
		}
		return
	}
	var after string
	for {
		type row struct{ id, answer, at string }
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT asset_id, answer, last_answer_at FROM sa_snmp_device WHERE answer IS NOT NULL AND last_answer_at IS NOT NULL AND asset_id > ? ORDER BY asset_id LIMIT 200`, after)
		if err != nil {
			s.log.WarnContext(ctx, "sensoractive: reading stored SNMP answers failed", "error", err)
			return
		}
		var page []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.answer, &r.at); err != nil {
				_ = rows.Close()
				return
			}
			page = append(page, r)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return
		}
		_ = rows.Close()
		for _, r := range page {
			if t, err := time.Parse(time.RFC3339Nano, r.at); err != nil || s.clock().Sub(t) > saysMaxAge {
				continue // an answer older than the inventory keeps a text for is not handed back (it would be dropped there)
			}
			var v storedAnswer
			if json.Unmarshal([]byte(r.answer), &v) != nil {
				continue
			}
			descr, cut := v.SaysDescr, v.cut()
			if descr == "" { // stored before the says text: the cleaned description, one line
				descr = v.SysDescr
			}
			if err := s.saySNMP(ctx, r.id, v.SNMPValues, r.at, descr, cut); err != nil {
				s.log.WarnContext(ctx, "sensoractive: handing a stored SNMP answer over failed", "device", r.id, "error", err)
				return
			}
		}
		if len(page) < 200 {
			break
		}
		after = page[len(page)-1].id
	}
	if err := s.says.RecogPassDone(ctx, "snmp"); err != nil {
		s.log.WarnContext(ctx, "sensoractive: could not record that stored SNMP answers were read again", "error", err)
	}
}
