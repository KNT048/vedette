package inventory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/knt048/vedette/content/devicetypes"
	"github.com/knt048/vedette/core/productid"
	"github.com/knt048/vedette/core/store"
)

// The Recog source of the identity applier (CONTRACT INV-67): what Recog read of a device's own texts (inv_recog, recog.go) becomes
// the maker, model and type Recog applies to it, where the gate table allows (appliedgate.go). Every path that changes a device's
// readings ends in rederive, which ends here; the switch, a person's undo, an admin's reset and an upgrade of these rules read the
// stored readings again (reapplyRecog, RecogPass). Nothing here is read by matching, findings, scans or an AI context: the applied
// values live in their own table (applied.go).

// recogKindOrder is the order a value is taken in when several kinds of text say it alike: the box's own SNMP read first.
var recogKindOrder = []string{"sysdescr", "lldp", "mdns", "sipua", "sysobjid", "cdp", "upnpdesc", "ssdpserver", "httpserver", "rtspserver", "httprealm", "dhcp60"}

// heardKinds are the kinds of text the passive sensor heard on the network: a model or type from them applies only next to the maker
// of the device, which the card check (applied.go) reads, so a text that another machine sent under the device's card applies nothing.
var heardKinds = map[string]bool{"lldp": true, "cdp": true, "mdns": true, "sipua": true, "ssdpserver": true, "dhcp60": true, "webua": true}

// descrKinds are the kinds whose text is a system description (read with snmp_sysdescr): the generic-hardware rule reads them.
var descrKinds = map[string]bool{"sysdescr": true, "lldp": true, "cdp": true}

// genericPCRE is a description that names generic PC hardware: the system on it (Solaris on i86pc, TrueNAS on an Atom board) was
// written by the fingerprint's system vendor, who did not build the machine.
var genericPCRE = regexp.MustCompile(`(?i)i86pc|amd64|x86_64|i[3-6]86|intel\(r\)|xeon|hardware:\s*vmware`)

// modelVersionRE is a version inside a model ("RB760iGS 7.25.2"); modelBaseRE an interface word ("10Base-T", "1000BASE-SX").
var (
	modelVersionRE = regexp.MustCompile(`[0-9]\.[0-9]`)
	modelBaseRE    = regexp.MustCompile(`(?i)[0-9]+base`)
	letterRE       = regexp.MustCompile(`[A-Za-z]`)
)

// modelDeviceWords end a phrase that names a kind of device or a range, not a model ("8Gb SAN Switch", "SuperStack 3 Switch").
var modelDeviceWords = map[string]bool{"switch": true, "chassis": true, "router": true, "module": true, "series": true, "appliance": true,
	"printer": true, "server": true, "controller": true}

// recogModelOK is the model gate (measured on 2,207 real SNMP answers, CONTRACT INV-67): at least 4 characters with a letter and a
// digit, no version inside it, at most 3 words whose last is not a device word, no interface word, every word of a longer model with
// a capital or a digit, and not a range the text calls "<model> series". texts are the device's descriptions.
func recogModelOK(model string, texts []string) bool {
	m := strings.TrimSpace(model)
	words := strings.Fields(m)
	if len([]rune(m)) < 4 || !letterRE.MatchString(m) || !digitRE.MatchString(m) || modelVersionRE.MatchString(m) || modelBaseRE.MatchString(m) ||
		len(words) == 0 || len(words) > 3 || modelDeviceWords[strings.ToLower(words[len(words)-1])] {
		return false
	}
	if len(words) > 1 {
		for _, w := range words {
			if !strings.ContainsFunc(w, func(r rune) bool { return unicode.IsUpper(r) || unicode.IsDigit(r) }) {
				return false
			}
		}
	}
	series := strings.ToLower(m) + " series"
	return !slices.ContainsFunc(texts, func(t string) bool { return strings.Contains(strings.ToLower(t), series) })
}

// recogApplyRevision names the gate table and the rules of this file: a box reads its texts again once when it changes (RecogPass).
func recogApplyRevision(g gateTable) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "recog-apply 1\n%v\n", g[SourceRecog]) // a hash never fails to write
	return hex.EncodeToString(h.Sum(nil))[:8]
}

// recogReading is one row of inv_recog as the source weighs it.
type recogReading struct {
	kind, field, value, fp, textAt string
	certainty                      float64
}

// recogApplied is what Recog applies to the device now: per field, the values every fresh, allowed and not rejected reading gives
// must agree (any disagreement applies none of that field), and one of them must come from a kind of text the gate table applies the
// field from. nil when Recog is off or its data did not load.
func (s *Service) recogApplied(ctx context.Context, q querier, id string) ([]AppliedValue, error) {
	set := s.recogSet()
	if set == nil {
		return nil, nil
	}
	if on, err := s.recogEnabled(ctx, q); err != nil || !on {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT kind, field, value, fp, certainty, text_at FROM inv_recog WHERE asset_id = ? AND text_at >= ? AND field IN ('vendor', 'model', 'hint')
		ORDER BY text_at DESC, kind, field`, id, store.FormatTS(s.clock().UTC().Add(-SaysTTL)))
	if err != nil {
		return nil, fmt.Errorf("inventory: read the readings of a device: %w", err)
	}
	var list []recogReading
	for rows.Next() {
		var r recogReading
		if err := rows.Scan(&r.kind, &r.field, &r.value, &r.fp, &r.certainty, &r.textAt); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the readings of a device: %w", err)
		}
		r.field = keyField(r.field)
		list = append(list, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("inventory: read the readings of a device: %w", err)
	}
	if len(list) == 0 {
		return nil, nil
	}
	texts, err := descrTexts(ctx, q, id)
	if err != nil {
		return nil, err
	}
	generic := slices.ContainsFunc(texts, genericPCRE.MatchString)
	rejected, err := rejectedOf(ctx, q, id, SourceRecog)
	if err != nil {
		return nil, err
	}
	byField := map[string][]recogReading{}
	for _, r := range list {
		readField := r.field // the deny list names a reading's own field ("hint" for a type)
		if readField == "kind" {
			readField = "hint"
		}
		if set.Denied(r.fp) || set.FieldDenied(r.fp, readField) || rejected[[2]string{r.field, ValueKey(r.field, r.value)}] {
			continue
		}
		switch r.field {
		case "vendor":
			// a system vendor's name on generic PC hardware, or the enterprise number of such a box, is not who built it
			if generic && ((descrKinds[r.kind] && !set.HardwareVendor(r.fp)) || r.kind == "sysobjid") {
				continue
			}
		case "model":
			if weakModel(suggestionRow{field: r.field, fp: r.fp, certainty: r.certainty}) || !recogModelOK(r.value, texts) {
				continue
			}
		case "kind":
			if !devicetypes.Valid(r.value) {
				continue
			}
		}
		byField[r.field] = append(byField[r.field], r)
	}
	pick := func(field string) (recogReading, bool) {
		rs := byField[field]
		for i := range rs {
			for _, r := range rs[i+1:] {
				if !sameRecogValue(field, rs[i].value, r.value) {
					return recogReading{}, false // two texts disagree: neither applies
				}
			}
		}
		for _, k := range recogKindOrder {
			if s.gates.of(SourceRecog, k, field) != gateApply {
				continue
			}
			for _, r := range rs {
				if r.kind == k {
					return r, true
				}
			}
		}
		return recogReading{}, false
	}
	var out []AppliedValue
	vendor, hasVendor := pick("vendor")
	for _, f := range []string{"vendor", "model", "kind"} {
		r, ok := vendor, hasVendor
		if f != "vendor" {
			r, ok = pick(f)
		}
		if !ok || (f != "vendor" && heardKinds[r.kind] && !hasVendor) {
			continue
		}
		out = append(out, AppliedValue{Field: f, Value: r.value, Evidence: r.kind + ":" + r.fp, Certainty: r.certainty, HeardAt: r.textAt})
	}
	return out, nil
}

// sameRecogValue says two readings of field name one value: a maker by its brand or as the same company, anything else by its key.
func sameRecogValue(field, a, b string) bool {
	if ValueKey(field, a) == ValueKey(field, b) {
		return true
	}
	return field == "vendor" && (productid.SameMaker(a, b) || productid.SameMaker(b, a))
}

// descrTexts are the device's kept system descriptions (its SNMP description, what its LLDP and CDP frames say).
func descrTexts(ctx context.Context, q querier, id string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT text FROM inv_says WHERE asset_id = ? AND kind IN ('sysdescr', 'lldp', 'cdp')`, id)
	if err != nil {
		return nil, fmt.Errorf("inventory: read the texts of a device: %w", err)
	}
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("inventory: read the texts of a device: %w", err)
		}
		out = append(out, t)
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// applyRecog makes what Recog applies to the device what its readings say now (nil withdraws every Recog value).
func (s *Service) applyRecog(ctx context.Context, tx *sql.Tx, id string) error {
	vals, err := s.recogApplied(ctx, tx, id)
	if err != nil {
		return err
	}
	_, err = s.setApplied(ctx, tx, nil, id, SourceRecog, vals, "")
	return err
}

// recogBackground is Recog's pass over every device in the background: one at a time (a request during a pass makes it run once
// more, never a second pass beside it), ended by the service's life (EndWith), a panic logged and survived.
type recogBackground struct {
	mu      sync.Mutex
	running bool
	again   bool
	runs    int             // passes started, for the tests
	life    context.Context // EndWith; nil: no end but the process's
	wg      sync.WaitGroup
}

// EndWith ties the service's background work to ctx (the server's life): a pass running when it ends stops at its next read or write.
func (s *Service) EndWith(ctx context.Context) {
	s.recogBg.mu.Lock()
	defer s.recogBg.mu.Unlock()
	s.recogBg.life = ctx
}

// recogReapply is Recog's OnReapply hook: one device (a person's undo) is read again in the request, at once, so the answer and the
// next page show the value; every device (a reset, the switch on, a lifted demotion) in the background (recogPassAll).
func (s *Service) recogReapply(ctx context.Context, assetID string) {
	if assetID == "" {
		s.recogPassAll(ctx)
		return
	}
	if err := s.db.Write(ctx, func(tx *sql.Tx) error { return s.applyRecog(ctx, tx, assetID) }); err != nil {
		// a busy writer must not leave the person's undo without its value: the background pass reads every device again
		s.log.WarnContext(ctx, "inventory: Recog could not apply again to a device; every device is read again in the background", "device", assetID, "error", err)
		s.recogPassAll(ctx)
	}
}

// recogPassAll runs reapplyRecog in the background, cut loose from the request (store.Detach) and ended by the service's life.
func (s *Service) recogPassAll(ctx context.Context) {
	b := &s.recogBg
	b.mu.Lock()
	if b.running {
		b.again = true
		b.mu.Unlock()
		return
	}
	b.running = true
	bg := store.Detach(ctx)
	if b.life != nil {
		bg = lifeOf{Context: bg, life: b.life} //nolint:contextcheck // the pass outlives the request and ends with the service
	}
	b.wg.Add(1)
	b.mu.Unlock()
	go func() {
		defer b.wg.Done()
		for {
			b.mu.Lock()
			b.runs++
			b.mu.Unlock()
			s.recogPassOnce(bg)
			b.mu.Lock()
			if !b.again || bg.Err() != nil {
				b.running, b.again = false, false
				b.mu.Unlock()
				return
			}
			b.again = false // the requests made during this pass: one more pass covers them all
			b.mu.Unlock()
		}
	}()
}

// recogPassOnce is one background pass; an error or a panic is logged, and the next request runs it again.
func (s *Service) recogPassOnce(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			s.log.ErrorContext(ctx, "inventory: Recog's pass over every device stopped", "panic", fmt.Sprint(r))
		}
	}()
	if err := s.reapplyRecog(ctx); err != nil && ctx.Err() == nil {
		s.log.WarnContext(ctx, "inventory: Recog could not apply again", "error", err)
	}
}

// lifeOf has the values of its Context and the deadline, done channel and error of life.
type lifeOf struct {
	context.Context
	life context.Context
}

func (c lifeOf) Deadline() (time.Time, bool) { return c.life.Deadline() }
func (c lifeOf) Done() <-chan struct{}       { return c.life.Done() }
func (c lifeOf) Err() error                  { return c.life.Err() }

// reapplyRecog runs applyRecog over every device with a reading or a Recog value, a page of devices per write: the switch turned
// on, an admin's reset, an undo that lifted a demotion.
func (s *Service) reapplyRecog(ctx context.Context) error {
	after := ""
	for {
		rows, err := s.db.Reader().QueryContext(ctx, `SELECT asset_id FROM inv_recog WHERE asset_id > ?1
			UNION SELECT asset_id FROM inv_identity_applied WHERE source = 'recog' AND asset_id > ?1 ORDER BY 1 LIMIT ?2`, after, identityPage)
		if err != nil {
			return fmt.Errorf("inventory: list devices with readings: %w", err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		if err := s.db.Write(ctx, func(tx *sql.Tx) error {
			for _, id := range ids {
				if err := s.applyRecog(ctx, tx, id); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		after = ids[len(ids)-1]
		if len(ids) < identityPage {
			return nil
		}
	}
}
