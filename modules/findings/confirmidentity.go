package findings

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
)

// A person confirms the product a package's metadata names ("Confirm product"). The identity from package metadata is weak
// (metaidentity.go): the package states its own maintainer and homepage, so the product it gives only opens findings and the closing
// gate never reads it as the line's product. The person who knows the device can say the package is that product. The word holds:
//
//   - for the one software line of the finding (fnd_identity_confirmed.line), never for the package name on other devices: each line
//     is confirmed where a person looked at it;
//   - only while the line's package reads as it did when the person confirmed it (metaHash: the package's names, maintainer domain,
//     homepage and repository hosts, archive or vendor label, the vendor's CNA and the product). Any change and the confirmation no
//     longer applies: the identity is weak again until a person confirms again (fail closed);
//   - only for an identity from package metadata: the AI's choice (IdentityAI) is not confirmed this way, so nothing the AI chose ever
//     becomes a line's own product;
//   - for the product, not for any CVE: an exploited CVE whose affected releases start above the line's version still closes only on
//     a person's answer about that CVE (Gate's belowIntroduced).
//
// While it applies the product's names are the line's own (AIProduct.Confirmed: ids not weak, no aiGuard), so the vendor's own data
// decides the line's CVEs both ways and the coverage counts the line IdentityConfirmed. Undo (UnconfirmIdentity) deletes it; "Not this
// product" (RejectIdentity) deletes every confirmation of the package name and product and wins as before. Both are audited and match
// the device again at once.

// IdentityConfirmed is the identity method of a line whose metadata identity a person confirmed (the coverage's count).
const IdentityConfirmed = "confirmed"

// IdentityConfirmation is who confirmed a line's product and when (AIProduct.Confirmed).
type IdentityConfirmation struct {
	By string
	At time.Time
}

// confirmedRow is one row of fnd_identity_confirmed as the match reads it.
type confirmedRow struct {
	meta, by string
	at       time.Time
}

// The API errors of Confirm product.
var (
	// ErrNoMetadataIdentity: the finding does not rest on its package metadata's identification (the AI's choice, or no chosen product).
	ErrNoMetadataIdentity = &APIError{"not_found", 404, "This finding does not rest on the product its package metadata names."}
	// ErrIdentityChanged: the line's package no longer gives the finding's product (its metadata or the vendor's products changed).
	ErrIdentityChanged = &APIError{"identity_changed", 409, "The package's metadata no longer points at this product. Reload the finding."}
)

// metaHash is the hash a confirmation is pinned to: what the metadata identity of a line rests on (its query q and product p). Each
// field is written with its length, so no two different sets of fields give the same text.
func metaHash(q MakerQuery, p *AIProduct) string {
	h := sha256.New()
	for _, f := range []string{"meta-identity-1", q.Package, q.Source, q.Maint, q.Home, q.Repo, q.Label, p.Publisher, p.Vendor, p.Product} {
		_, _ = fmt.Fprintf(h, "%d:%s|", len(f), f)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// readConfirmed reads fnd_identity_confirmed by line.
func readConfirmed(ctx context.Context, q querier) (map[string]confirmedRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT line, meta, by, at FROM fnd_identity_confirmed`)
	if err != nil {
		return nil, fmt.Errorf("findings: reading confirmed identities: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]confirmedRow{}
	for rows.Next() {
		var line, at string
		var r confirmedRow
		if err := rows.Scan(&line, &r.meta, &r.by, &at); err != nil {
			return nil, fmt.Errorf("findings: reading confirmed identities: %w", err)
		}
		if r.at, err = parseTS(at); err != nil {
			return nil, fmt.Errorf("findings: reading confirmed identities: %w", err)
		}
		out[line] = r
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("findings: reading confirmed identities: %w", err)
	}
	return out, nil
}

// metadataFinding is finding id with the metadata identity it rests on, ErrNoMetadataIdentity when it rests on none (or on no line).
func (s *Service) metadataFinding(ctx context.Context, id string) (Finding, IdentityNote, error) {
	f, err := loadFinding(ctx, s.cfg.DB.Reader(), id)
	if err != nil {
		return Finding{}, IdentityNote{}, err
	}
	if f.SoftwareID == "" || f.Evidence == nil || f.Evidence.Identity == nil || f.Evidence.Identity.Method != IdentityMetadata {
		return Finding{}, IdentityNote{}, ErrNoMetadataIdentity
	}
	return f, *f.Evidence.Identity, nil
}

// lineProduct is the product the package metadata of line on device gives now (as every match reads it), nil when none.
func (s *Service) lineProduct(ctx context.Context, device, line string) (*AIProduct, error) {
	a, ok, err := s.cfg.Inventory.MatchInput(ctx, device)
	if err != nil {
		return nil, fmt.Errorf("findings: reading the device of a finding: %w", err)
	}
	if !ok {
		return nil, nil
	}
	for _, sw := range a.Software {
		if sw.ID == line && sw.AIProduct != nil && sw.AIProduct.Method == IdentityMetadata {
			return sw.AIProduct, nil
		}
	}
	return nil, nil
}

// ConfirmIdentity is a person's "Confirm product" on a finding its package metadata opened: the product is stored as the finding's
// line's own, pinned to what the metadata says now (metaHash), audited, and the device is matched again at once. A finding that rests
// on no metadata identity (the AI's choice among them) is ErrNoMetadataIdentity; a product the line no longer gives is
// ErrIdentityChanged. A second click changes nothing.
func (s *Service) ConfirmIdentity(ctx context.Context, findingID, user string) error {
	if err := ValidUser(user); err != nil {
		return err
	}
	f, n, err := s.metadataFinding(ctx, findingID)
	if err != nil {
		return err
	}
	p, err := s.lineProduct(ctx, f.AssetID, f.SoftwareID)
	if err != nil {
		return err
	}
	if p == nil || p.meta == "" || p.Publisher != n.Publisher || p.Name != n.Name || p.Vendor != n.Vendor || p.Product != n.Product {
		return ErrIdentityChanged
	}
	if p.Confirmed != nil {
		return nil // confirmed before, and the package reads as then
	}
	err = s.write(ctx, func(tx *sql.Tx, now time.Time, _ func(string, any)) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO fnd_identity_confirmed (line, meta, publisher, name, vendor, product, by, at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (line) DO UPDATE SET meta = excluded.meta, publisher = excluded.publisher,
			name = excluded.name, vendor = excluded.vendor, product = excluded.product, by = excluded.by, at = excluded.at`,
			f.SoftwareID, p.meta, clipRunes(p.Publisher, 200), clipRunes(p.Name, 200), clipRunes(p.Vendor, 200), clipRunes(p.Product, 200), user,
			store.FormatTS(now)); err != nil {
			return fmt.Errorf("findings: storing a confirmed identity: %w", err)
		}
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "findings.metadata_identity_confirmed", Target: f.ID,
			Detail: clipBytes(fmt.Sprintf("%s: the software %q on this device is %s (%s:%s), as its package metadata pointed at; applies to "+
				"this software line while its package metadata stays the same", f.CVE, n.Name, cmpNonEmpty(n.Title, n.Product), n.Vendor, n.Product), 500)})
	})
	s.idCache.drop()
	if err != nil {
		return err
	}
	s.matchAgain(ctx, f.AssetID)
	return nil
}

// UnconfirmIdentity is Undo of Confirm product: the confirmation of the finding's line is deleted (audited) and the device is
// matched again at once; the identity is weak again. A line with no confirmation changes nothing.
func (s *Service) UnconfirmIdentity(ctx context.Context, findingID, user string) error {
	if err := ValidUser(user); err != nil {
		return err
	}
	f, n, err := s.metadataFinding(ctx, findingID)
	if err != nil {
		return err
	}
	removed := false
	err = s.write(ctx, func(tx *sql.Tx, _ time.Time, _ func(string, any)) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM fnd_identity_confirmed WHERE line = ?`, f.SoftwareID)
		if err != nil {
			return fmt.Errorf("findings: dropping a confirmed identity: %w", err)
		}
		if k, _ := res.RowsAffected(); k == 0 {
			return nil
		}
		removed = true
		return s.cfg.Audit.Append(ctx, tx, audit.Entry{User: user, Action: "findings.metadata_identity_unconfirmed", Target: f.ID,
			Detail: clipBytes(fmt.Sprintf("%s: the software %q on this device is no longer confirmed as %s (%s:%s); its package metadata "+
				"alone identifies it again", f.CVE, n.Name, cmpNonEmpty(n.Title, n.Product), n.Vendor, n.Product), 500)})
	})
	s.idCache.drop()
	if err != nil || !removed {
		return err
	}
	s.matchAgain(ctx, f.AssetID)
	return nil
}

// matchAgain matches device again after a person's word on its identity (a failure is logged: the next pass matches it).
func (s *Service) matchAgain(ctx context.Context, device string) {
	s.stamps.drop(device)
	if _, err := s.OnMatchChanged(ctx, device); err != nil && !errors.Is(err, ErrUnknownAsset) {
		s.cfg.Log.WarnContext(ctx, "findings: matching a device after a person's word on its identity failed", "device", device, "error", err)
	}
}
