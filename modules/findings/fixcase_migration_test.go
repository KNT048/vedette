package findings

import (
	"database/sql"
	"strconv"
	"strings"
	"testing"

	"github.com/knt048/vedette/core/store"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/findings/findingstest"
	"github.com/knt048/vedette/modules/inventory"
)

// Migration 0020 folds the version in the stored fix keys as FixKey now writes them, a key clipped at its 400-byte limit too, and
// leaves the fix as written: the next pass finds every key unchanged.
func TestMigrationFixKeyCaseFoldsTheStoredKeys(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := storetest.New(t)
	for _, m := range []storetest.Migration{{Module: "core", FS: core.Migrations}, {Module: "inventory", FS: inventory.Migrations}} {
		// migrates on purpose: the test is about this migration on pre-filled data
		if err := store.Migrate(ctx, db, m.Module, m.FS); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.MigrateTo(ctx, db, "findings", Migrations, 19); err != nil {
		t.Fatal(err)
	}
	findingstest.ParentRows(t, db)
	const ts = "2026-12-20T08:00:00.000Z"
	long := "acme|" + strings.Repeat("p", 380)
	fixes := []Fix{{Kind: FixUpdate, Version: "20.4R3-S10"}, {Kind: FixDistroUpdate, Version: "1.2-3ubuntu0.1", Channel: ChannelUbuntuPro},
		{Kind: FixUpdate, Version: "V7.2.8.5-LONG-RELEASE"}, {Kind: FixFeatureUpdate, Version: "24H2"}}
	products := []string{"juniper|junos os", "canonical|pip", long, "microsoft|windows 11"}
	for i, f := range fixes {
		key := products[i] + "|" + string(f.Kind) + "|" + f.Version // as FixKey wrote it before: the version as written
		if f.Chan() != ChannelPublic {
			key += "|" + string(f.Channel)
		}
		key = clipBytes(key, 400)
		if err := db.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO fnd_finding (id, asset_id, cve, software_id, detected, basis, verified, range_origin, matched_version,
				fix_kind, fix_version, fix_key, fix_channel, state, urgency, urgency_at, first_seen, last_seen, updated_at)
				VALUES (?1, 'a-1', ?2, 's-kernel', 1, 'version', 'device', 'nvd', '1.0', ?3, ?4, ?5, ?6, 'open', 5, ?7, ?7, ?7, ?7)`,
				"f-"+strconv.Itoa(i), "CVE-2026-9100"+strconv.Itoa(i+1), string(f.Kind), f.Version, key, string(f.Chan()), ts)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// migrates on purpose: the test is about this migration on pre-filled data
	if err := store.Migrate(ctx, db, "findings", Migrations); err != nil {
		t.Fatal(err)
	}
	fs, err := selectFindings(ctx, db.Reader(), `1 = 1 ORDER BY id`)
	if err != nil || len(fs) != len(fixes) {
		t.Fatalf("read after the migration: %d findings, %v", len(fs), err)
	}
	for i, f := range fs {
		if want := FixKey(products[i], fixes[i]); f.FixKey != want || f.Fix.Version != fixes[i].Version {
			t.Errorf("%s: key %q, fix %q; want key %q, fix as written", f.ID, f.FixKey, f.Fix.Version, want)
		}
	}
}
