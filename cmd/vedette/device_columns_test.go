package main

import (
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// deviceColumnOwners lists every column that names a device (asset_id, device_id, or a prefixed form) and is not a foreign key to
// inv_asset with ON DELETE CASCADE, as "table.column": the reason it survives or the lifecycle hook that removes it. A person
// who deletes a device expects what the box kept about it to go too, so a new device-keyed column fails this test until its
// owner is named here, in review.
var deviceColumnOwners = map[string]string{ //nolint:gosec // G101 false positive: table.column names and prose, one of the tables is intake_agent_tokens
	"core_connection.asset_id":        "the connection stays and is unlinked by conn's DeviceDeleted hook (set to NULL)",
	"fnd_device_check.device_id":      "findings' DeviceDeleted hook deletes the row with the device's findings and questions; a merge deletes the merged device's row",
	"fnd_version_skip.device_id":      "findings' DeviceDeleted hook deletes the rows; a merge deletes the merged device's rows",
	"feeds_weekly_answer.device_id":   "the answer stays and is unlinked by feeds' DeviceDeleted hook (set to NULL)",
	"ids_alert.dst_asset_id":          "an alert is evidence of what crossed the network and is kept; the foreign key ON DELETE SET NULL unlinks it",
	"ids_alert.src_asset_id":          "an alert is evidence of what crossed the network and is kept; the foreign key ON DELETE SET NULL unlinks it",
	"intake_agent_tokens.device_id":   "the token is released by its foreign key (ON DELETE SET NULL); agent-intake's DeviceDeleted hook revokes it when the person chose to stop the agent",
	"inv_merged_reading.asset_id":     "composite foreign key to inv_merged_from(asset_id, from_id), which cascades with its device (inv_asset)",
	"inv_identity_tally.asset_id":     "the window of a source's last applied values counts what people said, and a device deleted later does not take that back (a merge moves its rows)",
	"inv_software_event.asset_id":     "inventory's deleteDeviceTx deletes the rows with the device (the history of its software is personal data of the device)",
	"inv_replaced.asset_id":           "inventory's deleteDeviceTx deletes the rows with the device, as its software history (a merge moves them)",
	"notify_incident_device.asset_id": "incident history: the incident keeps the device name it was sent with; notify's DeviceDeleted hook closes the open incidents",
	"resp_actions.asset_id":           "response records are the audit trail of what was done; they keep the id and the name they were made with",
	"resp_events.asset_id":            "response records are the audit trail of what was done; they keep the id and the name they were made with",
	"resp_plans.asset_id":             "response records are the audit trail of what was done; they keep the id and the name they were made with",
	"sa_all_ports.asset_id":           "sensor-active's DeviceDeleted hook deletes the rows",
}

func isDeviceColumn(name string) bool {
	for _, base := range []string{"asset_id", "device_id"} {
		if name == base || strings.HasSuffix(name, "_"+base) {
			return true
		}
	}
	return false
}

func TestDeviceColumnsHaveADeleteOwner(t *testing.T) {
	t.Parallel()
	db, err := openMigrated(t.Context(), filepath.Join(t.TempDir(), "v.db"), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// A column counts as cascading when any foreign key that includes it points at inv_asset(id) with ON DELETE CASCADE.
	rows, err := db.Reader().QueryContext(t.Context(), `SELECT m.name, c.name,
			EXISTS (SELECT 1 FROM pragma_foreign_key_list(m.name) f
				WHERE f."from" = c.name AND f."table" = 'inv_asset' AND f.on_delete = 'CASCADE')
		FROM sqlite_master m, pragma_table_info(m.name) c
		WHERE m.type = 'table' AND m.name NOT GLOB 'sqlite_*' ORDER BY m.name, c.cid`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]bool{}
	var missing []string
	for rows.Next() {
		var tbl, col string
		var cascades bool
		if err := rows.Scan(&tbl, &col, &cascades); err != nil {
			t.Fatal(err)
		}
		if !isDeviceColumn(col) {
			continue
		}
		key := tbl + "." + col
		_, listed := deviceColumnOwners[key]
		seen[key] = true
		switch {
		case cascades && listed:
			t.Errorf("%s now cascades with inv_asset: remove it from deviceColumnOwners", key)
		case !cascades && !listed:
			missing = append(missing, key)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(missing)
	for _, k := range missing {
		t.Errorf("%s names a device but is not a foreign key to inv_asset ON DELETE CASCADE: delete it in the device-delete lifecycle, or list it in deviceColumnOwners with the hook or the reason it is kept", k)
	}
	for k, reason := range deviceColumnOwners {
		if !seen[k] {
			t.Errorf("deviceColumnOwners lists %s, which does not exist any more", k)
		}
		if strings.TrimSpace(reason) == "" {
			t.Errorf("deviceColumnOwners[%s] has no reason", k)
		}
	}
}
