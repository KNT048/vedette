-- +goose Up
-- An address a device states about itself on the wire, as the passive sensor heard it (observe.SelfIP, observe.StatedIP,
-- observe.IntendedIP): self, the device's own IP packet says it is at the address (a MikroTik MNDP announcement, an announcement to
-- its link); stated, a frame states the address without being an IP packet from it (an LLDP management address, a CDP address);
-- intended, the address the device is about to take (an ARP probe's target, a DHCP request in the selecting state). A claim never
-- moves an address and never finds a device: a device without a main address takes a free one it claims, and the rest is evidence,
-- read by the join rules (sameDevice rule (a), claimCard; never an intended claim) and by the To review row of a device without an
-- address. One row per device, address
-- and kind, at most addressClaimsPerDevice per device (the oldest go first). Deleting the device deletes its claims; a join moves
-- them to the device it joined. Forward-only: there is no Down section. The backfill and the triggers below make the file not add-only
-- for a rollback (the release says so, and a rollback restores the database); a build from before it never names the new table or
-- column, and the triggers write only ip_mac.
CREATE TABLE inv_address_claim (
    asset_id   TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
    ip         TEXT NOT NULL CHECK (length(ip) BETWEEN 7 AND 15),
    kind       TEXT NOT NULL CHECK (kind IN ('self', 'stated', 'intended')),
    source     TEXT NOT NULL CHECK (source IN ('passive')),
    first_seen TEXT NOT NULL CHECK (first_seen GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    last_seen  TEXT NOT NULL CHECK (last_seen GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
    PRIMARY KEY (asset_id, ip, kind)
) WITHOUT ROWID;
-- The devices that claim an address: the join rules and the To review row look a claim up by address.
CREATE INDEX inv_address_claim_ip_ix ON inv_address_claim (ip);

-- inv_asset.ip_mac: the MAC whose sighting last confirmed the device's main address (an ARP reply or request, a DHCP
-- acknowledgement, a scan, an agent's card, the device's own IP announcement), the card the device answers with at that address. NULL
-- when no sighting with a MAC confirmed the current address (an address a frame only stated, one a person typed, one a join moved).
-- The vendor-card checks of matching read it (an LLDP OS statement counts only on its vendor's card), never a statement. It is the
-- device's MAC or the MAC of one of its other addresses (selfcheck inventory.ip_mac_is_the_devices_card); the triggers below keep
-- it so. Backfill: a confirmed address with a MAC was confirmed by that MAC (every confirming write so far was the device's own
-- binding). Plain column (validated in Go: setIPMAC writes only the device's own normalised MAC).
ALTER TABLE inv_asset ADD COLUMN ip_mac TEXT;
UPDATE inv_asset SET ip_mac = mac WHERE ip IS NOT NULL AND ip_confirmed_at IS NOT NULL AND mac IS NOT NULL;

-- A new main address was confirmed by nothing yet: every write that changes ip clears ip_mac, and a writer that confirms the address
-- sets ip_mac in a statement of its own after it (confirmIP), so no path can leave the previous address's card on the new one.
-- +goose StatementBegin
CREATE TRIGGER inv_asset_ip_mac_follows_ip AFTER UPDATE OF ip ON inv_asset
WHEN NEW.ip IS NOT OLD.ip AND NEW.ip_mac IS NOT NULL
BEGIN
    UPDATE inv_asset SET ip_mac = NULL WHERE id = NEW.id;
END;
-- +goose StatementEnd

-- The card that confirmed the address left the device (its MAC changed, or the address row holding it was split off or deleted).
-- +goose StatementBegin
CREATE TRIGGER inv_asset_ip_mac_follows_mac AFTER UPDATE OF mac ON inv_asset
WHEN NEW.ip_mac IS NOT NULL AND NEW.ip_mac IS NOT NEW.mac
  AND NOT EXISTS (SELECT 1 FROM inv_asset_address WHERE asset_id = NEW.id AND mac = NEW.ip_mac)
BEGIN
    UPDATE inv_asset SET ip_mac = NULL WHERE id = NEW.id;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER inv_asset_ip_mac_row_gone AFTER DELETE ON inv_asset_address
WHEN OLD.mac IS NOT NULL
BEGIN
    UPDATE inv_asset SET ip_mac = NULL WHERE id = OLD.asset_id AND ip_mac = OLD.mac AND mac IS NOT OLD.mac
        AND NOT EXISTS (SELECT 1 FROM inv_asset_address WHERE asset_id = OLD.asset_id AND mac = OLD.mac);
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER inv_asset_ip_mac_row_moved AFTER UPDATE OF mac, asset_id ON inv_asset_address
WHEN OLD.mac IS NOT NULL AND (NEW.mac IS NOT OLD.mac OR NEW.asset_id IS NOT OLD.asset_id)
BEGIN
    UPDATE inv_asset SET ip_mac = NULL WHERE id = OLD.asset_id AND ip_mac = OLD.mac AND mac IS NOT OLD.mac
        AND NOT EXISTS (SELECT 1 FROM inv_asset_address WHERE asset_id = OLD.asset_id AND mac = OLD.mac);
END;
-- +goose StatementEnd
