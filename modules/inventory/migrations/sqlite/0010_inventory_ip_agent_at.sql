-- +goose Up
-- inv_asset.ip_agent_at: when the report of the agent bound to the device last moved the device's address there, with no sighting by
-- another source (a sensor that saw the device's card at that address, a person) since. NULL when the address was set or confirmed by
-- a source other than the agent. An included device outside the networks whose address only its agent reported is not scanned by
-- itself until another source confirms that address (scan scope agent_address). Add-only: a build from before this file never names
-- the column, and a device whose address it never set reads NULL (not paused).
ALTER TABLE inv_asset ADD COLUMN ip_agent_at TEXT;
