-- +goose Up
-- How many of a device's software lines had a version at its last match (fnd_device_check.lines counts them all): a device whose every
-- line has a version and none reached the catalogue cannot be checked because nothing Vedette knows names its product (reason
-- not_matched), not because a version is missing (version_unknown). A row from before keeps 0 and reads as before (version_unknown)
-- until its next match writes it. Added plain, so a rollback stays safe: an older build ignores the column. Forward-only: there is no
-- Down section.
ALTER TABLE fnd_device_check ADD COLUMN versioned INTEGER NOT NULL DEFAULT 0;
