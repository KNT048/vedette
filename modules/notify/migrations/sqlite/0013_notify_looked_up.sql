-- +goose Up
-- looked_up says that the words of a bad_address incident tell of a lookup: the device only asked for the name, no connection was seen. It
-- follows the title. The incidents of before are told by theirs, which the logs module wrote. Add-only (an older binary ignores the
-- column). Forward-only: there is no Down section.
ALTER TABLE notify_incident ADD COLUMN looked_up INTEGER NOT NULL DEFAULT 0;
UPDATE notify_incident SET looked_up = 1 WHERE kind = 'bad_address' AND attempt = 0 AND title LIKE '% looked up %, which a threat feed lists';
