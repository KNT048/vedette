-- +goose Up
-- looked_up says that a device only asked for a listed name (a DNS query on the mirror port, a DNS line of a firewall): no connection to it was
-- seen. Rows of before, and those an older binary writes, have 0: for the mirror port their seen_via (span_dns) says the same and is read
-- with it. Add-only (an older binary ignores the column). Forward-only: there is no Down section.
ALTER TABLE logs_ioc_hits ADD COLUMN looked_up INTEGER NOT NULL DEFAULT 0;
