-- +goose Up
-- The storage limit of the kept logs (S-LOG-1): how much disk space logs.db may take for every sender together, in bytes; NULL = no
-- limit (the disk floor still holds: the oldest lines go before the disk fills). A box that has the table gets 4 GB, decimal like the
-- sizes the page prints. The column is plain (an added column with a CHECK makes a release unsafe to roll back): the module validates
-- what it writes, NULL or 1,000,000,000 to 100,000,000,000,000. Forward-only: there is no Down section.
ALTER TABLE logs_retention ADD COLUMN max_bytes INTEGER DEFAULT 4000000000;
