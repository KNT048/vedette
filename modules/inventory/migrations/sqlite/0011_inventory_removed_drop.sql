-- +goose Up
-- Removing a device deletes it and everything known about it; nothing keeps it out of discovery any more (INV-59). The list of
-- removals (0006) goes with the rule: a machine that was kept out and is still on the network comes back once, under To review, the
-- first time a sensor sees it. Forward-only and irreversible: there is no Down section, and the dropped rows cannot be restored.
DROP TABLE inv_removed_id;
DROP TABLE inv_removed;
