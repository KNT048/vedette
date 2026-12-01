-- +goose Up
-- The outside view (a lookup of one of the box's own public IPs in a third-party Internet scan database) is removed: its stored
-- answers go with it. Forward-only.
DROP TABLE exp_outside;
