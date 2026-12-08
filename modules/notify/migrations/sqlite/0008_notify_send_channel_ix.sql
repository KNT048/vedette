-- +goose Up
-- The newest send of each channel (a channel's last delivery, GET /notify/channels) is read per channel. Sends are kept for a year, so
-- the read needs its own index instead of a scan. Ascending on at: walked backwards it gives at DESC, rowid DESC (History's order)
-- with no sort. Add-only and forward-only: there is no Down section.
CREATE INDEX IF NOT EXISTS notify_send_channel_at_ix ON notify_send (channel, at);
