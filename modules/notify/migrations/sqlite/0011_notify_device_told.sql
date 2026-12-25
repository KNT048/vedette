-- +goose Up
-- When a notice that names a device of an incident was queued; NULL until then. A device that joins an incident later is told in one
-- more message, which names every device still untold. Devices already on an incident count as told when it opened.
-- Add-only and forward-only: there is no Down section.
ALTER TABLE notify_incident_device ADD COLUMN told_at TEXT;
UPDATE notify_incident_device SET told_at = (SELECT first_seen FROM notify_incident WHERE id = notify_incident_device.incident_id);
