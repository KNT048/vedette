-- +goose Up
-- When an incident last became one that waits for a person: high or critical, and new. The menu marks Incidents when the newest of
-- these is later than the person's last look (OpenIncidents). Set here and not by each statement that opens, raises or makes an
-- incident new again, so none can forget it; a repeat that changes neither leaves it. Add-only and forward-only: an earlier release
-- runs with the column and the triggers in place. There is no Down section.
ALTER TABLE notify_incident ADD COLUMN news_at TEXT;

UPDATE notify_incident SET news_at = first_seen WHERE status = 'new' AND severity IN ('high', 'critical');

-- +goose StatementBegin
CREATE TRIGGER notify_incident_news_insert AFTER INSERT ON notify_incident
WHEN NEW.status = 'new' AND NEW.severity IN ('high', 'critical')
BEGIN
    UPDATE notify_incident SET news_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = NEW.id;
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER notify_incident_news_update AFTER UPDATE OF status, severity ON notify_incident
WHEN NEW.status = 'new' AND NEW.severity IN ('high', 'critical') AND NOT (OLD.status = 'new' AND OLD.severity IN ('high', 'critical'))
BEGIN
    UPDATE notify_incident SET news_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = NEW.id;
END;
-- +goose StatementEnd
