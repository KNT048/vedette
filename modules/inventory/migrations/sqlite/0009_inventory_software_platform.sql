-- +goose Up
-- inv_software.platform: the system a person says one software line runs on, in answer to a question about a CVE that affects the
-- product only on some systems (INV-60). A correction of the line, never of the device: the device's OS stays what its sources and a
-- person's OS correction say. JSON {"is": "Alpine Linux 3.23"} (the system the person chose) or {"not": ["alpine"]} (the systems the
-- person says it does not run on: their answer "Another system", accumulated over questions), with "by", "at" and "basis": the
-- evidence the answer was given against (the line's sources, the ports a network scan read it on, the platforms its agent's OS names).
-- When that evidence changes the answer lapses (cleared, with a history row), so a container on another port or another source is
-- asked again. NULL: no answer. Bounded in Go (platformSaid.encode): an added column carries no CHECK. Add-only: a build from before
-- this file never names the column.
ALTER TABLE inv_software ADD COLUMN platform TEXT;
