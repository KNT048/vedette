-- +goose Up
-- Findings close on data only through the closing gate (findings M-3): a finding the match no longer detects closes when the gate proves
-- its pair not affected, else it stays open, held. A finding Vedette closed as data_corrected before that rule was never asked of the
-- gate: each is marked here, and the next match pass that reads its CVE asks the gate once (TrRecheck: opened again, held, unless the
-- gate proves it gone). Data only, forward-only: there is no Down section.
UPDATE fnd_finding SET evidence = json_set(ifnull(evidence, '{}'), '$.recheck', json('true'))
WHERE state = 'handled' AND via = 'data_corrected' AND resolved_by = 'system' AND detected = 0;
