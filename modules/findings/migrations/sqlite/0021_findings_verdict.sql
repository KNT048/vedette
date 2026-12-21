-- +goose Up
-- The stored pair states of the match pass (verdict.go, M-14): one row per (device, software line, CVE) the catalogue relates on a
-- device the pass counted, as the pass's coverage counted it (pairState). The pass writes a device's rows when it counts the device,
-- as a difference against the rows it has; a device the pass did not count keeps its rows, as it keeps its counts.
--   software_id the stored software line ('' for a pair on no stored line: the network OS a device states without one)
--   decided_by  the source that decided the pair (the coverage's vocabulary: range_origin, person, advisory, distro_no_fix, ...);
--               '' when undecided
--   affected    1 when decided affected
--   cause       undecided: why (PossibleCause or an unnamed class); detail: the matcher's own reason under it
--   gate, gate_cause, gate_by  for a pair decided not affected or ruled out: the closing gate's answer, its cause and the producer of
--               the step that decided it ('' otherwise); exploited: an exploitation signal names the CVE (set with gate only)
--   no_fix, kernel  decided "affected, no fix yet" by the distribution: its reason, and whether the line is the running kernel
--   updated_at  when the row last changed
-- Added as a new table, so a rollback stays safe: an older build never reads it. Forward-only: there is no Down section.
CREATE TABLE fnd_verdict (
  asset_id    TEXT NOT NULL REFERENCES inv_asset (id) ON DELETE CASCADE,
  software_id TEXT NOT NULL CHECK (length(software_id) <= 200),
  cve         TEXT NOT NULL CHECK (length(cve) BETWEEN 9 AND 30),
  decided_by  TEXT NOT NULL DEFAULT '' CHECK (length(decided_by) <= 200),
  affected    INTEGER NOT NULL DEFAULT 0 CHECK (affected IN (0, 1)),
  cause       TEXT NOT NULL DEFAULT '' CHECK (length(cause) <= 200),
  detail      TEXT NOT NULL DEFAULT '' CHECK (length(detail) <= 200),
  gate        TEXT NOT NULL DEFAULT '' CHECK (length(gate) <= 200),
  gate_cause  TEXT NOT NULL DEFAULT '' CHECK (length(gate_cause) <= 200),
  gate_by     TEXT NOT NULL DEFAULT '' CHECK (length(gate_by) <= 200),
  exploited   INTEGER NOT NULL DEFAULT 0 CHECK (exploited IN (0, 1)),
  no_fix      TEXT NOT NULL DEFAULT '' CHECK (length(no_fix) <= 200),
  kernel      INTEGER NOT NULL DEFAULT 0 CHECK (kernel IN (0, 1)),
  updated_at  TEXT NOT NULL,
  PRIMARY KEY (asset_id, software_id, cve)
) WITHOUT ROWID;
