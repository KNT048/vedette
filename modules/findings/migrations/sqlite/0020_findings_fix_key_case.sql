-- +goose Up
-- A fix's "By fix" group (fix_key) names its version with the letters folded to lower case (FixKey, SameVersion): letter case never
-- makes another release, so "20.4R3-S10" and "20.4r3-s10" are one group. The stored keys are folded the same way here, so the next
-- match pass finds each key unchanged and logs no fix change for a spelling. Only the version's part at the end of a key that names
-- its row's fix is changed (the kind and the channel are lower-case words already); the version shown (fix_version) stays as written.
-- A key clipped at its 400-byte limit is left as it is. An older build reading a folded key only regroups on its next pass, so a
-- rollback stays safe. Forward-only: there is no Down section.
UPDATE fnd_finding
SET fix_key = substr(fix_key, 1, length(fix_key) - length(tail)) || lower(tail)
FROM (SELECT id AS tid, ('|' || fix_kind || '|' || ifnull(fix_version, '') ||
        CASE fix_channel WHEN 'public' THEN '' ELSE '|' || fix_channel END) AS tail
      FROM fnd_finding) AS t
WHERE t.tid = fnd_finding.id AND length(CAST(fix_key AS BLOB)) < 400 AND substr(fix_key, -length(tail)) = tail
  AND tail <> lower(tail);
