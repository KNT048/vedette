-- +goose Up
-- A scan's reading of what a device states about its own firmware (an iLO's page, an ESXi host's API) carries the stated mark
-- (instance 'stated', observe.StatedInstance) in every scan now, and findings trusts the mark instead of reading the display text again.
-- Before, only a gentle look with titles set the mark, and it also set it on a guess (an ESXi build the build table does not list,
-- written without a CPE). This migration brings the stored readings to the new rule, in an order that never collides on the key
-- (software_id, source, instance, addr_id):
--   1. a self-statement reading without the mark ('' instance, with a CPE, in the shapes the scan wrote) and a marked one of the same
--      line, source and address: the older of the two goes;
--   2. the remaining unmarked self-statements get the mark;
--   3. a marked reading that is a guess (an ESXi statement without a CPE) becomes nmap's guess ('os_guess'), the older of it and an
--      existing guess of the same line and address going first.
-- Only instances change: an older release ignores the instance of these readings, so the migration is harmless to it. Forward-only:
-- there is no Down section.

-- 1. pairs: an unmarked self-statement no newer than its marked twin goes
DELETE FROM inv_software_reading
WHERE source = 'nmap' AND instance = '' AND cpe IS NOT NULL AND cpe <> ''
  AND (display LIKE 'VMware ESXi %(build %' OR display LIKE 'HPE iLO % firmware%')
  AND EXISTS (SELECT 1 FROM inv_software_reading t
              WHERE t.software_id = inv_software_reading.software_id AND t.source = 'nmap' AND t.instance = 'stated'
                AND t.addr_id = inv_software_reading.addr_id AND t.seen_at >= inv_software_reading.seen_at);

-- 1. pairs: a marked reading older than an unmarked self-statement of the same line and address goes (that one gets the mark below)
DELETE FROM inv_software_reading
WHERE source = 'nmap' AND instance = 'stated'
  AND EXISTS (SELECT 1 FROM inv_software_reading u
              WHERE u.software_id = inv_software_reading.software_id AND u.source = 'nmap' AND u.instance = ''
                AND u.addr_id = inv_software_reading.addr_id AND u.cpe IS NOT NULL AND u.cpe <> ''
                AND (u.display LIKE 'VMware ESXi %(build %' OR u.display LIKE 'HPE iLO % firmware%'));

-- 2. the unmarked self-statements get the mark, also as the instance the source sent (item_instance, which a later identification of the
-- line gives back to the reading)
UPDATE inv_software_reading SET instance = 'stated', item_instance = CASE WHEN item_instance = '' THEN 'stated' ELSE item_instance END
WHERE source = 'nmap' AND instance = '' AND cpe IS NOT NULL AND cpe <> ''
  AND (display LIKE 'VMware ESXi %(build %' OR display LIKE 'HPE iLO % firmware%');

-- 3. a marked guess beside a guess of the same line and address: the older goes
DELETE FROM inv_software_reading
WHERE source = 'nmap' AND instance = 'os_guess'
  AND EXISTS (SELECT 1 FROM inv_software_reading t
              WHERE t.software_id = inv_software_reading.software_id AND t.source = 'nmap' AND t.instance = 'stated'
                AND t.addr_id = inv_software_reading.addr_id AND (t.cpe IS NULL OR t.cpe = '') AND t.display LIKE 'VMware ESXi %(build %'
                AND t.seen_at >= inv_software_reading.seen_at);

DELETE FROM inv_software_reading
WHERE source = 'nmap' AND instance = 'stated' AND (cpe IS NULL OR cpe = '') AND display LIKE 'VMware ESXi %(build %'
  AND EXISTS (SELECT 1 FROM inv_software_reading g
              WHERE g.software_id = inv_software_reading.software_id AND g.source = 'nmap' AND g.instance = 'os_guess'
                AND g.addr_id = inv_software_reading.addr_id);

-- 3. the marked guesses become nmap's guess
UPDATE inv_software_reading SET instance = 'os_guess', item_instance = CASE WHEN item_instance = 'stated' THEN 'os_guess' ELSE item_instance END
WHERE source = 'nmap' AND instance = 'stated' AND (cpe IS NULL OR cpe = '') AND display LIKE 'VMware ESXi %(build %';
