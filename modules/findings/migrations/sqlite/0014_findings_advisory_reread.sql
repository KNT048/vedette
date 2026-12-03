-- +goose Up
-- The box's own reading of an advisory page (decided_by 'advisory', findings P-4) read the ranges of every CVE a page names for each
-- of them: on a page of several flaws (a project's list of every vulnerability, a quarterly patch table) a range written under one
-- CVE decided another. Such a check would keep applying under a new key (P-3: the last check of the same CVE, product, line and
-- release stands until a new one replaces it), so every advisory check that says "affected" from a page's text is dropped and its CVE
-- is read again, by the box alone (no AI call), with the reading that keeps to what a page says of that CVE. A check read from a CSAF
-- document's statuses or its known_affected list (quote "known_affected: ...") is read per CVE already and stays, as does every "not
-- affected" (only a document's status gives one). A person rejects only the AI's checks: none is lost.
-- Forward-only: there is no Down section.
DELETE FROM fnd_possible_check WHERE decided_by = 'advisory' AND verdict = 'affected' AND quote NOT LIKE 'known_affected:%';
