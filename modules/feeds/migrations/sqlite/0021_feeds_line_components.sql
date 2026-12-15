-- +goose Up
-- feeds_line_cve.components: the parts of the product a line source's statement places the CVE in (a JSON array of the component names
-- line-sources.json csaf own_components spells, "JavaFX"), kept only beside only_builds; NULL for a statement that names none. With the
-- builds line-sources.json knows to ship none of those parts it says which builds the CVE does not affect (LineData, LineCover.AbsentFrom);
-- a value that does not read, or a part no build is known to lack, decides nothing about another build. Written by applyLines, part of
-- a statement's signature (a change of parts re-matches the CVE). Rows stored before have NULL until the source's next pull writes its
-- statements again (Oracle's CSAF documents are read whole again after a restart). Forward-only.
ALTER TABLE feeds_line_cve ADD COLUMN components TEXT;
