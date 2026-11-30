-- +goose Up
-- feeds_release_line: the day each release line ("160", "17.5") of a product was first released, for every product endoflife.date's
-- products/full names by a CPE (vendor and product are the CPE's, lower case; an application's or an operating system's). Read from the
-- same file as feeds_line_support (no request of its own) and replaced whole by each successful pull. Two of its products naming one
-- CPE and line keep the earlier day. Findings reads it (ReleaseLines) as one fact of a "not affected" proof: a release line first
-- released after the vendor's fix. Public data the box pulls again: never exported. Add-only.
CREATE TABLE feeds_release_line (
    vendor    TEXT NOT NULL CHECK (length(vendor) BETWEEN 1 AND 200),
    product   TEXT NOT NULL CHECK (length(product) BETWEEN 1 AND 200),
    line      TEXT NOT NULL CHECK (length(line) BETWEEN 1 AND 40),
    source_id TEXT NOT NULL REFERENCES feeds_source (id) ON DELETE CASCADE,
    released  TEXT NOT NULL CHECK (released GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    PRIMARY KEY (vendor, product, line, source_id)
) WITHOUT ROWID;
