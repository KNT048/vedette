-- +goose Up
-- A person's "Confirm product" on a software line whose product its package metadata names (metaidentity.go): the line is that
-- product. It holds for that one line (line: inventory's software line; one row per line) and only while the line reads as it did when
-- the person confirmed it: meta is a hash of the package's name, its source package, its maintainer domain, homepage and repository
-- hosts, its archive or vendor label, the CNA the metadata pointed at and the product (vendor, product). When any of them changes the
-- confirmation no longer applies and the identity is weak again until a person confirms it again. While it applies, the product is
-- the line's own: the closing gate and the vendor's own data read it. Undo deletes the row; "Not this product" deletes every row of
-- the package name and product. A line deleted from the inventory takes its confirmation with it. No AI writes here.
-- A new table, so a release without it starts on this database and ignores it (the identity stays weak). Forward-only: there is no
-- Down section.
CREATE TABLE fnd_identity_confirmed (
    line      TEXT NOT NULL PRIMARY KEY REFERENCES inv_software (id) ON DELETE CASCADE,
    meta      TEXT NOT NULL CHECK (length(meta) = 64 AND meta NOT GLOB '*[^0-9a-f]*'),
    publisher TEXT NOT NULL CHECK (length(publisher) BETWEEN 1 AND 200),
    name      TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    vendor    TEXT NOT NULL CHECK (length(vendor) BETWEEN 1 AND 200),
    product   TEXT NOT NULL CHECK (length(product) BETWEEN 1 AND 200),
    by        TEXT NOT NULL CHECK (length(by) BETWEEN 1 AND 320),
    at        TEXT NOT NULL CHECK (at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z')
);

CREATE INDEX fnd_identity_confirmed_name_ix ON fnd_identity_confirmed (publisher, name);
