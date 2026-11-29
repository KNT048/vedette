-- +goose Up
-- feeds_identity: the identity index (identity_index.go), derived from what the box already pulls and never edited. It tells which
-- organization a package's maintainer, homepage or repository domain may belong to, and which products that organization writes CVE
-- records for. Rows by kind:
--   contact:   a CNA the CVE Program's list types a vendor or an open-source project, and a registrable domain of its contact or advisory addresses
--              (only the domain is kept, never an address); replaced whole by each good pull of cve-cna-list.
--   reference: a CNA and a registrable domain its own records cite and other CNAs' records hardly ever do (identityRefShare); and
--   product:   a CNA and a vendor and product (productid keys, as feeds_cve_range stores them) of the records it wrote as the vendor's
--              own CNA (ownCNA), with the one CPE its rows give and how many records name it;
--              both rebuilt after each pull that changed the CNA list or the CVE records' rows.
-- Nothing reads it to decide a finding: it only proposes candidates (IdentityCandidates). Losing it loses nothing: the next pull
-- rebuilds it. Add-only.
CREATE TABLE feeds_identity (
    cna     TEXT    NOT NULL CHECK (length(cna) BETWEEN 1 AND 64 AND cna = lower(cna)),
    kind    TEXT    NOT NULL CHECK (kind IN ('contact', 'reference', 'product')),
    domain  TEXT    NOT NULL DEFAULT '' CHECK (length(domain) <= 253 AND domain = lower(domain)),
    vendor  TEXT    NOT NULL DEFAULT '' CHECK (length(vendor) <= 200),
    product TEXT    NOT NULL DEFAULT '' CHECK (length(product) <= 200),
    cpe     TEXT    NOT NULL DEFAULT '' CHECK (cpe = '' OR (cpe GLOB 'cpe:2.3:*' AND length(cpe) <= 500)),
    records INTEGER NOT NULL DEFAULT 0 CHECK (records >= 0),
    CHECK ((kind = 'product') = (domain = '') AND (kind = 'product') = (product <> '')),
    PRIMARY KEY (cna, kind, domain, vendor, product)
) WITHOUT ROWID;

CREATE INDEX feeds_identity_domain_idx ON feeds_identity (domain) WHERE domain <> '';
