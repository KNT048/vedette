-- +goose Up
-- The first-match check (firstmatch.go): one row per product and version line whose first match found no CVE and that the customer's AI
-- was asked about once, shared by every device with the same pair.
--   product     the line's product key (productid.Key of its maker and product)
--   line        its release line (the version itself unless the product's scheme names lines)
--   outcome     linked: the AI's NVD product name is in NVD's CPE dictionary and is kept for the product; compared: it is a name the
--               box already compared the line under; unknown: the AI named none; not_in_dictionary: the dictionary has no such name
--   vendor, name the NVD name kept (outcome linked or compared), '' otherwise; said: the name the AI gave, as it gave it
--   cves        JSON list of {cve, state} the AI named: listed (the catalogue's record names the product), not_held (the catalogue does
--               not hold the CVE), other_product (its record names other products only, so it is dropped)
-- Added as a new table, so a rollback stays safe: an older build never reads it. Forward-only: there is no Down section.
CREATE TABLE fnd_first_check (
  product     TEXT NOT NULL CHECK (length(product) BETWEEN 1 AND 500),
  line        TEXT NOT NULL CHECK (length(line) BETWEEN 1 AND 200),
  outcome     TEXT NOT NULL CHECK (outcome IN ('linked', 'compared', 'unknown', 'not_in_dictionary')),
  vendor      TEXT NOT NULL DEFAULT '' CHECK (length(vendor) <= 100),
  name        TEXT NOT NULL DEFAULT '' CHECK (length(name) <= 200),
  said        TEXT NOT NULL DEFAULT '' CHECK (length(said) <= 301),
  cves        TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(cves)),
  reason      TEXT NOT NULL DEFAULT '' CHECK (length(reason) <= 400),
  model       TEXT NOT NULL DEFAULT '' CHECK (length(model) <= 200),
  activity_id TEXT,
  at          TEXT NOT NULL,
  PRIMARY KEY (product, line)
) WITHOUT ROWID;
