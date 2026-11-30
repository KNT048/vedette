-- +goose Up
-- inv_software.install: which installation of its product and release train a software line is, so that two builds of one product and
-- train on one device (the distribution's own build and a vendor repository's, a package and a copy installed outside any package) are
-- two lines, each with its own readings, findings, history and fix, and a build is never hidden as a second reading of another build's
-- line. The key is the origin of the agent readings on the line (installOf, installs.go), never their version, so an upgrade keeps the
-- line: 'distro' (the device's own distribution built the package), 'repo:<host>' (a vendor repository, by the host its apt list is read
-- from), 'vendor:<domain or name>' (a vendor's package without a known repository host), 'vendor' (a vendor's package with nothing more
-- known), 'upstream' (an agent read a program that is not a package) and '' (not known: a line of sensors, scans or a person's entries
-- only, a line of an agent that does not say who built its packages, and every line stored before this migration until a write or the
-- start-up pass sets it). Written only by the line choice (lineOf: a line is claimed by the first installation read on it, or created for
-- a second one) and by splitInstalls (the start-up pass and the end of a software write move a second installation's readings to their
-- own line). At most 120 characters, bounded in Go (installOf, insertLine): an added column carries no CHECK. The
-- one-line-per-product-and-train unique index becomes one line per device, product, train and installation.
-- Rollback: the index swap is not add-only, so the release that ships this file declares rollback.safe=false and a rollback restores the
-- pre-update database backup. A build from before this file still starts on the new schema (it never names the column, so its rows get
-- '', and the new index is less strict than the one it knew), but it shows both lines of a product and train that was split (its lists
-- read every row) and its own self-check inventory.one_line_per_product_and_train fails on each split line; the backup the rollback
-- restores has neither. Forward-only: there is no Down section.
ALTER TABLE inv_software ADD COLUMN install TEXT NOT NULL DEFAULT '';
DROP INDEX inv_software_line_uq;
CREATE UNIQUE INDEX inv_software_install_uq ON inv_software (asset_id, product_key, line, install);
