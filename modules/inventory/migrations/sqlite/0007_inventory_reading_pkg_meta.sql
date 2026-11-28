-- +goose Up
-- inv_software_reading.pkg_meta: who built the package an agent's reading is of, as the package database records it (pkgmeta.go): a JSON
-- object with any of origin ('distribution' or 'vendor': the device's own distribution built it, or another party did), archive (the
-- Origin label of the apt archive whose list holds the installed version), repo_host (that archive's host), maintainer_domain (the domain
-- of the maintainer's or packager's address, never the name or the address), vendor (an rpm's Vendor) and homepage_host. NULL when
-- nothing is known: every other source, an agent that does not send it, and rows stored before, until the agent's next list. Written only
-- by putReading with the reading's item, cleaned and bounded in Go (core/observe PkgMeta.Clean, metaJSON: at most 1200 bytes of valid
-- JSON); a plain column, so a release that carries it can be rolled back. It stays on the box. Add-only, forward-only.
ALTER TABLE inv_software_reading ADD COLUMN pkg_meta TEXT;
