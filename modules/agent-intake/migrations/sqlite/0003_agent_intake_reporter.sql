-- +goose Up
-- reporter_version: the version of the Vedette package reporter (scripts/osquery.sh, RVERSION) a node last sent with its config fetch:
-- a node that sends it fetches its config every five minutes like osquery (nodestate.go). NULL for osquery, and for an older reporter
-- that runs once an hour and never fetches its config (outdated: the API says so, for the device page to ask for the install command to be run again). The
-- value is checked where it is written (parse.go: 1 to 9999).
-- kernel_package: the installed package the reporter named as the owner of the running kernel's modules with the kernel release in
-- `kernel` (kernel_info's package column), kept while that kernel runs: an apk or pacman upgrade removes the running kernel's modules
-- until the restart, and the reporter then names none (mapper.go packageKernel). NULL when none was named.
-- Forward-only: there is no Down section; an older build ignores the columns.
ALTER TABLE intake_osquery_nodes ADD COLUMN reporter_version INTEGER;
ALTER TABLE intake_osquery_nodes ADD COLUMN kernel_package TEXT;
