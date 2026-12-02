# Reporting a vulnerability in Vedette

Vedette is a security product; a vulnerability in Vedette itself is handled as an incident.

- Report privately through the repository's GitHub Security Advisories.
- We acknowledge within 2 working days and aim to ship a fix or mitigation within 14 days for critical issues and 30 days for high ones.
- Every security fix gets an advisory (GHSA, and a CVE where appropriate), and is listed in the signed update index, so every box shows it under Settings → Updates.
- Each release ships with an SBOM (CycloneDX), one per image and architecture plus one for the source tree, made by `make sbom` (trivy, `dist/sbom/`), and the release job attaches them to the signed images; before a release `make vuln-scan` refuses any HIGH or CRITICAL vulnerability that already has a fix, and the only exceptions are the dated, reasoned entries of `.trivyignore.yaml`. Dependencies are scanned on every pull request and daily on `main` (GitHub Actions), and before every release.
- There is no cash bounty. Reporters are credited if they wish.

## Supported versions

Security fixes ship as new releases on the stable channel, which starts at 1.0.0. To receive them, a box on a 0.1.x beta release moves
to the stable channel ([docs/UPDATES.md](docs/UPDATES.md) §2).
