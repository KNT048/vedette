# Roadmap

This page states what the 1.x releases promise (set with 1.0), what ships in preview, and what is not offered. The newest release is
1.3.0 (2026-12-30); the changes of each release are in [CHANGELOG.md](../CHANGELOG.md).

## Who 1.0 is for

1.0 is for the **one-person IT team** ([PRODUCT.md](PRODUCT.md) §3): within an hour, know whether something they use is being
exploited for real, what they have, and what to do about it.

## What 1.0 does

1.0.0 was released on 2026-12-02 on the stable channel. Each of these works on a real box (a fresh Ubuntu 26.04 install), checked the
way a customer uses it:

- Install from a signed release on a clean machine, sign in, and turn on two-step sign-in.
- Scan the LAN and see the devices with their vendor and version.
- A newly exploited CVE that matches a device becomes a finding and an alert by email or Telegram within an hour.
- Open a finding and get the patch guidance and a mitigating configuration for the firewall.
- See what needs updating, and to which release.
- For the box's public IP, see the exposed ports and the service versions behind them.
- Update to a new release; back up and restore.

Release gates that come with it: the release job (the release `install.sh`, the images pushed to `ghcr.io` and signed), `make vuln-scan`
clean, and no open security finding of High severity.

Ubuntu 24.04 and Debian 13 are supported by the installer too; 1.0 is tested on Ubuntu 26.04, and problems on the other two are
welcome as issues.

## Modules in 1.0

The groups below are what the web interface offers (`web/src/lib/v1.ts`). Every module is in the same build.

| Group | Modules | What it means |
|---|---|---|
| Stable | core, host (`vedette-host`), feeds, inventory, sensor-active, sensor-passive, agent-intake, findings, mitigation, notify, exposure | Covered by the 1.0 promise: a defect that breaks one of the uses above blocks a release |
| Preview | scan, honeypot, logs, ids, ai, reports | Shipped, off by default and labelled "Preview" in the interface. A defect blocks a release only when it is a security defect, loses data or breaks a use above |
| Hidden | response, mcp-server, auth-oidc, scan-credentialed | Not offered in the 1.0 interface; the code stays. A box that already has one turned on sees it read-only with the way to turn it off |

## Not in 1.0

- Response actions on devices, the MCP server for a SIEM, single sign-on and credentialed scans: the Hidden modules above.
- The offline update bundle for air-gapped networks ([UPDATES.md](UPDATES.md) §2).
- Several sites or customers in one place.

Work after 1.0 is tracked in [GitHub issues](https://github.com/KNT048/vedette/issues), and reaches boxes on the stable channel as
signed releases.

## Known risks

| Risk | Mitigation |
|---|---|
| Devices that hide their version (some NAS, firewall and router firmware) give a wrong "Do you have it?" | Confidence levels with "suspected" shown clearly, confirmation by a safe check or an agent, and a version a person can declare |
| A free public source changes or disappears | Each feed is pulled directly from its source and can be turned off (the NVD and CVE records start from the project's signed daily copy, and the box reads the sources itself when it cannot use that copy); a failing source shows its error in Settings → Threat data and the user can point it at a mirror |
| An indicator false positive | Vedette does not block traffic; it only alerts |
| Prompt injection through logs or web pages | Feed, log and web text goes to the AI only as fenced data the model is told never to obey, the AI has no write tools, and what it says about log lines is checked by code and can never close or lower anything ([AI_ASSISTANT.md](AI_ASSISTANT.md) §2.2, §5) |
| Your AI provider answers wrongly about a CVE | The AI never closes anything: an affected answer opens a finding only when the box found the quoted sentence on the page, and a not affected answer waits for a person to confirm it |
| Another box shares wrong research | The shared feed is reviewed and signed by the project before boxes use it; shared research never closes a finding, and a version past a shared fix is only a proposal for a person |
| A commercial fork | Accepted (Apache-2.0) |
