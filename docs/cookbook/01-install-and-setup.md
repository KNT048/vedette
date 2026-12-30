# Install Vedette and finish the setup wizard

**Goal:** a running Vedette box that watches your network, with you as its first admin.

**Time:** about 15 minutes: 5 to 10 for the install, a few for the wizard.

## Before you start

- A spare machine (amd64 or arm64) with a fresh Ubuntu 26.04, Ubuntu 24.04 or Debian 13. The installer refuses any other system and changes nothing.
- At least 4 GB of memory (8 GB recommended), 6 GB free under `/var` and a wired network port.
- Free ports 8443 (web interface), 8444 (sensor link), 8765 (MCP server, local only), 514 (syslog, UDP and TCP) and 6514 (syslog over TLS). If rsyslog listens on 514, turn its network input off first.
- Root access (sudo) on that machine.

## Steps

1. **Run the installer** on the machine. Take `install.sh` from the newest release on the [Releases page](https://github.com/KNT048/vedette/releases):

   ```
   curl -fsSLO https://github.com/KNT048/vedette/releases/latest/download/install.sh
   sudo sh install.sh
   ```

   To check the script first, also download `install.sh.minisig` and verify it with minisign, as the README shows. The installer checks the machine before it changes anything. At the end it prints the address of the box (`https://<box>:8443`) and a **one-time setup code**. Keep `install.sh`: running it again repairs an install. If the machine reaches the Internet only through your company's proxy, add it: `sudo sh install.sh --proxy proxy.example.com:3128` (later: **Settings → Internet access**). `sudo sh install.sh --uninstall --yes` removes Vedette and deletes its data and the OpenVAS it installed (add `--keep-data` to keep both); use the newest `install.sh` for it.

2. **Open the address** in a browser. The certificate is self-signed: accept it once.

3. **Terms of use** (step 1). Read them, tick the box, press **Continue**.

   ![The terms of use, the first step of the setup wizard](images/01-setup-terms.webp)

   ① the steps of the wizard ② the tick box ③ Continue

4. **Organization** (step 2). Enter the setup code, the organization name, the time zone (every page, mail, schedule and report of the box uses it), your name, your sign-in email and a password of at least 12 characters.

   ![The Organization step with its setup code field](images/01-setup-account.webp)

   ① **Use sample data** opens a demo box with made-up devices instead (nothing is scanned) ② **Restore from a backup** brings back the data of an old box (recipe 08) ③ the setup code: lost it? run `journalctl -u vedette-core | grep setup_code` on the box ④ the time zone ⑤ the password

5. **Network** (step 3). Row 1 is already the box's own network. Add other private ranges your devices live in. Leave "Scan these networks" on only if your company runs these networks and Vedette may scan them. With network scanning in your bundle (Mid-size business, or Active sensor under Custom), a first pass then starts right away; Small business only listens either way, and so does Vedette with that box off.

   ![The Network step with the range list and the scan box](images/01-setup-network.webp)

   ① the box's own network ② Add range ③ the scan switch and the line that says what it does now

6. **Modules** (step 4). Pick **Small business** (your devices, the exploited vulnerabilities that match them, alerts and fixes), **Mid-size business** (adds network scanning and your Internet exposure) or **Custom** (tick each module yourself; a module that needs another ticks it too).

   Under the bundles, **Share what my AI researches about products with other Vedette boxes, and use what they share** is ticked. It controls **sending**: once you add an AI model, the box sends what its own AI research settled about products, at most once a day, to the relay named under the box. Per claim that is the CVE, the product's standard ID, the versions a public page states as affected or not, the page's address and a short quote found on it, plus the model family (never your model's own name), the dates of the research and of the CVE record, the Vedette version and a random contributor ID that changes every month. It also shares which public product a program's name stands for, when your AI worked that out and the name holds only the product's own and generic words. With or without an AI model, it also sends, once each and 72 hours after it first saw them, the names of installed programs Vedette cannot place and of known products whose version it cannot compare. These names are sealed: only the project's daily run can read them, and some may be programs only you run. Never your devices, addresses, users, organization, installed versions, keys or prompts. **Example of what is sent** shows one submission. Untick it to send nothing.

   Unticking does not stop **receiving**: every 6 hours the box still downloads the signed shared feed from GitHub (which sees the box's IP address), and that feed can still open a finding marked "From the community". To stop the download too, turn off **Use the shared feed** under **Settings → Privacy**, where the sharing switch also is. Press **Finish setup**.

   ![The Modules step with the bundles and the sharing box](images/01-setup-modules.webp)

   ① the bundles ② sharing of researched product facts ③ Finish setup

   Safe checks, Traps, Logs, Intrusion detection, AI and Reports are Preview modules: the two bundles leave them off. Pick them under **Custom**, or turn each on later from its row in **Settings → Modules**.

7. **Extras (optional)**. The box is set up and you are signed in. Connect what you already have: a **VulnCheck key** (more exploited CVEs, often before CISA lists them; the community key is free: [how to get one](09-vulncheck-key.md)), an **AI model** (offered when the AI assistant module is on) and an **alert channel**. Each opens the same form as its page in **Settings**, and shows **Added** once it is saved. Press **Go to Home** when you are done, or **Skip for now**: Settings keeps each of them, and Home reminds you of the alert channel until one is on.

   ![The optional Extras step](images/01-setup-extras.webp)

   ① VulnCheck key ② alert channel ③ Skip for now

## Check that it worked

You land on **Home**. The headline at the top names the one update to do first, and **Open the fix** takes you to it (when the most urgent work is an exploited vulnerability on one of your public addresses, the headline names that address and **Open the issue** opens it on its target page). Under it, **Your posture** answers the first question: how many findings are open, by urgency and by severity, how that changed, on how many devices, and, with External exposure on, how many exploited vulnerabilities are on your **Public addresses**. **After that** lists the next updates, most urgent first; **Needs review** counts what waits for you; **Newly exploited** lists the products CISA has just added to its exploited list, by what Vedette knows about them on your network.

![Home after setup](images/01-home.webp)

① the update to do first ② your posture: open findings by urgency and severity, devices affected, public addresses ③ After that: the next fixes ④ Needs review: incidents, alerts not delivered, devices that need your answer ⑤ Newly exploited: the products on your devices

Within the first hour **Devices** starts to fill with what the sensor hears. Until the vulnerability data has loaded once (about 5 to 15 minutes, longer on a slow Internet connection), each device shows **Waiting for data**. **Settings → General** shows when the terms of use were accepted. Home also asks you to turn on two-step sign-in for your admin account: do it, an external scan needs it ([recipe 05](05-external-exposure-scan.md)).

## Next

**Help** in the menu lists these guides, and each main screen has a **How-to guide** link to its own.

- No alert channel yet (skipped in Extras): set one up now ([recipe 04](04-alerts-email-telegram-zalo.md)).
- Keep the box updated and backed up ([recipe 08](08-updates-backup-restore.md)).
- Add the devices the sensor cannot see ([recipe 02](02-add-devices-and-agents.md)).
