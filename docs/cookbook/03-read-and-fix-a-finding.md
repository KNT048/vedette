# Read a finding and fix it

**Goal:** know which vulnerability to deal with first, fix it, and have Vedette close it. Check whether you were already hit.

**Time:** a few minutes to read; the fix itself depends on the device.

## Before you start

- At least one device with its product and version ([recipe 02](02-add-devices-and-agents.md)).

## Steps

1. **Start at Home.** The headline names the one update to do first. Vedette ranks the work: **Active attack** first (seen on your network), then **Exploited**, **Public exploit**, **Critical on edge**, and **No known exploit** last. Each item, in the headline and in **After that**, is one update that closes the findings under it. An exploited vulnerability on one of your public addresses, found with strong evidence, ranks with them because it is reachable from the Internet: it carries an **External** tag and opens on its target page.

   ![Home with the first fix, the urgency counts and the After that list](images/03-home-fix-first.webp)

   ① the update to do first, on which device or public address, and what it closes ② Open the fix: the finding page (Open the issue for a public address: its target page) ③ the open findings by urgency ④ After that: the next updates, with severity, device and number of CVEs. How sure Vedette is about a match (for example, the device reports the version, or a network banner suggests it) is under **Evidence** on the finding page (step 3)

2. **Open Findings.** **By fix** (the default) groups the open findings per update to install; **By device** lists the devices with open findings, and opening one shows the updates that fix them. **Needs review** holds the CVEs Vedette cannot decide, by who moves them next: **Needs you** (give a version or an answer), **AI answers** to accept or reject (step 8), **AI is reading**, **Waiting** (the distribution or NVD has not finished with it) and **No answer yet** (Vedette found no published answer for your version); its number counts only what needs you. **Closed** keeps what was dealt with. The urgency buttons above the list filter it. Press an update to see the CVEs under it. When External exposure finds an exploited vulnerability on one of your public addresses, that target shows here too, as a group of its own with an **External** badge (and on Home in the **Public addresses** tile); you handle it on the target page ([recipe 05](05-external-exposure-scan.md)).

   ![The Findings list, by fix](images/03-findings-list.webp)

   ① By fix or By device ② Open, Needs review (the CVEs Vedette cannot decide) and Closed ③ filter by urgency ④ the update that fixes this group of findings, opened to show its CVE ⑤ Close on: close the group's findings on one of its devices

3. **Open the finding** (click its CVE). The title says the CVE, the device and why it is urgent; the **Summary** tab gives the short answer: what to do, why it matters and whether the device is affected. The **Evidence** tab says why Vedette thinks the device is affected, how sure it is (the Status line and the matching details) and how to check it yourself.

   ![The top of a finding page](images/03-finding-top.webp)

   ① the title and the status ② Close… ③ the tabs: Summary, Fix (step 4), Evidence (how it was confirmed, confidence, source and how to check it yourself), Compromise, Ask AI and History

4. **Open the Fix tab and read What to do.** It is a short plan, each part with its source: install the patch (the fixed version), a temporary workaround when the vendor publishes one, the firewall configuration that cuts off access (or **Ask AI** for one, when the AI module is on), and how to check the fix.

   ![What to do on the Fix tab of a finding page](images/03-finding-what-to-do.webp)

   ① install the patch: the version that fixes it ② a workaround if you cannot update yet ③ the firewall configuration ④ the checklist to confirm the fix

   The **Compromise** tab lists the signs an intruder tends to leave on this kind of device and what to do if you see them.

5. **Install the update** on the device, following the vendor advisory.

6. **Let Vedette see the new version.**
   - A device that reports its own version (SNMP, osquery, Wazuh, the box itself): nothing to do. The new version is read at the next check and the findings it fixes close by themselves. For an agent you can press **I updated it: ask the agent now** on the finding.
   - A version someone typed in: press **I updated …** (with the product name) at the top of the finding, type the version it runs now, press **Save and check**. Vedette closes every finding that version fixes.

7. **Cannot patch now, or not affected?** Press **Close…** and pick what is true: Patched, Mitigated (a workaround is in place), Accept risk until a date (it reopens by itself after it), Not relevant, or False positive. Add a note for the next person.

   ![The Close dialog](images/03-mark-handled.webp)

   ① the five outcomes ② the note ③ Close finding

8. **CVEs Vedette cannot decide (optional, with your own AI).** Some vendors state the affected versions only on their own pages. With an AI model (**Settings → AI**, a Preview module, your provider and your key), the box fetches the vendor's public pages for such CVEs itself and sends your AI provider the page text with the CVE and the product's name, vendor and version (never device names, addresses or users); Vedette keeps an answer only when it finds the quoted sentence on the page. Under **Settings → AI**, **Check with AI** sets whether it runs by itself after each match, how thorough it is and how many tokens it may use.
   - A finding your AI found is marked **Found by AI**; one that comes from research other Vedette boxes shared is marked **Community**. Open it to see the source page and the quote. **Reject** removes it on this box: the finding closes and the CVE is maybe affected again.
   - A finding marked **Read by AI** needs no AI model of yours: the CVE's record or the maker's page names the affected versions only in words, and the project's daily run had an AI model read them. Open it to see the text. Such a reading never says that a device is not affected.
   - An AI answer that your software is not affected, or one Vedette could not use by itself, waits in **Needs review** under **AI answers**, with the sentence it relies on: nothing changes until you press **Accept** (or **Reject**). Accepting "affected" opens a finding and needs an administrator. Research shared by other boxes never closes a finding by itself.
   - Without an AI model, the signed shared feed of other boxes' research can still decide some of these CVEs (unless **Use the shared feed** is off under Settings → Privacy). The rest stay **Maybe affected**: check them against the vendor's advisory yourself.

## Check that it worked

- The finding moves to **Findings → Closed** and the device's count drops.
- The next periodic report lists it under "Closed this period" with who and why ([recipe 07](07-periodic-report.md)).

## Next

Get told the moment a new exploited vulnerability matches one of your devices ([recipe 04](04-alerts-email-telegram-zalo.md)).
