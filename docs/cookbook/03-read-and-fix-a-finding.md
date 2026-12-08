# Read a finding and fix it

**Goal:** know which vulnerability to deal with first, fix it, and have Vedette close it. Check whether you were already hit.

**Time:** a few minutes to read; the fix itself depends on the device.

## Before you start

- At least one device with its product and version ([recipe 02](02-add-devices-and-agents.md)).

## Steps

1. **Start at Home → Fix first.** Vedette ranks the work: **Active attack** first (seen on your network), then **Exploited**, **Public exploit**, **Critical on edge**, and **No known exploit** last. Each Fix first item is one update that closes the findings under it.

   ![Home with the status counts and the Fix first list](images/03-home-fix-first.webp)

   ① the open findings by status ② Fix first ③ the update to install, on which device, and the CVE that makes it urgent ④ how sure Vedette is: "Confirmed" (for example, the device reports the version) or "Unconfirmed" (for example from a network banner)

2. **Open Findings.** **By device** lists the devices with open findings; open one to see the updates that fix them. **By fix** groups the same findings per update to install. **Needs review** holds the AI suggestions for you to accept or reject (step 8) and the **Maybe affected** CVEs Vedette cannot decide from what it knows about the device, and **Closed** keeps what was dealt with. The status buttons above the list filter it.

   ![The Findings list, by device](images/03-findings-list.webp)

   ① the views ② filter by status ③ the update that fixes this group of findings ④ Close… for the whole group ⑤ the maybe-affected CVEs

3. **Open the finding** (click its CVE). The title says the device, the CVE and why it is urgent; **Evidence** says why Vedette thinks the device is affected, how sure it is (Evidence, Confidence) and how to check it yourself.

   ![The top of a finding page](images/03-finding-top.webp)

   ① the title and the status ② Close… ③ Evidence: how it was confirmed, confidence, source and how to check it yourself

4. **Read What to do.** It is a short plan, each part with its source: install the patch (the fixed version), a temporary workaround when the vendor publishes one, the firewall configuration that cuts off access (or **Ask AI** for one, when the AI module is on), and how to check the fix.

   ![What to do on a finding page](images/03-finding-what-to-do.webp)

   ① install the patch: the version that fixes it ② a workaround if you cannot update yet ③ the firewall configuration ④ the checklist to confirm the fix

   Below it, **Have I been hit?** lists the signs an intruder tends to leave on this kind of device and what to do if you see them.

5. **Install the update** on the device, following the vendor advisory.

6. **Let Vedette see the new version.**
   - A device that reports its own version (SNMP, osquery, Wazuh, the box itself): nothing to do. The new version is read at the next check and the findings it fixes close by themselves. For an agent you can press **I updated it: ask the agent now** on the finding.
   - A version someone typed in: press **I updated …** (with the product name) at the top of the finding, type the version it runs now, press **Save and check**. Vedette closes every finding that version fixes.

7. **Cannot patch now, or not affected?** Press **Close…** and pick what is true: Patched, Mitigated (a workaround is in place), Accept risk until a date (it reopens by itself after it), Not relevant, or False positive. Add a note for the next person.

   ![The Close dialog](images/03-mark-handled.webp)

   ① the five outcomes ② the note ③ Close 1 finding

8. **CVEs Vedette cannot decide (optional, with your own AI).** Some vendors state the affected versions only on their own pages. With an AI model (**Settings → AI**, a Preview module, your provider and your key), the box fetches the vendor's public pages for such CVEs itself and sends your AI provider the page text with the CVE and the product's name, vendor and version (never device names, addresses or users); Vedette keeps an answer only when it finds the quoted sentence on the page. Under **Settings → AI**, **Check with AI** sets whether it runs by itself after each match, how thorough it is and how many tokens it may use.
   - A finding your AI found is marked **Found by AI**; one that comes from research other Vedette boxes shared is marked **Community**. Open it to see the source page and the quote. **Reject** removes it on this box: the finding closes and the CVE is maybe affected again.
   - An AI suggestion that your software is not affected waits in **Needs review**: nothing changes until you press **Accept** (or **Reject**). Research shared by other boxes never closes a finding by itself.
   - Without an AI model, the signed shared feed of other boxes' research can still decide some of these CVEs (unless **Use the shared feed** is off under Settings → Privacy). The rest stay **Maybe affected**: check them against the vendor's advisory yourself.

## Check that it worked

- The finding moves to **Findings → Closed** and the device's count drops.
- The next periodic report lists it under "Closed this period" with who and why ([recipe 07](07-periodic-report.md)).

## Next

Get told the moment a new exploited vulnerability matches one of your devices ([recipe 04](04-alerts-email-telegram-zalo.md)).
