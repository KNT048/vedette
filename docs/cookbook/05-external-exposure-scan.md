# Check what your company exposes to the Internet

**Goal:** see which services and known exploited vulnerabilities are reachable on your public IP or domain, the way an attacker sees them.

**Time:** a few minutes to set up; a scan runs on its own.

## Before you start

- The **External exposure** module is on (Mid-size bundle, or Settings → Modules).
- You own the IP or domain and are allowed to test it in depth. An address your provider shares between customers (carrier-grade NAT) is not yours to test: ask your provider first.
- The first scan of a target needs an admin with two-step sign-in turned on (**My account → Sign-in and two-step**): that scan records who confirmed the ownership and the authorization.

## Steps

1. **Open Assets → External exposure.** The box adds its own public IP by itself: its ownership is verified because the box reaches the Internet through it.

   ![The External exposure targets](images/05-exposure.webp)

   ① the box's own IP, ownership verified ② a target that still needs its ownership proof ③ Add target ④ Settings: automatic detection of the box's public IPs, and OpenVAS (on by default once a target's testing terms are accepted; **Turn off OpenVAS** there)

2. **Add a domain or another public IP:** **Add target**, choose **Domain** or **Public IP**, choose what to scan (the name and every name found under it, only this name, or the names you choose) and press **Add**.

   ![The Add a target dialog](images/05-add-target.webp)

   ① Domain or Public IP ② what to scan

3. **Prove that it is yours.** Open the target, tab **Ownership**. For a domain, add the TXT record it shows at your DNS provider and press **Check**. For an IP, serve the token file on it or set a reverse DNS name, as the tab explains.

   ![The Ownership tab of a domain](images/05-prove-ownership.webp)

   ① Ownership ② the proof this target needs ③ the TXT record to add ④ Check

4. **Scan it.** Once the target is verified, press **Deep scan now**. Every scan is a deep scan (every TCP port, service versions, safe checks, web scanning and OpenVAS when it is on), and a scan you start also runs the risky checks. The first time, Vedette shows the sentence you confirm (that your company owns the target and that you may scan it) and keeps who confirmed it and when; press **Confirm and scan**. Later deep scans ask once more before they start, because a deep scan can load the router or firewall in front of the target: press **Start deep scan**.

   ![A target page](images/05-target.webp)

   ① Deep scan now ② the last scan and its state ③ the ⋯ menu: Deep scan settings, Stop scanning this target, Delete ④ the tabs: Issues, Services, Names (for a domain), Scans, Ownership ⑤ the schedule, on the Scans tab

   The box also scans each target by itself on a schedule: On the **Scans** tab, **Schedule → Change** sets how often and when. Scheduled scans never run the risky checks. **Stop scanning this target** (in the ⋯ menu) turns both off for a target without removing it.

5. **Choose how hard it may hit** (optional): **Deep scan settings** in the ⋯ menu of the target. Turn off a group of checks for a production router, a fragile device or a site with a delete link, slow it down with **Gentle**, and list ports or web paths no scan engine may touch. Tick **Email the report after each scan** to have each scan's report mailed to the email channel's recipients (the email channel must be on, [recipe 04](04-alerts-email-telegram-zalo.md)). Press **Save settings**.

   ![The Deep scan settings dialog](images/05-deep-settings.webp)

   ① a group of checks: denial of service is off unless you turn it on ② Speed ③ ports to skip ④ Email the report after each scan ⑤ Save settings

6. **Testing terms:** adding a target accepts its testing terms by default, shown on tab **Ownership → Testing terms (deep scan)**. Every scan of it is a deep scan, and a scan you start also runs the risky checks (denial of service when you turned it on, password guessing, default passwords, exploit checks that may change data), which can slow or crash a service or lock an account. To withdraw the terms, an administrator presses **Withdraw**, which removes the target. Add a target only if you can accept that.

   ![The testing terms of a target](images/05-testing-terms.webp)

   ① accepted by default ② Withdraw, which removes the target

## Check that it worked

- **Scans** lists each run with who started it, its depth, its state and its result. A run that could not test everything ends **Partly done** and says why (for example a firewall that blocked the box's public IP: allow it in the site's WAF or firewall during scans).
- **Open the run** shows its steps and, at the head of the page, the scan's **Report**: what is newly open or closed since the previous scan and the new issues.
- **Services** lists the open ports and versions; **Issues** lists what is exposed, with its severity and **Close…**.
- An issue whose CVE is exploited in the wild also shows on **Home** (the **Public addresses** tile, and the headline when it is the most urgent work) and in **Findings → Open**, where the target is a group of its own with an **External** badge. Its row opens the issue on the target page, where you handle it.
- On a WordPress site the scan also reads the versions of WordPress and of the plugins and themes named on an exploited-vulnerability list; each one it matches is an issue that names the file it read.
- The exposure page's counters show the open services, open issues and the time of the last scan.

## Next

Exposed issues show up in the periodic report too ([recipe 07](07-periodic-report.md)).
