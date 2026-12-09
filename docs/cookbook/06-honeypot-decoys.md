# Set a trap for intruders (decoy machines and honey tokens)

**Goal:** fake machines and bait files on your network. Nobody has a reason to touch them, so anyone who does raises an alert, with almost no false alarms.

**Time:** 10 minutes.

## Before you start

- **Settings → Modules → Traps** is on (a Preview module; no setup bundle turns it on).
- One free IP address per decoy machine, outside your DHCP pool.
- An alert channel works ([recipe 04](04-alerts-email-telegram-zalo.md)).

## Steps

1. **Open Detect → Traps.** The line under the title says how many decoy machines (Trap IPs) listen and how often the traps were hit in 7 days. Connections from the Vedette box itself are always ignored.

   ![The Traps page](images/06-honeypot.webp)

   ① how many Trap IPs listen, and the recent hits ② the tabs: Traps (the Trap IPs and their Services), Bait tokens, Hits ③ Services: the ports the traps answer on, with a test for each

2. **Add a decoy machine:** on the **Traps** tab, press **Add one** under the Trap IPs (it suggests types from your own devices) or **Add a Trap IP**. The suggestions read "You have 3 Windows file server devices, so an attacker expects to find them".

   ![The Trap IPs tab](images/06-trap-ips.webp)

   ① suggestions from your own devices ② Add a Trap IP (the list above shows each Trap IP with its status and a switch)

3. **Describe it:** pick what it **Looks like** (Windows file server, NAS, printer, camera, Linux server, SQL Server), give it a name (up to 15 characters), an address (Vedette lists addresses no device has used), a vendor (the start of its MAC address, so a scanner guesses that maker) and the services it answers on. Press **Add Trap IP**.

   ![The Add a Trap IP dialog](images/06-add-trap.webp)

   ① Looks like ② Name ③ Address ④ Vendor ⑤ Services: it answers only on these ports

4. **Plant bait:** tab **Bait tokens**, then **Add a bait token**. Turn on the ready-made ones with their switch (the tab lists the tokens you have, with **How to plant** and **Test token** on each):
   - **Files on the decoy's share** (payroll spreadsheet, password list, network diagram, VPN guide…): the file is put on the decoy file server's share, and opening it raises an alert. Nothing to copy.
   - **Fake accounts on the decoy's services** (old admin account, backup service account…): the box makes a user name and password; a sign-in with that user name on any Trap IP raises an alert. Save them where an intruder would look, such as a password manager or a script, never as a real account.
   - **Links** (internal wiki, router admin, backup console bookmarks): the box makes a link; paste it where someone will find it.

   For anything else, press **Create custom token** under Custom: start from a preset, choose the type (decoy file, fake credentials or link), the name and where you will plant it, and press **Create token**. Each token then says how to plant it and what triggers it.

   ![The Bait tokens tab](images/06-add-token.webp)

   ① a decoy file on the share ② fake credentials ③ Create custom token

5. **Test the trap:** on the **Traps** tab, under **Services**, press **Test** on a listening service. Vedette records a test hit and sends a test alert through your channels.

   ![A test hit and its message](images/06-test-trap.webp)

   ① Test ② the result: which channels the test alert went to

## Check that it worked

- The test alert arrives on your phone or mailbox.
- **Hits** lists every touch, newest first, with the trap, the source address and device, and what the visitor tried.

  ![The Hits tab](images/06-hits.webp)

  ① one hit: when, which service and trap, from which device, what it did

- For a real check, connect to a Trap IP from another computer (for example `ssh <trap IP>` on a trap with SSH): a hit and an incident appear and an alert goes out.

## Next

Hits and incidents are counted in the periodic report ([recipe 07](07-periodic-report.md)).
