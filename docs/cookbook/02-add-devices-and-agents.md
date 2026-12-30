# Add your devices (and an agent on a server)

**Goal:** every device you care about is in the Devices list with its product and version, so Vedette can match exploited vulnerabilities to it.

**Time:** 5 minutes for the first devices; a few more for each agent.

## Before you start

- Setup is done ([recipe 01](01-install-and-setup.md)). Vedette already lists what its sensor hears on the network.
- For SNMP: the device's read-only community (v2c) or its v3 user.
- For the osquery agent: root or sudo on the server.

## Steps

1. **Open Assets → Devices.** Each row shows the device, its risk, IP, type and where Vedette learned it (Sources). The line under the search box says how many devices were seen in the last hour.

   ![The Devices list](images/02-devices-list.webp)

   ① Not added: new devices the sensor found ② Sensor and agents: the sensor, the agents and the scan scope ③ Add a device ④ Scan network now (when network discovery is on) ⑤ Sources: Network scan, Listening, Manual, SNMP, osquery…

2. **Add what the sensor found.** Open **Not added**. Press **Add device** on yours, or **Ignore** on a device you know but need not watch (it moves to the ignored list). A device you do not recognise can be removed from the list (**More → Remove from list** on its page). Removing deletes it and what Vedette knows about it, and nothing keeps it out: if it is seen again, it comes back under **Not added** as a new device. For a device that is still on your network and that you do not want to watch, use **Ignore** instead. **Add all** takes them all.

   ![The Not added tab](images/02-to-review.webp)

   ① Add all ② the two choices on one device ③ Notify me about new devices, through your alert channels

3. **Add a device by hand** (a firewall, a NAS, anything the sensor cannot identify): **Add a device → Manual**. Enter the IP address or host name, type the product (for example "fortigate 60f") and pick it from the list, and add the version if you know it. Press **Add**.

   ![The Add a device dialog, Manual](images/02-add-manual.webp)

   ① the five ways: Manual, SNMP, osquery, Wazuh, CSV import ② the product it runs ③ the version: alerts are more precise with it ④ Add

4. **Let a switch, router or printer report its own model and firmware: SNMP.** **Add a device → SNMP**. Enter the IP, pick the product, choose v2c or v3 and enter the community or user. Press **Add device and turn SNMP on**.

   ![The Add a device dialog, SNMP](images/02-add-snmp.webp)

   ① Copy from another device reuses settings you already entered ② v2c sends the community in clear text: use v3 when the device supports it ③ when Vedette asks: in the scan window and on Check now ④ Add device and turn SNMP on

5. **Install the osquery agent on a Linux or Windows server.** **Add a device → osquery**. If the Agents module is off, press **Turn on Agents** in the dialog. Pick the operating system: the dialog creates the token and the install command for it. Copy the token somewhere safe (it is shown once), then copy the one-line command and run it as root on the server.

   ![The osquery install command](images/02-add-osquery.webp)

   ① the operating system ② the token, shown once ③ the address the agent will call: change it in Settings → Box network if it is wrong ④ the one-line install command, with the script's SHA-256 under it

   Each time you open this dialog it makes a new token; the Agents tab shows when it expires and removes the unused ones. To remove osquery from a server later, open **Remove osquery later** in the same dialog.

6. **Many devices at once:** **Add a device → CSV import → Download sample file**, fill it in Excel and choose it (up to 500 rows, 200 KB).

7. **Already run Wazuh?** **Add a device → Wazuh** shows how to create a read-only API user; Vedette then reads the software Wazuh knows.

## What Vedette does with a device you add

When network scanning is on, Vedette checks a device right after you add it, then in its automatic scans, however you added it. A device of a fragile kind, such as a printer or a camera, is scanned once, gently, and not again after that. To keep one device out, untick **Scan this device automatically** in the dialog, or turn **Scan automatically** off on its page later.

## Check that it worked

- The device appears in **Devices** with its product and version, and SNMP or osquery under **Sources**.
- Each device says where its check stands: **Waiting for data** while Vedette loads its vulnerability data for the first time, right after setup, **Checking**, then checked, or **Can't check yet** with what is missing (most often a version).
- A printer, and a device that announces itself on the network (UPnP), has its firmware version read by Vedette once a day, with no setting to change. An admin can turn this off for one device: the **Firmware read** row of its **Sources** tab.
- For an agent: **Devices → Sensor and agents → Agents** lists the machine under **Machines with an agent**, with the token it used; a token no machine has used yet is under **Waiting for a machine**. An agent asks the box for its settings every 5 minutes and counts as quiet after three missed calls.

  ![The Agents view](images/02-agents.webp)

  ① Agents ② the tokens that no machine has used yet: who made them and when they expire ③ Remove unused tokens ④ the machines that report through an agent

## Next

Vedette now matches exploited vulnerabilities to these devices: read what it found ([recipe 03](03-read-and-fix-a-finding.md)).
