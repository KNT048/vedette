# Keep Vedette up to date, back it up, restore it

**Goal:** the box runs the newest signed Vedette on a patched operating system, you can go back (roll back or restore) if something goes wrong, and its logs never fill the disk.

**Time:** 5 minutes, plus about 4 minutes per Vedette update.

## Before you start

- An admin account.
- For a restore: your password (and your two-step code if you use two-step sign-in).

## Part A: updates

1. **Open Settings → Updates.** Four tabs: **Vedette** (the Vedette software and its content packs), **Operating system** (the box's own system), **Packages managed** (the tools Vedette installs and pins itself) and **Settings** (channel, update method and history). A tab shows a badge when something waits.

2. **Operating system** tab: security updates install by themselves every day; the box never restarts itself. When it shows **Reboot required**, press **Reboot now** or **Schedule reboot**. To keep automatic work to quiet hours, choose **Only in a window**, the days and times, and **Save window**: automatic Vedette updates and scheduled reboots then happen only in it.

   ![The Operating system tab of Updates](images/08-updates-os.webp)

   ① the Operating system tab, with what waits ② Check for OS updates ③ automatic security updates ④ the maintenance window ⑤ Install security updates

3. **Settings** tab: choose the **Software channel** and the **Update method**. **Stable** (recommended) gets the released versions. **Beta** gets test builds only, when there are any, and is not offered the stable releases: use it on a test box only. **Manual**: the box tells you about a new build and you press Update. **Automatic**: it installs a new build in the maintenance window. **Update history** lists every change and who made it.

   ![The Settings tab of Updates](images/08-updates-settings.webp)

   ① Settings ② Software channel: Stable or Beta ③ Update method: Manual or Automatic ④ Update history

4. **Vedette** tab: press **Check for Vedette releases**. A new version shows in **Versions in use** with its notes and an **Update** button. **Vedette security advisories** lists the known vulnerabilities in Vedette itself and the version that fixes each; a red notice at the top says when one affects the build you run.

   ![The Vedette tab of Updates](images/08-updates-vedette.webp)

   ① Check for Vedette releases ② Update ③ Back to the previous version ④ Vedette security advisories

5. **Update:** press **Update** and read the dialog: every part of Vedette restarts, it takes about 4 minutes, the page reconnects by itself, a running scan stops, and the database is backed up first. Press **Update to …**. If the new version does not start, the box goes back to the one before by itself.

   ![The update dialog](images/08-update-dialog.webp)

   ① how long it takes and what stops ② the backup made first, which makes the rollback possible ③ Update to the new version

6. **Roll back** if the new version misbehaves: **Versions in use → Back to …** on the Vedette software row. The box then switches to manual updates. If the release changed the data format, the dialog says that data written since the update is lost, and asks you to accept it.

## Part B: backup and restore

1. **Open Settings → Data and backups.** The box backs itself up every day and keeps the last 7 scheduled copies (**Scheduled backups**; **Change** sets the time, **Run now** makes one at once). If a scheduled backup fails, the alert channels are told. **Download backup** makes a new backup, keeps a copy on the box (listed as Manual) and saves it on your computer. The box also keeps a backup before every Vedette update, operating system update and restore.

   ![The Data page](images/08-data.webp)

   ① Download backup ② Download decryption key ③ Scheduled backups ④ Backups on this box ⑤ Restore ⑥ Restore from a file

   Backups on the box sit on the same disk as the data: a disk failure or a lost box takes them too. Download one regularly and keep it somewhere else.

2. **Give the backup a password** (recommended). The file then also carries the decryption key: on a new box every saved secret (AI and feed keys, alert channel passwords, tokens) and two-step sign-in come back. Keep the password in a password manager, apart from the file: a lost password cannot be recovered.

   ![The Download backup dialog](images/08-download-backup.webp)

   ① protect the file with a password ② the backup password ③ a lost password cannot be recovered

   A backup downloaded without a password needs the separate key file (**Download decryption key**) to bring the secrets back on another box.

3. **Restore on the same box:** **Backups on this box → Restore** on a row (or **Restore from a file** for a backup you downloaded). Everything written since that backup is replaced; the box first keeps a "Before restore" copy so you can go back. Enter your password, tick that you understand, press **Restore**. Vedette restarts and the page reconnects by itself.

   ![The Restore dialog](images/08-restore.webp)

   ① the copy kept before the restore ② your password ③ the confirmation ④ Restore

4. **Move to a new box:** install Vedette on the new machine ([recipe 01](01-install-and-setup.md)). On the wizard's Organization step choose **Restore from a backup**, enter the setup code, choose the backup file and enter its password (or add the key file), press **Check the backup**, then **Restore**. Sign in with your password from the old box.

## Part C: keep the disk from filling up (Logs module)

When the **Logs** module (a Preview module) receives syslog from your devices, set how much each source keeps: **Detect → Logs → Settings**.

1. In the row of a source, press **Change** under **Saved logs**. Turn **Save logs** off when you only want Vedette to read the lines (bad destinations, new log types and alerts keep working). With it on, **Keep for** sets the time, from 24 hours to 180 days, and **Storage limit** the space in GB (empty: no limit). The oldest lines of that source go at the time or the size, whichever comes first; the dialog says so before it saves when that deletes lines now.
2. The mirror port (SPAN) is a source too. Its logs are not saved until you turn that on.
3. The last line of the page is the limit all sources share. **Automatic** is 70% of the space there is for logs; press **Change** to set less. Past it the source that keeps the most loses its oldest lines first.
4. Whatever you choose, the logs leave part of the disk free (10%, at least 5 GB, at most 20 GB): past that the oldest lines are deleted and the admins get one alert. If the disk fills for other reasons, the box keeps the newest 0.5 GB of logs and stops storing new lines until space is freed, and says so on the page.

## Check that it worked

- After an update: **Updates → Settings tab → Update history** lists the change and who made it, **Versions in use** shows the new version with Signature "Valid", and the sidebar shows the version you run.
- Scheduled backups: **Settings → Data and backups** shows the last scheduled backup and its size, and a Scheduled row a day under **Backups on this box**.
- After a restore: the page says the backup was restored and a new "Before restore" row appears under **Backups on this box**.
