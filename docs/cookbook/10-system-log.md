# See what stopped working in Vedette, and who changed what

**Goal:** know when a part of Vedette itself stops working (a backup, a sensor, a log source, a scan), and find who changed a setting and from which address.

**Time:** 5 minutes.

## Before you start

- Any account can see the open problems and their history. The audit log, the technical lines and the CSV export are for admins.
- To get a message instead of having to look, set up a channel first ([recipe 04](04-alerts-email-telegram-zalo.md)).

## Part A: what is wrong now

1. **Open Settings → System log.** The tab **Problems** lists what is wrong now under **Open now**, the worst first, with its level and since when. "Nothing is wrong." means that the checks ran and found nothing; the line under the title says when they last ran.

   ![The Problems tab of the system log](images/10-system-log.webp)

   ① the three tabs ② what is wrong now ③ show what a problem means and what to do ④ open the page where you fix it ⑤ its incident

2. **Open a problem** with the arrow at the start of its row. It says what the problem means for you and what to do.

3. **Fix the cause.** There is nothing to tick afterwards: Vedette checks about once a minute and closes the problem when it works again. **History** below keeps what has ended for a year, with how it ended; filter it by level, area or day.

A short interruption is not reported: most problems have to last some minutes first. A log source counts as silent only when it normally sends all day. For 30 minutes after an update or a restore, nothing new is reported.

## Part B: choose what sends a message

1. **Open Settings → Alert channels** and go to **What sends an alert**.

2. **Set Vedette's own problems.** The standard setting sends High and Critical. **Which problems are at each level** lists them, so you can see what a lower level would add. Each channel also has its own minimum level: a message goes out only when both allow it.

Vedette tells you once when a problem starts, again if it gets worse, and once when it is solved ("Solved: …"), on the channels that got the problem.

## Part C: a problem you already know about

1. **Open the incident:** **Incident** in the row of the problem, or **Incidents** with the filter **Vedette problems**.

2. **Press Acknowledge.** It stops counting as new. You hear about it again only if it gets worse or when it is solved: it closes by itself when it works again, and a new failure warns again.

## Part D: who changed what

1. **Open Settings → System log → Audit log.** Each line says who did what, when, to what, from which address and how (web, single sign-on, API token, approval, command line). Refused requests and failed sign-ins are there too.

2. **Filter** by person, kind of action, address or day. **Show the system's own** adds what Vedette did by itself.

The box keeps the lines of the last 365 days, at most 200,000. Lines written before this version have no address.

## Check that it worked

- **Settings → System log** says when the checks last ran: a few minutes ago at most.
- The audit log's newest lines are your own, with the address of the computer you use.

## What it cannot tell you

A box that is switched off, or cut off from the network, cannot send anything. Watch its address (`https://<box>:8443`) from another monitoring tool if you need to know that too.

## Next

Send the summary to your management every month ([recipe 07](07-periodic-report.md)), or back the box up ([recipe 08](08-updates-backup-restore.md)).
