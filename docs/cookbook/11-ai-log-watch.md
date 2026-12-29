# Let your AI watch the logs, and read what it says

**Goal:** have your own AI model read what your devices log, tell you when something needs you, and say what the evidence of an incident is.

**Time:** about 15 minutes, plus the test of the model.

## Before you start

- The **Logs** module is on and at least one device sends its logs to the box (**Logs → Sources**), with its lines saved.
- You have an AI model: an account and key at a provider, or a model on a machine inside your network.
- You are an admin. Operators can press **Look now** and **Check now**; everyone who signs in can read the notes.

The fixed rules of Vedette raise what they recognise without any AI. The AI looks for what they cannot see. It only reads: it never acts on a device, never closes, lowers or silences anything, and never says that something is fine.

## Part A: choose the model

1. **Add a model** in **Settings → AI**, tab **Models**. Before a model in the cloud is saved, you tick that you know where the data goes, log lines included.

2. **Go to AI on your logs** on the same tab. The switch **Let the AI read log lines** is on unless you turn it off.

   ![The AI on your logs settings](images/11-ai-settings.webp)

   ① the switch ② the models that read your lines and how their test went ③ **Test again** ④ about what watching takes

3. **Wait for the test.** Before a model watches or checks, the box runs it on made-up lines that ship with Vedette: some break-ins it must call, and some odd but ordinary days it must leave alone. None of your lines is in it.

A box that already had a model before this feature shows one notice after the update, with **Turn off** and **OK**.

## Which models are good enough

The test decides, not the name of the model. It says one of these:

| Test says | What it means | What to do |
| --- | --- | --- |
| Passed | It called the break-ins and left the ordinary days alone. | Nothing. |
| Not good enough | It missed break-ins or called ordinary days. | Choose a stronger model. Small, cheap models often fail. |
| Too slow | A full look takes too long. | Choose a faster model or a faster machine. |
| Reads too little | It cannot take in at least 32,000 tokens at once. | Raise the context size of your model server, or choose another model. |

A model that did not pass neither watches nor checks. The rules go on as before.

## Part B: read the notes of the AI watch

1. **Open Logs** and choose **AI watch**.

   ![The notes of the AI watch](images/11-ai-watch.webp)

   ① what the watch did last, or why it is not watching ② **Look now** ③ a note ④ the lines it rests on

2. **Read the state line first.** "Last look 14:05: 6 new messages read, nobody needed" says what was read, not that all is well. **Not watching** gives the reason and the way out.

3. **Read a note.** Each says when it looked, at which devices, and one of **Needs you now**, **Look today** or **Nobody needed**, with a sentence, the harmless explanation the AI sees and what it did not check. Open its lines and judge them yourself.

The watch looks when something new shows up, at least once on a day when people signed in or changed something, and at most 8 times a day. With a small budget it looks less often; once the watch has used its share of the month it stops until the budget renews, and the state line says so. **Look now** looks at once.

## Part C: an incident and its AI check

1. **Open an incident** that comes from your logs.

   ![An incident with its AI check](images/11-incident-check.webp)

   ① the verdict and when, under the title ② the question, when there is one ③ the **AI check** block

2. **Read the verdict.** It is **Attack**, **Probably an attack** or **Cannot tell**. **Cannot tell** can come with "It found nothing that shows an attack. That does not prove there was none." Behind **Why the AI says this** are the points, the lines of each, and what was not checked. **What to do** stays the box's own list.

3. **Mind the time.** When more happened after the check, the block says how many things, and the verdict is greyed until the next check. **Check now** runs one at once.

4. **Answer an incident the AI opened.** Its title says **(noticed by the AI)**: no fixed rule confirms it. **Yes, it is expected** closes it, and the AI does not bring it up again for 90 days; you can take that back under **Logs → Activity → Remembered answers**. **No, it is not** makes it critical and shows what to do now. **Not sure** gives you a text for your IT provider and leaves the question open.

A call of **now** is read a second time before it is raised. It is sent to your alert channels when that second look agrees, when it cannot be made, or when a line tried to tell the AI what to say. **Look today** puts an incident in the list without sending it. In a day the watch opens at most 5 high incidents and 3 medium ones.

## Part D: ask about your logs

In **Ask AI**, ask for example "Who signed in to the firewall from outside this week?". The answer comes with a table the box built and names the lines it used. For a question that needs a calculation ("how often does this repeat?", "when was this account first seen?"), the model writes one database query over all the matching lines; the query is in the details of the answer. After a question has read lines, that conversation offers no button to approve or resolve anything.

## Part E: teach Vedette a device it does not know

Vedette reads sign-ins and changes of the device types in its list. Any other device can be learned from its own lines, and you write nothing.

1. **Add the device** in **Logs → Sources** as **Other device (standard syslog)**, with its lines saved.

2. **Give it a day.** Once the device has sent at least 50 lines and has been sending for a day, Vedette looks at them by itself. To help it, sign in on the device with a wrong password, open what Vedette reads from it (the words under its name in the list) and choose **Learn now**.

3. **Check what it learned.** Logs and Home say **Vedette learned how to read** your device; choose **Check it**. Each card is one kind of line, with a real one of yours: is that the person, is that where they came from, was it accepted or refused? Untick what is wrong and choose **Use**. Nothing is used before you do.

From then on sign-ins and new accounts of that device show under **Activity** and can open an incident. **Stop using** takes it back.

When the lines look like those of a device type Vedette knows, it says that first and offers **Read them as** that type. This needs no AI.

## What it costs

Vedette charges nothing; your provider charges for the tokens. A model on your own machine costs no tokens at a provider.

- The watch, with learning a device, uses at most 45 % of the monthly budget and the check at most 15 %. These shares hold what the box does by itself, the test of the model included. What you start yourself (**Look now**, **Check now**, **Learn now**, at most 6 of these an hour, and **Test again**) counts against the month, not against the shares. The budget is in **Settings → AI**, tab **Budgets and limits**: 12,000,000 tokens on a new box, 6,000,000 on a box that already had a model.
- **AI on your logs** shows about how many looks a day your budget allows and how many tokens a month that is.
- The test takes about 60,000 to 100,000 tokens for each model, more when a case it gets wrong is run again.
- Set a spending limit at your provider as well: Vedette counts tokens, not money.

## What is sent, and how to keep it inside

Lines of your devices' logs go to the model: addresses, account names, device names and what people did. Passwords, keys and tokens are masked as well as the box can, which is best effort; names, email addresses and IP addresses are not masked. **Settings → Privacy**, row 3, says all of it.

- **Keep lines inside your network:** turn on **Logs and device data go only to models inside your network** in **Settings → AI** and give the jobs a model inside your network.
- **Send none:** turn off **Let the AI read log lines**. No watch, no check, and Ask AI reads no line.

## What it cannot tell you

- It can be wrong in both directions. Open the lines before you act.
- Finding nothing proves nothing: it reads a part of what was logged, and a device that logs little shows little.
- Lines are written by devices and by whoever reaches them. A line can try to tell the AI what to say; the note says so when one does, and the box checks what the AI names against the lines.

## Check that it worked

- **Settings → AI**, **AI on your logs**: the test of your model says **Passed**.
- **Logs → AI watch**: the state line has a recent **Last look**, or press **Look now** and a note appears.
- If the watch should run and cannot, **Settings → System log** lists it with the reason.

## Next

Get told on your phone when an incident is raised ([recipe 04](04-alerts-email-telegram-zalo.md)), or see what stopped working in the box itself ([recipe 10](10-system-log.md)).
