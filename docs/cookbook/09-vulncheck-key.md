# Get a free VulnCheck key

**Goal:** Vedette also warns you about vulnerabilities VulnCheck has seen exploited, often before CISA lists them.

**Time:** 5 minutes, plus up to 30 minutes before VulnCheck accepts a new key.

## Before you start

- An admin account in Vedette.
- An email address you can read now, or a Google account.
- The account is yours, with VulnCheck: each Vedette box uses its owner's own key. The Community account is free.

## Part A: create the account and the key

1. **Open VulnCheck.** Go to [console.vulncheck.com](https://console.vulncheck.com). The same page signs you in and creates a new account.

2. **Create the account.** Continue with **Google**, or enter your email address and continue with an email magic link: VulnCheck sends you a message, and the link in it signs you in.

3. **Open the tokens page.** In VulnCheck, open your user menu at the top right and choose **Tokens & SSH Keys**, or go to [vulncheck.com/settings/tokens](https://vulncheck.com/settings/tokens).

4. **Create the token.** Press **Create Token**, give it a label you will recognise, for example "Vedette", and create it.

5. **Copy the token now.** VulnCheck shows it only this once. If you lose it, remove it on the same page and create another one.

The token is a password: do not send it by email or chat.

## Part B: give the key to Vedette

1. **Open the feed.** Go to **Settings → Threat data**. In the row of **VulnCheck KEV**, press **Off: add your VulnCheck API key**. During the first setup, press **Add VulnCheck key** on the optional last step instead: it opens the same form.

2. **Paste and save.** Paste the token in **VulnCheck API key** and press **Save**. This turns the feed on, and the box fetches the list at once.

   ![The VulnCheck KEV settings](images/09-vulncheck-form.webp)

   ① VulnCheck API key ② How to get a free key (this guide) ③ Save

Vedette stores the key encrypted and shows only its last 4 characters. It is sent only to api.vulncheck.com, to download the list.

## Check that it worked

- In **Settings → Threat data**, **VulnCheck KEV** is on, shows when it was last fetched, and has a number of records.
- A vulnerability from this list is named **VulnCheck KEV** wherever Vedette shows it.

## If it does not work

| What you see | What to do |
| --- | --- |
| "VulnCheck did not accept the API key" just after you created it | Wait up to 30 minutes: VulnCheck can take that long to recognise a new token. Then open **VulnCheck KEV** and press **Fetch now**. |
| The same message later | The token was removed or has expired (VulnCheck expires a token nobody has used for 30 days, for example while the box was off). Create a new one and save it in the same place. |
| "VulnCheck is limiting the requests of this API key" | Nothing to do: Vedette keeps the list it has and tries again later. |

To stop using the feed, open its settings and press **Remove key**: the feed turns off and its list is deleted. Then remove the token in VulnCheck too.

## Next

Read what the box found and fix it ([recipe 03](03-read-and-fix-a-finding.md)).
