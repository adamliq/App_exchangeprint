# Exchangeprint for Splunk

Exchangeprint looks at the message trace your Exchange Online tenant sends to Splunk and finds the
senders, sender domains, source networks and mailboxes that do not behave like the rest. For each
of them it builds activity sessions (whom does it write to, about what, how fast, and what did
Exchange do with it), describes every session as a fingerprint, and compares it with a baseline of
normal behaviour. It flags sessions unlike anything before (**OUTLIER**), near-identical sessions
of several entities (**CLUSTER**), sessions that match a known attack pattern (**PATTERN**) and
sessions that belong to a campaign (**CAMPAIGN**), and shows the kill chain that the mail flow
suggests.

All of this runs **in your browser**. Splunk runs only the searches that turn each event into a
short row; the analysis runs in the browser tab, in a worker started from this app's own files.
Nothing is sent anywhere else.

## What the data can and cannot say

Message trace has one row per recipient: sender, recipient, subject, status, addresses, size and
time. It has no authentication results, attachments, links, message text or sign-ins. So:

* the sender is the envelope sender **as claimed**: spoofing is suspected, never confirmed;
* "delivered" means delivered by Exchange, **possibly to Junk**. It does not say that anyone read it;
* "failed" mixes bounces, malware filtering, transport rules and data loss prevention;
* every kill chain is inferred from mail flow alone.

The thresholds are this app's own defaults, set on synthetic mail. You can change them in Settings.

**Status.** The app has not been run in a live Splunk yet: its searches were tested against a mock of the
Splunk REST API, and its detection on synthetic mail only. Expect to tune it.

## Requirements

* Splunk Cloud Platform, or Splunk Enterprise 10.4 or later. On 9.1 to 10.3 use the classic view (below);
  that has not been tested.
* The **Splunk Add-on for Microsoft Office 365** with a message trace input. Both of its shapes are
  read: `o365:graph:messagetrace` (worldwide tenants) and `o365:reporting:messagetrace` (GCC, GCC High).
* Microsoft Edge or Google Chrome 120 or later.
* The `search` capability and read access to the index that holds the events.

## Installing

Install the `.spl` from *Apps > Manage Apps > Install app from file* (or *Upload App*). The app has
no setup page, inputs, indexes, saved searches, KV store or server-side code.

If the page stays empty on your Splunk version, open *Exchangeprint (classic)*: the same app inside
a Simple XML dashboard.

## Pointing it at your data

The searches use two macros. Change them in *Settings > Advanced search > Search macros* (app
`exchangeprint`); that needs the role `admin` or `sc_admin`:

| Macro | Default | Change it to |
|---|---|---|
| `exchangeprint_index` | `(index=o365 OR index=main)` | the index that holds your message trace |
| `exchangeprint_sourcetype` | `sourcetype IN ("o365:reporting:messagetrace", "o365:graph:messagetrace", "ms:o365:reporting:messagetrace")` | your sourcetype, if it differs |

The other macros (`exchangeprint_base`, `exchangeprint_census`, `exchangeprint_rows`, and for the analysis of one
address `exchangeprint_source`, `exchangeprint_columns` and `exchangeprint_end`) are generated and should not be edited.

## Using it

1. Open **Settings** and enter your own mail domains. The direction of every message depends on them.
   If you leave the list empty they are guessed from the traffic, and the page asks you to confirm them.
   The baseline is learned with them, so rebuild it after a change.
2. Open **Data**. Keep the suggested 14 days or pick another baseline window, two weeks or more of ordinary
   traffic, and build the baseline. Then use *Check the threshold* and apply the suggestion.
3. Pick a live window (yesterday is suggested) and analyse it.
4. Read **Overview** and **Anomalies**, then **Campaigns**, **Threat senders**, **Threat IPs** and **Mailboxes**.
   **Investigate** shows everything the open report knows about one address, domain or network.

**Threat IPs** has one row per source address (`FromIP`) of the window, with the share of its messages that belongs
to findings. The risk shown is that of the worst finding of a sender that used the address. **Do not block an address
marked *Shared***: it is a Microsoft 365 address, or many sender domains use it, so blocking it stops innocent mail.
*Free-mail?* is a similar caution, and not every shared service is recognised. The address is the last host that handed
the mail over, which can be a relay, and it is missing or private for part of the mail.

**Analyse one IP.** To see what an address sent over weeks or months, use the *Analyse one IP* card on **Data**, or *Analyse this IP over a
longer window* in **Investigate** and **Threat IPs**. It takes up to 16 addresses or ranges (IPv4 /16, IPv6 /48 or narrower)
and a window, and Splunk sends only their mail. The result is compared with the baseline, or with nothing if you untick *Use the baseline*, and never
changes it. A banner on every tab says what the run covers, and *Back to the full run* returns to the earlier results. Bear in mind:

* it matches the source address (`FromIP`) only; mail recorded without one cannot be found;
* clusters, whole networks, replies to suspect mail, forwarding and what the mailboxes did afterwards need everybody's mail. They are marked
  *not evaluated*, so an empty list is not an all-clear;
* a sender that also uses other addresses appears only with its mail from this one, and can look better or worse than it is;
* without a baseline nothing is called new or unusual. Fill in your own domains first.

**Varied or changing wording.** The pattern *Suspected adaptive phishing* marks new senders who word one lure differently for nearly every
recipient, or whose mail gets through after a block because the wording, address, domain or network changed. Choose it in the filter of
**Anomalies**; the side panel shows the wordings and what changed. Bear in mind:

* **AI involvement is unconfirmed.** Message trace has no message text, so nobody can tell from it who or what wrote a mail. Templates or a
  person leave the same trace, and honest senders use AI too;
* ticket systems, code hosting and ordinary sales mail were not flagged in the synthetic tests, but a new sender whose honest subjects are
  about payments, salaries or passwords can be, usually as suspicious. Check it, then use the allow-list;
* fewer than 6 wordings or mailboxes, known senders that were hijacked, and most lures in other languages are missed. With `subject_mode`
  set to `none` it is not evaluated;
* in *Analyse one IP*, a change after a block shows only when all addresses of the group are in the run.

A baseline from version 0.1.1 can stay: it need not be rebuilt for this.

To watch for IP addresses you know to be hostile, open **Settings**, *Threat list*, and paste them one per line: single
addresses (`203.0.113.5`), networks (`198.51.100.0/24`, `2001:db8:9::/48`), mail addresses or domains. Save and analyse
again; the baseline can stay. Mail from them always counts as a finding. Do not list a shared address: everybody who
uses it would be flagged. The app fetches no threat feed.

Every day, analyse the day before with *Add its sessions that were not flagged to the baseline* ticked: the
baseline stays current and campaigns are followed over several days.

A window with more events than the row limit (1 000 000) is refused before anything is fetched, and
the page offers a shorter window or a higher limit. If a part of the window arrives incomplete (cut off,
fewer events than Splunk counted, or a search job that reports missing results), it is fetched again; after
three tries the run stops with an error. A result that is known to be partial is never analysed.

If `_time` and `Received` differ by more than 24 hours, a warning says that mail may be missing.

You can also drop files on the Data tab: message trace exports (CSV, NDJSON or JSON, gzipped or
not), a saved baseline (`state.json.gz`, the same file the command line uses) or a report.

## Privacy

* The browser receives the message time, tenant, message and trace ids, sender, recipient, subject,
  status, addresses and size. Subjects can be sensitive. The engine keeps only a redacted form;
  with `subject_mode` set to `none` it keeps no subject text at all.
* The baseline and the settings are kept in this browser profile (IndexedDB), under your Splunk user
  name. Browser storage is shared by everyone who uses the same browser profile, so it is not an
  access boundary. Clear it in Settings, or use a private window on a shared computer.
* When the app falls back to search jobs, the rows also sit in the job's results on the search head
  until the job is deleted or expires (15 minutes).
* The app makes no network calls except to this Splunk site, and calls no AI service: "Copy LLM
  prompt" only copies text.

## Troubleshooting

* *No message trace events in this window*: check the two macros and the window.
* *The search did not return the expected columns*: someone edited `exchangeprint_rows` or, for one address,
  `exchangeprint_source`, `exchangeprint_columns` or `exchangeprint_end`; remove the local copy of the macro.
* *No message trace rows with this source address*: the address sent nothing in the window, or its mail was recorded without a source address.
  Try a longer window, or search for the sender.
* *HTTP 401 or 403*: the Splunk session has expired; log in again and reload the page.
* *... could not be fetched whole after 3 tries*: the text in brackets says why. *Only N of the M events that
  Splunk counted arrived* means that the row search returns fewer events than `tstats` counts for the same
  time. Try a shorter window; if it stays, compare the two searches by hand.
* *Using search jobs, which is slower* (at the end of a warning): a proxy blocks or cuts long exports. The result is the same.

## Licences and trademarks

See `LICENSE`. Third-party licences are in `THIRD-PARTY-NOTICES.txt`. Microsoft, Exchange and Edge
are trademarks of the Microsoft group of companies; Splunk is a trademark of Splunk LLC. This app is
not affiliated with either.
