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

The thresholds are this app's own defaults, which you can change in Settings.

## Requirements

* Splunk Cloud Platform, or Splunk Enterprise 10.4 or later. On 9.1 to 10.3 use the classic view (below);
  that has not been tested.
* The **Splunk Add-on for Microsoft Office 365** with a message trace input. Both of its shapes are
  read: `o365:graph:messagetrace` (worldwide tenants) and `o365:reporting:messagetrace` (GCC, GCC High).
* Microsoft Edge or Google Chrome 120 or later.
* The `search` capability and read access to the index that holds the events.

## Installing

Install `exchangeprint-<version>.spl` from *Apps > Manage Apps > Install app from file*. The app has
no setup page, inputs, indexes, saved searches, KV store or server-side code.

If the page stays empty on your Splunk version, open *Exchangeprint (classic)*: the same app inside
a Simple XML dashboard.

## Pointing it at your data

The searches use two macros. Change them in *Settings > Advanced search > Search macros* (app
`exchangeprint`):

| Macro | Default | Change it to |
|---|---|---|
| `exchangeprint_index` | `(index=o365 OR index=main)` | the index that holds your message trace |
| `exchangeprint_sourcetype` | `sourcetype IN ("o365:reporting:messagetrace", "o365:graph:messagetrace", "ms:o365:reporting:messagetrace")` | your sourcetype, if it differs |

The other macros (`exchangeprint_base`, `exchangeprint_census`, `exchangeprint_rows`) are generated
and should not be edited.

## Using it

1. Open **Data**. Pick a baseline window, a week or more of ordinary traffic, and build the
   baseline. Check the list of your own domains: if you have not configured `own_domains`, they are
   inferred from the traffic, and the direction of every message depends on them.
2. Pick a live window and analyse it.
3. Read **Overview** and **Anomalies**, then **Campaigns**, **Threat senders** and **Mailboxes**.
   **Investigate** shows everything the open report knows about one address, domain or network.

A window with more events than the row limit (1 000 000) is refused before anything is fetched, and
the page offers a shorter window or a higher limit. If a part of the window cannot be fetched whole
after three tries, the run stops with an error: a partial result is never analysed.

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
* *The search did not return the expected columns*: someone edited `exchangeprint_rows`; remove the
  local copy of the macro.
* *HTTP 401 or 403*: the Splunk session has expired; log in again and reload the page.
* *Using search jobs, which is slower*: a proxy blocks or cuts long exports. The result is the same.

## Licences and trademarks

See `LICENSE`. Third-party licences are in `THIRD-PARTY-NOTICES.txt`. Microsoft, Exchange and Edge
are trademarks of the Microsoft group of companies; Splunk is a trademark of Splunk LLC. This app is
not affiliated with either.
