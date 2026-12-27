# App_exchangeprint: exchangeprint

Exchangeprint finds unusual and suspicious mail flow in **Exchange Online message trace** events
that you already have in Splunk. It learns how each sender, sender domain, source network and
mailbox normally behaves, then flags what is new, what is coordinated and what resembles a known
attack: phishing, payment fraud, look-alike domains, lures that change their wording, mailboxes that start to misbehave.

It is for security analysts and mail administrators with the Splunk Add-on for Microsoft Office 365
(sourcetypes `o365:reporting:messagetrace` and `o365:graph:messagetrace`). There are two ways to use it:

* a **Splunk app** whose whole analysis runs in your browser;
* a **command line** tool in Python, for exported files.

Both give the same report, byte for byte. The method is PLoB (*Post-Logon Behaviour Fingerprinting
and Detection*), applied to mail; the sibling project for Azure web logs is
[webprint](https://github.com/adamliq/App_azureweb).

**[Live demo](https://adamliq.github.io/App_exchangeprint/)**: the page running in your browser on synthetic mail. Nothing to install, and nothing is sent anywhere.

> **Status: 0.1.2, not proven in production.** The detection was calibrated on **synthetic mail
> only**, and the app has **not been run in a live Splunk**: its searches were tested against a mock
> of the Splunk REST API. Expect to tune it, and treat every finding as a lead, not a verdict.

**Contents:** [Screenshots](#screenshots) · [What message trace can show](#what-message-trace-can-and-cannot-show) ·
[Demo](#try-the-demo) · [Splunk Cloud](#quick-start-splunk-cloud) · [Command line](#quick-start-command-line) ·
[How detection works](#how-detection-works) · [Investigate one IP](#investigate-one-ip) · [Threat IPs](#threat-ips) · [Varied or changing wording](#varied-or-changing-wording) · [Signals](#signals) · [Settings](#settings) · [Privacy](#privacy) ·
[Tests](#tests) · [Layout](#repository-layout) · [Known limits](#known-limits)

## Screenshots

The built-in demo: ten days of baseline and one live day of a synthetic organisation. No real
people, companies or mail. Click an image for full size. The evidence for a lure that changed after a block is shown
under [Varied or changing wording](#varied-or-changing-wording).

| | |
|---|---|
| **Overview**: what was flagged, how similar each session is to the baseline, what Exchange did with the mail | **Anomalies**: every finding by risk, with the reasons for the score and what to check next |
| [![Overview](screenshots/01-overview.png)](screenshots/01-overview.png) | [![Anomalies](screenshots/02-anomalies.png)](screenshots/02-anomalies.png) |
| **Kill chain**: a look-alike domain probes addresses, a lure is delivered, a mailbox writes back and then starts sending. Every stage is an attempt or inferred | **Campaigns**: sessions linked by subject, domain, network, pattern or reply |
| [![Kill chain](screenshots/06-kill-chain.png)](screenshots/06-kill-chain.png) | [![Campaigns](screenshots/05-campaigns.png)](screenshots/05-campaigns.png) |
| **Threat senders**: addresses, domains and source networks | **Mailboxes**: who received suspicious mail, who wrote back, who sends unusually |
| [![Threat senders](screenshots/07-threat-senders.png)](screenshots/07-threat-senders.png) | [![Mailboxes](screenshots/10-mailboxes.png)](screenshots/10-mailboxes.png) |
| **Threat IPs**: every source address, how much of its mail belongs to findings, and what to check next | **A shared address**: one suspicious sender behind a Microsoft 365 address, with the warning not to block it |
| [![Threat IPs](screenshots/08-threat-ips.png)](screenshots/08-threat-ips.png) | [![Shared address](screenshots/09-threat-ips-shared.png)](screenshots/09-threat-ips-shared.png) |
| **Graph**: who wrote to whom in one campaign | **Investigate**: everything the run holds on one address, domain, network or subject |
| [![Graph](screenshots/11-graph.png)](screenshots/11-graph.png) | [![Investigate](screenshots/12-investigate.png)](screenshots/12-investigate.png) |
| **Analyse one IP**: an address or range, a window, with or without the baseline | **Its result**: only the mail from that address; the banner says what was not evaluated and leads back to the full run |
| [![Analyse one IP](screenshots/13-analyse-one-ip.png)](screenshots/13-analyse-one-ip.png) | [![Result for one IP](screenshots/14-one-ip-result.png)](screenshots/14-one-ip-result.png) |
| **Patterns**: the library and what matched | **Data**: build the baseline, analyse a window or one address |
| [![Patterns](screenshots/03-patterns.png)](screenshots/03-patterns.png) | [![Data](screenshots/15-data.png)](screenshots/15-data.png) |
| **Settings**: your domains, partners, VIPs, thresholds, and the threat list for senders, IPs and networks | **Allow-list**: trusted senders, each with a reason and an end date |
| [![Settings](screenshots/16-settings.png)](screenshots/16-settings.png) | [![Allow-list](screenshots/17-allow-list.png)](screenshots/17-allow-list.png) |
| **Allow-list conflict**: a trusted entry never hides a look-alike domain or a full kill chain | **Light theme** |
| [![Allow-list conflict](screenshots/18-allow-list-conflict.png)](screenshots/18-allow-list-conflict.png) | [![Light theme](screenshots/19-overview-light.png)](screenshots/19-overview-light.png) |

## What message trace can and cannot show

Message trace has one row per recipient: time, sender, recipient, subject, status, addresses, size.

| It shows | It does not show |
|---|---|
| Who claims to send, to whom, how much and how fast | Whether the sender is genuine: the address is the envelope sender **as claimed**, and there is no SPF, DKIM or DMARC result. Spoofing is *suspected*, never confirmed |
| Whether Exchange delivered, filtered, quarantined or failed a message | Where it went: *Delivered* **can mean the Junk folder** |
| That a mailbox wrote to a sender after getting its mail | Whether anyone opened a message, followed a link or entered a password |
| Subjects and sizes | Bodies, links and attachments. So nobody can tell from it whether a text was written by a person or by AI |
| That a mailbox starts to send unlike before | Sign-ins and mailbox rules. Check those in Entra ID and the audit log |

So the kill-chain stages are attempts or inferences, and the thresholds are this project's own
defaults, not values from Microsoft.

## Try the demo

Open <https://adamliq.github.io/App_exchangeprint/> in Edge or Chrome 120 or later. It shows the state of the `main` branch.

To run it yourself: the demo is a static page, `index.html` at the top of this repository, with its files in `docs/demo/`. Browsers do
not run it from a `file://` address, so serve the repository:

```sh
python3 -m http.server 8000
```

Then open <http://localhost:8000/>. The page builds the baseline and
analyses the live day in your browser, and says whether the result is identical to the Python engine's.

To host your own copy on GitHub Pages, choose *Settings > Pages > Deploy from a branch*, your branch and the folder `/ (root)`.
The demo is then the front page of the site. Everything in the branch is published with it.

## Quick start: Splunk Cloud

You need message trace events in Splunk, the `search` capability and read access to their index, and Edge
or Chrome 120 or later. Installing the app and changing its macros needs `sc_admin`.

1. **Check the package.** Take the `.spl` from [releases/](releases/) and compare it with its checksum:
   `cd releases && sha256sum -c exchangeprint-0.1.2-99bf674.spl.sha256`
2. **Install it.** *Apps > Manage Apps > Install app from file* (or *Upload App*). Splunk Cloud vets private apps with
   AppInspect during the upload. There is no setup page.
3. **Point it at your index.** In *Settings > Advanced search > Search macros*, app `exchangeprint`, set
   `exchangeprint_index` to the index with your message trace, for example `index=mail`. The default is
   `(index=o365 OR index=main)`. Change `exchangeprint_sourcetype` only if you renamed the sourcetype,
   and leave the other macros alone.
4. **Check permissions.** All roles can open the app and read its macros. What a user sees depends on the
   indexes their role can search. To limit the app itself, use *Manage Apps > Permissions*.
5. **Enter your domains.** Open *Exchangeprint*, then **Settings**. Fill in your own mail domains first: they
   decide what is inbound, outbound or internal. Add partners and the names of people who are often impersonated.
6. **Build the first baseline.** On **Data**, keep the suggested 14 days, or pick another period of two weeks or
   more without a known incident, and press *Build the baseline*. Then press *Check the threshold* and apply the suggestion.
7. **Analyse.** Keep the suggested window (yesterday) and press *Analyse*.

**Daily use:** on **Data**, tick *Add its sessions that were not flagged to the baseline*, analyse yesterday, and read **Overview**
and **Anomalies** from the highest risk down. Use **Campaigns** for the wider picture, **[Threat IPs](#threat-ips)** for the source addresses and **[Investigate](#investigate-one-ip)** for one address.
Confirm in the sign-in and audit logs before you act. Put senders you have checked on the allow-list, with a reason.
The baseline lives in your browser profile, so export it from **Data** now and then.

More detail and troubleshooting: [the app's own README](splunk/app/exchangeprint/README.md).

## Quick start: command line

Python 3.10 or later; the only dependency is numpy.

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install .

exchangeprint synth --out demo                     # a synthetic organisation to try it on
exchangeprint baseline demo/baseline.jsonl --state state --config demo/config.json
exchangeprint tune --state state --apply           # set the outlier threshold from the baseline
exchangeprint detect demo/live.jsonl --state state --report report.json
```

`detect` prints the findings, highest risk first, and ends with exit code 2 when it found anomalies (0 none, 1 error,
64 wrong usage). In this example it reports 70 anomalies in 1167 sessions, and one more that is suppressed because its sender is an
authorised phishing simulation; the web page counts that one too and shows 71. After the findings it lists the top [threat IPs](#threat-ips).

**Your own data.** In the app's *Search* page, run `` `exchangeprint_base` | table _raw `` (elsewhere in Splunk, give your index and
sourcetype instead of the macro) once for the baseline period and once for the period to check, and export each result as JSON or CSV. Both forms are read, also gzipped.
Then write a `config.json` with at least your own domains:

```json
{"own_domains": ["contoso.com"], "partner_domains": ["fabrikam.com"], "vips": ["jane.doe"]}
```

Other commands, on the files from above:

```sh
exchangeprint detect demo/live.jsonl --state state --min-risk 7     # only the most serious
exchangeprint show --state state                                    # what the baseline holds
exchangeprint show --state state --entity snd:margaret.holt@contoso.com
exchangeprint patterns list
exchangeprint patterns explain bec_payment_lure
printf 'item,reason\nerp-batch@contoso.com,checked by phone\n' > allowlist.csv
exchangeprint allowlist check allowlist.csv
exchangeprint allowlist apply allowlist.csv --report report.json --out marked.json
exchangeprint detect demo/live.jsonl --state state --allowlist allowlist.csv
exchangeprint detect demo/live.jsonl --state state --learn          # also add the unflagged sessions to the baseline
```

`state/state.json.gz` is the same file as the app's exported baseline, and `report.json` opens in the web page.

## How detection works

1. **Sessions.** Messages of one sender address, sender domain, source network or receiving mailbox are cut into sessions of activity.
2. **Fingerprint.** Each session becomes a short description: whom it wrote to, about what, how fast, what Exchange did with it, and
   which [signals](#signals) it raised.
3. **Comparison.** The fingerprint is compared with the baseline, with the other live sessions and with a library of 30 patterns
   (20 attack, 3 abuse, 7 benign). A session can be flagged as:
   * **OUTLIER**: unlike anything in the baseline, and more than everyday change;
   * **CLUSTER**: nearly identical sessions from at least three separate senders;
   * **PATTERN**: resembles a known attack or abuse, or its sender is on your threat list;
   * **CAMPAIGN**: linked to flagged sessions of other senders or days.
4. **Triage.** Fixed rules, no AI, add up a risk from 0 to 10, with every reason shown: 7 or more is *likely malicious*, 3 or more
   *suspicious*. Each finding lists MITRE ATT&CK techniques and next steps.

The full design is in [DESIGN.md](DESIGN.md). [docs/CATALOGUE.md](docs/CATALOGUE.md) lists what is covered, partly covered and
**not** covered (19, 17 and 8 detections), and the pattern library.

## Investigate one IP

There are two ways to ask what is known about a source address:

* **Search** looks it up in the open results. It computes nothing new.
* **Analyse one IP** (a *targeted run*) reads only the mail that came from it, over any window, and compares that with the baseline you
  already have. Splunk returns only the rows of that address, so the window can be weeks or months; how long that takes on a real index was not measured.

**In the app**

1. **Search.** Type an address or range (`198.51.100.23`, `198.51.100.0/24`, `2001:db8:5::/64`) into the search box at the top (`/` jumps to it) and press
   *Enter*. **Investigate** shows its row, sessions, senders, campaigns and mailboxes in the open run.
2. **Analyse one IP.** On **Data**, enter up to 16 addresses or ranges (IPv4 /16 or narrower, IPv6 /48 or narrower) and a window, then press *Analyse this address*.
   *Use the baseline* is on when there is one. *Analyse this IP over a longer window*, in Investigate and in the panel of Threat IPs, fills the card in for you.
   It also works on dropped files and in the demo.

[![The analysis of 198.51.100.23, open in Investigate](screenshots/14-one-ip-result.png)](screenshots/14-one-ip-result.png)

The result opens in Investigate and lists every session, flagged or not. A banner on every tab says what the run covers and leaves out; *Back to the full run* returns to the
earlier results. An address without mail ends as *Nothing found*, and the open run stays.

**On the command line**, add `--target-ip` to `detect`. It can be repeated and takes commas. With the files of the [quick start](#quick-start-command-line), over all eleven days:

```sh
exchangeprint detect demo/baseline.jsonl demo/live.jsonl --state state --target-ip 198.51.100.23 --report ip.json
```

This finds 52 messages in 2 sessions, both likely malicious. Without a baseline, with the settings from a file:

```sh
exchangeprint detect demo/baseline.jsonl demo/live.jsonl --no-baseline --config demo/config.json --target-ip 198.51.100.23 --report ip-cold.json
```

No mail from the address is an error (exit code 1), not a clean result.

**What a targeted run cannot tell**

* **Only `FromIP` is matched**, never `ToIP`. It is the last host that handed the mail over, perhaps a relay. Mail recorded without a source address cannot be found.
* **Not evaluated**, because it needs everybody's mail: clusters, emerging and vanished habits, whole networks, floods to one mailbox, replies to suspect mail,
  forwarding, and what the mailboxes did afterwards. The page says *not evaluated*, never 0. In the demo's full run, a mailbox answers the sender behind
  `198.51.100.23` and then sends as if misused; the targeted run cannot show that.
* **Partial:** campaigns, kill chains, one subject from many domains, copies blocked at another address, and [changing wording](#varied-or-changing-wording) of
  linked senders: a change after a block shows only when the addresses used before and after it are all in the run.
* **A sender that uses several addresses appears only with its mail from this one**, and can look better or worse than it is.
* **Without a baseline** nothing is compared with the past, so nothing is called new or unusual. Only strong patterns, campaigns and the threat list flag a session: 0 flagged
  is possible, and is no all-clear. Enter your own domains first; guessed from the mail of one address, they are often wrong.
* **Mail from the baseline's own period** is partly compared with itself and can look known. The banner counts it.
* **It never learns**: the baseline stays as it is.
* **A shared address stays shared.** See [before you block an address](#threat-ips).

An IPv4 address or range is looked up in Splunk's index. An IPv6 range is too, unless its prefix is all zeros: the search then reads all mail of the window, which is slower, and the card says so.
The rules are in [DESIGN.md, section 16](DESIGN.md#16-targeted-runs-the-mail-of-one-address-or-range-targetpy).

## Threat IPs

The **Threat IPs** tab, right after *Threat senders*, has one row per source address (`FromIP`) of the window: when it was seen, how many
messages, recipients and senders, what Exchange did with the mail, the share of its messages that belongs to findings, and the campaigns and ATT&CK
techniques of those findings. The tiles above filter or sort the table. In the side panel, buttons open the address's anomalies, its graph and, in
Splunk, its raw events. *Export CSV* saves the table. In the demo it shows 580 addresses: 81 with findings, 35 of them counted as likely malicious.

To look up **one address**, or to analyse it over a longer window, see [Investigate one IP](#investigate-one-ip).

**Add your own threat IPs and networks**

* **In the app:** *Settings > Threat list*, one entry per line: `203.0.113.5`, `198.51.100.0/24`, `2001:db8:9::/48`, and also mail addresses and domains. Save, then
  press *Analyse* again. The baseline need not be rebuilt. An address with a port, in brackets or in the form `::ffff:203.0.113.5` is read too. Ranges with a dash,
  wildcards and defanged addresses (`203[.]0[.]113[.]5`) are refused with a hint.
* **On the command line:** put them in `config.json` and build the baseline with it, because `detect` reads the settings stored with the baseline:

  ```sh
  # config.json: {"own_domains": ["contoso.com"], "threat_senders": ["203.0.113.5", "198.51.100.0/24", "bad.example"]}
  exchangeprint baseline baseline.jsonl --state state --config config.json
  exchangeprint tune --state state --apply
  exchangeprint detect live.jsonl --state state --report report.json
  ```

  Here a range with a dash or a defanged address is **not** refused: it is taken for a domain and never matches.

Mail from a listed address always counts as a finding, and the *Threat list* filter shows the addresses that matched. The list is yours: the tool fetches no threat feed,
and knows no location, owner or reputation of an address.

**Before you block an address**

* **Many senders can share one address.** Exchange Online's published ranges, and addresses from which at least 5 sender domains wrote outside findings (our default), are marked
  *Shared*. Do not block or list those: act on the sender or domain instead. *Free-mail?* marks mail that claims a free-mail domain, probably from a server of the provider.
  Shared addresses, and those where only free-mail senders have the finding, are left out of the *Likely malicious* count, and their number is stated beside it. Google and newsletter
  services are not recognised by name, so an address without a mark can still be shared.
* **The risk is that of the worst finding** of a sender that used the address, not a judgement of the address. *Network finding* means that only a finding on its whole network
  (/24, or /64 for IPv6) includes its mail.
* **`FromIP` is the last host that handed the mail over**, perhaps a relay. It is blank or private for part of the mail: such messages cannot match an IP entry, and the
  page states how many are not in the table.
* **"New network"** means that the baseline has no *delivered* mail from it. The baseline keeps neither single addresses nor mail that was always blocked.

The exact rules are in [DESIGN.md, section 9.1](DESIGN.md#91-threat-ips-ips-ip_totals).

## Varied or changing wording

The pattern **Suspected adaptive phishing (varied or changing wording; AI involvement unconfirmed)** looks for lures that a filter for one subject or one sender does not stop.
It judges only inbound senders without history to whom nobody here wrote before.

**What it looks for**

| Signal | Fires when |
|---|---|
| `polymorphic_lure` | One new sender, or a linked group of them, writes about one lure theme (sign-in, money, document or delivery) in at least 6 different wordings, to at least 6 mailboxes, and at least 60 % of the messages are worded differently |
| `adaptive_retry` | Mail on a lure theme is blocked for at least 3 mailboxes; then the wording, sender address, domain or network changes, and at least 3 rows are delivered |
| `varied_wording` | The same variety from one sender without a known theme. A weak hint: it does not flag a session on its own |

Subjects are compared without numbers, dates, addresses, reply prefixes and the recipient's name. Subjects with a common frame, as in tickets, build mail and most mail merge, do not count.
Senders are linked by domain, by a new network, or by the mailboxes that got a blocked copy.

[![A lure that changed after a block](screenshots/04-changing-wording.png)](screenshots/04-changing-wording.png)

In the demo, a group of three domains is blocked twice, changes its wording, address, domain and network, and is then delivered: likely malicious. A sender with 20 wordings in 20 messages is
suspicious. To list such findings, choose the pattern in the filter of **Anomalies**. The side panel shows the wordings, and what changed after which block.

**Why AI involvement stays unconfirmed.** Message trace has no message text, so writing style cannot be analysed. Templates, a paid service or a patient person leave the same trace, and
an attacker who uses AI for one good text leaves none. The confidence is therefore never above medium, and ATT&CK's T1588.007 (*Obtain Capabilities: Artificial Intelligence*) is not listed. Words such as
"ChatGPT" in a subject are the sender's claim and count for nothing. AI use is also no sign of malice: honest sales tools use it.

**Harmless mail that looks alike**

* **Not flagged** in the synthetic data: sales outreach, a paper that sends each reader another article, code hosting, a new ticket system.
* **Flagged wrongly**, as suspicious: a new sender whose honest subjects are about a lure theme, each worded differently, such as an accountant, a recruiter who names the salary, a payroll service or a
  seller of payment software (one is in the demo: `mila@clearledger-tools.example`). Varied wording that was simply delivered lifts no risk above 6; a change after a block can.
  Ask the recipients, then put a checked sender on the allow-list.

**What it misses:** fewer than 6 wordings or mailboxes, lures that always begin alike, a set of texts sent about twice, a pause of more than a day, a group that changes domain, network and mailboxes together,
and hijacked senders you already know. A lure in another language gives at most `varied_wording`.

**After an update from 0.1.1** you need not rebuild the baseline: it holds nothing new, and the new settings get their defaults. Analyse again to see the pattern; an old report does not have it.

The rules and measurements are in [DESIGN.md, section 17](DESIGN.md#17-varied-and-changing-wording-ai-assisted-looking-phishing-wordingpy).

## Signals

| Group | Signals |
|---|---|
| Who the sender claims to be | `threat_list`, `lookalike_domain`, `brand_lookalike`, `own_domain_spoof`, `vip_lookalike`, `thread_claim` |
| What the subject is about (English word lists) | `credential_lure`, `payment_lure`, `document_lure` |
| How the wording varies | `polymorphic_lure`, `adaptive_retry`, `varied_wording`. See [Varied or changing wording](#varied-or-changing-wording) |
| How the mail fared | `delivered_after_block`, `blocked_mail`, `delivery_failures`, `recipient_harvest`, `bounce_flood` |
| Reach and pace | `recipient_fanout`, `message_burst`, `volume_spike`, `inbound_flood`, `periodic_send`, `distributed_template` |
| What your own mailboxes do | `reply_to_suspect`, `internal_spread`, `external_forwarding`, `large_external_send`, `novel_recipients` |
| New for this sender or this organisation | `new_sender`, `new_domain`, `novel_source_net`, `novel_template`, `unusual_hour` |

When each one fires, and how severe it is: [DESIGN.md, section 7](DESIGN.md#7-profiles-and-signals).

## Settings

On the **Settings** tab, or as keys of `config.json`:

| Setting | Key | Default |
|---|---|---|
| Your own mail domains | `own_domains` | guessed from the traffic; better entered. A change needs a new baseline |
| Partner domains, other protected domains | `partner_domains`, `protected_domains` | none; their look-alikes are flagged |
| People often impersonated | `vips` | none; the part before the @ |
| Known senders | `known_senders` | none; stay in the report with a risk of at most 2, unless the claim itself looks doubtful |
| Threat list: mail addresses, domains, IP addresses and networks | `threat_senders` | none; always a finding. See [Threat IPs](#threat-ips) |
| Subjects in the report | `subject_mode` | `redacted`, or `none`, which also turns off [varied or changing wording](#varied-or-changing-wording). A change needs a new baseline |
| Outlier, cluster and pattern thresholds | `outlier_threshold`, `cluster_threshold`, `pattern_flag_score` | 0.7, 0.97, 0.8 |
| Wordings of one lure, their share of the messages, mailboxes | `varied_wordings`, `varied_share`, `varied_recipients` | 6, 0.6, 6. The tab has the first |
| Blocked mailboxes before a change, rows delivered after it | `adapt_blocked` | 3; not on the tab |
| Senders in a cluster, burst, external recipients per hour, history | `cluster_min_entities`, `burst_messages`, `fanout_external`, `min_history` | 3, 30, 50, 3 |

`config.json` accepts more keys: [DESIGN.md, section 4](DESIGN.md#4-configuration-configpy). The **allow-list** is separate: it hides findings
from the totals but never changes a score. It never hides a threat-list hit, a clear look-alike domain or a full kill chain, and an address
or domain entry, which trusts only a claimed sender, does not hide an external sender's most severe signals or a known sender on a new network either.

## Privacy

* The analysis runs **in the browser tab**. The app sends requests only to the Splunk site it was loaded from, has no server-side code and
  calls no outside service. The command line makes no network requests.
* Mail addresses are personal data. Reports, exports and saved baselines **name senders and recipients in full**: handle them like the
  message trace itself. Subjects are kept only in redacted form, or not at all with `subject_mode: none`.
* The baseline, settings and allow-list stay in the browser profile. Anyone using the same profile can read them; delete them under *Settings > Privacy*.
* *Copy LLM prompt* only copies text. It masks the part before the @, but subjects and domains stay readable: check it before you paste it anywhere.

## Tests

```sh
pip install -e ".[dev]"
cd splunk/ui && npm ci && cd ../..                # Node 22 or later, for the app and parity tests
python -m pytest -q                               # 681 tests, two to three minutes
cd splunk/ui
npm test                                          # 168 tests
node build.mjs --harness                          # the page that the browser tests load
node --test test/browser/*.spec.cjs               # 43 tests; needs Playwright's Chromium
npm run gate                                      # build, package, check, AppInspect
```

Without Node the app and parity tests are skipped, and so is the AppInspect test when `splunk-appinspect` is not installed.
`tests/test_js_parity.py` proves that both engines write the same report.

`tests/test_end_to_end.py` checks 26 planted attack and abuse scenarios and 18 harmless look-alikes, such as a payroll run or a new supplier. One of the 26, a
small slow lure, is below the limits and may be missed. Four look-alikes may be rated suspicious and one, a resent invoice, likely malicious.
Run by hand with ten seeds (3, 7, 11, 42 and 201 to 206), every expectation held, and 4 of 8465 ordinary sessions were
flagged, none as likely malicious. That is **synthetic mail from the generator the rules were tuned on**: it says nothing
about the rate on real mail. To try another seed:

```sh
exchangeprint synth --out s3 --seed 3
exchangeprint baseline s3/baseline.jsonl --state s3/state --config s3/config.json
exchangeprint tune --state s3/state --apply
exchangeprint detect s3/live.jsonl --state s3/state --report s3/report.json
python tests/test_end_to_end.py s3/expected.json s3/report.json
```

## Repository layout

| Path | What it is |
|---|---|
| `exchangeprint/` | the Python engine and command line |
| `tests/` | its tests, the parity tests and the package tests |
| `splunk/app/exchangeprint/` | the Splunk app as packaged |
| `splunk/ui/` | the JavaScript engine, the page, the build and their tests |
| `splunk/README.md`, `splunk/APPINSPECT.md` | notes for developers; the vetting gate |
| `index.html`, `docs/demo/` | the demo page and its files (`npm run demo` writes them) |
| `docs/CATALOGUE.md` | the detection catalogue |
| `releases/`, `screenshots/` | packages with checksums; the images above |
| `DESIGN.md` | the design, and the contract between both engines |

## Known limits

* **Synthetic calibration, no live Splunk.** See the status note above. In particular, the app counts events with `tstats` and refuses a window
  when the rows it reads are fewer; whether the two always agree on a real index is unproven.
  *Analyse one IP* has no such count per address, so a row that Splunk fails to return would go unnoticed.
* **Subtle spoofing is missed.** Mail in a colleague's name from a new network, without a suspicious subject, raises a signal but is usually not flagged.
* **An attack in the baseline becomes normal**, including the network it came from.
* **Links across the window edge are lost**: a lure received on the last baseline day and answered in the live window is not joined up.
* **Subject word lists are English.** Varied wording is measured in any language, but its lure themes are English.
* **Varied or changing wording** has false alarms and gaps of its own, listed [above](#varied-or-changing-wording).
* **Edge blocking hides probing**: Exchange may reject unknown recipients before the trace sees them.
* **Size.** One job reads at most 1 000 000 events unless you raise the limit, and everything is held in memory. Clustering compares
  at most 3000 different sessions; the report counts any it skipped.
* **Tables** list every flagged sender, source address and mailbox, but only the 500 busiest others.
* What was left out on purpose is in [DESIGN.md, section 15](DESIGN.md#15-left-out-of-v1-on-purpose).

## Licence

No open-source licence has been chosen yet; see [the app's LICENSE](splunk/app/exchangeprint/LICENSE). Exchangeprint is not affiliated
with Microsoft or Splunk.
