# exchangeprint: design

Exchangeprint applies the PLoB approach (*Post-Logon Behaviour Fingerprinting and Detection*) to
**Exchange Online email traffic**: the message trace events that the Splunk Add-on for Microsoft
Office 365 writes with sourcetype `o365:reporting:messagetrace`. It is the email sibling of
[webprint](https://github.com/adamliq/App_azureweb), whose pipeline, wording rules, UI and
packaging it takes as its template.

The question it asks: **once a sender, a source network or a mailbox becomes active, whom does it
write to, about what, how fast, and what did Exchange do with it?**

This document is the contract between the modules. Where it and the code disagree, fix one of
them. The Python engine is authoritative; the JavaScript engine must give the same report.

## 1. What the data can and cannot say

One event is **one recipient row** of one message. Fields: `Organization, MessageId,
MessageTraceId, Received, SenderAddress, RecipientAddress, Subject, Status, FromIP, ToIP, Size,
Index` and sometimes `StartDate, EndDate`. That is all. These facts bind every module and every
sentence of the UI:

| Fact | Consequence |
|---|---|
| `SenderAddress` is the envelope sender, as claimed. No SPF, DKIM or DMARC result, no display name, no header From. | Spoofing is *suspected*, never confirmed. |
| `Delivered` means Exchange delivered it, possibly to Junk. | Say "delivered (may be in Junk)". Never "opened", "clicked", "inbox". |
| `Failed` mixes bounces, malware, transport rules and DLP. | A failure is not a verdict. |
| No attachments, URLs, body, sign-ins or mailbox rules. | Never claim them. ATT&CK uses the parent T1566. Kill-chain stages are `attempt` or `inferred`, never confirmed. |
| `FromIP` may be blank, private, a client address or a Microsoft address for outbound and internal mail. | Never decide direction from it. Only public, non-Microsoft addresses are *usable*. |
| `StartDate`, `EndDate` and `Index` describe the API query. | Ignored. Never part of an identity. |
| `Received` has no time zone. | Read as UTC. |
| Rows can arrive twice, or first as `Pending`. | De-duplicated on (trace id, recipient); the most final status wins. |
| Worldwide tenants now get `o365:graph:messagetrace` (camelCase keys, lower-case status, `""` for null, `id` for the trace id). | Both shapes are read. |
| Edge blocking rejects unknown recipients before the trace. | A recipient harvest may be invisible; a gap, stated in the catalogue. |

## 2. Pipeline

```
Splunk search (CSV) or files (NDJSON, JSON array, {"value":[]}, {"result":{}} exports, CSV; .gz)
  parser.py       record → Row; both shapes; coercion; de-duplication; subject template, lures, redaction
  messages.py     rows of one trace id → Message; own domains; direction
  sessionize.py   Message → views (snd:, dom:, net:, rcp:) → activity sessions
  aggregate.py    session → SessionAgg; cross-session marks (distributed template, delivered after
                  block, forwarding, reply to suspect)
  wording.py      cross-session marks for varied and changing wording (section 17)
  baseline.py     per-entity history and global popularity, learned in order
  fingerprint.py  Key Signals → text and weighted tokens
  embed.py store.py   2048-d signed hashing vector; exact sparse cosine
  patterns.py     known-pattern library match
  archetypes.py   archetypes, emerging, vanished, drift
  campaigns.py    linked sessions across senders, networks and days; mail kill chain
  analyst.py      heuristic triage: risk 0-10, verdict, reasons, ATT&CK, actions
  entities.py     Threat senders and Mailboxes tables
  target.py       targeted runs: the mail of one address or range (section 16)
  allowlist.py    analyst's allow-list (address, domain, IP/CIDR)
  engine.py       State, build_baseline, tune, detect → report
  cli.py synth.py jsexport.py
```

Everything runs in memory in one process. Message trace volume (up to a few million rows a day)
does not need webprint's map-shuffle-reduce, WebGPU, WASM or OPFS spills; they are left out on
purpose.

**Determinism.** The same rows give the same report bytes, whatever the row order in the input. Rows that
arrive twice change only the counters in `parse_stats`.
Whole numbers and shares inside sentences are rounded half up (`jsonio.whole`, `fixed2`), as `toFixed` does for them.
No clock, host, path or timing in the report. No random numbers: sampling is by stride. All sorts
name their tie-break. Strings compare by code point (`pystr.js cmpStr` in JS). No `math.log`:
counts are quantised to 2^j - 1, so `ln(1+qn)` is `j * LN2` with `LN2 = 0.6931471805599453`.

## 3. Layout

```
exchangeprint/        Python package (stdlib + numpy; numpy only in store.py)
tests/                pytest
splunk/app/exchangeprint/   the Splunk app      splunk/ui/   JS engine, UI, build, tests
splunk/{README,APPINSPECT}.md       docs/{CATALOGUE.md,demo/,.nojekyll}  index.html (the demo, for GitHub Pages)  .nojekyll
```

Python and JS modules have the same names (`splunk/ui/src/engine/<name>.js`) and the same function
names, so a reader can diff them. Data tables (library, catalogue, config defaults, lexicons,
brand, freemail and Microsoft range lists) live only in Python; `python -m exchangeprint.jsexport
--out splunk/ui/src/engine/generated` writes them as JSON, and a test fails if they are stale.

## 4. Configuration (`config.py`)

Flat dataclass `Config`, `to_dict()`, `from_dict()` (unknown keys ignored, types checked:
`ValueError` naming the key). Defaults:

| Key | Default | |
|---|---|---|
| own_domains | [] | accepted domains; `*.x` not needed, subdomains are own too |
| partner_domains, protected_domains, vips | [] | extra look-alike targets; `vips` are local parts (`jane.doe`) |
| known_senders | [] | authorised simulation / bulk tools (address, domain or CIDR): stay in the report, `suppressed: "known sender"`, risk capped at 2. Every message must match. An address is only a claim, so an address or domain entry does not count beside `threat_list`, `novel_source_net` or `own_domain_spoof`; a CIDR entry always does |
| threat_senders | [] | address, domain, IP address or CIDR; signal `threat_list`; its sessions are always PATTERN, however ordinary they look or well known they are. An IP entry is compared with the exact source address of every message: public and Microsoft addresses of external and null senders, public ones of own senders. A private or missing address matches nothing. `[2001:db8::1]`, `203.0.113.7:25` and `::ffff:203.0.113.7` are read as the address they name, `[2001:db8::]/48` and `::ffff:203.0.113.0/120` as the network; an entry with anything else beside the address is refused, never read in part |
| subject_mode | "redacted" | `redacted` or `none` |
| idle_gap / max_session | 7200 / 86400 | seconds |
| min_events_rcp | 10 | |
| min_history | 3 | sessions before "established" for per-entity novelty |
| warmup_days | 2.0 | before global rarity is used |
| profile_set_cap | 512 | a full set stops growing and is not used for novelty |
| profile_ttl_days | 30 | |
| burst_window / burst_messages | 600 / 30 | |
| fanout_external / fanout_inbound | 50 / 20 | distinct recipients |
| volume_factor / volume_min | 5 / 50 | |
| beacon_min / beacon_cv | 6 / 0.10 | |
| failure_min / failure_share | 10 / 0.3 | |
| harvest_recipients / harvest_share | 20 / 0.5 | |
| bomb_messages / bomb_domains / bomb_window | 100 / 30 / 3600 | |
| forward_min / forward_window | 5 / 600 | |
| large_send_bytes | 26214400 | |
| distributed_domains / distributed_window | 6 / 86400 | |
| after_block_window | 86400 | |
| reply_window | 259200 | |
| varied_wordings / varied_share / varied_recipients | 6 / 0.6 / 6 | section 17: different wordings, their share of the messages, mailboxes |
| adapt_blocked | 3 | section 17: mailboxes with a blocked copy, and rows delivered after the change |
| outlier_threshold / cluster_threshold / cluster_max_nn | 0.70 / 0.97 / 0.98 | first is recalibrated by `tune` |
| cluster_min_entities | 3 | |
| stop_df / stop_min_sessions | 0.5 / 200 | |
| tune_max_queries | 5000 | |
| pattern_flag_score | 0.8 | |
| chain_window | 604800 | |
| campaign_ttl_days | 90 | |

Helpers: `norm_addr`, `domain_of`, `registrable(domain)` (small built-in list of two-level public
suffixes, e.g. `co.uk`, `uk.com`, and of free hosting, e.g. `netlify.app`, `weebly.com`; else last two labels), `subnet_of(ip)` (/24, /64), `ip_class(ip)` →
`none|private|microsoft|public`, `is_freemail(domain)`. The Microsoft list is the published EOP
and Exchange Online client ranges.

`Context(cfg, own, partners)` holds the look-ups derived from them. `lookalike(domain)` compares the name, and the labels
below it, with own, partner and protected domains; `partner_lookalike(domain)` compares the name with the
domains the organisation both heard from and wrote to in the baseline: `same-name` (another suffix), `confusable`, or `near`
(one edit; names of 7 characters or more).

These numbers are our own tunable defaults. Microsoft publishes no thresholds for them; the docs
must not suggest otherwise.

## 5. Rows and messages

`parser.parse_record(rec, cfg, stats) -> Row | None`. Never raises on bad data; reasons are
counted in `parse_stats` (`records, rows, bad_json, bad_record, no_time, no_recipient, duplicates,
status_upgraded, unknown_status, truncated, bad_time`). `truncated`: a JSON array that ends in the middle; its whole records are read,
and the CLI refuses such input unless `--partial`. Lists nested deeper than 8 are `bad_json`; a damaged gzip file is a `ValueError` that
names it.

* Key lookup is case-insensitive over an alias map: `MessageTraceId|id`, `Received|receivedDateTime`
  and the add-on's spellings. A Splunk export wrapper (`{"result": {...}}`, `_raw` JSON string) is
  unwrapped. Missing = `None, "", "-", "null", "None"`, case-insensitively.
* Time: ISO, 0-7 fractional digits, optional `Z` or offset, none = UTC. Integer microseconds / 1e6.
  Fallback `_time` (epoch or ISO), else the row is dropped (`no_time`). Wrong dates (`bad_time`) are dropped without a
  clock: rows more than 400 days from the middle row, and groups of under 1 % of the rows with 7 days of silence around them.
* `status` is canonical: `delivered, failed, spam (FilteredAsSpam), quarantined, expanded, resolved,
  pending, getting_status, none, recalled, other`. Classes: ok={delivered}; blocked={spam,
  quarantined}; failed={failed}; transient={pending, getting_status}; structural={expanded,
  resolved, none}; other={recalled, other}.
* Addresses: trim, strip `<>`, NFKC, lower, no invisible characters. `<>` and empty → sender `""` with `bounce=True`.
  `postmaster@`, `mailer-daemon@`, `microsoftexchange<hex>@` → `bounce=True`, and the address stays: anybody can use such a
  name. Only those of an own domain become sender `""` (`messages.build`). BATV `prvs=xxxx=` is stripped. SRS
  (`a+SRS=h=t=dom=user@fwd`, and `SRS0=`) → `srs=True` and the sender `srs=<dom>=<user>@<fwd>`: an identity of its own, since
  the forwarder only claims the original address; `config.claimed` gives that back. `via_addr` = the forwarding address. VERP: `sender_key` is the address with every run of 5+ characters
  [0-9a-f] that holds a digit, and every run of 3+ digits, replaced by `#` in the local part. Own and
  freemail senders keep their full address (`u10234@` and `u10999@` are two people). The threat list and the allow-list
  compare whole addresses, not keys.
* De-duplication: key = (trace id, or `MessageId|sender|Received` if none; recipient). Finality:
  ok, blocked, failed, structural, other = 2; pending 1; getting_status 0; higher wins, then the smaller
  canonical row tuple.

**Subjects.** `subject_template(s)`: NFKC, invisible characters removed (`lexicons.INVISIBLE`: zero-width, bidi, fillers, tags),
decimal digits of every script → 0-9, lower, strip leading `re: fw: fwd: aw: wg: sv: tr: [external]`,
automatic replies (`automatic reply:, auto reply:, out of office:, automatische antwort:`) and calendar answers
(`accepted:, declined:, tentative:`) (repeated; remember `reply`/`forward`), replace e-mail addresses → `@`, URLs/domains →
`~`, any token holding a digit → `#`, punctuation and whitespace runs → one space, trim, first 80
characters; runs of `#` collapse to one. `subject_mode=none` gives `~h<16 hex>w<words>` templates. ASCII-explicit regexes only (`[0-9]`, never `\d`). `lures(s)` → sorted subset of
`bank_details, credential, payment, urgency, payroll, delivery, document, giftcard` from word-boundary lexicons
over the normalised subject; a word that mixes Latin letters with Cyrillic or Greek look-alikes is also read in Latin letters.
`redact_subject(s)`: control, bidi and invisible characters removed, digit runs
of 4+ → `#`, addresses → `@`, tokens of 20+ → `…`, 120 characters. Raw subjects never
reach state, report or prompt; `subject_mode=none` also blanks the redacted form and the template
shown in the report (the template hash is still used).

`messages.build(rows, cfg, own)` → `Message`:

```
key, again, mid, org, ts (first received), sender, sender_key, sdom, sreg, bounce, srs,
subject (redacted), tpl, lures(), reply, forward, size (max), ip, net, ipc,
rcpts: [(address, status, ts)] sorted (structural rows excluded; if only structural rows, they stay
        with status), groups: [address of expanded rows],
direction: inbound | outbound | internal | relay | mixed→ split
n_ok n_blocked n_failed n_other
```

A message whose recipients are both own and external has two halves (`key` + `/i`, `/x`)
so that direction is one value. The second is marked `again`: it is not counted as a message anywhere (sessions, pace, tables,
report), only in `directions`, whose sum can therefore exceed `messages`. A bounce's direction is decided by its recipient. Own sender: own→own `internal`, own→external `outbound`;
external→own `inbound`; external→external `relay`.

**Own domains** (`own_domains(rows, cfg)`): configured list if any; else inferred. Every message of a tenant has an own domain
among its parties, so: repeatedly take the non-freemail domain that is a party to most of the messages not yet explained (ties:
more domains opposite it, then the name). The first needs 5 % of all messages; the others 5 messages and 0.02 %, and at least
3 different domains opposite them; at most 50. An accepted domain with less mail than that stays unknown: configure the list.
The tenant's `*.onmicrosoft.com` Organization is always own, configured list or not. State keeps the result. The report says `own_domains: {domains, source: configured|inferred|baseline}`; the
UI warns when it was inferred.

## 6. Sessions

| Entity | Who | Views | Kept when |
|---|---|---|---|
| `snd:<sender_key>` | sender address, own or external | primary | always (bounces: `snd:<>`) |
| `dom:<registrable>` | external, non-freemail sender domain | copy | ≥ 2 distinct sender keys |
| `net:<cidr>` | source network of inbound mail, usable address | copy | ≥ 2 distinct sender domains |
| `rcp:<address>` | own mailbox receiving inbound mail | copy | ≥ `min_events_rcp` messages |

Cut: sort by (entity, ts, message key); a new session when `gap > idle_gap` or `ts - start >
max_session`. `session_id = entity@YYYYMMDDTHHMMSSZ`. A `rcp:` view sees only its own recipient of
the message.

`SessionAgg`: `session_id, entity, kind, display, own (bool), start, end, messages, recipients (rows),
status{} (rows per canonical status), directions{}, senders{}, sdoms{}, rcpts{} , rdoms{}, nets{},
tpls{}, subjects{tpl: redacted sample}, lures{}, hours[], bytes, size_max, bytes_ext,
max_10m, max_1h, max_rcpt_1h (distinct), gap_median, gap_cv, period_s, reply_n, bounce_n,
groups_n, first_block, first_ok, edges[], marks{}, related[]`, and `freemail, ips{}, ext_bytes{}, tpl_own_rcpts{},
tpl_lures{}, ok{}, known_contact, out_nets[]` for the signals; `msgs` is internal and never exported. Counter values are messages
unless stated. Caps: 256 keys per counter, rest under `(other)`: "caps cut evidence, never counts";
distinct counts (`n_senders, n_rcpts, ...`) are exact and separate. `edges` = up to 25
`{sender, recipient, template, subject, status{}, messages, bytes, first, last}` by (-messages,
sender, recipient, template). **Pace is measured over messages, never rows**: one message to 200
people is one event.

Cross-session marks (`aggregate.mark(aggs, messages, history)`):

* `distributed`: a template (not blank, ≥ 2 words, not popular in the baseline) sent inbound by strangers from
  ≥ `distributed_domains` registrable domains within the window: `{template, domains, nets}`. A stranger has no history and was
  not written to before; replies to a subject that an own sender sent out earlier do not count.
* `after_block`: inbound message delivered after a blocked one within the window, same template
  or same sender_key (own recipient, may differ): `{first_block, first_ok, delivered, basis}`.
* `forwarding`: own mailbox M → external address X where a message to M with the same MessageId or template, from somebody
  other than X, came ≤ `forward_window` earlier: `{to, count, exact, share}`, counted over the whole batch and put on the session
  that passed on most. `exact`: the same MessageId, or a sender rewritten by Exchange (SRS). Matches by subject leave out
  answers, and mail that went to the first sender as well. `share`: of what M received in that time.
* `forged`: ≥ 3 own addresses send one new template to colleagues from one public network that no own sender uses (before, or
  for outside mail now): `{net, template, senders}`.
* `varied`, `adapted`: one lure in many wordings; wording or source changed after a block (section 17).
* `reply_to_suspect`: own mailbox M writes to external address A (or its domain, not freemail), where
  A earlier (≤ `reply_window`) sent M mail and A's session is suspect (`aggregate.suspect`): threat list, a look-alike of severity ≥ 2,
  or, without history, `adapted` or `varied` with a theme, a blocked row, a brand look-alike, or first contact with a VIP's name or an alarming subject (bank
  details, credential, gift card, payroll, or two kinds of lure; a first invoice is not): `{to, suspect_session, delay_s}`.

## 7. Profiles and signals

`baseline.Profiles`: per entity `sessions, first_seen, last_seen, max_messages, max_rcpts,
max_bytes_ext, max_own_rcpts, max_10m, max_1h, sets{rcpts, rdoms, nets, tpls, hours}`; learned from ok rows only, and only
sessions with delivered mail count as history, so an always blocked sender never becomes established. Global
popularity: sender registrable domains, templates, nets → the last 64 distinct entities, latest last (so that forgetting
old senders does not empty the entry of a popular key), and
`contacted`: external addresses and domains own mailboxes wrote to. `known_own_nets`: nets own
senders used. In-order learning: sort sessions by (start, entity); fingerprint each against the
history before it, then update. Detect never updates within the batch; `learn=True` adds the
unflagged sessions afterwards.

`Signal {pillar, kind, severity 1-3, text, tags[], details[]}`, sorted (-severity, order below).
Order = `SIGNAL_KINDS`:

| kind | pillar | when (severity) |
|---|---|---|
| threat_list | structure | sender, domain or source address in `threat_senders` (3); own and null senders by source address only |
| lookalike_domain | structure | external domain imitates an own, partner or protected domain: equal confusable skeleton, or edit distance 1 (2 when the name is ≥ 9 characters), or the own name plus a hyphenated or joined word, or as a label below another name (3; embedded name 2; 1 when the organisation has long exchanged mail with it). Or a domain new to the baseline imitates that of a correspondent (`confusable` 2, `near` and `same-name` 1; one more beside a claimed reply or, unless `same-name`, a lure) |
| brand_lookalike | structure | brand word in a domain that is not the brand's (2) |
| own_domain_spoof | structure | own-domain sender, inbound path: usable public address not in `known_own_nets`, own recipients, and the sender did not write outside from that network (2; 3 with a blocked row or a lure; for an established sender a lone payment word is not enough, it needs a credential lure or two kinds of lure); mark `forged` (3) |
| vip_lookalike | structure | VIP local part at a freemail or other external domain (2) |
| recipient_harvest | structure | external, ≥ harvest_recipients distinct failed recipients at ≥ share (3) |
| adaptive_retry | structure | mark `adapted` (2; 3 when two kinds of thing changed or it happened twice) |
| polymorphic_lure | structure | mark `varied` with a theme (2; 3 when partly blocked, beside an imitated name, or from several linked domains) |
| delivered_after_block | structure | mark (no history: 3 with a lure or an imitated name, else 2, or 1 for a `net:` copy; established: 1, or 2 with an imitated name: filters stop a part of ordinary bulk mail) |
| distributed_template | structure | mark (2; 3 with a lure from a sender without history, or when partly blocked) |
| inbound_flood | pace | `rcp:` thresholds and ≥ volume_factor × its history (3) |
| external_forwarding | structure | mark, count ≥ forward_min, and `exact` ≥ forward_min or share ≥ 0.5 (2; 3 when the target is freemail or never contacted before) |
| reply_to_suspect | structure | mark (2) |
| internal_spread | structure | own sender, one novel template to ≥ fanout_inbound own recipients and ≥ 2 × its past maximum, with a credential, payment, payroll, giftcard or document lure (3), or together with recipient_fanout/novel_source_net (2) |
| recipient_fanout | pace | own: distinct external recipients in 1 h ≥ fanout_external and ≥ volume_factor × history (2; 3 at ≥ 4× the floor); external: distinct own recipients ≥ fanout_inbound and, if established, ≥ volume_factor × its past maximum (2) |
| blocked_mail | structure | blocked rows: ≥ 1 (1); share ≥ 0.5 with ≥ 2, or ≥ 5 from a sender that is not established (2) |
| delivery_failures | structure | failure_min and share (2) |
| bounce_flood | pace | `snd:<>` or bounces ≥ 20 to one own mailbox (2) |
| large_external_send | structure | bytes to external ≥ large_send_bytes and ≥ volume_factor × history, target freemail or never contacted (2) |
| credential_lure, payment_lure | structure | lures credential / payment, payroll, giftcard, bank_details in the subject; external without history (2); established, one we wrote to, or own (1). 2 as well for an established external sender in a sudden blast (`recipient_fanout` with a subject new to it), or when it announces new bank details |
| document_lure | structure | external: subjects with a document, delivery or urgency lure and none of the above (1; without history 2 when it reached ≥ 5 own mailboxes or one subject has two of these kinds; established 2 in a sudden blast; official domains of the brand list always 1 unless in a blast) |
| thread_claim | structure | reply/forward subject from an address never seen and never written to (1; 2 with a lure) |
| varied_wording | structure | mark `varied` without a known theme (1, everyday change) |
| message_burst | pace | max_10m ≥ burst_messages, and not usual for the entity (2) |
| volume_spike | pace | messages ≥ factor × max_messages and ≥ volume_min, established (2) |
| novel_source_net | novelty | established sender with 1 to 8 known usable nets sends from a new one that fewer than 5 senders use (2) |
| novel_recipients | novelty | own: ≥ 10 recipient domains that nobody here ever wrote to, and at least half of its outside domains, warmed up (2); established: ≥ 3 domains new to this sender (1) |
| novel_template | novelty | established sender whose templates are few (≤ 8 known, ≥ 2 sessions each) uses a new one (1) |
| unusual_hour | novelty | circular distance > 1 h from every known hour, ≥ 5 sessions (1) |
| new_domain | novelty | registrable domain not in the baseline, warmed up (1) |
| new_sender | novelty | entity below min_history (1) |
| periodic_send | pace | beacon_min intervals with cv ≤ beacon_cv (1) |

`rcp:` sessions only get `inbound_flood` and `bounce_flood`, `snd:<>` only `bounce_flood` and `threat_list`. The name of a VIP stands only in the details of `vip_lookalike`, never in a sentence. Per-entity novelty needs `min_history`; global rarity needs `warmup_days`; a run without a baseline
is only possible for one address (section 16.4). Known senders keep their signals.

Tokens (`+=`): `W={1:2,2:4,3:6}`: `sig:k W`, `pillar:p W/2`, `sig:k:tag W/2` (10 tags);
`kind: 2`, `dir:<d> 1`, `status:<s> 0.5+0.5*lnq(n)`, `tpl:<template> 1+lnq(n)` (top 8),
`lure:<l> 1`, `tz:<shape> .5`, `own:<0|1> 1`, `free:<0|1> .5`, `rdom:<d> .5` (top 8, own senders
only), `sdom:<d> .5` (top 8; `net:` and `rcp:` only), `b:<name>:<floor(log2(x+1))> 1` for messages,
rcpts, size_max/1024, max_1h. The entity's own address and domain are **not** tokens, or rotating
senders would never cluster. `qn(x)` = largest 2^j-1 ≤ x; `lnq = j*LN2`. Learned stop tokens as in
webprint (never `sig: pillar: kind: lure:`). Embedding exactly as webprint `embed.py`/`hash.js`.

`timing_shape`: `single` (1 message), `periodic`, `burst` (max_10m ≥ 30), `machine` (median gap < 5 s and ≥ 10),
`interactive` (median 30-3600 s), else `steady`.

## 8. Detection

As webprint: **OUTLIER** `nn < outlier_threshold`, *and* the session has a signal that is not everyday change (the
analyst's churn list below; such sessions are results, not anomalies). **CLUSTER** sessions of ≥ 3 distinct cluster keys (registrable
sender domain for `snd:`/`dom:` external, else entity; `net:` copies do not count) at ≥ cluster_threshold, each with a signal of severity 3, or of severity 2 when some
mail was not blocked and nn < cluster_max_nn (blocked spam runs look alike every day). The search is quadratic, so it compares at
most 3,000 different vectors, delivered mail and the strongest signals first; `cluster_skipped` counts sessions left out.
**PATTERN** top match of family attack or abuse, score ≥ pattern_flag_score, at the pattern's own maximum confidence; and every session with the `threat_list` signal.
**CAMPAIGN** in a campaign with a flagged attack member and ≥ 2 days or ≥ 2 cluster keys.
`tune`: leave-one-out over at most `tune_max_queries` rows by even stride, without the warm-up days; a session with nothing but
everyday change can be no outlier and scores 1. `suggested = round(clamp(p0.1 - 0.02, 0.6, 0.8), 4)`: about one ordinary session in a
thousand falls below it. `limited`: the clamp decided, so the number does not describe this tenant.

**Pattern library** (webprint's `PatternDef`/`Pred` DSL and scorer; no learned prototypes, so
`score = rule`; margin and coverage as there; no motifs). `what`: `sig`, `f` (feature), `kind`,
`timing`. `f` features: `messages, recipients, n_rcpts, n_ext_rcpts, n_own_rcpts, n_senders,
n_sdoms, n_nets, n_tpls, ok_share, blocked_share, failed_share, tpl_top_share, rcpts_per_msg,
max_10m, max_1h, bytes_ext, size_max, own, freemail, established, history, reply_share, bounce_share,
group_share, lures (kinds), first_contact, hours_span, tpl_variety` (known templates per earlier session: people vary their
subjects, systems do not).

Attack: `phishing_blast, credential_phish, bec_payment_lure, payroll_diversion,
lookalike_domain_sender, brand_impersonation, own_domain_spoof, thread_hijack_lure,
vendor_account_compromise (established external sender; with a lure, beside a new network, a sudden blast or new bank
details), snowshoe_campaign,
filter_evasion_retry, adaptive_phish (section 17), recipient_harvest, mail_bomb, compromised_mailbox_outbound,
internal_phish_spread, auto_forward_exfil, bulk_external_exfil, engaged_with_lure, threat_list_hit`.
Abuse: `unsolicited_bulk, backscatter, misconfigured_sender` (failures from an own system).
Benign: `newsletter, automated_notifier, scheduled_report, person_to_person, internal_broadcast,
group_expansion, transactional_mail`. Names of attack patterns say "suspected" where the data cannot prove them.

MITRE names (v20): T1566 Phishing; T1589.002 Email Addresses; T1583.001 Domains; T1684.001
Impersonation; T1684.002 Email Spoofing; T1586.002 Email Accounts; T1078.004 Cloud Accounts; T1534
Internal Spearphishing; T1114.003 Email Forwarding Rule; T1048 Exfiltration Over Alternative
Protocol; T1667 Email Bombing; T1657 Financial Theft; T1199 Trusted Relationship. T1656 and T1672 were
retired; do not use them.

**Archetypes**: deterministic leader clustering of baseline vectors in (start, session_id) order:
join the best leader with cosine ≥ 0.6 (ties: older), else become a leader; keep the 48 largest with
≥ 3 sessions as `A01..`. Label = top 5 bounded-vocabulary tokens (`sig: kind: dir: status: tpl: lure: tz:`) of the leader by
weight. E = usual daily share × live sessions, the usual share being the median over the baseline
days weighted by their sessions (neither the first days, when every sender is new, nor quiet weekends move it). Live rows:
`stable|drift_up|drift_down|vanished` by webprint's z rule (max(O,E) ≥ 20;
vanished: on ≥ 5 of the last 7 baseline days, E ≥ 5, O ≤ E/10, window ≥ 20 h). Emerging: live sessions at < 0.6 to every
archetype, leader-clustered at 0.9, ≥ 3 cluster keys.

**Campaigns**: candidates = attack/abuse match ≥ 0.6, flagged with severity ≥ 2, or marked `adapted` (its blocked senders look like everyday spam). Signature `P`
pattern (or `anom:<signal>`), `T` top template (if not popular), `D` registrable sender domain (external),
`N` net (usable, not Microsoft), `Z` size bucket, `R` replied/suspect link. Bands: `T`(≥ 3 words)`+Z`, `P+T`, `P+D`, `P+N`, `D+N`;
plus explicit links from marks (`reply_to_suspect.suspect_session`, `distributed`, `adapted` or a themed `varied` (`AD|theme|first sender`), and an own mailbox that engaged or
received → its later misused or spreading session; a new network alone is no such link). Union-find; join stored campaigns by band keys;
a new campaign needs a flagged member, and ≥ 2 cluster keys, ≥ 2 days, an explicit link, or a high-confidence attack member. `K0001..`.
A stored campaign keeps the span of each session (`spans`), so a session seen again in an overlapping window is counted once.

**Mail kill chain** stages, in order, each `{ts, basis, session_id, what}`:
`recon` (recipient_harvest), `attempt` (blocked rows), `delivery` (a lure or look-alike or flagged
message delivered), `engagement` (reply_to_suspect), `account_misuse` (that mailbox: `campaigns.misuse_of`: novel_source_net; recipient_fanout, volume_spike and
message_burst only beside a new network, recipients unknown to everybody here, an account lure, blocked or failed mail, or spreading:
a monthly invoice run is a rush of mail too), `internal_spread`, `exfil_or_fraud` (forwarding, large send, external fan-out
after engagement). Basis `attempt` for recon/attempt, else `inferred`. The delivery is that of the mail
that was answered. A later stage is dated by its evidence after the reply: the first message from the new network, the start
of the busiest ten minutes (misuse) or hour (outside fan-out), the first copy of the spread subject, the first forwarded or
the largest message. `full_chain` = delivery, engagement and
one of the last three, in order, within `chain_window`. Always with the caveat that a chain is inferred from mail flow alone.

**Analyst**: webprint's risk sum (severities, +2 cluster, +1 nn<0.5, +1 high attack match, +1
multi-day or multi-source campaign (not beside a one-day cluster: the same evidence), +3 full chain, else +2 for engagement or
later in a campaign of ≥ 2 sessions; +1 delivered attack mail; `new_sender`, and `novel_source_net` beside `own_domain_spoof`, add nothing, nor does `delivered_after_block` beside `adaptive_retry`; of
recipient_fanout, message_burst and volume_spike only the strongest counts: one rush of mail) and caps: all signals churn
(`new_* novel_template unusual_hour periodic_send novel_recipients(1) blocked_mail(1)
delivered_after_block(1) credential_lure(1) payment_lure(1) document_lure(1) lookalike_domain(1) varied_wording`) 2; high-confidence abuse match 6; benign top match at high
confidence and no severity 3: 4; `outcome` blocked: 6; a new external sender's fan-out or `polymorphic_lure`, delivered in full, with nothing imitated,
blocked or answered: 6 (a newly introduced service looks the same; the advice says how to register it);
`suppressed` 2. A cap is itself a negative factor, so the factors always add up to the risk. Verdict ≥ 7 likely_malicious, ≥ 3 suspicious, else benign. `outcome` = `none |
blocked | partly_delivered | delivered | sent (own sender)`; `blocked` only when every row is final and at least one was filtered or
quarantined, `none` when nothing was delivered so far (pending rows) or everything failed. `sending` axis (descriptive, never scored) =
`person | automated | bulk | mixed | unknown` with reasons; unknown under 5 messages. The LLM analyst is not part of
v1; the UI offers "Copy LLM prompt" with untrusted-data fencing and masked local parts.

## 9. Report (contract for engines and UI)

```
{exchangeprint: version, schema: 1, org[], own_domains{}, window{start,end ISO}, rows, messages, sessions,
 parse_stats{}, completeness{field: share present}, thresholds{outlier,cluster}, baseline{sessions, from, to, days},
 score_distribution{p1,p50}, status{}, directions{},
 series{unit:"hour"|"day", t0, buckets, by_status{status:[n]}, by_direction{dir:[n]}, flagged:[n]},
 clusters[{id,size,entities[],cluster_keys,centre,min_similarity,max_similarity}], cluster_skipped,
 anomalies[Anomaly], results[Result],
 patterns{library_version, library[], counts{id:{sessions,entities,anomalies}}, unmatched},
 archetypes[], emerging[], vanished[], drift[], campaigns[Campaign],
 senders[SenderRow], domains[SenderRow], networks[SenderRow], ips[IpRow], ip_totals{}, mailboxes[MailboxRow], tables_total{},
 allowlist?{...}, learned?, target?{...} (section 16.5: a targeted run, in which more fields can be null)}
Anomaly = {session_id, entity, display, kind, own, start, end (epoch s), messages, recipients, status{}, directions{},
 types[], nn_score, nn_session, own_history_score, cluster, cluster_score, suppressed, signals[], fingerprint,
 features{}, edges[], related[sid], marks{}, matched_patterns[], archetype{id,sim}|null, timing, outcome, sending{mode,reasons[]},
 campaign: id|null, analysis{summary, verdict, risk_score, risk_factors[{score_modifier,explanation}],
 attack_techniques[], catalogue[], recommended_actions[]}}
Result = {session_id, entity, kind, start, end, messages, recipients, status{}, types[], nn_score, nn_session,
 signals:[kind], top_pattern, pattern_score, archetype, campaign, outcome, sending, neighbours[{session_id,score}](≤5)}
Campaign = {id, status:"active", new, patterns{}, signature{}, first_seen, last_seen, days[], sessions, entities[≤50],
 n_entities, sender_domains[], networks[], recipients_hit (count of own addresses with a delivered row), delivered, blocked, max_risk,
 kill_chain|null, session_ids[≤200]}
kill_chain = {stages[{stage,ts,basis,session_id,what}], missing[], full_chain, elapsed_s, caveat}
SenderRow = {key, kind:"address|domain|network", own, first_seen, last_seen, messages, recipients (distinct), delivered, blocked, failed,
 other (rows), bytes, lures{}, subjects[≤5], sender_domains[≤10], networks[≤10], new (bool), delivered_after_block,
 anomalies, types[], patterns[], campaigns[], mitre[], max_risk|null, verdict|null, series[], allowlisted?}
MailboxRow = {address, inbound, delivered, blocked, external_senders, first_contact (messages), suspicious_delivered,
 suspicious_blocked, suspicious_senders[≤10], campaigns[], outbound, external_recipients, engaged (bool), misuse[signal kinds],
 stage (furthest kill-chain stage)|null, max_risk|null, series[]}
```

Also present: `features.{nets, source_ips (≤16), n_ips, no_ip}` on anomalies, `source_ips, n_ips, no_ip` on sender rows (`no_ip`: messages
without a usable address, which no IP entry of the allow-list can cover), `n_entities` on
clusters, `live_keys` on archetypes. `outcome` of a suspected own-domain spoof is the delivery result, not `sent`.

SenderRow, IpRow (section 9.1) and MailboxRow: every flagged one plus the 500 busiest others; `tables_total` has the true
counts. Floats are rounded to 6 decimals, half even. Times in rows are epoch seconds. Sorting: anomalies
(-risk, start, entity); rows (-max_risk (null = -1), -anomalies|-suspicious_delivered, -messages|-inbound, key). `canonical(report)` (webprint
`ir.canonical`) is the parity form.

**State** is one gzip JSON file `state.json.gz` (mtime 0, atomic replace) used by both engines:
`{exchangeprint_state:1, version, config, own_domains, window, profiles, popularity, stop_tokens, vectors[[sid, entity, start, [cols], [vals], real]], archetypes, days, campaigns, results_until, learned[[from, to]]}`.
`real`: the session had more than everyday change. `learned`: periods whose rows were learned (gaps up to an hour joined);
`build_baseline` on an existing state leaves out rows from them, so nothing is learned twice, and raises `ValueError` when none is left.
The browser keeps it in IndexedDB and can export and import it. Loading a wrong format, an altered
shape (`STATE_SHAPE`) or more than 512 MB unpacked raises `ValueError`.

**Allow-list**: entries `{item, kind: address|domain|ip, reason, expires, added}`; CSV, text and JSON as in webprint;
limits and formula-injection-safe CSV as there. Applied after analysis: marks, hides from totals, ranks last, exit code.
Never changes scores. An IP entry covers a sender only when it covers every address of it (`no_ip` = 0). A row of `ips` is covered by an IP
entry that contains its address, never by an address or domain entry; its conflicts are those of its own `sessions`, and `threat_list` whenever
the row has that field set. An address entry matches the whole
address, digits included. Conflicts are never hidden: `threat_list`, `full_chain`, `lookalike_domain` (severity ≥ 2); and for an address or
domain entry, since the sender is only claimed, `novel_source_net`, `own_domain_spoof` and every severity 3 signal of an external sender.
`report.allowlist = {version, digest, entries, active, expired, hits[], suppressed{anomalies,rows}, conflicts[{item,entity,reason}]}`.

### 9.1 Threat IPs (`ips`, `ip_totals`)

One row per source address of the window: `FromIP`, as Exchange wrote it. It is the last host that handed the mail over. That can be a
relay, a mail service or a gateway in front of Exchange rather than the origin, and it is blank or private for part of the mail.

**Which addresses.** Public and Microsoft addresses that inbound mail (own recipient, external or null sender) came from, and those that a
finding on an own or relaying sender is credited to: an own address used from a new network matters most of all. A row then counts *every*
message from its address, whatever its direction, so its numbers are those of a search for that `FromIP`. All other messages are counted in
`ip_totals.excluded`: private address, no address, and addresses that only own, outgoing or relayed mail without such a finding came from (offices). So
`messages = all.messages + excluded.{own,private,no_ip}_messages`, always.

**Whose finding is it.** A finding is credited to an address only for messages of its session that came from that address, judged on
the session's own messages, never on the capped lists:

| Finding | Credited to |
|---|---|
| external sender (`snd:`) or domain (`dom:`) | every address its messages came from, except: with `novel_source_net`, only the addresses in the new networks (the usual servers of an established sender stay clean) unless the sender itself is on the threat list; with `threat_list` by address and no other signal of severity ≥ 2, only the listed addresses |
| own sender | only addresses in the networks that `novel_source_net` or `own_domain_spoof` is about, and listed addresses. Other findings on a mailbox say nothing about where it wrote from |
| `net:` | none: it is about all senders of a /24 or /64 together. The row counts in `network_findings` those whose session holds mail from the address |
| null sender | listed addresses only: bounces come from everybody's servers |
| `rcp:` | none: a flood comes from many innocent servers |

`ip_totals.findings_without_ip` counts the findings on external senders that no address can carry (no usable `FromIP`).

**Shared addresses.** `shared` is `microsoft` (the published Exchange Online ranges) or `domains`: at least `SHARED_DOMAINS` (5, our default) different registrable
sender domains wrote from it *outside* findings. A finding whose only signal of severity ≥ 2 is an IP entry of the threat list does not count here: listing the address of a mail service flags
everybody who uses it, and must not make it look like the address of one sender. A source of throw-away domains whose mail all belongs to findings is therefore not called shared. Services such as Google or a
newsletter provider are not recognised by name: the trace does not identify them. `freemail` counts messages that claim a free-mail domain: such mail normally comes
from the provider's servers, which many people share, but the trace cannot confirm it. `freemail_finding`: the worst verdict is that of free-mail senders alone. Such an address keeps its verdict and is marked "Free-mail?", but like a shared one it is left out of the
"Likely malicious" count and series and stated beside them, so a forged free-mail sender on a hostile server is found under "With findings" and not there. A verdict on a row is that of the worst finding credited to it, never a judgement of the
address, and no text suggests blocking a shared one. Findings of one sender on a shared address say nothing about its other senders; `finding_messages` against `messages` is the measure.

**The other findings.** `uncredited` names every finding whose session holds mail from the address without being credited to it (the "none" rows above, and the other addresses of a sender), so that a search
for one address lists exactly the sessions that saw it. `network_findings` counts those on its network. A row with one of these and no finding of its own shows "Network finding", never "none", and passes the
"With findings" filter; `network_only` is their number. Risk and order stay those of credited findings.

**New.** The baseline keeps networks (/24, /64) of delivered mail, neither single addresses nor mail that was always blocked. `new_net` speaks of the network only and means "no delivered mail in the baseline"; no text
may call the address new, or say that the network was never seen. `null` for
Microsoft addresses, which the baseline does not learn. The state is unchanged.

```
IpRow = {key (address), kind: "ip", network, shared: "microsoft"|"domains"|null, freemail (messages), threat_list: "address" (the address is listed) | "sender"
 (a listed sender or domain wrote from it) | null, new_net: bool|null, net_senders (baseline senders of the network, 64 = 64 or more)|null, first_seen, last_seen,
 messages, own_messages (with an own sender address), bounces (null sender), recipients (distinct), mailboxes[≤10] and n_mailboxes (own, with a delivered row),
 delivered, blocked, failed, other (rows), bytes, lures{}, subjects[≤5], senders[≤10], n_senders, sender_domains[≤10], n_domains, other_domains (with mail outside findings),
 finding_messages, finding_delivered (of them, with a delivered row), finding_senders[≤10], n_finding_senders, first_block|null, delivered_after_block, time_to_block|null (seconds),
 anomalies, freemail_finding (bool), network_findings, sessions[] (session_id of every credited finding), uncredited[] (of every other one that holds its mail), types[], patterns[], campaigns[], mitre[], max_risk|null, verdict|null, series[], allowlisted?}
ip_totals = {all{}, shared{}, freemail{}, rest{}, excluded{own_messages, own_ips, private_messages, no_ip_messages, inbound_private, inbound_no_ip}, findings_without_ip,
 shared_domains, series{ips[], likely_malicious[], messages[], finding_messages[]}}
all, shared, freemail, rest = {ips, flagged, network_only, likely_malicious, suspicious, listed, new_nets, messages, finding_messages, delivered, blocked, failed, other, bytes,
 after_block_ips, delivered_after_block}
```

`senders` are sender keys as in the Threat senders table, `<>` for the null sender. `first_block` is the first message from the address with a blocked row, and `delivered_after_block` the
messages from it, of any sender, that were delivered (may be in Junk) later than that: on a shared address they may have nothing to do with one another. `time_to_block` runs from the first message
of a finding from this address to the first such message that was blocked. It exists only when one was, is dated by `Received`, and cannot see mail that was removed after delivery.
A message to own and outside recipients is judged by its own half in these three and in `finding_delivered`. `all` covers every address, `shared` the shared ones among them, `freemail` those with `freemail_finding` that are not shared, `rest` those that got no row.
`flagged`: a credited finding; `listed`: `threat_list` is set. `series` has the buckets of `report.series`: addresses active, addresses that are likely malicious, *not shared and without `freemail_finding`*, with a message of a finding, messages.
Flagged rows, for the cut at 500, are those with a finding, a finding on their network, or `threat_list` set. A report made before this section has neither key; everything that reads reports must accept that.

Cost, measured on synthetic data: 0.02 s of a 0.6 s `detect` for 3,991 messages, 0.17 s of 3.9 s for 79,820. The table is about a fifth of the report of a small tenant (571 rows, 0.60 million characters of 3.0 million).

## 10. Python API

```
engine.build_baseline(rows, cfg, state=None) -> State        engine.State.load(path)/.save(path)/.to_json()/.from_json()
engine.tune(state, apply=False) -> dict                      engine.detect(rows, state, learn=False, allow=None, target=None, baseline=True) -> report
parser.read_rows(paths, cfg, stats, target=None) -> list[Row] (deduplicated, sorted)     parser.rows_from_text(text, cfg, stats, target=None)
target.Target.parse(items, window=None, prefiltered=False)
jsonio.canonical(obj) -> str
```
JS has the same functions, taking text chunks in place of paths; a targeted run is `detectTarget(chunks, target, {state | config, allow, onProgress})`.

## 11. Command line

`synth --out DIR [--seed 7] [--days 10]`; `baseline FILES --state DIR [--append] [--config F] [--partial]`; `tune --state DIR [--apply]`;
`detect FILES --state DIR [--report F] [--learn] [--min-risk N] [--allowlist F]... [--outlier-threshold X] [--partial] [--target-ip A]...`;
`detect FILES --target-ip A... --no-baseline [--config F] ...` (section 16.6);
`show --state DIR [--entity E]`; `patterns list|explain`; `catalogue [--out F]`; `allowlist check|apply`;
`demo --out docs/demo/data`; `macros`. `detect` prints the anomalies, the top threat IPs, full chains and what went quiet. Exit: 0 ok, 1 error, 2 anomalies found, 64 usage, 130 interrupted. All terminal output
passes `terminal_safe` (subjects are attacker-written), and characters that the console cannot show are escaped. `--partial` accepts a
cut-off JSON array.

## 12. Splunk app

App id, view, bundle and macro prefix are all `exchangeprint`. Macros (admin-writable):
`exchangeprint_index` = `(index=o365 OR index=main)`, `exchangeprint_sourcetype` =
`sourcetype IN ("o365:reporting:messagetrace", "o365:graph:messagetrace", "ms:o365:reporting:messagetrace")`, `exchangeprint_base`,
`exchangeprint_census` (tstats count by day/hour), `exchangeprint_rows`: one row per event projected from `_raw` with
`json_extract`, `coalesce` over both shapes, columns
`received,time,org,messageid,traceid,sender,recipient,subject,status,fromip,toip,size`, ended by a
sentinel row `received="~end"`. `exchangeprint_source`, `exchangeprint_columns` and `exchangeprint_end` serve targeted runs (section 16.7). `StartDate`, `EndDate` and `Index` are not fetched.

Because `_time` can differ from `Received`, slices are padded by an hour and rows outside the
window by `Received` are dropped. When the rows show a larger difference (a time zone read wrongly), the ends are read as
far out as that, up to 24 hours; beyond that a warning says that mail may be missing. Slices are one day (one hour above 200k rows a day); export endpoint with job
fallback; retries; missing sentinel = incomplete slice = retry, then error, never a silent partial. The census ends with a sentinel too, a slice
must bring at least the events that the census counted in the hours it holds whole, and a finished job whose messages say that results are incomplete is
retried like a failed one; other warnings of a job are passed on. Row cap 1 000 000 per
job (configurable), refused before fetching with the choices.

One engine worker (`engine.worker.mjs` + `engine.host.mjs`), page-thread fallback. RPC as webprint; methods `init, setConfig,
getConfig, plan, buildBaseline, tune, detect, importState, exportState, clear, layoutGraph, cancel`. The worker returns the report;
the page-side `ReportModel` answers every view query. A job can be cancelled until its result is kept: from the progress event
with `final` on it runs to its end, and the page reports what the engine answers, not what it asked for. The demo keeps its baseline
and settings in memory only.

`own_domains` and `subject_mode` shape what a baseline learns. A change of them is saved but waits: the baseline goes on with
the values it was built with (`built_with` in its summary) until it is rebuilt, and the page says so. Only own domains equal to those
the baseline already uses apply at once, as a confirmation. No network call except Splunk's own REST on the same origin.

Views: `overview, anomalies, patterns, campaigns, senders (Threat senders), ips (Threat IPs), mailboxes, graph, investigate, data, settings`.

**Threat IPs** (`views/ips.jsx`, `ReportModel.ips()`): eight tiles that filter the table, three charts of `ip_totals.series`, the table with filters, text
search and CSV export, and the panel. The page names a row `ip:<address>`: its anomalies are the row's `sessions`, never a match on the capped address lists; its graph
adds the address as a node without a verdict; its raw-event search compares `FromIP`. The column is called *Worst finding*, not verdict, and *Likely malicious* leaves out shared
addresses and those with `freemail_finding`, and says how many. Tiles count what their filter lists (allow-listed rows hidden); addresses in `rest` are stated beside them. *Messages*, *Blocked* and *Unique IPs* are of the whole window.
Advice never proposes to block a shared address. A report without `ips` gets an empty state. Investigate shows the rows of a searched address or range; a single address
matches the sessions its row names (`sessions`, `uncredited`), else findings that list it. Where only the network matches and the address list of a finding is cut, the page counts such findings as not certain and lists none;
only for a report without `ips` does it fall back on the network, and says so. Investigate also says how many of the senders of an address it can list. A hidden row still opens from there, and says it is hidden. Settings refuse threat-list and known-sender entries that could
never match (a range with a dash, a defanged address, a web address), which the engine would take for a domain.

## 13. Synthetic organisation (`synth.py`)

`contoso.com` (tenant `contoso.onmicrosoft.com`), about 300 mailboxes, `--days` baseline + live day 2026-12-14. Records are byte-shaped
as the user's sample. Documentation IP ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/15, 2001:db8::/32, which `ip_class` treats as public,
so that the many ordinary senders have distinct networks; plus Microsoft ranges for mail from other tenants), reserved domains (`.example`, `.test`, contoso, fabrikam, etc.).
Writes `baseline.jsonl, live.jsonl, config.json, expected.json`. Ordinary traffic: people (working hours, threads, partners),
newsletters, notifiers, scheduled reports, distribution lists (`Expanded`), one-off new senders, normal spam that is
filtered, NDRs, duplicates and `Pending`→final pairs. Each attack pattern has at least one planted scenario, one of them a full chain
(look-alike lure → delivered → reply → mailbox misuse from a new network → internal spread → external sends). Benign traps: marketing blast by the own
marketing mailbox with history, new supplier, all-staff mail, payroll run, password-reset notifier, authorised
phishing simulation (`known_senders`), large but usual external send, vanished newsletter; and mail whose subjects all differ (section 17.6): sales outreach,
a paper that sends each reader another article, code hosting, a new ticket system, personalised marketing, a supplier that resends a quarantined invoice, outreach about payments
(a known false alarm), the people of a new partner firm, and a new supplier who writes to a distribution list after spam to it was stopped.
New parts are planted last, so the rows of the others stay as they are.

## 14. Tests

pytest: parser (every status, both shapes, SRS/BATV/VERP, bad data, Unicode), own-domain inference, sessions, each signal
fires and does not fire, patterns, campaigns and chain, Threat IPs (`test_ips`: attribution, shared, no address, an independent recount from the raw records), analyst caps, allow-list, report schema, order independence, state round trip,
CLI exit codes, `test_end_to_end` (every planted scenario and trap; false positives on ordinary sessions ≤ max(3, 2 %) flagged and 0 likely
malicious), `test_js_parity` (canonical report and state equal; second seed; allow-list; Graph-shaped input; targeted runs), `test_target` (grammar vectors
shared with `test/target.test.mjs`, filtered input against full input and the full run, what is left out, the search as a superset over random spellings), `test_splunk_app` (deterministic package, check_package,
AppInspect when installed), `test_wording` (forbidden claims: "opened", "clicked", "SPF failed", "malicious attachment", "credentials stolen",
"spoofing confirmed"). JS: node tests and Playwright specs (every tab and theme, demo parity badge, and
`splunk.spec.cjs`: the Data view with the real engine against a mocked splunkd, whose report must equal the Python engine's). The hand-written
test report must keep the engine's report shape and library version (`node tools/fixture_library.mjs`).

## 15. Left out of v1, on purpose

Targeted runs by sender or domain (by source address: section 16), Splunk Enterprise Security context, CISA indicators (web-specific), live
Event Hub consumption, LLM triage, motifs, time-lapse replay, geography, join with `o365:management:activity` (would confirm sign-ins,
mailbox rules and hard deletes; the natural next step).

## 16. Targeted runs: the mail of one address or range (`target.py`)

"Analyse one IP" analyses only the mail that came from up to 16 source addresses or ranges, over any window, against the existing
baseline or, on request, without one. It follows webprint's section 24. Splunk filters first, so 90 days of one address cost a
fraction of 90 days of mail; dropped files and the demo are filtered by the engine. Both engines give byte-identical reports.

### 16.1 The target

The match is on `FromIP` alone, in its canonical form (`norm_ip`: brackets, port and the IPv4-in-IPv6 form removed, IPv6 in any spelling
and case). **`ToIP` is never looked at.** `FromIP` is the last host that handed the mail over, so it can be a relay or a gateway;
mail without a usable `FromIP` cannot be found this way.

`split_items(text)` splits at commas and ASCII blanks. `parse_targets(items)` → `(cidrs, query, errors)`: `query` holds the items as
given, `cidrs` the normalised texts (`203.0.113.7/32`, host bits cleared), without duplicates, sorted by (version, network, prefix),
`errors` one `{item, code}` for each bad item, in order. The checks, in order:

| Code | When |
|---|---|
| `empty` | no item at all |
| `too_long` | more than 60 code points |
| `chars` | anything but `0-9 a-f A-F . : /` and square brackets |
| `prefix` | two slashes, or a length that is not a number up to 32 or 128 |
| `address` | not an address; text after a bracket; a port and a length together |
| `mapped` | a range of `::ffff:a.b.c.d` addresses shorter than /96: no IPv4 range |
| `too_broad` | IPv4 shorter than /16, IPv6 shorter than /48 |
| `too_many` | once, at the 17th different range |

Unlike webprint, an address may be written as a threat-list entry may (section 4): `203.0.113.7:25`, `[2001:db8::1]:25`, `[2001:db8::]/64`,
`::ffff:203.0.113.7`. They stand for the address they name.

### 16.2 Where the filter runs, and why both ways give the same report

`parser.parse_record` drops a record whose address is outside the target, or (when the target has a window) whose time is outside
`[from, to)`, **before** it is counted, de-duplicated or made into a message. So a full input and the rows that Splunk already filtered
give the same rows, and the same report byte for byte, except `target.input`, which says what was read and left out. Therefore:

* `parse_stats` counts only records of the target. Records that cannot be read at all cannot be attributed to anybody; they are in
  `target.input.unreadable`, and 0 in `parse_stats`.
* The rule that drops small groups of rows with a week of silence around them (`bad_time`, section 5) is off: the mail of one address
  has such gaps. Rows more than 400 days from the middle one are still dropped.
* A row is judged by its own `FromIP`. If the trace gave the address only on the `Pending` row of a delivery and not on the final one, the
  delivery shows as pending.

`detect(rows, state, target=T)` filters the rows it is given once more, never learns (`learn` is a `ValueError`) and never changes the
state. Own domains, thresholds and profiles are the baseline's. No row left is the error `NoTargetMail` (JS: `name`
"NoTargetMail", `detail` the target block): it names the window, and says that mail without an address could not be matched. Rows of the
address that were there but had no readable time or no recipient are counted (`unusable`), and the error then says so, not that there were none.

### 16.3 What needs all mail

Results that would be *wrong* on part of the mail are left out. Results that are *incomplete* are shown and named.

| `not_evaluated` | Why, and what the report has instead |
|---|---|
| `clusters` | look-alike sessions of other sources are not here: `clusters: []`, `thresholds.cluster: null` |
| `population` | archetype status, `vanished`, `drift`, `emerging` compare the volume of all mail: all `[]`. A session's own nearest archetype stays |
| `networks` | a /24 or /64 is judged by all its addresses: no `net:` session or network row; `network_findings` and `network_only` are `null`. Evaluated for the networks that lie wholly inside a target range; the code is left out when all do |
| `mailbox_floods` | a flood comes from many addresses: no `rcp:` session |
| `mailbox_activity` | what the receiving mailboxes sent is not here: in `mailboxes`, `outbound, external_recipients, engaged, misuse, stage, max_risk` are `null`, and only mailboxes that got mail from the target are listed |
| `replies` | replies to suspect mail are outbound and do not come from the address: no `reply_to_suspect` |
| `forwarding` | needs what the mailbox received from everybody: no `external_forwarding` |
| `thread_hijack` | that a reply answers nothing can only be said with the outgoing mail: `thread_claim` stays at severity 1 and speaks of the baseline alone |
| `learn` | nothing is learned |

| `partial` | |
|---|---|
| `sender_sessions` | a sender or domain that uses several addresses appears only with its mail from the target; its session can start later and be smaller, and so can its row in the sender tables |
| `campaigns` | sessions of the target and campaigns of the baseline; members at other addresses are missing |
| `kill_chain` | stages that a targeted run cannot see are in the chain's `not_evaluated`, not in `missing` |
| `distributed` | one subject from many domains counts only domains that used the target. Messages marked as replies are not counted: without the outgoing mail they could be answers to it |
| `after_block` | a blocked copy that came from another address is not known |
| `wording_groups` | linked senders at other addresses, and their blocked mail, are not known: `adaptive_retry` can be missed, and the number of wordings can be too low. Messages marked as replies are left out |
| `allowlist` | an IP entry covers a sender here when it covers the target; the sender may have other addresses |
| `own_domains` | only without a baseline and without configured own domains: inferred from little mail |

`can_overstate` names what may look *worse* than in a full run, because mail that speaks for the sender is not here: `sender_sessions`
(the ordinary mail that a sender sent from other addresses is not counted, so its shares of blocked mail, of one subject or of few
recipients are higher, and an attack pattern can match more strongly than on the whole session), `first_contact` (an own mailbox may have written first, within the window), `own_domain_spoof` (the sender may have written outside from another
address of that network at the time), `varied_wording` (repeated subjects sent from other addresses, or mail that your side wrote first, would make a sender with many wordings look ordinary) and, without a baseline, `unknown_history` (a sender of many years is judged like a stranger).

The rows of `ips` are the exception: all mail of the address in the window is here, so its counts are complete.

A long window can reach into or before the baseline's own period. `against_baseline` counts the rows `before`, `within` and `after` it: mail
from `within` was partly learned and so is compared with itself, which makes it look known; of mail from `before`, "not in the
baseline" says little.

### 16.4 Without a baseline

`detect(..., target=T, baseline=False)` takes a state without a session for its configuration and leaves it alone. Own domains come from the
configuration, else they are inferred: domains that bear the tenant's name, else the recipients' (one address mostly writes *to* the
organisation), when they are at most 5 and none is free mail, else as in section 5. The source is `inferred` and the page must warn.

Nothing is compared with the past, and every such field is `null`, never "new": `baseline`, `thresholds.outlier`, `score_distribution`,
`nn_score`, `nn_session`, `own_history_score`, `archetype`, `new` (senders, domains, networks, campaigns), `new_net`, `net_senders`, `new_nets`,
`first_contact` (mailboxes), and the features `established, history, first_contact`. A pattern predicate on a feature that is `null` is
left out of the score, the coverage and `missing`; one that a pattern requires does not hold. The same holds for a predicate on signals
that such a run never gives (`PAST_SIGNALS`), when it names no other. Texts that speak of what is usual say what was measured instead
(`COLD_TEXT`: "a large amount of data sent outside"). No subject counts as routine because it was seen on several days (section 7 does so
for a first baseline): an attacker repeats subjects too, and a longer window must not hide what a shorter one shows. No OUTLIER, so only strong patterns, the threat list and campaigns flag a
session, and 0 flagged is possible while `results` lists every session. `without_baseline` = `outlier, new_sender, source_network, subjects,
recipients, usual_hours, usual_volume, own_domain_spoof, thread_claim, varied_wording (it is evaluated, but a known sender whose subjects always differ counts as a stranger),
internal_spread, correspondent_lookalike, archetypes, campaign_history`.

### 16.5 `report.target`

Present only in targeted runs; a report without it is a full run.

```
{version: 1, query[], cidrs[], window: {start, end} | null (none was asked for: all of the input),
 rows, messages, sessions,                       of the target
 without_rows[],                                 those of `cidrs` that no usable row came from
 input: {filtered_by: "engine" | "splunk",
         window: {start, end} | null             times of all rows read, wrong dates left out (engine only)
         records, messages                       others in the window, left out
         no_ip                                   of these records, without a usable FromIP
         outside                                 records outside the asked window
         unreadable},                            broken records, of anybody
                                                 filtered_by "splunk": all of these are null, which means unknown, not 0
 networks[] (net: sessions evaluated), not_evaluated[], partial[], can_overstate[],
 baseline: "used" | "none", without_baseline[], against_baseline: {before, within, after} | null}
```

Also `null` in every targeted run: `completeness.ip` (every row has one, by selection), `ip_totals.excluded.no_ip_messages` and
`inbound_no_ip`, `ip_totals.findings_without_ip`; and `tables_total.networks` when no network was evaluated.

### 16.6 Command line

`--target-ip` can be repeated and takes several items with commas. Bad items are listed one per line. `--no-baseline` needs `--target-ip`, takes
`--config`, refuses `--state`; without it `--state` is required and `--config` refused. `--learn` with `--target-ip` is refused. All of these exit
with 64. No mail of the target is an error (1), not a clean result (0). The text output says what was not evaluated and which of the
addresses had no mail.

### 16.7 Splunk

`spl.target_search(cidrs)` and `ingest/spl.js targetSearch` build the same text from normalised CIDRs only, and refuse anything else:

```
`exchangeprint_base` <terms> | `exchangeprint_source` | where <cidrs> | `exchangeprint_columns` | `exchangeprint_end`
```

`exchangeprint_source` reads `FromIP`/`fromIP` into `xp_ip` and removes blanks, brackets, port and `::ffff:`; `exchangeprint_columns` and
`exchangeprint_end` are the parts of `exchangeprint_rows`, which is unchanged. The filter runs before the other fields are extracted and
before the sentinel row is appended, so on the indexers.

* **Terms** (what the index looks up) must never lose an event. `"` is a major breaker, so an IPv4 address begins an index token of its
  own: `TERM(203.0.113.7*)`, for a range the whole octets of its prefix (`TERM(203.0.113.*)`). Every IPv4-in-IPv6 spelling holds the
  group `ffff`, which is always written so; `OR "ffff"` finds them. An IPv6 address has many spellings, but `:` is a minor breaker and a
  group that is not zero is never left out: each such group inside the prefix must be there as a word, with 0 to 3 leading zeros
  (`("db8" OR "0db8")`). The last two groups may also be a dotted quad. No such group, no terms: the search then reads all mail of the
  window and is slower (`prefilter: false`). This rests on the default segmentation of the index (`segmenters.conf`, full), and on
  addresses that are not written with JSON escapes.
* **The filter** is `cidrmatch` on `xp_ip`, for an IPv4 range also with its `::ffff:` form; for IPv6 targets every address that ends
  in a dotted quad passes. It may pass too much; the engine filters again.
* **No text of the user reaches a search.**

The census still counts all events of the window: it finds a wrong index or an empty window, which is not the same as an address without
mail, and sets the slices. It cannot count one address, so neither the row cap nor the check of a slice against the count applies.
A slice is up to 7 days and 2 million events (1 day, or an hour on a busy day, without terms). The cap applies to the rows that
arrive. Slices end in the sentinel; a job that reports missing results is retried as always; but a loss that Splunk does not
report shows in a full run as a count that differs, and not here. The ends are read a whole day further, since the few
rows of one address do not show how far `_time` is from `Received`.

### 16.8 The page

`detect` of the worker takes `target: {ips}` and `baseline: false`; bad items are refused before anything is read, `learn` is refused, and
nothing that is kept changes. Files are read whole, the demo's baseline and live files together; the engine filters by address and
window (both ends or none).

* **The card "Analyse one IP"** (Data tab): addresses, From/To with 7, 30 and 90 days, "Use the baseline" (off and explained when there is none),
  learning not offered. For files "Every date in the files" is the default. It says when the index cannot find a range, lists what is wrong with
  each item, and keeps its values; chosen files stay listed. More rows than the cap: one choice, twice the cap.
* **Where it reads**: what is chosen under "Read events from", which stands for the whole page; dropping files chooses them. A run remembers where it was
  read, its label says "(files)", and the ways below go back to Splunk or the demo when the open run came from there.
* **Ways to it**: Investigate for an address or range (also when no run is open), and the panel of Threat IPs. The window is the 30 days up to the end of
  the open run, 90 when that run covers 30, and that of the run when it covers 90: then the button says "on its own", not "over a longer window".
* **The result** opens in Investigate, which lists every session of the run, flagged or not. A search wider than the target is not called complete. No mail of the address is a job that ends with "Nothing found",
  neither done nor failed; the open run stays.
* **The banner** on every tab names the addresses, those without mail, the window that was read (for files the time of all their rows), what was not evaluated, a missing baseline and rows from the baseline's own
  period; its details hold the rest of section 16.5. "Back to the full run" reopens the run on all mail from which the first address was analysed, on the
  same tab; the list of the last eight runs never drops it. Runs live in the tab, so a reload loses them all.
* **Every `null` of 16.3 to 16.5** is shown as "not evaluated" or "not compared", never as 0, "no" or "new"; views that would be empty for that reason say so.
  That includes the figures of the page itself: the tiles of source networks, the number of full chains, and the count of each library pattern that needs a
  signal or feature the run does not have (`ReportModel.outOfReach`).
  Kill-chain stages of `not_evaluated` are not called "not seen". The digest badge of the demo belongs to the full run. Export names carry the address; the
  copied prompt says that only mail of the address was read. `report.target` of an opened file is not trusted (`model/target.js`).

## 17. Varied and changing wording: AI-assisted-looking phishing (`wording.py`)

### 17.1 What is claimed, and what never is

A program that rewrites its text for every mailbox, or keeps changing until the filter lets it through, leaves a trace in the mail flow. This
section detects **that behaviour**. It does not detect AI. Templates with many slots, a paid service or a patient person leave the same
trace, and somebody who uses AI for one good text leaves none. So the pattern is called "Suspected adaptive phishing (varied or
changing wording; AI involvement unconfirmed)", its confidence is never above medium, and no text says that AI was used.

* A message trace has no message text: **writing style is not analysed**, and cannot be.
* Words such as "ChatGPT" or "ignore previous instructions" in a subject are the sender's claim. No signal reads them.
* AI use by itself is no sign of malice: honest sales tools use it too. Without a lure or an adaptation nothing here rises above risk 2.
* ATT&CK has T1588.007 "Obtain Capabilities: Artificial Intelligence". It would fit only if AI use were confirmed. The pattern's note says so;
  it is not in the list of techniques, because lists lose such a remark when they are exported.

### 17.2 Whose mail is compared

Inbound mail of senders without history (fewer than `min_history` sessions of the address and, unless free mail, of its domain) that nobody here wrote to before.
A *unit* is one such sender key. Units are linked into a *group* when they share

* the registrable domain (not free mail);
* a public network that no known sender uses and of whose inbound mail in the batch ≥ 75 % is theirs and about one theme (shared mail hosts fail this); or
* mailboxes: ≥ 3, and at least half of the larger side, of those that got a **blocked** copy from an earlier unit on the same theme, at most `after_block_window` before; and
  both units wrote to ≥ 3 different sets of mailboxes. Everybody who writes to one distribution list has its mailboxes in common: a new supplier is not linked with the spam that was
  stopped on the way to the same accounts desk. The price: attackers who write only to one list, however often, are not linked either.

The mail of a group is cut into *runs* where it is silent for a day. Slow senders are therefore judged beyond the two hours of a session; the
sessions of one run all carry its marks, and the numbers are those of the run, not of the session; the page says so. Varied wording is looked for in the first 300 messages of a run. A change
after a block is looked for in the whole run, however long the blocked part is, with at most 45,000 comparisons of two subjects (about 300 wholly different ones, or tens of
thousands that are alike); after them a subject not seen before counts as no wording, and `compared` < `messages`.

### 17.3 Wordings and themes

* **Words**: the subject template (digits, addresses, links and reply prefixes are gone) without the words of the recipient's own address (messages to
  ≤ 5 recipients). A word of a script written without blanks (Thai, Lao, Myanmar, Khmer, kana, Han) is read as its pairs of neighbouring characters.
* **One wording**: two subjects share half of their words (Dice), or a common beginning and end make up half of the longer one. Each subject joins the
  first wording it is like. This knows no language.
* **Mail merge**: when one pair of neighbouring words, or one first word, stands in half of the different subjects ("Ticket … updated", "[shop/stock] …"), the
  subjects are one frame with slots, and `varied` is not set. A lure that always begins alike escapes by this rule; that is the price for ticket, build and calendar mail.
* **Theme**: `credential`, `money` (payment, payroll, bank details, gift card), `document` or `delivery`, when ≥ half of the messages carry such a lure (section 5). The
  lure lexicon is English, so **themes are too**. Urgency alone is no theme.

### 17.4 Marks

* `varied`: ≥ `varied_wordings` wordings, which are ≥ `varied_share` of the messages compared, to ≥ `varied_recipients` mailboxes, and no mail merge. A linked group that does not reach this is
  looked at again sender by sender, so that repeats of one address do not hide another that varies. Without a
  theme only for a single sender. Not for a group that is linked by its domain alone, whose senders wrote fewer than two messages each on average, and of which fewer than `adapt_blocked` rows were
  blocked: those are the people of a new partner firm. With a theme it is `polymorphic_lure`, else `varied_wording`, which says little and is counted as everyday change: it is
  what a foreign-language lure gives, and so does an honest seller.
  `{theme, themed, linked_by[], first_sender, messages, compared, recipients, senders, domains, networks, delivered, blocked, wordings, max_wordings_10m, names, samples[≤6]}`.
  `themed`: how many of the compared messages name the theme; the texts give the number when it is not all of them. `names`: how many different recipient names stand in subjects. Only the number is kept. The names themselves can stand in `samples`, which are redacted subjects as everywhere else.
* `adapted`: the run is themed and has ≥ 2 subject templates. It is cut into *rounds*: a new one begins with a source (address and network) new to the run, and when
  a known source comes back after ten minutes with a new wording. A round is an adaptation when something in it is new (`wording`, `sender`, `domain`, `network`), everything earlier has
  fallen silent, earlier mail within `after_block_window` was blocked for ≥ `adapt_blocked` mailboxes and for ≥ 60 % of its rows, and of the round's own rows
  ≥ `adapt_blocked` and ≥ 60 % were delivered. What changed is counted from the last blocked mail on, and once until
  mail is blocked again (`times`). Of these rounds only those with delivered rows are `adapted` ("got through"): one whose mail failed is not. A changed number in the same subject, or another address of the same /24, is no change: `delivered_after_block` says that.
  The first fields to `networks`, `delivered`, `blocked` as above, and `{changed[], times, n_rounds, blocked_before, delivered_after, first_block, first_ok,
  rounds[≤8 {n, start, end, sender, network, messages, delivered, blocked, wordings, subject, changed[], adapted}]}`. Of more than eight rounds the first, those that got through and the blocked one before each are
  kept before others; `n` is the number of the round. `blocked_before` and `delivered_after` count the whole run.

A `dom:` or `net:` session carries a mark only when at least half of its messages are in the run. Tags of the signals: the theme, `fast` (≥ 8 wordings within ten minutes), `personalised` (≥ 3
names), `group`; or what changed. Pace and names are tags, not signals: alone they describe any mailing.

Not evaluated: with `subject_mode: none` (templates are hashes), while a first baseline is built (everybody is new), and for senders that are established
or own: a hijacked partner or mailbox that words every mail differently is left to the other signals.

### 17.5 Pattern, risk, campaign

`adaptive_phish` needs an external sender and one of the two signals at severity 2; it is supported by a missing history, delivered rows, and, each by itself, blocked mail, an imitated name, `fast` and
`personalised`; history and a wholly blocked session speak against it. A match lists only the catalogue ids of the signals that are there. `polymorphic_lure` has severity 3 when part of the mail was
blocked and part delivered, or a name is imitated, else 2: several domains alone do not raise it, because the customers of one new billing host look like that.
Varied wording that was delivered in full, with nothing blocked, imitated or answered, lifts no risk above 6 (suspicious), also when the linked group is a cluster: a new
adviser or a newsletter on security looks the same. A risk that is above 6 without it stays there. Adaptation is not capped, so with a lure it reaches "likely malicious". Of it and
`delivered_after_block` the stronger one counts: the blocks are the same. The bonus for a match of high confidence passes over `adaptive_phish`, which never has it. So the new signals never lower a risk.
Both signals count as lures for the kill chain; sessions of one group become one campaign; an answer to such a sender is `reply_to_suspect`.
Catalogue: MSG-016, MSG-017, COR-010 (all partial) and the gap MSG-018, "Mail written with an AI tool".

### 17.6 Measured on synthetic data, and limits

Synthetic data shows that the rules do what is written here, not how often they are right on real mail.

* 24 seeds with the rows of version 0.1.1: the same 1366 anomalies as before, with the same signals, risks and texts, every one. On the new rows, the lure (20 wordings, one sender) and the group of
  three domains are found in 24 of 24 seeds. Sales outreach and the paper give `varied_wording` and are not flagged; code hosting, the ticket system, the offer, the resent invoice, the
  ten people of a new partner firm and the supplier who writes after stopped spam to the same distribution list give none of the new signals.
* What it changes against 0.1.1 on the same new rows: the delivered sender of the group goes from suspicious (3; once 7) or no finding (3 seeds) to likely malicious (10) in every seed,
  its two blocked senders from no finding to suspicious (6). The varied lure was already suspicious (6) through its sign-in words and fan-out, and stays there: it gains the
  pattern and the evidence, not risk. Outreach of a payments tool goes from no finding (12 seeds) or 3 (12 seeds) to 6: a false alarm, see below.
* Some honest look-alikes are flagged by signals that were there before, and exactly as by 0.1.1: a personalised parcel offer from a new shop (`document_lure`, suspicious 5, and its
  network 4 to 5), the domain of the new partner firm (3; not its people), and the resent invoice below.
* Lures drawn from 20 wordings by one new sender: found in 40 of 40 trials at 6 messages or more, in 0 of 40 at 4 or 5.
* **Known to be flagged wrongly** (suspicious, not above 6 by this; measured in 6 seeds each with a second generator, 0.1.1 in brackets). New senders whose honest subjects are about a lure theme, in many wordings:
  a newsletter about passwords (3 to 5), an accountant who writes about invoices, payroll and payments (3), a sales tool for payments (0), a recruiter whose subjects name the salary (3), a payroll or HR
  service (3), and the customers of a billing host that is new here, each with an own domain (0). Nothing in a trace tells them from a lure that was delivered.
  Above 6: a security mailing list without a tag whose subjects begin with "Re:" was likely malicious before (7) and is now 9; most of that comes from `thread_claim`.
* A supplier who resends a quarantined invoice to two mailboxes gives neither signal; `delivered_after_block` beside a payment word already judged such mail as likely malicious, and still does.
  A new sender whose honest mail on one theme is first blocked for three mailboxes and then let through under other subjects is an adaptation by these rules.
* **Missed**: fewer than six wordings or mailboxes (`slow_varied_lure` in the synthetic data); a fixed beginning or word pair; subjects put together from slots with synonyms, or the same words in another order (one
  wording by the rule above); a set of wordings that is sent about twice or more, because then fewer than 60 % of the messages are worded differently (20 wordings: found in 33 messages, not in 34; a lower share
  would flag new finance and parcel services); a new address of one domain for every message, with little blocked (the price for new partner firms); one message, or many, to one distribution list from different senders; a group
  that changes domain, network *and* mailboxes; a straggler of the old mail after the change; a pause of
  more than a day; lures without a word of the lexicon in half of the subjects (at most `varied_wording`); one good text for everybody.

### 17.7 States and reports of version 0.1.1

A state holds nothing new. Its configuration lacks the four keys of section 4 and gets their defaults. Stored campaigns are kept. A report of 0.1.1 opens as before; it has neither marks nor
pattern, and the page shows the library that the report brings. In the other direction, 0.1.1 ignores unknown keys of a newer state's configuration.
