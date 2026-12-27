# The Splunk app: development notes

`app/exchangeprint/` is the app as it is packaged; its own `README.md` is the user guide. `ui/` holds
the JavaScript engine, the page, the build and the tests. The design is in `../DESIGN.md`
(section 12 for the app).

## How it fits together

    Splunk Web page   pages/exchangeprint.js     views, ReportModel, EngineClient
      | RPC
    engine worker     pages/engine.worker.mjs    three-line shell of pages/engine.host.mjs
      |                                          EngineHost (worker/host.js): methods, order, saving
      |                                          ingest: Splunk, files, demo → text chunks
      |                                          engine: text chunks → state, report
    Splunk REST       search/v2/jobs/export, or search/jobs when export is blocked

* The view `exchangeprint` uses Splunk's own `pages/splunk_ui_app.html` template, which loads
  `appserver/static/pages/exchangeprint.js`: view name, bundle name and app id must stay equal.
  `exchangeprint_classic` loads the same bundle inside a Simple XML dashboard.
* If the worker does not start within 8 seconds, the same host runs on the page thread.
* `ui/src/worker/engine.js` is the only worker module that imports the engine.
* `default/macros.conf` is generated: `python -m exchangeprint macros`.

## Fetching

`ui/src/ingest/collect.js`. The census (`tstats`, events per hour) comes first. A window above the row
cap is refused with the choices before a row is fetched. The window is cut by `_time` into days, or
hours on a day with more than 200 000 events, without gaps or overlap; only the outer ends reach an
hour further, because `_time` can differ from `Received`. Where the rows show a larger difference the
ends are read that much further, up to 24 hours; beyond that a warning is shown. Rows outside the
window by `Received` are dropped.

**One address or range** (*Analyse one IP*, `target` in the worker's `detect`): the row search gets index terms and an exact filter on `FromIP`, both built
from checked, normalised ranges only (`ui/src/ingest/spl.js`, `targetSearch`), and the engine filters again. The census counts everybody's mail, so it
sets the slices (up to 7 days) and finds an empty window, but it cannot check how many rows of one address should arrive, and the row
cap applies to the rows that did. The rules are in `../DESIGN.md`, sections 16.7 and 16.8.

Every search, the census included, ends in a row whose `received` is `~end`. A slice is incomplete when
that row is missing, when it holds fewer events than the census counted in its whole hours, or when
its job's messages say that results are missing. It is then fetched again, three tries in all, and after
that the request fails. Other messages of a job are passed on to the user.

## Commands (in `ui/`, Node 22 or later)

    npm ci
    npm run build        bundles into app/exchangeprint/appserver/static/pages/, and the notices
    npm run package      build, then dist/exchangeprint-<version>.spl
    npm run check        heuristic package checks
    npm run gate         package, check and AppInspect (see APPINSPECT.md)
    npm test             node tests
    npm run demo         also writes docs/demo/ and the top index.html, the demo for GitHub Pages (data: python -m exchangeprint demo --out docs/demo/data)
    node build.mjs --harness                the page of the browser specs
    node --test test/browser/*.spec.cjs     the browser specs (they need Playwright's Chromium)
    node tools/fixture_library.mjs          refreshes the pattern library in the hand-written test report
    npm run release      raises the patch version, then the gate

The package is reproducible: the same tree and `SOURCE_DATE_EPOCH` give the same bytes.

## Releases

Raise the version (`npm run release` does it, and runs the gate), commit the source, package it from that
commit, and add the package with its `.sha256` to `../releases/` as `exchangeprint-<version>-<commit>.spl`,
where `<commit>` is the short id of the source commit. To check a release, check out that commit, run
`npm run package` and compare `../dist/exchangeprint-<version>.spl` with it.

The version in `app.conf` and `package.json` belongs to the app. The engine's own version, written
into every report, is in `exchangeprint/__init__.py`.

## Varied or changing wording

`ui/src/engine/wording.js` mirrors `exchangeprint/wording.py`; `../DESIGN.md`, section 17, is the contract. It writes the marks `varied` and `adapted`,
from which come the signals `polymorphic_lure`, `adaptive_retry` and `varied_wording` and the pattern `adaptive_phish`. The page shows them in
`ui/src/ui/components/Wording.jsx`. It describes behaviour in subjects and delivery, never AI use: message trace has no text to judge, so every label says
that AI involvement is unconfirmed. Keep that wording in new texts. The benign look-alikes, and the honest senders that are still flagged, are in section 17.6.
A state of version 0.1.1 needs no rebuild, and `../tests/fixtures/` keeps a state and a report of that version for the tests.

## Tests

`npm test` covers the engine, the fetching, the page's models and the package; the browser specs drive the
built page in Chromium, the Threat IPs tab included. `test/browser/splunk.spec.cjs` runs the Data tab with the real engine against a
mock splunkd (`_splunkd.cjs`) and compares the report with the Python engine's; `target.spec.cjs` does *Analyse one IP* on the demo, on files and against that mock. `../tests/test_js_parity.py` compares both engines on
several inputs, `../tests/test_target.py` covers targeted runs and their search, and `../tests/test_splunk_app.py` builds, checks and vets the package.

## Not verified here

Nothing here has run against a live Splunk, only against a mock splunkd. Three things to check first on a real one:

* that the census (`tstats`) and the row search count the same events, since fewer rows than counted stops the run;
* the wording of the job messages that mark a result as incomplete, which is matched by pattern (`ui/src/ingest/rest.js`);
* that *Analyse one IP* finds every row of an address. Its index terms were checked against a model of Splunk's default segmentation, not a real
  index, and a lost row would not show as a count that differs. Compare it with a plain search on `FromIP` over the same window. The mock applies the filter
  for IPv4 only, so IPv6 was not run end to end in a browser.

Check also *Open raw events in Search* for a source address (Threat IPs). For IPv6 it has no search term to narrow by, so it
reads every event of the row's time span and can be slow.
