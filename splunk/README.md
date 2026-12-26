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
hour further, because `_time` can differ from `Received`. Rows outside the window by `Received` are
dropped. Each search ends in a row whose `received` is `~end`; without it the slice is incomplete and
is fetched again, three tries in all, then the request fails.

## Commands (in `ui/`, Node 22 or later)

    npm ci
    npm run build        bundles into app/exchangeprint/appserver/static/pages/, and the notices
    npm run package      build, then dist/exchangeprint-<version>.spl
    npm run check        heuristic package checks
    npm run gate         package, check and AppInspect (see APPINSPECT.md)
    npm test             node tests
    npm run demo         also writes docs/demo/ (data: python -m exchangeprint demo)
    npm run release      raises the patch version, then the gate

The package is reproducible: the same tree and `SOURCE_DATE_EPOCH` give the same bytes.

## Not verified here

The searches and the page have been tested against a mock splunkd, not a live Splunk.
