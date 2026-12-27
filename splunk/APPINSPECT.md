# AppInspect gate

Every package must pass Splunk AppInspect before it ships. The gate is `sh ui/tools/appinspect.sh`
(or `npm run gate` in `splunk/ui`, which builds, packages and runs the heuristic
`tools/check_package.mjs` first). It runs two passes on `splunk/dist/exchangeprint-<version>.spl`:

    splunk-appinspect inspect <pkg>.spl --mode precert --included-tags cloud
    splunk-appinspect inspect <pkg>.spl --mode precert --included-tags private_victoria

A pass needs 0 error, 0 failure and 0 future_failure. A warning passes only if its check name is
listed under "Justified warnings" below with a reason; the gate script reads this file. The JSON
reports go to `splunk/dist/appinspect-cloud.json` and `splunk/dist/appinspect-victoria.json`.

The script uses `splunk-appinspect` from PATH, else the program named by `EXCHANGEPRINT_APPINSPECT`,
else it installs `splunk-appinspect==4.4.1` into `splunk/.venv-appinspect`. `tests/test_splunk_app.py`
runs the gate when AppInspect is available and skips it otherwise.

One check is always skipped, `check_for_valid_package_id`: it applies only to packages with an
`app.manifest`, which this app does not ship; `app.conf` carries `[package] id = exchangeprint`.

## Latest result

splunk-appinspect 4.4.1, `exchangeprint-0.1.2-99bf674.spl`, 2026-12-27:

| Tag set | error | failure | future_failure | warning | success | not_applicable | manual_check | skipped |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| cloud | 0 | 0 | 0 | 1 | 96 | 150 | 0 | 1 |
| private_victoria | 0 | 0 | 0 | 1 | 94 | 148 | 0 | 1 |

`tools/check_package.mjs`: 59 passed, 1 warning, 0 failed. The warning is about script lines over 500
characters, which the bundler cannot split. These are local runs; Splunk Cloud vets the package again when it is uploaded.

## Justified warnings

AppInspect gives one at present, in both tag sets:

- `check_hostnames_and_ips`: it reports `203.0.113.5` and `203.0.113.7`, documentation addresses that serve as
  examples in the app's `README.md`, in the threat list field of the Settings tab and in the texts of *Analyse one IP*. Should a version report
  more: the private and reserved ranges (`10.0.0.0/8` and the like) and
  Microsoft's published Exchange Online ranges (`config.py`, exported to the engine) are data. They
  classify the addresses in the message trace, and nothing connects to them.
  `tools/check_package.mjs` allows only these ranges (`REVIEWED_CONFIG_RANGES` in `tools/rules.mjs`)
  and documentation ranges; any other address fails the package.

## What the app avoids, and why it passes

- **No server-side parts.** No scripts, binaries, inputs, REST handlers, lookups or saved searches.
  The only conf files are `app.conf` and `macros.conf`.
- **No dynamic code.** No `eval`, `new Function`, string timers, `blob:` or `data:` scripts,
  `importScripts`, remote imports or WebAssembly. `ui/build.mjs` and `tools/check_package.mjs` both
  enforce it.
- **No external loads.** Every request goes to the app's own static folder or to the Splunk REST API
  on the same origin.
- **Workers** start only as `new Worker(\`${base}engine.worker.mjs\`, {type: "module"})`.
- **Permissions.** Every macro is readable by all roles, writable by `admin` and `sc_admin`, and not
  exported.
- **Packaging.** Reproducible archive: sorted entries, owner 0:0, files 0644 and folders 0755, one
  mtime (`SOURCE_DATE_EPOCH`, else the last commit, else 0), no hidden files, no `local/`.
- **Antivirus hygiene.** `tools/av_scan.mjs` fails the build and the package on strings that
  signature scanners react to (download cradles, webshell bodies, formula payloads, base64 binaries).
