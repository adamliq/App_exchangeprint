// Copy the generated pattern library into the test report (test/fixtures/report.json), which is
// written by hand: run it after a change of exchangeprint/library.py (node tools/fixture_library.mjs).
import { readFileSync, writeFileSync } from "node:fs";

const at = (p) => new URL(`../${p}`, import.meta.url), json = (p) => JSON.parse(readFileSync(at(p), "utf8"));
const FIXTURE = "test/fixtures/report.json";
const report = json(FIXTURE), lib = json("src/engine/generated/library.json");
report.patterns.library_version = lib.version;
report.patterns.library = lib.patterns;
writeFileSync(at(FIXTURE), `${JSON.stringify(report)}\n`);
console.log(`${FIXTURE}: pattern library ${lib.version}`);
