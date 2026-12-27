// The formatters: UTC everywhere, a dash (never "NaN" or a misleading 0) for what is not usable.
import test from "node:test";
import assert from "node:assert/strict";
import { DASH, bucketLabel, epochOf, fmtBytes, fmtDay, fmtDur, fmtMinute, fmtNum, fmtOffset, fmtPct, fmtScore, fmtShare, fmtTime, plural, tuneNote } from "../src/ui/format.js";

const T = Date.UTC(2026, 2, 10, 8, 6, 30) / 1000;

test("times are UTC and accept epoch seconds or ISO text", () => {
  assert.equal(fmtTime(T), "2026-03-10 08:06:30Z");
  assert.equal(fmtTime("2026-03-10T08:06:30"), "2026-03-10 08:06:30Z");
  assert.equal(fmtTime("2026-03-10T09:06:30+01:00"), "2026-03-10 08:06:30Z");
  assert.equal(fmtMinute(T), "2026-03-10 08:06Z");
  assert.equal(fmtDay("2026-03-10"), "2026-03-10");
  assert.equal(epochOf(T), T);
});
test("unusable values become a dash", () => {
  for (const f of [fmtTime, fmtMinute, fmtDay, fmtNum, fmtScore, fmtPct, fmtBytes, fmtDur, fmtOffset]) for (const v of [null, undefined, "", NaN]) assert.equal(f(v), DASH, `${f.name}(${v})`);
  assert.equal(fmtTime("not a time"), DASH);
  assert.equal(fmtTime(1e18), DASH);
  assert.equal(fmtShare(0, 0), DASH);
});
test("numbers, shares, sizes and durations", () => {
  assert.equal(fmtNum(1234567), "1,234,567");
  assert.equal(fmtScore(0.4), "0.400");
  assert.equal(fmtShare(1, 4), "25%");
  assert.equal(fmtPct(0.998, 1), "99.8%");
  assert.equal(fmtBytes(0), "0 B");
  assert.equal(fmtBytes(1536), "1.5 KB");
  assert.deepEqual([45, 720, 12600, 172800].map(fmtDur), ["45s", "12m", "3.5h", "2.0d"]);
  assert.equal(fmtOffset(0), "+0s");
  assert.equal(plural(1, "entity", "entities"), "1 entity");
  assert.equal(plural(0, "session"), "0 sessions");
});
test("bucket labels name the day at midnight", () => {
  const t0 = Date.UTC(2026, 2, 10) / 1000;
  assert.equal(bucketLabel("hour", t0, 0), "Mar 10 00:00");
  assert.equal(bucketLabel("hour", t0, 13), "13:00");
  assert.equal(bucketLabel("hour", t0, 13, true), "Mar 10 13:00");
  assert.equal(bucketLabel("day", t0, 2), "Mar 12");
});
test("the threshold check says when its suggestion was held at a limit", () => {
  const r = (low, suggested, limited) => tuneNote({ percentiles: { "p0.1": low }, queries: 4902, suggested, limited });
  assert.match(r(0.728, 0.708, false), /below 0\.728 \(4,902 sessions compared\).*just below that/);
  assert.match(r(0.4, 0.6, true), /held at 0\.600, the lowest value/);
  assert.match(r(0.95, 0.8, true), /held at 0\.800, the highest value/);
  assert.doesNotMatch(tuneNote({ suggested: 0.6, limited: true }), /NaN|undefined/);
});
