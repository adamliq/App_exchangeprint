#!/usr/bin/env node
// The antivirus-trigger gate: what a Defender-style heuristic or signature scan of the package
// would most likely react to, checked mechanically. build.mjs runs it on the bundles (fails the
// build), tools/check_package.mjs on the .spl (fails `npm run gate`).
//
//   node tools/av_scan.mjs [APP_DIR | FILE.spl] [--demo] [--no-clamav]      (npm run avscan)
//
// Default target: splunk/app/exchangeprint; --demo: docs/demo, with each .gz decompressed. Fails
// (exit 1) on the curated triggers (PATTERNS: EICAR, AMSI/ETW bypass names, credential dumping
// tools, download cradles, encoded command lines, the Log4Shell literal, webshell bodies, reverse
// shells, miner markers, DDE / CSV formula payloads, base64 PE/ELF/gzip/zip headers), on any
// base64 WebAssembly module and on any base64 run of 1000+ characters. When clamscan is on PATH
// the CLI also runs ClamAV and fails only on a detection.
//
// The pattern list is stored encoded (r18) and decoded at start, so this file is not a trigger
// file itself.
import { readFileSync, readdirSync, statSync, mkdtempSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { tmpdir } from "node:os";
import { gunzipSync } from "node:zlib";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { joinContinuations } from "./rules.mjs";

const here = dirname(dirname(fileURLToPath(import.meta.url)));
export const MAX_B64_RUN = 1000;

// r18: ROT13 on letters, ROT5 on digits, "." and "~" swapped, then reversed
const PLAIN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.~";
const SWAP = "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm5678901234~.";
const MAP = new Map([...PLAIN].map((c, i) => [c, SWAP[i]]));

/** The encoding of one string; applying it twice gives the string back. */
export function r18(s) {
  const cps = Array.from(s);
  for (let i = 0; i < cps.length; i++) {
    const c = MAP.get(cps[i]);
    if (c !== undefined) cps[i] = c;
  }
  return cps.reverse().join("");
}

// [name, r18-encoded regex source, flags]
const ENCODED = [
  ["EICAR test file", "9[\\CN@%C!B0K|RYVS-GFRG-FHEVIVGAN-QENQANGF-ENPVR", ""],
  ["AMSI/ETW bypass name", "rgveJgariRjgR|)fyvgH|abvffrFarcB|ersshOanpF|qryvnSgvaV:?(vfzn", "i"],
  ["credential dumping tool family", "czhqvavz}59,5{]a\\^[?)yyq~\\:?(fpifzbp|czhQrgveJczhQvavZ|thorq::rtryvivec|vjvxyvgart|czhqnfy|fqebjffncabtby|nfyehxrf|mgnxvzvz", "i"],
  ["PowerShell expression-alias call", "(\\*f\\KRVo\\", ""],
  ["PowerShell download cradle", "tavegF91rfnOzbeS|garvyPorJ~\\grA|tavegFqnbyajbQ|abvffreckR-rxbiaV", "i"],
  ["encoded command (-enc + base64)", "}7,5{=},16{]/+4-5m-nM-N[+f\\)qanzzbpqrqbpar|bpar|par|ar|pr|r:?(-f\\", "i"],
  ["certutil download command line", ":?fcggu}53,5{]a\\^[rupnpyeh-}53,5{]a\\^[?)rkr~\\:?(yvghgerp", "i"],
  ["PowerShell encoded command line", "},3{F\\+f\\?)qanzzbpqrqbpa|?pa|p:?(r-f\\}53,5{]'\"\\a\\^[?)rkr~\\:?(yyruferjbc", "i"],
  ["Log4Shell JNDI literal", ":vqaw{\\$\\", "i"],
  ["webshell body", ")RVXBBP|GFRHDRE|GFBC|GRT:?(_$\\*f\\(\\*f\\)prkr_yyruf|heugffnc|zrgflf|gerffn|ynir:?(|cuc?\\<", "i"],
  ["reverse shell", "o\\v- ufnoo\\|/cpg/irq/", ""],
  ["miner marker", "rivuavbp|gutvabgclep|cpg+\\zhgnegf", "i"],
  // a spreadsheet function counts only with a quoted argument: a minifier may name a function "dde"
  ["DDE / CSV formula payload", ")|\\|]'\"[*f\\(\\:?(*f\\)YZKGEBCZV|RPVIERFORJ|YRPKRFZ|RQQ:?(*f\\=|o\\BGHNRQQo\\|+q\\}8,6{]M-N[!*f\\'*]a\\'^['*f\\|\\+]~_4-5m-nM-N[|!*f\\'*]a\\'^['*f\\|\\*]~_4-5m-nM-N[*f\\]-@+=[*f\\)]'\"g\\;,e\\a\\[|^:?(", "i"],
  ["base64 PE/ELF/gzip/zip header", "},76{]/+4-5m-nM-N[)OQfRH|Vf9U|EZI5s|NbIG|DcIG|DdIG:?()]/+4-5m-nM-N[!<?(", ""],
];
/** the decoded trigger patterns: [name, RegExp] */
export const PATTERNS = Object.freeze([
  ...ENCODED.map(([n, src, f]) => [n, new RegExp(r18(src), f + "g")]),
  ["base64 WebAssembly module", new RegExp(r18("DomSTN"), "g")],
  [`base64 run of ${MAX_B64_RUN}+ characters`, new RegExp(`[A-Za-z0-9+/]{${MAX_B64_RUN},}`, "g")],
]);

/** files: [{path, text (binary files as latin1)}] → {findings: [{path, check, detail}]} */
export function avScan(files) {
  const findings = [];
  for (const f of files) {
    const text = joinContinuations(f.text);
    for (const [check, re] of PATTERNS) {
      re.lastIndex = 0;
      const m = re.exec(text);
      if (m) findings.push({ path: f.path, check, detail: JSON.stringify(text.slice(Math.max(0, m.index - 30), m.index + Math.min(m[0].length, 60) + 30)) });
    }
  }
  return { findings };
}

/** app-relative {path, text} of every file of a directory */
export function readAppDir(dir) {
  const out = [];
  const walk = (d) => {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else out.push({ path: relative(dir, p).split("\\").join("/"), text: readFileSync(p).toString("latin1") });
    }
  };
  walk(dir);
  return out;
}

/** files plus, for each gzip file, its decompressed member as "<path>!" (Defender unpacks gzip,
 * so the demo's .gz files are scanned as their content) */
export function withGunzip(files) {
  const out = [];
  for (const f of files) {
    out.push(f);
    if (!f.path.endsWith(".gz")) continue;
    let data;
    try { data = gunzipSync(f.data || Buffer.from(f.text, "latin1")); } catch { continue; }
    out.push({ path: f.path + "!", text: data.toString("latin1"), data });
  }
  return out;
}

/** {path, text, data} of the regular files of a .spl (paths without the top folder) */
export async function readSplFiles(file) {
  const { readSpl, APP } = await import(pathToFileURL(join(here, "package.mjs")).href);
  return readSpl(readFileSync(file)).filter((e) => e.type === "0")
    .map((e) => ({ path: e.path.startsWith(APP + "/") ? e.path.slice(APP.length + 1) : e.path, text: e.data.toString("latin1"), data: e.data }));
}

/** ClamAV on the files (written to a temp folder): {ran, infected, output} */
export function clamav(files) {
  const which = spawnSync("sh", ["-c", "command -v clamscan"], { encoding: "utf8" });
  if (which.status !== 0) return { ran: false, infected: 0, output: "clamscan not on PATH" };
  const dir = mkdtempSync(join(tmpdir(), "xp-avscan-"));
  try {
    for (const f of files) {
      const p = join(dir, ...f.path.split("/"));
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, f.data || Buffer.from(f.text, "latin1"));
    }
    const r = spawnSync("clamscan", ["-r", "--no-summary", "--infected", "--heuristic-alerts=yes", "--detect-pua=yes", dir], { encoding: "utf8" });
    const lines = (r.stdout || "").split("\n").filter((l) => /FOUND$/.test(l)).map((l) => l.replace(dir + "/", ""));
    // exit 0 clean, 1 found, 2 error (e.g. no signature database)
    return { ran: r.status === 0 || r.status === 1, infected: lines.length, output: r.status === 2 ? (r.stderr || "").trim().split("\n").pop() : lines.join("\n") };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const argv = process.argv.slice(2);
  const demo = argv.includes("--demo");
  const target = demo ? join(here, "..", "..", "docs", "demo")
    : argv.find((a) => !a.startsWith("--")) || join(here, "..", "app", "exchangeprint");
  const files = demo ? withGunzip(readAppDir(target)) : target.endsWith(".spl") ? await readSplFiles(target) : readAppDir(target);
  const { findings } = avScan(files);
  console.log(`av_scan ${target}: ${files.length} files`);
  for (const f of findings) console.log(`  FAIL ${f.path}: ${f.check}: ${f.detail}`);
  let bad = findings.length;
  if (!argv.includes("--no-clamav")) {
    const c = clamav(files);
    if (!c.ran) console.log(`  clamav: skipped (${c.output})`);
    else { console.log(`  clamav: ${c.infected} detection(s)${c.output ? "\n" + c.output : ""}`); bad += c.infected; }
  }
  console.log(bad ? `av_scan: FAIL (${bad})` : "av_scan: PASS");
  process.exit(bad ? 1 : 0);
}
