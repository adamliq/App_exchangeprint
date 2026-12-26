// tools/av_scan.mjs, the antivirus-trigger gate.
import test from "node:test";
import assert from "node:assert/strict";
import { gzipSync } from "node:zlib";
import { avScan, PATTERNS, r18, withGunzip } from "../tools/av_scan.mjs";

const checks = (text) => avScan([{ path: "x.js", text }]).findings.map((f) => f.check);

test("curated triggers fail", () => {
  // stored encoded, so this file is not a trigger file itself
  const cases = {
    "Log4Shell JNDI literal": ":vqaw{$",
    "EICAR test file": "RYVS-GFRG-FHEVIVGAN-QENQANGF-ENPVR",
    "credential dumping tool family": "fqebjffncabtby::nfyehxrf",
    "PowerShell download cradle": "(tavegFqnbyajbQ~)garvyPorJ~grA gprwoB-jrA(",
    "webshell body": ";)]'k'[GFBC_$(ynir cuc?<",
    "reverse shell": "9999/6~5~5~56/cpg/irq/ &> v- ufno",
    "certutil download command line": "rkr~n/k//:cggu s- gvycf- rupnpyeh- yvghgerp",
  };
  for (const [name, text] of Object.entries(cases)) assert.ok(checks(r18(text)).includes(name), name);
  assert.ok(PATTERNS.every(([, re]) => re instanceof RegExp));
});

test("base64 binaries and long runs fail, also when esbuild breaks the line; ordinary code passes", () => {
  const pe = Buffer.concat([Buffer.from([0x4d, 0x5a, 0x90, 0]), Buffer.alloc(60, 7)]).toString("base64");
  assert.ok(checks(`var b = "${pe}";`).includes("base64 PE/ELF/gzip/zip header"));
  const wasm = Buffer.concat([Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), Buffer.alloc(30)]).toString("base64");
  assert.ok(checks(`"${wasm}"`).includes("base64 WebAssembly module"));
  const long = Buffer.alloc(900, 3).toString("base64");
  assert.deepEqual(checks(`"${long.slice(0, 500)}\\\n${long.slice(500)}"`), ["base64 run of 1000+ characters"]);
  assert.deepEqual(checks("var R=dde(S,C)"), [], "a minified name");
  assert.deepEqual(checks(r18('"k"(RPVIERFORJ=')), ["DDE / CSV formula payload"]);
  assert.deepEqual(checks('const lures = ["invoice", "password", "urgent"]; const re = /pay(ment|roll)/i;'), []);
});

test("gzip members are scanned as their content", () => {
  const files = withGunzip([{ path: "a.gz", text: gzipSync(r18(":vqaw{$")).toString("latin1") }]);
  assert.deepEqual(avScan(files).findings.map((f) => f.path), ["a.gz!"]);
});
