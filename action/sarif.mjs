// Merges every per-module ScanReport into one SARIF 2.1.0 log (OASIS errata 01).
//
// scan-cli already renders a single report as SARIF (`--format sarif`), but an
// action scans many modules and code scanning wants one log per workflow step.
// This script reads the JSON form of the pinned ScanReport schema
// (intel-schemas/ScanReport.json) and builds one run:
//   * one rule per S-*/NC-* code, sorted, carrying only its id: approved rule
//     text needs an Intel wording template and a pin, which this repo does not
//     have (AGENTS.md §5), so no sentence is written here either;
//   * one result per indicator, per not_checked code, and per file Scan could
//     not analyse (rule SCAN-UNANALYZABLE), never the word "safe";
//   * kind informational for an informational indicator, kind review for
//     everything else, and level none throughout: §3.27.10 requires levels
//     other than none only for kind fail, and no Scan output is a determination.
//
// Everything read from a report is hostile input: codes and facts are
// validated, control and bidi characters are stripped, and values are capped.
// A report that fails validation becomes an SCAN-UNANALYZABLE result rather
// than being partially trusted.
//
// Usage: node sarif.mjs --results <dir> --out <file> --tool-version <tag>
//                       [--cap-bytes <n>]
// Exit codes: 0 ok, 2 usage.

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const SARIF_VERSION = '2.1.0';
const SARIF_SCHEMA_URI =
  'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json';
const TOOL_NAME = 'sorosentinel-scan';
const UNANALYZABLE_RULE = 'SCAN-UNANALYZABLE';
const KIND_INFORMATIONAL = 'informational';
const KIND_REVIEW = 'review';
const LEVEL_NONE = 'none';
const ROLE_ANALYSIS_TARGET = 'analysisTarget';
const MAX_MESSAGE_CHARS = 1000;
const MAX_FACT_VALUE_CHARS = 120;

const options = { results: null, out: null, toolVersion: null, capBytes: null };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i += 1) {
  const flag = argv[i];
  const value = argv[i + 1];
  if (flag === '--results') options.results = value;
  else if (flag === '--out') options.out = value;
  else if (flag === '--tool-version') options.toolVersion = value;
  else if (flag === '--cap-bytes') options.capBytes = Number(value);
  else usage(`sarif: unknown argument: ${flag}`);
  i += 1;
}

function usage(message) {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}

if (!options.results || !options.out || !options.toolVersion) {
  usage('sarif: usage: sarif.mjs --results <dir> --out <file> --tool-version <tag> [--cap-bytes <n>]');
}
if (!fs.existsSync(options.results) || !fs.statSync(options.results).isDirectory()) {
  usage(`sarif: --results is not a directory: ${options.results}`);
}

// C0/C1 controls, bidi formatting and line separators. A WASM fact value or a
// file name can carry these; they must not reach a log.
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/g;
const INDICATOR_CODE = /^S-[A-Z0-9-]{1,64}$/;
const NOT_CHECKED_CODE = /^NC-[A-Z0-9-]{1,64}$/;
const ERROR_CODE = /^[a-z0-9_]{1,64}$/;
const FACT_KEY = /^[A-Za-z0-9_-]{1,64}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

function clean(value, limit) {
  const flat = String(value).replace(UNSAFE, ' ').replace(/\s+/g, ' ').trim();
  return flat.length > limit ? `${flat.slice(0, limit)}..` : flat;
}

function artifactUri(relativePath) {
  const segments = String(relativePath).split('/');
  for (const segment of segments) {
    if (segment.length === 0 || segment === '.' || segment === '..') {
      usage(`sarif: refusing an unsafe artifact path: ${relativePath}`);
    }
  }
  return segments.map((s) => encodeURIComponent(clean(s, 256))).join('/');
}

function messageText(code, facts) {
  let text = code;
  for (const [key, value] of facts) {
    text += ` ${key}=${value}`;
    if (text.length >= MAX_MESSAGE_CHARS) break;
  }
  return text.slice(0, MAX_MESSAGE_CHARS);
}

function factsOf(raw) {
  const pairs = [];
  if (raw === undefined) return pairs;
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null;
  for (const key of Object.keys(raw).sort()) {
    const value = raw[key];
    if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') {
      return null;
    }
    pairs.push([
      FACT_KEY.test(key) ? key : 'fact',
      clean(value, MAX_FACT_VALUE_CHARS),
    ]);
  }
  return pairs;
}

// Returns a validated report, or throws with an error code fit for the SARIF
// message. Field names follow intel-schemas/ScanReport.json; `facts` is
// optional there and absent on indicators without any.
function validateReport(raw) {
  const bad = (why) => {
    throw new Error(why);
  };
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) bad('not_an_object');
  if (typeof raw.wasm_sha256 !== 'string' || !SHA256_HEX.test(raw.wasm_sha256)) bad('bad_wasm_sha256');
  if (typeof raw.ruleset_version !== 'string' || raw.ruleset_version.length === 0 || raw.ruleset_version.length > 64) {
    bad('bad_ruleset_version');
  }
  if (!Array.isArray(raw.indicators)) bad('bad_indicators');
  if (!Array.isArray(raw.not_checked) || raw.not_checked.length === 0) bad('bad_not_checked');
  const indicators = raw.indicators.map((indicator) => {
    if (indicator === null || typeof indicator !== 'object' || Array.isArray(indicator)) bad('bad_indicator');
    if (typeof indicator.code !== 'string' || !INDICATOR_CODE.test(indicator.code)) bad('bad_indicator_code');
    if (typeof indicator.informational !== 'boolean') bad('bad_indicator_informational');
    const facts = factsOf(indicator.facts);
    if (facts === null) bad('bad_indicator_facts');
    return { code: indicator.code, informational: indicator.informational, facts };
  });
  const notChecked = raw.not_checked.map((code) => {
    if (typeof code !== 'string' || !NOT_CHECKED_CODE.test(code)) bad('bad_not_checked_code');
    return code;
  });
  return {
    wasm_sha256: raw.wasm_sha256,
    ruleset_version: raw.ruleset_version,
    indicators,
    not_checked: notChecked,
  };
}

function readResults(dir) {
  const entries = fs.readdirSync(dir).sort();
  const ids = [...new Set(entries.filter((e) => e.endsWith('.path')).map((e) => e.slice(0, -'.path'.length)))];
  if (ids.length === 0) usage(`sarif: no per-file results in ${dir}`);
  const files = [];
  for (const id of ids) {
    const relativePath = fs.readFileSync(path.join(dir, `${id}.path`), 'utf8').replace(/\n$/, '');
    const errorFile = path.join(dir, `${id}.error`);
    const reportFile = path.join(dir, `${id}.report.json`);
    if (fs.existsSync(errorFile)) {
      const code = fs.readFileSync(errorFile, 'utf8').trim();
      const sizeFile = path.join(dir, `${id}.size`);
      const size = fs.existsSync(sizeFile) ? Number(fs.readFileSync(sizeFile, 'utf8').trim()) : null;
      files.push({
        relativePath,
        error: ERROR_CODE.test(code) ? code : 'scan_failed',
        size: Number.isInteger(size) && size >= 0 ? size : null,
      });
      continue;
    }
    if (!fs.existsSync(reportFile)) {
      files.push({ relativePath, error: 'missing_report', size: null });
      continue;
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(reportFile, 'utf8'));
      files.push({ relativePath, report: validateReport(parsed) });
    } catch {
      files.push({ relativePath, error: 'invalid_report', size: null });
    }
  }
  return files;
}

const files = readResults(options.results);

const rules = new Set();
const artifacts = [];
const results = [];
let unanalyzable = 0;

for (const file of files) {
  const uri = artifactUri(file.relativePath);
  if (file.error) {
    unanalyzable += 1;
    rules.add(UNANALYZABLE_RULE);
    const facts = [['error', file.error]];
    // The byte cap is only meaningful for the one error it explains.
    if (file.error === 'too_large') {
      if (file.size !== null) facts.push(['size_bytes', String(file.size)]);
      if (Number.isInteger(options.capBytes)) facts.push(['cap_bytes', String(options.capBytes)]);
    }
    artifacts.push({ location: { uri } });
    results.push({
      ruleId: UNANALYZABLE_RULE,
      kind: KIND_REVIEW,
      level: LEVEL_NONE,
      message: { text: messageText('unanalyzable', facts) },
      locations: [{ physicalLocation: { artifactLocation: { uri } } }],
    });
    continue;
  }
  const report = file.report;
  artifacts.push({
    location: { uri },
    hashes: { 'sha-256': report.wasm_sha256 },
    roles: [ROLE_ANALYSIS_TARGET],
  });
  for (const indicator of report.indicators) {
    rules.add(indicator.code);
    results.push({
      ruleId: indicator.code,
      kind: indicator.informational ? KIND_INFORMATIONAL : KIND_REVIEW,
      level: LEVEL_NONE,
      message: { text: messageText(indicator.code, indicator.facts) },
      locations: [{ physicalLocation: { artifactLocation: { uri } } }],
    });
  }
  for (const code of report.not_checked) {
    rules.add(code);
    results.push({
      ruleId: code,
      kind: KIND_REVIEW,
      level: LEVEL_NONE,
      message: { text: code },
      locations: [{ physicalLocation: { artifactLocation: { uri } } }],
    });
  }
}

const rulesetVersions = [...new Set(files.filter((f) => f.report).map((f) => f.report.ruleset_version))];
const driverVersion = rulesetVersions.length === 1 ? rulesetVersions[0] : options.toolVersion;

const log = {
  $schema: SARIF_SCHEMA_URI,
  version: SARIF_VERSION,
  runs: [
    {
      tool: {
        driver: {
          name: TOOL_NAME,
          version: driverVersion,
          rules: [...rules].sort().map((id) => ({ id })),
        },
      },
      artifacts,
      results,
    },
  ],
};

fs.mkdirSync(path.dirname(path.resolve(options.out)), { recursive: true });
fs.writeFileSync(options.out, `${JSON.stringify(log, null, 2)}\n`);
process.stdout.write(`files=${files.length}\nresults=${results.length}\nunanalyzable=${unanalyzable}\n`);
