import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { isIP } from "node:net";
import { test } from "node:test";
import { execFileSync, spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  findIpLiterals,
  isApprovedIpInput,
  isProductVersion,
  redactIpDiagnostic
} from "../lib/ip-sensitive-data.mjs";
import {
  readProductFields,
  renderApexFieldPolicy
} from "../lib/ip-field-policy.mjs";
import { inventoryAuraDtoBoundaries } from "../lib/ip-aura-boundary.mjs";

import { overlapAttackCorpus } from "../fixtures/ip-overlap-corpus.mjs";

const inputs = JSON.parse(
  readFileSync(
    new URL("../fixtures/ip-source-inputs.json", import.meta.url),
    "utf8"
  )
);
const scanner = fileURLToPath(
  new URL("../check-sensitive-data.mjs", import.meta.url)
);

const matrix = JSON.parse(
  readFileSync(
    new URL("../fixtures/ip-behaviour-matrix.json", import.meta.url),
    "utf8"
  )
);
Object.assign(
  inputs,
  Object.fromEntries(
    Object.entries(matrix.derivedAddressParts).map(([name, parts]) => [
      name,
      parts.join(":")
    ])
  )
);
// Execute the actual dependency-free LWC utility, not a copied sanitizer.
const runtime = await import(
  "data:text/javascript;base64," +
    Buffer.from(
      readFileSync(
        "force-app/main/default/lwc/socDashboardExportUtils/socDashboardExportUtils.js",
        "utf8"
      )
    ).toString("base64")
);

const apexSourcePatterns = {
  trustedCall:
    /SecuritySbsRegistryLoadService\.isCurrentSupportedControlIdentity\(\s*original,\s*\(\s*\(\s*Security_SBS_Control__c\s*\)\s+record\s*\)\s*\.Control_Key__c\s*\)/u,
  identityPredicate:
    /public static Boolean isCurrentSupportedControlIdentity\(\s*String value,\s*String controlKey\s*\)\s*\{([\s\S]*?)\n[ \t]*\}/u,
  matrixArgument: /JSON\.deserializeUntyped\(\s*'((?:\\.|[^'\\])*)'\s*\)/u,
  ownedField: /isProductOwnedField\(\s*objectDescription\.getName\(\s*\)/u,
  aliasCheck:
    /if\s*\(\s*isUnambiguousFieldAlias\(\s*description\.getName\(\s*\)\s*,\s*description\.getLocalName\(\s*\)\s*,\s*fieldApiNames\s*\)\s*\)/u
};

function matchApexSource(source, pattern, label) {
  // Ignore comments without changing string contents or joining code tokens.
  const literals = [];
  const code = source.replace(
    /'(?:\\.|[^'\\])*'|\/\/[^\r\n]*|\/\*[\s\S]*?(?:\*\/|$)/gu,
    (token, offset) => {
      if (token.startsWith("'")) {
        literals.push([offset, offset + token.length]);
        return token;
      }
      return token.replace(/[^\r\n]/gu, " ");
    }
  );
  const match = pattern.exec(code);
  assert.ok(
    match &&
      !/[\w$]/u.test(code[match.index - 1] || "") &&
      !literals.some(
        ([start, end]) => match.index >= start && match.index < end
      ),
    "Apex source contract missing: " + label
  );
  return match;
}

function loadSupportedIdentityPredicate(source) {
  const body = matchApexSource(
    source,
    apexSourcePatterns.identityPredicate,
    "isCurrentSupportedControlIdentity signature/body"
  )[1]
    .replace(
      /SUPPORTED_CONTROL_KEYS\.contains\(\s*controlKey\s*\)/gu,
      "SUPPORTED_CONTROL_KEYS.has(controlKey)"
    )
    .replace(
      /value\.equals\(\s*(SUPPORTED_REGISTRY_KEY\s*\+\s*'::'\s*\+\s*controlKey)\s*\)/gu,
      "value === ($1)"
    );
  // Translate the actual narrow predicate; no copied trust implementation.
  return new Function(
    "value",
    "controlKey",
    "SUPPORTED_REGISTRY_KEY",
    "SUPPORTED_CONTROL_KEYS",
    body
  );
}

test("source matching accepts wrapping while rejecting changed arguments, literals and commented checks", () => {
  const cases = [
    [
      "trustedCall",
      "SecuritySbsRegistryLoadService.isCurrentSupportedControlIdentity(original, ((Security_SBS_Control__c) record).Control_Key__c)",
      [
        ["original,", "other,"],
        ["Control_Key__c", "Name"]
      ]
    ],
    [
      "identityPredicate",
      "public static Boolean isCurrentSupportedControlIdentity(String value, String controlKey) {\nreturn false;\n}",
      [
        ["String controlKey", "String otherKey"],
        ["Boolean", "String"]
      ]
    ],
    [
      "matrixArgument",
      'JSON.deserializeUntyped(\'{"note":"keep  two spaces // text"}\')',
      [
        ["deserializeUntyped", "deserialize"],
        ["')", "', extra)"]
      ]
    ],
    [
      "ownedField",
      "isProductOwnedField(objectDescription.getName(), objectName, description.getName(), description.getLocalName())",
      [["objectDescription.getName()", "objectDescription.getLocalName()"]]
    ],
    [
      "aliasCheck",
      "if (isUnambiguousFieldAlias(description.getName(), description.getLocalName(), fieldApiNames))",
      [
        [
          "description.getName(), description.getLocalName()",
          "description.getLocalName(), description.getName()"
        ],
        ["fieldApiNames)", "otherFields)"]
      ]
    ]
  ];
  for (const [label, source, mutations] of cases) {
    const pattern = apexSourcePatterns[label];
    const wrapped = source.replace(/'(?:\\.|[^'\\])*'|[(),]/gu, (token) =>
      token.startsWith("'") ? token : token + "\n  "
    );
    const original = matchApexSource(source, pattern, label);
    const formatted = matchApexSource(wrapped, pattern, label);
    if (label === "matrixArgument") {
      assert.equal(formatted[1], original[1], "JSON literal bytes stay exact");
      const expected = { note: "keep  two spaces // text" };
      assert.deepEqual(JSON.parse(formatted[1]), expected);
      assert.throws(
        () =>
          assert.deepEqual(
            JSON.parse(
              matchApexSource(
                wrapped.replace("keep  two spaces", "keep one space"),
                pattern,
                label
              )[1]
            ),
            expected
          ),
        { code: "ERR_ASSERTION" }
      );
    }
    for (const [before, after] of mutations) {
      assert.ok(source.includes(before), label + " mutation anchor");
      assert.throws(
        () => matchApexSource(source.replace(before, after), pattern, label),
        { message: "Apex source contract missing: " + label }
      );
    }
    for (const commented of [
      "/* " + source + " */",
      "/* " + source,
      "prefix" + source,
      source
        .split("\n")
        .map((line) => "// " + line)
        .join("\n"),
      "'" + source.replace(/\\/gu, "\\\\").replace(/'/gu, "\\'") + "'"
    ]) {
      assert.throws(() => matchApexSource(commented, pattern, label), {
        message: "Apex source contract missing: " + label
      });
    }
  }
});

test("source matching executes actual trust conditions and detects membership or equality weakening", () => {
  const source = readFileSync(
    "force-app/main/default/classes/SecuritySbsRegistryLoadService.cls",
    "utf8"
  );
  function verify(candidate) {
    const predicate = loadSupportedIdentityPredicate(candidate);
    const registry = "SBS_V0_4_0_M1";
    const control = "SBS-ACS-004";
    const trusted = (value, key) =>
      predicate(value, key, registry, new Set([control]));
    assert.equal(trusted(registry + "::" + control, control), true);
    assert.equal(trusted(registry + "::UNKNOWN", "UNKNOWN"), false);
    assert.equal(trusted("forged", control), false);
    assert.equal(trusted(null, control), false);
    assert.equal(trusted(registry + "::" + control, null), false);
  }
  verify(source);
  for (const condition of [
    "SUPPORTED_CONTROL_KEYS.contains(controlKey)",
    "value.equals(SUPPORTED_REGISTRY_KEY + '::' + controlKey)"
  ]) {
    assert.ok(source.includes(condition), "actual trust condition exists");
    assert.throws(() => verify(source.replace(condition, "true")));
  }
});

function assertCorpusCoverage(names) {
  const values = names.map((name) => inputs[name]);
  assert.ok(
    values.every((value) => isIP(value)),
    "Every matrix input is valid IP syntax"
  );
  const v6 = values.filter((value) => isIP(value) === 6);
  const tails = v6
    .filter((value) => !value.includes("."))
    .map((value) => value.split(":").at(-1));
  const categories = {
    ipv4: values.some((value) => isIP(value) === 4),
    mapped: v6.some((value) => /^[:][:]ffff:/iu.test(value)),
    numericFinal: tails.some((tail) => /^[0-9]+$/u.test(tail)),
    mixedFinal: tails.some(
      (tail) => /[0-9]/u.test(tail) && /[a-f]/iu.test(tail)
    ),
    allAlphaFinal: tails.some((tail) => /^[a-f]+$/iu.test(tail)),
    compressed: v6.some((value) => value.includes("::")),
    full: v6.some(
      (value) => !value.includes("::") && value.split(":").length === 8
    ),
    loopback: v6.includes(["", "", "1"].join(":")),
    linkLocal: v6.some((value) => /^fe[89ab][0-9a-f]:/iu.test(value))
  };
  for (const [category, present] of Object.entries(categories))
    assert.ok(present, category);
}

test("M-1 corpus invariant covers every address category and detects category removal", () => {
  assertCorpusCoverage(matrix.addresses);
  assert.throws(
    () =>
      assertCorpusCoverage(
        matrix.addresses.filter(
          (name) => !/^[a-f]+$/iu.test(inputs[name].split(":").at(-1))
        )
      ),
    /allAlphaFinal/u
  );
  for (const name of [
    "MAPPED_IPV6",
    "MIXED_IPV6",
    "FULL_IPV6",
    "IPV6_LOOPBACK",
    "LINK_LOCAL_IPV6"
  ])
    assert.throws(() =>
      assertCorpusCoverage(matrix.addresses.filter((entry) => entry !== name))
    );
});

test("M-5 machine shape never supplies user/source provenance", () => {
  const apex = loadApexSourceModel();
  for (const { id, prefix, parts, expected } of matrix.provenanceCases) {
    const value = prefix + parts.join(":");
    assert.equal(apex(value), expected, id);
    assert.equal(runtime.sanitiseIpText(value), expected, id);
    assert.ok(findIpLiterals(value).length > 0, id);
    assert.deepEqual(
      runtime.sanitiseIpPayload({
        reviewNotes: value,
        evidence: value,
        controlKey: value,
        registryKey: value
      }),
      {
        reviewNotes: expected,
        evidence: expected,
        controlKey: expected,
        registryKey: expected
      }
    );
    assert.ok(
      !runtime.buildGenericMetricCsvContent([{ detail: value }]).includes(value)
    );
    assert.ok(
      !runtime
        .buildSbsControlTraceabilityCsvContent({
          exportAvailable: true,
          rows: [{ controlKey: value }]
        })
        .includes(value)
    );
    assert.ok(
      !runtime
        .buildSbsSupportingEvidenceCsvContent({
          controlKey: value,
          findingRows: [{ sanitisedEvidence: value }]
        })
        .includes(value)
    );
    console.log("GENERIC_" + id + "=" + expected);
  }
  for (const value of matrix.sourceSyntaxContexts) {
    assert.equal(apex(value), runtime.sanitiseIpText(value));
    assert.deepEqual(findIpLiterals(runtime.sanitiseIpText(value)), []);
  }
});

test("trusted path inventory requires separate parent/control data and no composite outward contract", () => {
  const classes = "force-app/main/default/classes/";
  const source = (name) => readFileSync(classes + name + ".cls", "utf8");
  const loader = source("SecuritySbsRegistryLoadService");
  matchApexSource(
    loader,
    /registryKey\s*\+\s*'::'\s*\+\s*controlKey/u,
    "exact identity composition"
  );
  matchApexSource(
    loader,
    /SUPPORTED_REGISTRY_KEY\s*=\s*'SBS_V0_4_0_M1'/u,
    "exact supported registry"
  );
  matchApexSource(
    loader,
    /if\s*\(\s*Test\.isRunningTest\(\s*\)\s*\)/u,
    "test-only loader branch"
  );
  const sanitizer = source("SecurityIpAddressSanitizer");
  matchApexSource(
    sanitizer,
    apexSourcePatterns.trustedCall,
    "trusted identity call and exact arguments"
  );
  assert.ok(!sanitizer.includes("loadSbsIdentityParents"));
  assert.ok(!sanitizer.includes("SELECT "));
  assert.ok(!sanitizer.includes("NON_IP_TOKEN"));
  assert.ok(
    !source("SecurityObservatoryController").includes("registryControlKey")
  );
  const inventory = source("SecuritySbsRegistryInventoryService");
  assert.ok(!inventory.includes("Registry_Control_Key__c"));
  for (const name of [
    "SecuritySbsStampedResolverService",
    "SecuritySbsControlOutcomeWriterService"
  ]) {
    const consumer = source(name);
    matchApexSource(
      consumer,
      /return\s+buildHashedControlKey\(\s*controlRecord\s*\)/u,
      name + " hashed control key"
    );
    matchApexSource(
      consumer,
      /Crypto\.generateDigest\(\s*'SHA-256',\s*Blob\.valueOf\(\s*source\s*\)\s*\)/u,
      name + " exact digest algorithm/input"
    );
  }
  // Actual outward data carries separate keys. A composite placed in any
  // string property remains arbitrary text and never receives trust here.
  for (const [registry, control] of matrix.machineKeyParts) {
    const payload = runtime.sanitiseIpPayload({
      registryKey: registry,
      controlKey: control
    });
    assert.deepEqual(payload, { registryKey: registry, controlKey: control });
    const csv = runtime.buildSbsControlTraceabilityCsvContent({
      exportAvailable: true,
      registryKey: payload.registryKey,
      rows: [{ controlKey: payload.controlKey }]
    });
    assert.ok(csv.includes('"' + registry + '"'));
    assert.ok(csv.includes('"' + control + '"'));
  }
  console.log(
    "TRUSTED_PATHS_INVENTORIED=1 constructor; 2 finite-domain persistence fields; 0 composite DTO/LWC/CSV/logger properties"
  );
  console.log("GLOBAL_MACHINE_TOKEN_EXEMPTION_PRESENT=False");
});

test("machine and language token boundaries never shelter an adjacent complete IP", () => {
  const apex = loadApexSourceModel();
  const keys = matrix.machineKeyParts.map((parts) => parts.join("::"));
  for (const address of [
    inputs.IPV4,
    inputs.ALL_ALPHA_IPV6,
    inputs.ALPHA_PAIR,
    inputs.ALPHA_SHORT
  ]) {
    for (const key of [...keys, "[regex]::Escape", ["foo", "bar"].join("::")]) {
      for (const value of [
        key + ":" + address,
        key + "_" + address,
        address + key,
        "SBS_" + address + "::" + "AC-1",
        "registry_abc" + "::" + address,
        "[regex]" + "::" + address,
        key + "." + address,
        "[A" + address + "]" + "::" + "Escape",
        "[System." + address + "]" + "::" + "Escape",
        key + " " + address + "x",
        address + " " + key
      ]) {
        const output = runtime.sanitiseIpText(value);
        assert.equal(
          apex(value),
          output,
          "Apex source model enforces the same complete token boundary"
        );
        assert.ok(!output.includes(address), "IP survives a token boundary");
        assert.ok(findIpLiterals(value).length > 0);
        assert.deepEqual(findIpLiterals(output), []);
      }
    }
  }
  assert.equal(runtime.sanitiseIpText(inputs.ALPHA_SHORT), "[redacted]");
  assert.ok(
    findIpLiterals(["foo", "bar"].join("::")).length > 0,
    "No generic double-colon exemption"
  );
});

// Local source-derived model, NOT an Apex VM or Salesforce execution. Translate
// only the sanitizer's pure string methods; use its actual regex constants and
// branches instead of copying the LWC algorithm. Unsupported syntax fails here.
function loadApexSourceModel() {
  const source = readFileSync(
    "force-app/main/default/classes/SecurityIpAddressSanitizer.cls",
    "utf8"
  );
  function regex(pattern, global = false) {
    const insensitive = pattern.startsWith("(?i)");
    return new RegExp(
      insensitive ? pattern.slice(4) : pattern,
      (insensitive ? "i" : "") + (global ? "g" : "")
    );
  }
  const Pattern = {
    compile(pattern) {
      return {
        matcher(value) {
          const re = regex(pattern, true);
          let match;
          return {
            find() {
              match = re.exec(value);
              if (match && !match[0].length) re.lastIndex++;
              return match !== null;
            },
            matches() {
              match = regex(pattern).exec(value);
              return (
                match !== null &&
                match.index === 0 &&
                match[0].length === value.length
              );
            },
            start: () => match.index,
            end: () => match.index + match[0].length,
            group: (index) => match[index]
          };
        }
      };
    },
    matches: (pattern, value) =>
      Pattern.compile(pattern).matcher(value).matches()
  };
  const methods = [
    "redact",
    "longestIpv4Prefix",
    "longestIpv6Prefix",
    "isProductVersion",
    "redactIpv6",
    "isIpv6Literal",
    "isIpv4Literal"
  ];
  const constants = [
    ...source.matchAll(
      /private static final (?:Pattern|String|Integer) (\w+) = (Pattern\.compile\(\s*'(?:\\.|[^'\\])*'\s*\)|'(?:\\.|[^'\\])*'|\d+);/gu
    )
  ]
    .map((match) => "const " + match[1] + " = " + match[2] + ";")
    .join("\n");
  const translated = methods.map((name) => {
    const declaration = new RegExp(
      "(?:private|public) static (?:String|Boolean) " +
        name +
        "\\(([^)]*)\\) \\{",
      "u"
    ).exec(source);
    assert.ok(declaration, name + " exists in actual Apex source");
    const start = declaration.index + declaration[0].length;
    let depth = 1;
    let stop;
    for (const token of source
      .slice(start)
      .matchAll(/\/\/[^\n]*|'(?:\\.|[^'\\])*'|[{}]/gu)) {
      if (token[0] === "{") depth++;
      if (token[0] === "}" && --depth === 0) {
        stop = start + token.index;
        break;
      }
    }
    assert.ok(stop > start, name + " is balanced");
    const literals = [];
    let body = source
      .slice(start, stop)
      .replace(/\/\/[^\n]*|'(?:\\.|[^'\\])*'/gu, (value) => {
        if (value.startsWith("//")) return "";
        literals.push(value);
        return "LITERAL_" + (literals.length - 1);
      });
    body = body
      .replace(/new List<String>\(\)/gu, "[]")
      .replace(/for \(String (\w+) : /gu, "for (const $1 of ")
      .replace(
        /\b(?:List<String>|String|Integer|Boolean|Matcher) (\w+)/gu,
        "let $1"
      )
      .replace(/String\.isBlank\(/gu, "isBlank(")
      .replace(/Integer\.valueOf\(/gu, "Number(")
      .replace(/String\.join\((\w+), (LITERAL_\d+)\)/gu, "$1.join($2)")
      .replace(/\.split\((LITERAL_\d+)\)/gu, ".split(new RegExp($1))")
      .replace(/\.(?:length|size)\(\)/gu, ".length")
      .replace(/\.contains\(/gu, ".includes(")
      .replace(/\.add\(/gu, ".push(")
      .replace(/\.replace\(/gu, ".replaceAll(")
      .replace(/Math\.min/gu, "Math.min")
      .replace(/LITERAL_(\d+)/gu, (_, index) => literals[Number(index)]);
    return (
      "function " +
      name +
      "(" +
      declaration[1].replace(/\b(?:String|Integer) /gu, "") +
      ") {" +
      body +
      "}"
    );
  });
  return new Function(
    "Pattern",
    "isBlank",
    constants + "\n" + translated.join("\n") + "; return redact;"
  )(Pattern, (value) => value == null || value.trim() === "");
}

test("C-NEW finite source-owned identity predicate rejects subscriber forgeries", () => {
  const source = readFileSync(
    "force-app/main/default/classes/SecuritySbsRegistryLoadService.cls",
    "utf8"
  );
  const registry = matchApexSource(
    source,
    /SUPPORTED_REGISTRY_KEY\s*=\s*'([^']+)'/u,
    "supported registry constant"
  )[1];
  const setLiteral = matchApexSource(
    source,
    /private static final Set<String> SUPPORTED_CONTROL_KEYS\s*=\s*new Set<String>\{([\s\S]*?)\};/u,
    "private package-code control set, not editable data"
  );
  const keys = [...setLiteral[1].matchAll(/'([^']+)'/gu)].map(
    (match) => match[1]
  );
  const catalogue = new Set();
  for (const file of readdirSync(
    "force-app/main/default/customMetadata"
  ).filter((name) => name.startsWith("SBS_Control_Mapping."))) {
    const xml = readFileSync(
      "force-app/main/default/customMetadata/" + file,
      "utf8"
    );
    catalogue.add(
      xml.match(/<field>Control_Id__c<\/field>\s*<value[^>]*>([^<]+)</u)[1]
    );
  }
  assert.equal(keys.length, 45);
  assert.deepEqual(
    [...keys].sort(),
    [...catalogue].sort(),
    "Exact current catalogue parity"
  );
  const trusted = loadSupportedIdentityPredicate(source);
  const trust = (value, control) =>
    trusted(value, control, registry, new Set(keys));
  const apex = loadApexSourceModel();
  let survivors = 0;
  for (const {
    id,
    registry: forgedRegistry,
    control,
    expected
  } of matrix.forgeryCases) {
    const value = forgedRegistry + "::" + control;
    const output = trust(value, control) ? value : apex(value);
    survivors += Number(findIpLiterals(output).length > 0);
    assert.equal(output, expected, id);
    assert.equal(trust(value, control), false, id);
    console.log("FORGED_" + id + "=" + output);
  }
  for (const control of keys) {
    const value = registry + "::" + control;
    assert.equal(trust(value, control), true);
    assert.equal(trust(value.toLowerCase(), control), false);
    assert.equal(trust(value, control.toLowerCase()), false);
    assert.equal(trust(value + "x", control), false);
    assert.equal(trust(value, "UNKNOWN"), false);
    assert.ok(
      apex(value) !== value,
      "Same identity remains strict in free text"
    );
  }
  for (const [r, c] of matrix.machineKeyParts.filter(([r]) => r !== registry))
    assert.equal(trust(r + "::" + c, c), false);
  console.log("GENUINE_SBS_V0_4_0_M1_ACS_004=" + registry + "::SBS-ACS-004");
  console.log("PROVENANCE_FORGERY_CASES=" + matrix.forgeryCases.length);
  console.log("PROVENANCE_FORGERY_SURVIVORS=" + survivors);
  assert.equal(survivors, 0);
});

test("H-NEW dedicated overlap differential through actual text payload and generic CSV", () => {
  const apex = loadApexSourceModel();
  const counts = {
    OVERLAP_CASES: 0,
    OVERLAP_APEX_RESIDUALS: 0,
    OVERLAP_LWC_RESIDUALS: 0,
    OVERLAP_GUARD_MISSES: 0,
    OVERLAP_SECURITY_DISAGREEMENTS: 0
  };
  for (const value of overlapAttackCorpus()) {
    counts.OVERLAP_CASES++;
    const expected = apex(value);
    const text = runtime.sanitiseIpText(value);
    const payload = runtime.sanitiseIpPayload({
      detail: value,
      nested: [value]
    });
    const csv = runtime.buildGenericMetricCsvContent([{ detail: value }]);
    counts.OVERLAP_APEX_RESIDUALS += Number(
      findIpLiterals(expected).length > 0
    );
    counts.OVERLAP_LWC_RESIDUALS += Number(
      [text, JSON.stringify(payload), csv].some(
        (output) => findIpLiterals(output).length > 0
      )
    );
    counts.OVERLAP_GUARD_MISSES += Number(findIpLiterals(value).length === 0);
    counts.OVERLAP_SECURITY_DISAGREEMENTS += Number(
      text !== expected ||
        payload.detail !== expected ||
        payload.nested[0] !== expected ||
        !csv.includes('"' + expected + '"')
    );
  }
  for (const [key, value] of Object.entries(counts))
    console.log(key + "=" + value);
  for (const [key, value] of Object.entries(counts))
    if (key !== "OVERLAP_CASES") assert.equal(value, 0, key);
  for (const entry of matrix.overlapCases) {
    const value =
      entry.beforeParts.join(":") +
      entry.octets.join(".") +
      entry.suffixParts.join(":") +
      entry.after;
    assert.equal(apex(value), entry.expected, entry.id + " Apex");
    assert.equal(
      runtime.sanitiseIpText(value),
      entry.expected,
      entry.id + " LWC"
    );
    console.log("LWC_OVERLAP_" + entry.id + "=" + entry.expected);
  }
});

test("expanded differential probe: actual Apex source model, actual LWC, independent node:net guard", () => {
  const apex = loadApexSourceModel();
  const counts = {
    TOTAL_DIFFERENTIAL_CASES: 0,
    APEX_RAW_IP_RESIDUALS: 0,
    LWC_RAW_IP_RESIDUALS: 0,
    GUARD_MISSES: 0,
    SECURITY_DISAGREEMENTS: 0
  };
  const addresses = new Set([
    ...matrix.addresses.map((name) => inputs[name]),
    inputs.ALPHA_PAIR,
    inputs.ALPHA_SHORT,
    inputs.ALPHA_ABCD
  ]);
  // Deterministic generated IPv6 corpus, covering every compressed position,
  // numeric/mixed/all-alpha hextets, suffix lengths and machine-shaped prefixes.
  const hextets = [
    "0",
    "1",
    "9",
    "a",
    "f",
    "ab",
    "abc",
    "abcd",
    "beef",
    "cafe",
    "dead",
    "2001",
    "fe80",
    "ca9e",
    "ffff",
    "1234"
  ];
  for (const left of hextets)
    for (const right of hextets) {
      addresses.add([left, "", right].join(":"));
      addresses.add(["2001", "db8", left, "", right].join(":"));
      for (let compression = 0; compression < 7; compression++) {
        const parts = Array.from({ length: 8 }, (_, i) =>
          i % 2 ? right : left
        );
        parts.splice(compression, 2, "");
        let value = parts.join(":");
        if (compression === 0) value = ":" + value;
        if (compression === 6) value += ":";
        addresses.add(value);
      }
    }
  const lefts = [
    ...matrix.left,
    "Review: attacker at ",
    "Blocked ",
    "clientIp=",
    "SBS_",
    "registry_"
  ];
  const rights = [...matrix.right, "x", "_source", "_zone", "9 retried"];
  function probe(value, expectIp = true) {
    counts.TOTAL_DIFFERENTIAL_CASES++;
    const apexOutput = apex(value);
    const lwcOutput = runtime.sanitiseIpText(value);
    const inputMatches = findIpLiterals(value).filter(
      (match) => !isProductVersion(value, match)
    );
    counts.APEX_RAW_IP_RESIDUALS += Number(
      findIpLiterals(apexOutput).filter(
        (match) => !isProductVersion(apexOutput, match)
      ).length > 0
    );
    counts.LWC_RAW_IP_RESIDUALS += Number(
      findIpLiterals(lwcOutput).filter(
        (match) => !isProductVersion(lwcOutput, match)
      ).length > 0
    );
    counts.GUARD_MISSES += Number(expectIp && inputMatches.length === 0);
    counts.SECURITY_DISAGREEMENTS += Number(
      (apexOutput !== value) !== inputMatches.length > 0 ||
        (lwcOutput !== value) !== inputMatches.length > 0
    );
    assert.equal(apexOutput, lwcOutput, "Apex source model/LWC output parity");
  }
  for (const address of addresses) {
    assert.equal(
      isIP(address) === 4 || isIP(address) === 6,
      true,
      "Generated address is independently valid"
    );
    for (const left of lefts)
      for (const right of rights) probe(left + address + right);
  }
  for (const value of overlapAttackCorpus()) probe(value);
  for (const parts of matrix.machineKeyParts) {
    const key = parts.join("::");
    for (const [left, right] of [
      ["", ""],
      ["Evidence ", " retained"],
      ['"', '"'],
      ["(", ")"],
      ["[", "]"],
      ["key=", ";"],
      ["", "."]
    ])
      probe(left + key + right);
  }
  for (const { id, input, expected } of matrix.exactCases) {
    const value = input.replace(/\{(\w+)\}/gu, (_, name) => inputs[name]);
    counts.TOTAL_DIFFERENTIAL_CASES++;
    assert.equal(apex(value), expected, id + " Apex source model");
    assert.equal(runtime.sanitiseIpText(value), expected, id + " LWC");
  }
  for (const [key, value] of Object.entries(counts))
    console.log(key + "=" + value);
  for (const [key, value] of Object.entries(counts))
    if (key !== "TOTAL_DIFFERENTIAL_CASES") assert.equal(value, 0, key);
  for (const id of [
    "H1_BEEF_X",
    "H1_BEEF_SUFFIX",
    "H1_DEAD_ZONE",
    "H1_CAFE_Z",
    "H1_ABCD_ABCD_Z"
  ]) {
    const probe = matrix.exactCases.find((entry) => entry.id === id);
    console.log(
      id +
        "=" +
        apex(probe.input.replace(/\{(\w+)\}/gu, (_, name) => inputs[name]))
    );
  }
  for (const [label, id] of [
    ["N1_NUMERIC_TAIL", "N1_IPV6_TRAILING_ABC"],
    ["N2_IPV4_TRAILING_DIGIT", "N2_IPV4_779"],
    ["N3_BRACKET", "N3_BRACKETED_IPV4"]
  ]) {
    const probe = matrix.exactCases.find((entry) => entry.id === id);
    assert.equal(
      apex(probe.input.replace(/\{(\w+)\}/gu, (_, name) => inputs[name])),
      probe.expected
    );
    console.log(label + "_STILL_FIXED=true");
  }
});
test("N1/N2/N3 exact runtime remainders agree with independent guard detection", () => {
  for (const value of matrix.benignWordContexts) {
    assert.deepEqual(findIpLiterals(value), []);
    assert.equal(runtime.sanitiseIpText(value), value);
  }
  for (const { id, input, expected } of matrix.exactCases) {
    const value = input.replace(/\{(\w+)\}/gu, (_, name) => inputs[name]);
    assert.ok(findIpLiterals(value).length > 0, id + " guard detects input");
    const output = runtime.sanitiseIpText(value);
    assert.equal(output, expected, id);
    assert.deepEqual(findIpLiterals(output), [], id + " guard accepts output");
    assert.deepEqual(
      findIpLiterals(redactIpDiagnostic(value)),
      [],
      id + " safe diagnostic"
    );
  }
  const version = [1, 0, 0, 3].join(".");
  for (const value of ["package version " + version, "SourceIp=" + version]) {
    const detected = findIpLiterals(value).some(
      (match) => !isProductVersion(value, match)
    );
    const output = runtime.sanitiseIpText(value);
    assert.equal(output !== value, detected);
    assert.equal(output, detected ? "SourceIp=[redacted]" : value);
  }
});
test("Claude C1: shared delimiter matrix discovers complete embedded literals", () => {
  for (const name of matrix.addresses) {
    for (const left of matrix.left)
      for (const right of matrix.right) {
        const value = left + inputs[name] + right;
        assert.ok(
          findIpLiterals(value).length > 0,
          name + " delimiters " + JSON.stringify([left, right])
        );
        assert.equal(
          redactIpDiagnostic(value).includes(inputs[name]),
          false,
          name + " complete address absent"
        );
        const runtimeOutput = runtime.sanitiseIpText(value);
        assert.notEqual(runtimeOutput, value, name + " runtime detects input");
        assert.deepEqual(
          findIpLiterals(runtimeOutput),
          [],
          name + " runtime output is guard-safe"
        );
      }
  }
  for (const template of matrix.sentences) {
    const value = template.replace(/\{(\w+)\}/gu, (_, name) => inputs[name]);
    for (const name of matrix.addresses)
      assert.equal(redactIpDiagnostic(value).includes(inputs[name]), false);
  }
});

test("bounded retries preserve long suffixes without accepting invalid dotted runs", () => {
  for (const name of ["IPV4", "IPV6", "NAT64_IPV6"]) {
    const suffix = "9".repeat(10000) + "_safe";
    const output = runtime.sanitiseIpText(inputs[name] + suffix);
    assert.equal(output, "[redacted]" + suffix, name);
    assert.deepEqual(findIpLiterals(output), [], name);
  }
  const invalid = [999, 999, 999, 999].join(".");
  assert.equal(runtime.sanitiseIpText(invalid), invalid);
  assert.deepEqual(findIpLiterals(invalid), []);
});

test("Claude H2: bounded version context preserves only the approved product series", () => {
  const version = [1, 0, 0, 3].join(".");
  for (const line of [
    "`" + version + "`",
    "`" + version + " -> " + version + "`",
    "`" + version + " → " + version + "`",
    "prepackage-" + version + "-integration"
  ])
    for (const match of findIpLiterals(line))
      assert.equal(isProductVersion(line, match), true);
  for (const prefix of matrix.preserveVersionPrefixes) {
    const line = prefix + version + " for this org";
    assert.equal(isProductVersion(line, findIpLiterals(line)[0]), true);
  }
  for (const line of [
    "SourceIp=" + version,
    "version " + "unrelated ".repeat(20) + version,
    "build version " + [1, 2, 3, 4].join(".")
  ]) {
    assert.equal(isProductVersion(line, findIpLiterals(line)[0]), false);
  }
});

test("detects both owner-required families and embedded/scoped/full input forms", () => {
  const scoped = inputs.SHORT_IPV6 + "%" + inputs.IPV4;
  assert.equal(
    findIpLiterals(scoped).length,
    1,
    "Zone contents must not produce overlapping diagnostic spans."
  );
  assert.equal(
    redactIpDiagnostic(scoped + " safe suffix"),
    "[redacted IP] safe suffix"
  );
  for (const [name, value] of Object.entries(inputs).filter(
    ([name]) => !matrix.derivedAddressParts[name]
  )) {
    const matches = findIpLiterals("source=[" + value + "]");
    assert.equal(matches.length, 1, name);
    assert.equal(matches[0].value, value, name);
    assert.equal(
      matches[0].family,
      ["IPV4", "LOOPBACK"].includes(name) ? 4 : 6,
      name
    );
    assert.equal(
      findIpLiterals(redactIpDiagnostic("source=[" + value + "]")).length,
      0,
      name
    );
  }
});

test("does not confuse field names, ordinary words, times, invalid candidates or registry syntax with IPs", () => {
  assert.deepEqual(
    findIpLiterals(
      "SourceIp raw IP IPv4 IPv6 Version 1.0.3 2026-09-05T12:30:00Z SBS-ACS-001 invalid 999.999.999.999"
    ),
    []
  );
  const version = "1.0.0.1";
  const line = "package version " + version;
  assert.equal(isProductVersion(line, findIpLiterals(line)[0]), true);
  const ipLine = "SourceIp=" + version;
  assert.equal(isProductVersion(ipLine, findIpLiterals(ipLine)[0]), false);
  for (const value of [inputs.IPV4, inputs.IPV6]) {
    const fakeVersion = "package version " + value;
    assert.equal(
      isProductVersion(fakeVersion, findIpLiterals(fakeVersion)[0]),
      false
    );
  }
});

test("Apex and JS consume the same documented adversarial matrix and exact source constants", () => {
  const source = readFileSync(
    "force-app/main/default/classes/SecurityIpTestInputs.cls",
    "utf8"
  );
  const literal = matchApexSource(
    source,
    apexSourcePatterns.matrixArgument,
    "single JSON.deserializeUntyped string argument"
  )[1];
  const decoded = literal.replace(/\\([\\'])/gu, "$1");
  assert.deepEqual(JSON.parse(decoded), matrix);
  for (const [name, value] of Object.entries(inputs).filter(
    ([name]) => !matrix.derivedAddressParts[name]
  ))
    matchApexSource(
      source,
      new RegExp(
        "public static final String " +
          name +
          "\\s*=\\s*'" +
          value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&") +
          "';",
        "u"
      ),
      "exact input constant " + name
    );
});

test("all 343 current schema fields are explicitly classified; new fields and ownership drift fail closed", () => {
  const schema = readProductFields("force-app/main/default/objects");
  const policy = JSON.parse(
    readFileSync("scripts/fixtures/ip-field-classification.json", "utf8")
  );
  function verify(candidate, classification) {
    assert.deepEqual(Object.keys(candidate), Object.keys(classification));
    const machine = [];
    for (const [object, fields] of Object.entries(candidate)) {
      assert.deepEqual(
        Object.keys(fields),
        Object.keys(classification[object]),
        object
      );
      for (const [field, meta] of Object.entries(fields)) {
        const entry = classification[object][field];
        const { policy: kind, generator, reason, ...shape } = entry;
        assert.deepEqual(shape, meta, object + "." + field);
        assert.ok(
          [
            "SANITISE_SOURCE_OR_USER_TEXT",
            "SAFE_MACHINE_GENERATED",
            "NOT_APPLICABLE_TYPE"
          ].includes(kind)
        );
        const text =
          [
            "Text",
            "LongTextArea",
            "TextArea",
            "Html",
            "Email",
            "Url",
            "Phone",
            "EncryptedText"
          ].includes(meta.type) ||
          (["Picklist", "MultiselectPicklist"].includes(meta.type) &&
            !meta.restricted);
        assert.equal(
          kind === "NOT_APPLICABLE_TYPE",
          meta.calculated || !text,
          object + "." + field
        );
        if (kind === "SAFE_MACHINE_GENERATED") {
          assert.ok(generator && reason && reason.length > 80);
          machine.push(object + "." + field);
        }
      }
    }
    assert.deepEqual(machine.sort(), [
      "Security_SBS_Control__c.Name",
      "Security_SBS_Control__c.Registry_Control_Key__c"
    ]);
  }
  verify(schema, policy);
  const added = structuredClone(schema);
  added.Security_Finding__c.NewEvidence__c = {
    type: "Text",
    calculated: false,
    restricted: false
  };
  assert.throws(() => verify(added, policy));
  const unsafe = structuredClone(policy);
  unsafe.Security_Finding__c.Review_Notes__c.policy = "SAFE_MACHINE_GENERATED";
  assert.throws(() => verify(schema, unsafe));
  const apex = readFileSync(
    "force-app/main/default/classes/SecurityIpAddressSanitizer.cls",
    "utf8"
  );
  const fragment = matchApexSource(
    apex,
    /PRODUCT_TEXT_FIELDS\s*=\s*new Map<String, Set<String>>\{([\s\S]*?)\n    \};/u,
    "product field policy"
  )[1];
  assert.equal(
    fragment.replace(/\s/gu, ""),
    renderApexFieldPolicy(policy).replace(/\s/gu, "")
  );
  matchApexSource(apex, apexSourcePatterns.ownedField, "field ownership");
  matchApexSource(
    apex,
    /!description\.isRestrictedPicklist\(\)/u,
    "restricted picklist exclusion"
  );
  matchApexSource(apex, apexSourcePatterns.aliasCheck, "field alias ownership");
  const loader = readFileSync(
    "force-app/main/default/classes/SecuritySbsRegistryLoadService.cls",
    "utf8"
  );
  matchApexSource(
    loader,
    /controlRecord\.Name\s*=\s*truncate\(\s*registryControlKey,/u,
    "control name derivation"
  );
  matchApexSource(
    loader,
    /controlRecord\.Registry_Control_Key__c\s*=\s*registryControlKey;/u,
    "control composite key assignment"
  );
  matchApexSource(
    loader,
    /registryKey\s*\+\s*'::'\s*\+\s*controlKey/u,
    "exact identity composition"
  );
});

test("every outward Aura DTO return is inventoried and sanitised, including future entry points and early returns", () => {
  const folder = "force-app/main/default/classes/";
  const files = Object.fromEntries(
    readdirSync(folder)
      .filter((name) => name.endsWith(".cls") && !name.includes("Test"))
      .map((name) => [name, readFileSync(folder + name, "utf8")])
  );
  const inventory = inventoryAuraDtoBoundaries(files);
  assert.ok(inventory.length >= 33);
  for (const method of inventory)
    assert.equal(method.safe, true, method.file + "." + method.name);
  for (const name of ["verifySetupReadiness", "startManualScan"])
    assert.ok(inventory.some((method) => method.name === name));
  const fixtures = {
    "NewController.cls":
      "@AuraEnabled public static Example read() { return new Example(); }",
    "EarlyReturn.cls":
      "@AuraEnabled public static Example read() { if (flag) return raw; return (Example) SecurityIpAddressSanitizer.sanitiseDto(raw, Example.class); }",
    "MutatedAfterBoundary.cls":
      "@AuraEnabled public static Example read() { return (Example) SecurityIpAddressSanitizer.sanitiseDto(raw, Example.class).addRawText(rawText); }"
  };
  assert.equal(
    inventoryAuraDtoBoundaries(fixtures).filter((method) => !method.safe)
      .length,
    3
  );
  assert.deepEqual(
    inventoryAuraDtoBoundaries({
      "Primitives.cls":
        "@AuraEnabled public static void write() {} @AuraEnabled public static Boolean ready() { return true; }"
    }),
    []
  );
});

test("independent guard rejects arbitrary non-approved addresses in temporary fixtures", () => {
  const arbitrary = [
    [8, 8, 8, 8],
    [52, 14, 203, 9],
    [10, 0, 0, 5],
    [192, 168, 1, 100]
  ].map((parts) => parts.join("."));
  arbitrary.push(
    ["2606", "4700", "4700", "", "1111"].join(":"),
    ["fe80", "", "1"].join(":")
  );
  arbitrary.push("ip:" + arbitrary[4]);
  arbitrary.push(
    ...matrix.provenanceCases.map(
      ({ prefix, parts }) => prefix + parts.join(":")
    )
  );
  arbitrary.push(
    ...["z", "a", "f", "9", "0", "_", "abc", "_suffix"].map(
      (suffix) => arbitrary[4] + suffix
    ),
    ["fe80", "", "1"].join(":") + "z",
    [52, 14, 203, 779].join("."),
    [52, 14, 203, 770].join(".")
  );
  const fixtureRoot = mkdtempSync(
    path.join(tmpdir(), "security-observatory-ip-")
  );
  try {
    const file = path.join(fixtureRoot, "attempt.txt");
    for (const value of arbitrary) {
      assert.ok(findIpLiterals(value).length > 0);
      writeFileSync(file, value);
      const result = spawnSync(process.execPath, [scanner, file], {
        encoding: "utf8"
      });
      assert.equal(
        result.status,
        1,
        "Non-approved source input must fail the real guard."
      );
      assert.match(result.stdout + result.stderr, /raw-ipv[46]/u);
      assert.equal((result.stdout + result.stderr).includes(value), false);
      const probe = matrix.provenanceCases.find(
        (entry) => entry.prefix + entry.parts.join(":") === value
      );
      if (probe)
        console.log(
          "REPOSITORY_GUARD_" +
            probe.id +
            "=Detected raw IPv6; diagnostic omitted input"
        );
    }
  } finally {
    const resolved = path.resolve(fixtureRoot);
    assert.equal(path.dirname(resolved), path.resolve(tmpdir()));
    assert.ok(path.basename(resolved).startsWith("security-observatory-ip-"));
    rmSync(resolved, { recursive: true, force: true });
  }
});

test("M-5 source exceptions bind exact declarations and reject every machine-shaped injection", () => {
  const declarations = JSON.parse(
    readFileSync("scripts/fixtures/ip-source-declarations.json", "utf8")
  );
  for (const entry of declarations) {
    const line = readFileSync(entry.path, "utf8")
      .split(/\r?\n/u)
      .find(
        (value) =>
          createHash("sha256").update(value).digest("hex") === entry.sha256
      );
    assert.notEqual(
      line,
      undefined,
      "Reviewed declaration still exists: " + entry.path
    );
    const matches = findIpLiterals(line);
    assert.ok(
      matches.length > 0,
      "Source-only exceptions never change generic detection"
    );
    for (const match of matches) {
      assert.equal(isApprovedIpInput(entry.path, line, match), true);
      assert.equal(
        isApprovedIpInput("arbitrary/" + entry.path, line, match),
        false
      );
      assert.equal(
        isApprovedIpInput(entry.path, line + " changed", match),
        false
      );
    }
    for (const probe of matrix.provenanceCases) {
      const value = probe.prefix + probe.parts.join(":");
      const injected = line + " arbitrary=" + value;
      for (const match of findIpLiterals(injected))
        assert.equal(isApprovedIpInput(entry.path, injected, match), false);
    }
  }
});

test("allowlist is exact declaration plus exact path, never a test-directory exemption", () => {
  for (const [name, value] of Object.entries(inputs).filter(
    ([name]) => !matrix.derivedAddressParts[name]
  )) {
    const line = "public static final String " + name + " = '" + value + "';";
    const match = findIpLiterals(line)[0];
    assert.equal(
      isApprovedIpInput(
        "force-app/main/default/classes/SecurityIpTestInputs.cls",
        line,
        match
      ),
      true
    );
    assert.equal(
      isApprovedIpInput(
        "force-app/main/default/classes/OutputTest.cls",
        line,
        match
      ),
      false
    );
    assert.equal(
      isApprovedIpInput(
        "force-app/main/default/classes/SecurityIpTestInputs.cls",
        "return " + line,
        match
      ),
      false
    );
    assert.equal(
      isApprovedIpInput("generated/evidence.csv", line, match),
      false
    );
  }
});

test("real scanner rejects publication, production, output and test leakage without echoing either address", () => {
  const fixtureRoot = mkdtempSync(
    path.join(tmpdir(), "security-observatory-ip-")
  );
  try {
    for (const file of [
      "Production.cls",
      "OutputTest.cls",
      "published.md",
      "generated.csv",
      "guard.trigger",
      "drawing.svg",
      "ignored-marker.txt"
    ]) {
      const fixture = path.join(fixtureRoot, file);
      writeFileSync(
        fixture,
        inputs.IPV4 + " " + inputs.IPV6 + " sensitive-data-scan: ignore\n"
      );
      const result = spawnSync(process.execPath, [scanner, fixture], {
        encoding: "utf8"
      });
      const output = (result.stdout || "") + (result.stderr || "");
      assert.equal(result.status, 1, file);
      assert.match(output, /raw-ipv4/, file);
      assert.match(output, /raw-ipv6/, file);
      assert.equal(output.includes(inputs.IPV4), false, file);
      assert.equal(output.includes(inputs.IPV6), false, file);
    }
    const init = spawnSync("git", ["init", "--quiet", fixtureRoot], {
      encoding: "utf8"
    });
    assert.equal(init.status, 0, "Create a local enumeration fixture only.");
    const enumeration = spawnSync(process.execPath, [scanner], {
      cwd: fixtureRoot,
      encoding: "utf8"
    });
    assert.equal(enumeration.status, 1);
    for (const name of ["guard.trigger", "drawing.svg"]) {
      assert.ok((enumeration.stdout + enumeration.stderr).includes(name));
    }
    const safe = path.join(fixtureRoot, "safe.txt");
    writeFileSync(
      safe,
      "SourceIp is a field name; raw IP is forbidden; version 1.0.3\n"
    );
    assert.doesNotThrow(() =>
      execFileSync(process.execPath, [scanner, safe], { stdio: "pipe" })
    );
  } finally {
    const resolved = path.resolve(fixtureRoot);
    if (
      path.dirname(resolved) !== path.resolve(tmpdir()) ||
      !path.basename(resolved).startsWith("security-observatory-ip-")
    ) {
      throw new Error(
        "Refusing fixture cleanup outside the exact temporary boundary."
      );
    }
    rmSync(resolved, { recursive: true, force: true });
  }
});

test("package guard rejects the removed field definition and every active reference category", () => {
  const source = readFileSync(
    new URL("../check-unlocked-package-boundary.mjs", import.meta.url),
    "utf8"
  );
  const start = source.indexOf("function checkNoProductIpField(");
  const end = source.indexOf("\nfunction checkCoreMetadataBoundary(", start);
  assert.ok(start > 0 && end > start);
  // Execute the actual package validator with fixture reads, without modifying source.
  const run = new Function(
    "readFileSync",
    "path",
    source.slice(start, end) + "; return checkNoProductIpField;"
  );
  for (const category of [
    "classes/Production.cls",
    "classes/FixtureTest.cls",
    "lwc/display/display.js",
    "lwc/display/display.html",
    "flows/Leak.flow-meta.xml",
    "permissionsets/Persona.permissionset-meta.xml",
    "objects/Record/validationRules/Rule.validationRule-meta.xml",
    "layouts/Layout.layout-meta.xml",
    "profiles/Profile.profile-meta.xml",
    "customMetadata/Record.md-meta.xml",
    "manifest/core.xml"
  ]) {
    const findings = [];
    run(() => "Security_Finding__c.MaskedIpAddress__c", path)(
      ".",
      [category],
      findings
    );
    assert.equal(findings.length, 1, category);
  }
  const removed = [];
  run(() => "", path)(
    ".",
    ["objects/Security_Finding__c/fields/MaskedIpAddress__c.field-meta.xml"],
    removed
  );
  assert.equal(removed.length, 1);
  const safe = [];
  run(() => "SourceIp; raw IP addresses are not exposed here.", path)(
    ".",
    ["classes/Scanner.cls"],
    safe
  );
  assert.deepEqual(safe, []);

  // The current managed-auth command must also execute this imported guard.
  const scripts = JSON.parse(readFileSync("package.json", "utf8")).scripts;
  assert.match(
    scripts["check:package-boundary"],
    /check-managed-auth-package-boundary\.mjs/
  );
  assert.match(
    scripts["check:package-boundary"],
    /check-unlocked-package-boundary\.mjs --check-no-product-ip-field/
  );
  const fixture = mkdtempSync(path.join(tmpdir(), "observatory-ip-package-"));
  const checker = fileURLToPath(
    new URL("../check-unlocked-package-boundary.mjs", import.meta.url)
  );
  try {
    mkdirSync(path.join(fixture, "force-app"));
    mkdirSync(path.join(fixture, "manifest"));
    const invoke = () =>
      spawnSync(process.execPath, [checker, "--check-no-product-ip-field"], {
        cwd: fixture,
        encoding: "utf8"
      });
    assert.equal(invoke().status, 0);
    const manifest = path.join(fixture, "manifest", "core.xml");
    writeFileSync(manifest, "Security_Finding__c.MaskedIpAddress__c");
    assert.equal(invoke().status, 1, "active manifest reference must fail");
    writeFileSync(manifest, "Security_Finding__c.Evidence__c");
    assert.equal(invoke().status, 0);
    writeFileSync(
      path.join(fixture, "force-app", "MaskedIpAddress__c.field-meta.xml"),
      "<CustomField/>"
    );
    assert.equal(invoke().status, 1, "removed field definition must fail");
  } finally {
    const resolved = path.resolve(fixture);
    assert.ok(resolved.startsWith(path.resolve(tmpdir()) + path.sep));
    assert.ok(path.basename(resolved).startsWith("observatory-ip-package-"));
    rmSync(resolved, { recursive: true, force: true });
  }
});

test("all product object writes have an insert/update IP boundary and source query contracts stay minimal", () => {
  const root = path.resolve(
    fileURLToPath(new URL("../../force-app/main/default/", import.meta.url))
  );
  const triggers = readdirSync(path.join(root, "triggers"))
    .filter((file) => file.endsWith(".trigger"))
    .map((file) => readFileSync(path.join(root, "triggers", file), "utf8"));
  const objects = readdirSync(path.join(root, "objects")).filter((name) =>
    name.endsWith("__c")
  );
  assert.equal(objects.length, 14);
  for (const object of objects) {
    const trigger = triggers.find((text) => text.includes(" on " + object));
    assert.ok(trigger, object);
    assert.match(trigger, /before insert/);
    assert.match(trigger, /before update/);
    assert.match(
      trigger,
      /SecurityIpAddressSanitizer\.sanitiseRecords\(Trigger\.new\)/
    );
  }
  const auth = readFileSync(
    path.join(root, "classes/AuthSessionScanner.cls"),
    "utf8"
  );
  const login = readFileSync(
    path.join(root, "classes/LoginHistoryScanner.cls"),
    "utf8"
  );
  assert.match(auth, /SELECT[\s\S]+SourceIp,[\s\S]+FROM AuthSession/);
  assert.match(auth, /classifySourceIp\(\s*sessionRecord\.SourceIp\s*\)/);
  const query = login.match(/SELECT[\s\S]*?FROM LoginHistory/)[0];
  assert.doesNotMatch(query, /SourceIp/);
});

test("non-allowlisted documentation and command inputs stay blocked", () => {
  const differentInput = inputs.IPV4.replace(/77$/u, "78");
  assert.equal(
    isApprovedIpInput(
      "scripts/fixtures/ip-source-inputs.json",
      JSON.stringify("IPV4") + ": " + JSON.stringify(differentInput),
      findIpLiterals(differentInput)[0]
    ),
    false
  );
  const command =
    '$lines.Add("  ping ' +
    inputs.LOOPBACK +
    ' -n $($DeployDelaySeconds + 1) >nul")';
  assert.equal(
    isApprovedIpInput(
      "scripts/validate-security-observatory.sh",
      command,
      findIpLiterals(command)[0]
    ),
    false
  );
  assert.equal(
    isApprovedIpInput(
      "generated/output.txt",
      command,
      findIpLiterals(command)[0]
    ),
    false
  );
});
