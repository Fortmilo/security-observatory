import { isIP } from "node:net";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

// Source-only provenance: exact repository path AND exact complete declaration.
// No token grammar here, and findIpLiterals/redactIpDiagnostic never consult it.
const sourceDeclarations = JSON.parse(
  readFileSync(
    new URL("../fixtures/ip-source-declarations.json", import.meta.url),
    "utf8"
  )
);
const declarationHashesByPath = new Map();
for (const entry of sourceDeclarations) {
  if (!declarationHashesByPath.has(entry.path))
    declarationHashesByPath.set(entry.path, new Set());
  declarationHashesByPath.get(entry.path).add(entry.sha256);
}

const fixturePath = "scripts/fixtures/ip-source-inputs.json";
const apexFixturePath =
  "force-app/main/default/classes/SecurityIpTestInputs.cls";
const inputs = JSON.parse(
  readFileSync(
    new URL("../fixtures/ip-source-inputs.json", import.meta.url),
    "utf8"
  )
);
const names = [
  "IPV4",
  "IPV6",
  "FULL_IPV6",
  "MAPPED_IPV6",
  "NAT64_IPV6",
  "SCOPED_IPV6",
  "MAPPED_ZERO_IPV6",
  "LOOPBACK",
  "SHORT_IPV6",
  "IPV6_LOOPBACK",
  "COMPRESSED_PAIR",
  "ALL_ALPHA_IPV6",
  "MIXED_IPV6",
  "LINK_LOCAL_IPV6"
];
if (
  Object.keys(inputs).join(",") !== names.join(",") ||
  Object.values(inputs).some(
    (value) =>
      !isIP(value.split("%")[0]) ||
      (![["", "", "1"].join(":"), ["1", "", "1"].join(":")].includes(value) &&
        value !== ["fe80", "", "dead"].join(":") &&
        !/^(?:203\.0\.113\.|2001:db8:|[:][:]ffff[:]203\.0\.113\.|[:][:]ffff[:]0[:]203\.0\.113\.|127\.0\.0\.|64[:]ff9b[:][:]203\.0\.113\.)/iu.test(
          value
        ))
  )
) {
  throw new Error(
    "The deliberate IP source-input fixture must contain only the reviewed documentation-range input shapes."
  );
}

export function findIpLiterals(text) {
  text = String(text);
  const found = [];
  // Independent discovery, deliberately not the runtime candidate regex.
  // An IP is at most 45 characters (IPv6 with a dotted tail). Enumerate bounded
  // windows inside lexical runs and use Node's real IP parser as the oracle.
  for (const run of text.matchAll(/[0-9a-f:.]+/giu)) {
    if (!run[0].includes(":") && !run[0].includes(".")) continue;
    for (let start = 0; start < run[0].length; start++) {
      const previous = found.at(-1);
      if (
        previous &&
        run.index + start < previous.index + previous.value.length
      ) {
        start = previous.index + previous.value.length - run.index - 1;
        continue;
      }
      for (
        let end = Math.min(run[0].length, start + 45);
        end > start + 1;
        end--
      ) {
        const candidate = run[0].slice(start, end);
        if (!/[0-9a-f]/iu.test(candidate)) continue;
        const family = isIP(candidate);
        if (!family) continue;
        const index = run.index + start;
        let value = candidate;
        if (family === 6) {
          const zone = text.slice(run.index + end).match(/^%[a-z0-9_.-]+/iu);
          if (zone) value += zone[0];
        }
        found.push({ value, index, family });
        start = end - 1;
        break;
      }
    }
  }
  return found.sort((a, b) => a.index - b.index);
}

export function isApprovedIpInput(filePath, line, match) {
  const declarations = declarationHashesByPath.get(filePath);
  if (declarations?.has(createHash("sha256").update(line).digest("hex")))
    return true;
  // Existing bootstrap fake-CLI delay input: exact loopback command only.
  // It is not source evidence, an output fixture, or a general loopback exemption.
  if (
    filePath === "source-org-bootstrap/tests/SourceOrgBootstrap.Tests.ps1" &&
    line.trim() ===
      '$lines.Add("  ping ' +
        inputs.LOOPBACK +
        ' -n $($DeployDelaySeconds + 1) >nul")' &&
    match.value === inputs.LOOPBACK
  )
    return true;
  const entry = Object.entries(inputs).find(
    ([, value]) => value === match.value
  );
  if (!entry) return false;
  const [name, value] = entry;
  const declaration = line.trim();
  return (
    (filePath === fixturePath &&
      (declaration ===
        JSON.stringify(name) + ": " + JSON.stringify(value) + "," ||
        declaration === JSON.stringify(name) + ": " + JSON.stringify(value))) ||
    (filePath === apexFixturePath &&
      declaration ===
        "public static final String " + name + " = '" + value + "';")
  );
}

export function isProductVersion(line, match) {
  const before = line.slice(Math.max(0, match.index - 48), match.index);
  const after = line.slice(
    match.index + match.value.length,
    match.index + match.value.length + 48
  );
  // Numeric versions and IPs overlap syntactically. This exception is limited to
  // this product's version series plus explicit semantic context, never an IP input.
  return (
    match.family === 4 &&
    /^(?:1\.0\.[01]|0\.1\.0)\.\d+$/u.test(match.value) &&
    (/(?:\bversion|\bpackage|\bprepackage|\breleased?|\bunlocked|\bbeta|\blineage|\bbuild)[\s:=v`*"_-]{1,12}$/iu.test(
      before
    ) ||
      (before.endsWith("`") &&
        (after.startsWith("`") ||
          /^\s*(?:->|→)\s*(?:1\.0\.[01]|0\.1\.0)\.\d+`/u.test(after))) ||
      (after.startsWith("`") &&
        /`(?:1\.0\.[01]|0\.1\.0)\.\d+\s*(?:->|→)\s*$/u.test(before))) &&
    !/sourceip|clientip|remoteaddr|ipaddress|raw.?ip|ipv[46]|(?:\bip\s*[:=])/iu.test(
      line.slice(
        Math.max(0, match.index - 32),
        match.index + match.value.length + 16
      )
    )
  );
}

export function redactIpDiagnostic(text) {
  let safe = String(text);
  for (const match of findIpLiterals(safe).reverse()) {
    safe =
      safe.slice(0, match.index) +
      "[redacted IP]" +
      safe.slice(match.index + match.value.length);
  }
  return safe;
}
