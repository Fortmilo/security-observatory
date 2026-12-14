#!/usr/bin/env node

import { readdirSync, readFileSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import path from "node:path";
import process from "node:process";

const PERMISSION_SET_ROOTS = [
  "force-app/main/default/permissionsets",
  "unpackaged/self-callout/main/default/permissionsets"
];
const EXTERNAL_CREDENTIAL_ROOT = "force-app/main/default/externalCredentials";
const SOURCE_MANAGED_SELF_CALLOUT_ACCESS = {
  filePath:
    "force-app/main/default/permissionsets/Security_Observatory_Admin.permissionset-meta.xml",
  permissionSetName: "Security_Observatory_Admin",
  reference:
    "fortmilo__Security_Observatory_Self_EC-Security_Observatory_Self_Principal"
};
const SELF_CALLOUT_REF =
  "fortmilo__Security_Observatory_Self_EC-Security_Observatory_Self_Principal";
const MANAGED_NAMESPACE_PREFIX = "fortmilo__";

function main() {
  const repoRoot = process.cwd();
  const permissionSetFiles = PERMISSION_SET_ROOTS.flatMap((permissionSetRoot) =>
    listFiles(repoRoot, permissionSetRoot, (fileName) =>
      fileName.endsWith(".permissionset-meta.xml")
    )
  ).sort((left, right) => left.localeCompare(right));
  const repositoryFiles = listRepositoryFiles(repoRoot);
  const profileFiles = repositoryFiles.filter((filePath) =>
    filePath.endsWith(".profile-meta.xml")
  );
  const permissionSetGroupFiles = repositoryFiles.filter((filePath) =>
    filePath.endsWith(".permissionsetgroup-meta.xml")
  );
  const externalCredentialFiles = listFiles(
    repoRoot,
    EXTERNAL_CREDENTIAL_ROOT,
    (fileName) => fileName.endsWith(".externalCredential-meta.xml")
  );
  const externalCredentials = buildExternalCredentialIndex(
    repoRoot,
    externalCredentialFiles
  );
  const entries = collectPrincipalAccessEntries(repoRoot, permissionSetFiles);
  const allowedSourceManagedEntries = entries.filter(
    isAllowedSourceManagedSelfCalloutAccess
  );
  const findings = [];

  for (const entry of entries) {
    validatePrincipalAccessEntry(entry, externalCredentials, findings);
  }
  validateProfileBoundary(repoRoot, profileFiles, findings);
  validatePermissionSetGroupBoundary(
    repoRoot,
    permissionSetGroupFiles,
    findings
  );

  if (allowedSourceManagedEntries.length === 0) {
    findings.push(
      `Required source-managed External Credential Principal Access missing from ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.filePath}: ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.reference}.`
    );
  }

  if (allowedSourceManagedEntries.length > 1) {
    findings.push(
      `Duplicate source-managed External Credential Principal Access entries found for ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.filePath}: ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.reference}. Exactly one entry is allowed.`
    );
  }

  if (findings.length > 0) {
    console.error("External Credential Principal access guard failed.");
    console.error("");

    for (const finding of findings) {
      console.error(`- ${finding}`);
    }

    process.exitCode = 1;
    return;
  }

  console.log("External Credential Principal access guard passed.");
  console.log(`Permission sets scanned: ${permissionSetFiles.length}`);
  console.log(`Profiles scanned: ${profileFiles.length}`);
  console.log(
    `Permission Set Groups scanned: ${permissionSetGroupFiles.length}`
  );
  console.log(
    `External Credential metadata files scanned: ${externalCredentialFiles.length}`
  );
  console.log(
    `Permission set principal access entries found: ${entries.length}`
  );
  console.log(
    `Allowed source-managed principal access: ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.filePath} -> ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.reference}.`
  );
}

function validateProfileBoundary(repoRoot, profileFiles, findings) {
  for (const filePath of profileFiles) {
    const content = readFileSync(path.resolve(repoRoot, filePath), "utf8");
    for (const block of extractBlocks(
      content,
      "externalCredentialPrincipalAccesses"
    )) {
      findings.push(
        `${filePath}:${lineNumberForIndex(content, block.startIndex)} grants External Credential Principal Access, but source-managed profiles are outside the approved self-callout boundary.`
      );
    }
  }
}

function validatePermissionSetGroupBoundary(
  repoRoot,
  permissionSetGroupFiles,
  findings
) {
  for (const filePath of permissionSetGroupFiles) {
    const content = readFileSync(path.resolve(repoRoot, filePath), "utf8");
    for (const block of extractBlocks(content, "permissionSets")) {
      if (
        decodeXmlValue(block.content) ===
        SOURCE_MANAGED_SELF_CALLOUT_ACCESS.permissionSetName
      ) {
        findings.push(
          `${filePath}:${lineNumberForIndex(content, block.startIndex)} includes ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.permissionSetName}, but the principal-bearing Admin persona must remain standalone and manually assigned rather than nested in a source-managed Permission Set Group.`
        );
      }
    }
  }
}

function validatePrincipalAccessEntry(entry, externalCredentials, findings) {
  if (!isAllowedSourceManagedSelfCalloutAccess(entry)) {
    findings.push(formatDisallowedPrincipalAccess(entry));
    return;
  }

  if (entry.enabledCount !== 1 || entry.enabled !== "true") {
    findings.push(
      `${entry.filePath}:${entry.lineNumber} must contain exactly one enabled=true value for ${entry.reference}.`
    );
  }

  if (!entry.externalCredentialName || !entry.principalName) {
    findings.push(
      `${entry.filePath}:${entry.lineNumber} has unsupported externalCredentialPrincipal reference ${entry.reference}. Expected ExternalCredentialName-PrincipalName.`
    );
    return;
  }

  const externalCredential = externalCredentials.get(
    entry.externalCredentialName.startsWith(MANAGED_NAMESPACE_PREFIX)
      ? entry.externalCredentialName.slice(MANAGED_NAMESPACE_PREFIX.length)
      : entry.externalCredentialName
  );

  if (!externalCredential) {
    findings.push(
      `${entry.filePath}:${entry.lineNumber} references ${entry.reference}, but ${EXTERNAL_CREDENTIAL_ROOT}/${entry.externalCredentialName}.externalCredential-meta.xml is not present.`
    );
    return;
  }

  if (!externalCredential.principals.has(entry.principalName)) {
    findings.push(
      `${entry.filePath}:${entry.lineNumber} references ${entry.reference}, but ${externalCredential.filePath} does not define principal ${entry.principalName}.`
    );
  }
}

function isAllowedSourceManagedSelfCalloutAccess(entry) {
  return (
    entry.filePath === SOURCE_MANAGED_SELF_CALLOUT_ACCESS.filePath &&
    entry.reference === SOURCE_MANAGED_SELF_CALLOUT_ACCESS.reference
  );
}

function formatDisallowedPrincipalAccess(entry) {
  if (entry.reference === SELF_CALLOUT_REF) {
    return `${entry.filePath}:${entry.lineNumber} grants ${entry.reference}, but only ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.filePath} may source-manage this principal access.`;
  }

  return `${entry.filePath}:${entry.lineNumber} grants unsupported External Credential Principal Access ${entry.reference}. Only ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.filePath} may grant ${SOURCE_MANAGED_SELF_CALLOUT_ACCESS.reference}.`;
}

function collectPrincipalAccessEntries(repoRoot, permissionSetFiles) {
  const entries = [];

  for (const filePath of permissionSetFiles) {
    const content = readFileSync(path.resolve(repoRoot, filePath), "utf8");
    const blocks = extractBlocks(
      content,
      "externalCredentialPrincipalAccesses"
    );

    for (const block of blocks) {
      const reference = extractFirstTagValue(
        block.content,
        "externalCredentialPrincipal"
      );
      const enabledBlocks = extractBlocks(block.content, "enabled");
      const enabled = extractFirstTagValue(block.content, "enabled");

      if (!reference) {
        entries.push({
          filePath,
          lineNumber: lineNumberForIndex(content, block.startIndex),
          reference: "<missing>",
          enabled,
          enabledCount: enabledBlocks.length,
          externalCredentialName: "",
          principalName: ""
        });
        continue;
      }

      entries.push({
        filePath,
        lineNumber: lineNumberForIndex(content, block.startIndex),
        reference,
        enabled,
        enabledCount: enabledBlocks.length,
        ...splitPrincipalReference(reference)
      });
    }
  }

  return entries;
}

function buildExternalCredentialIndex(repoRoot, externalCredentialFiles) {
  const externalCredentials = new Map();

  for (const filePath of externalCredentialFiles) {
    const content = readFileSync(path.resolve(repoRoot, filePath), "utf8");
    const name = path.basename(filePath, ".externalCredential-meta.xml");
    externalCredentials.set(name, {
      filePath,
      principals: collectExternalCredentialPrincipals(content)
    });
  }

  return externalCredentials;
}

function collectExternalCredentialPrincipals(content) {
  const principals = new Set();
  const parameterBlocks = extractBlocks(
    content,
    "externalCredentialParameters"
  );

  for (const block of parameterBlocks) {
    const parameterType = extractFirstTagValue(block.content, "parameterType");

    if (!["NamedPrincipal", "PerUserPrincipal"].includes(parameterType)) {
      continue;
    }

    for (const tagName of ["parameterName", "parameterGroup"]) {
      const value = extractFirstTagValue(block.content, tagName);

      if (value) {
        principals.add(value);
      }
    }
  }

  return principals;
}

function splitPrincipalReference(reference) {
  const separatorIndex = reference.indexOf("-");

  if (separatorIndex < 1 || separatorIndex === reference.length - 1) {
    return {
      externalCredentialName: "",
      principalName: ""
    };
  }

  return {
    externalCredentialName: reference.slice(0, separatorIndex),
    principalName: reference.slice(separatorIndex + 1)
  };
}

function listFiles(repoRoot, relativeDirectory, predicate) {
  const directoryPath = path.resolve(repoRoot, relativeDirectory);
  const stat = statSync(directoryPath, { throwIfNoEntry: false });

  if (!stat?.isDirectory()) {
    return [];
  }

  const files = [];
  walkDirectory(repoRoot, directoryPath, predicate, files);
  return files.sort((left, right) => left.localeCompare(right));
}

function listRepositoryFiles(repoRoot) {
  try {
    return execFileSync(
      "git",
      ["ls-files", "--cached", "--others", "--exclude-standard", "-z"],
      {
        cwd: repoRoot,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true
      }
    )
      .split("\0")
      .filter(Boolean)
      .map((filePath) => filePath.replaceAll("\\", "/"))
      .filter((filePath) =>
        statSync(path.resolve(repoRoot, filePath), {
          throwIfNoEntry: false
        })?.isFile()
      )
      .sort((left, right) => left.localeCompare(right));
  } catch (error) {
    const stderr =
      typeof error?.stderr === "string" && error.stderr.trim()
        ? error.stderr.trim()
        : "";
    if (/dubious ownership|safe\.directory/iu.test(stderr)) {
      throw new Error(
        "Git repository ownership check failed while enumerating tracked and nonignored repository files. Correct repository ownership or configure Git safe.directory outside this validator; the protection was not bypassed."
      );
    }
    const message =
      stderr || (error instanceof Error ? error.message : String(error));
    throw new Error(
      `Unable to enumerate tracked and nonignored repository files: ${message}.`
    );
  }
}

function walkDirectory(repoRoot, directoryPath, predicate, files) {
  const entries = readdirSync(directoryPath, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = path.join(directoryPath, entry.name);

    if (entry.isDirectory()) {
      walkDirectory(repoRoot, fullPath, predicate, files);
      continue;
    }

    if (entry.isFile() && predicate(entry.name)) {
      files.push(toDisplayPath(repoRoot, fullPath));
    }
  }
}

function extractBlocks(content, tagName) {
  const pattern = new RegExp(
    `<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`,
    "gi"
  );
  const blocks = [];

  for (const match of content.matchAll(pattern)) {
    blocks.push({
      content: match[1],
      startIndex: match.index ?? 0
    });
  }

  return blocks;
}

function extractFirstTagValue(content, tagName) {
  const pattern = new RegExp(
    `<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`,
    "i"
  );
  const value = content.match(pattern)?.[1];
  return value ? decodeXmlValue(value) : "";
}

function decodeXmlValue(value) {
  return value
    .replace(/<[^>]*>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .trim();
}

function lineNumberForIndex(content, index) {
  return content.slice(0, index).split(/\r?\n/).length;
}

function toDisplayPath(repoRoot, filePath) {
  return path.relative(repoRoot, filePath).split(path.sep).join("/");
}

try {
  main();
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(
    `External Credential Principal access guard failed to run: ${message}`
  );
  process.exitCode = 1;
}
