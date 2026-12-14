#!/usr/bin/env node

import { execFileSync } from 'node:child_process';
import {
  mkdtempSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import process from 'node:process';

import {
  findIpLiterals,
  isApprovedIpInput,
  isProductVersion,
  redactIpDiagnostic
} from "./lib/ip-sensitive-data.mjs";

const IGNORED_DIR_NAMES = new Set([
  '.git',
  '.nyc_output',
  '.sfdx',
  '.sf',
  'build',
  'coverage',
  'dist',
  'node_modules',
]);

const TEXT_EXTENSIONS = new Set([
  '.apex',
  '.trigger',
  '.svg',
  '.css',
  '.ts',
  '.cjs',
  '.cls',
  '.csv',
  '.html',
  '.js',
  '.json',
  '.md',
  '.mjs',
  '.ps1',
  '.sh',
  '.soql',
  '.template',
  '.tsv',
  '.txt',
  '.xml',
  '.yaml',
  '.yml',
]);

const INLINE_IGNORE_MARKER = 'sensitive-data-scan: ignore';
const REPOSITORY_ENUMERATION_REGRESSION_FLAG = '--test-repository-enumeration';
const SAFE_PLACEHOLDER_VALUES = new Set([
  '<ORG_ID_REDACTED>',
  '<DEV_ORG_USERNAME_REDACTED>',
  '<MY_DOMAIN_URL_REDACTED>',
  '<CALLBACK_URL_REDACTED>',
  '<REDACTED>',
]);

const rules = [
  {
    name: 'raw-auth-callback-url',
    reason: 'Concrete auth and callback URLs must be replaced with placeholders.',
    pattern: /\bhttps?:\/\/[A-Za-z0-9][A-Za-z0-9.-]*\.(?:develop\.my\.salesforce\.com|my\.salesforce\.com|lightning\.force\.com|salesforce-setup\.com)\/[^\s"'`<>]*(?:services\/authcallback\/|services\/oauth2\/)[^\s"'`<>]*/gi, // sensitive-data-scan: ignore
    replacement: '<CALLBACK_URL_REDACTED>',
  },
  {
    name: 'concrete-my-domain-url',
    reason: 'Concrete Salesforce org hostnames must be replaced with placeholders.',
    pattern: /\bhttps?:\/\/[A-Za-z0-9][A-Za-z0-9.-]*\.(?:develop\.my\.salesforce\.com|my\.salesforce\.com|lightning\.force\.com|salesforce-setup\.com)(?:\/[^\s"'`<>]*)?/gi, // sensitive-data-scan: ignore
    replacement: '<MY_DOMAIN_URL_REDACTED>',
  },
  {
    name: 'salesforce-org-id',
    reason: 'Concrete Salesforce org IDs must be redacted before commit.',
    pattern: /\b00D[A-Za-z0-9]{12}(?:[A-Za-z0-9]{3})?\b/g,
    replacement: '<ORG_ID_REDACTED>',
  },
  {
    name: 'salesforce-org-username',
    reason: 'Salesforce developer org usernames must be redacted before commit.',
    pattern: /\b[A-Za-z0-9][A-Za-z0-9._%+-]*@force\.com\b/gi, // sensitive-data-scan: ignore
    replacement: '<DEV_ORG_USERNAME_REDACTED>',
  },
  {
    name: 'agentforce-org-username',
    reason: 'Dev/scratch org usernames at agentforce.com must be redacted before commit.',
    pattern: /\b[A-Za-z0-9][A-Za-z0-9._%+-]*@agentforce\.com\b/gi, // sensitive-data-scan: ignore
    replacement: '<DEV_ORG_USERNAME_REDACTED>',
  },
  {
    name: 'private-repository-reference',
    reason: 'Private or internal repository slugs must not be referenced; use a public repo link or a placeholder.',
    pattern: /\b[A-Za-z0-9][A-Za-z0-9-]*-security-observatory-(?:private|internal)(?:-repo)?\b/gi, // sensitive-data-scan: ignore
    replacement: '<PRIVATE_REPO_REDACTED>',
  },
  {
    name: 'local-windows-user-path',
    reason: 'Local Windows user-profile paths leak the machine username; use <repo-root> or a placeholder.',
    pattern: /C:\\Users\\(?!<)[^\\\r\n"'`<>]+/gi, // sensitive-data-scan: ignore
    replacement: '<LOCAL_PATH_REDACTED>',
  },
  {
    name: 'environment-alias',
    reason: 'Developer-org and test environment aliases must be replaced with neutral placeholders.',
    pattern: /\b(?:[A-Za-z0-9._-]+-dev-ed|[A-Za-z0-9]+_(?:Demo|Test))\b/g, // sensitive-data-scan: ignore
    replacement: '<ORG_ALIAS_REDACTED>',
  },
  {
    name: 'secret-bearing-key-value',
    reason: 'Secret-bearing keys must not include real values in Git.',
    pattern:
      /\b(access_token|refresh_token|sessionId|session_id|client_secret|clientSecret|consumerSecret|private_key)\b\s*[:=]\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s,;#&"'`\]}]+))/gi, // sensitive-data-scan: ignore
    shouldFlag: ({ match, line }) =>
      !looksLikeSanitizerRuleLine(line) && !isSafePlaceholder(firstDefined(match[2], match[3], match[4])),
    replacement: (match) => `${match[1]}: <REDACTED>`,
  },
  {
    name: 'secret-bearing-xml-value',
    reason: 'Secret-bearing XML values must not be committed.',
    pattern:
      /<(access_token|refresh_token|sessionId|session_id|client_secret|clientSecret|consumerSecret|private_key)>\s*([^<\s][^<]*)\s*<\/\1>/gi, // sensitive-data-scan: ignore
    shouldFlag: ({ match, line }) => !looksLikeSanitizerRuleLine(line) && !isSafePlaceholder(match[2]),
    replacement: (match) => `<${match[1]}><REDACTED></${match[1]}>`,
  },
  {
    name: 'authorization-bearer-value',
    reason: 'Bearer headers must not include reusable token values.',
    pattern: /\bAuthorization\s*:\s*Bearer\s+([^\s<][^\s]*)/gi, // sensitive-data-scan: ignore
    shouldFlag: ({ match }) => !isSafePlaceholder(match[1]),
    replacement: 'Authorization: Bearer <REDACTED>',
  },
  {
    name: 'sid-query-param',
    reason: 'Session-bearing query parameters must not include reusable values.',
    pattern: /\bsid=([A-Za-z0-9%._\-+=]{6,})/gi, // sensitive-data-scan: ignore
    shouldFlag: ({ match }) => !isSafePlaceholder(match[1]),
    replacement: 'sid=<REDACTED>',
  },
  {
    name: 'certificate-body',
    reason: 'Certificate bodies must never be committed to Git.',
    pattern: /-----BEGIN CERTIFICATE-----[^"'`<>]{6,}/gi, // sensitive-data-scan: ignore
    replacement: '-----BEGIN CERTIFICATE-----<REDACTED>',
  },
  {
    name: 'private-key-body',
    reason: 'Private key bodies must never be committed to Git.',
    pattern: /-----BEGIN(?: RSA)? PRIVATE KEY-----[^"'`<>]{6,}/gi, // sensitive-data-scan: ignore
    replacement: '-----BEGIN PRIVATE KEY-----<REDACTED>',
  },
];

function main() {
  const repoRoot = process.cwd();
  const cliTargets = process.argv.slice(2);
  if (cliTargets.length === 1 && cliTargets[0] === REPOSITORY_ENUMERATION_REGRESSION_FLAG) {
    runRepositoryEnumerationRegressionChecks();
    return;
  }
  const files = cliTargets.length > 0 ? collectFilesFromArgs(repoRoot, cliTargets) : listRepositoryTextFiles(repoRoot);
  const findings = [];

  for (const filePath of files) {
    scanFile(repoRoot, filePath, findings);
  }

  if (findings.length === 0) {
    console.log(`Sensitive data scan passed across ${files.length} file(s).`);
    return;
  }

  const uniqueFiles = new Set(findings.map((finding) => finding.filePath)).size;
  console.error(`Sensitive data scan failed with ${findings.length} finding(s) across ${uniqueFiles} file(s).\n`);

  for (const finding of findings) {
    console.error(`- ${finding.filePath}:${finding.lineNumber} [${finding.ruleName}] ${finding.reason}`);
    console.error(`  Excerpt: ${finding.excerpt}`);
  }

  process.exitCode = 1;
}

function listRepositoryTextFiles(repoRoot) {
  let output;

  try {
    output = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', '-z'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (error) {
    const stderr = typeof error.stderr === 'string' && error.stderr.trim() ? error.stderr.trim() : 'git ls-files failed';
    if (/dubious ownership|safe\.directory/iu.test(stderr)) {
      throw new Error(
        'Git repository ownership check failed. Correct the repository ownership or configure Git safe.directory outside this validator; the protection was not bypassed.',
      );
    }
    throw new Error(`Unable to enumerate tracked and non-ignored untracked files: ${stderr}`);
  }

  return [...new Set(output.split('\0').filter(Boolean).map((relativePath) => path.resolve(repoRoot, relativePath)))]
    .filter((filePath) => {
      const stat = statSync(filePath, { throwIfNoEntry: false });
      return stat?.isFile() && shouldScanFile(repoRoot, filePath, false);
    })
    .sort((left, right) => toDisplayPath(repoRoot, left).localeCompare(toDisplayPath(repoRoot, right)));
}

function runRepositoryEnumerationRegressionChecks() {
  const fixtureRoot = mkdtempSync(path.join(tmpdir(), 'security-observatory-sensitive-scan-'));

  try {
    execFileSync('git', ['init', '--quiet'], {
      cwd: fixtureRoot,
      stdio: ['ignore', 'ignore', 'pipe'],
    });

    const syntheticOrgId = ['00', 'D', 'A'.repeat(12), 'BCD'].join('');
    const structuralEcaDirectory = path.join(
      fixtureRoot,
      'force-app',
      'main',
      'default',
      'externalClientApps',
    );
    const structuralOauthDirectory = path.join(
      fixtureRoot,
      'force-app',
      'main',
      'default',
      'extlClntAppOauthSettings',
    );
    mkdirSync(structuralEcaDirectory, { recursive: true });
    mkdirSync(structuralOauthDirectory, { recursive: true });
    writeFileSync(path.join(fixtureRoot, '.gitignore'), 'ignored.txt\n', 'utf8');
    writeFileSync(path.join(fixtureRoot, 'tracked.txt'), 'benign tracked fixture\n', 'utf8');
    writeFileSync(path.join(fixtureRoot, 'untracked.txt'), `${syntheticOrgId}\n`, 'utf8');
    writeFileSync(path.join(fixtureRoot, 'ignored.txt'), `${syntheticOrgId}\n`, 'utf8');
    writeFileSync(path.join(fixtureRoot, 'recognised.template'), `${syntheticOrgId}\n`, 'utf8');
    writeFileSync(
      path.join(structuralEcaDirectory, 'Security_Observatory_Self_Client.eca-meta.xml'),
      `<orgScopedExternalApp>${syntheticOrgId}:Security_Observatory_Self_Client</orgScopedExternalApp>\n`,
      'utf8',
    );
    writeFileSync(
      path.join(
        structuralOauthDirectory,
        'Security_Observatory_Self_Client_OAuth.ecaOauth-meta.xml',
      ),
      `<oauthLink>${syntheticOrgId}:${['888', 'B'.repeat(12)].join('')}</oauthLink>\n`,
      'utf8',
    );
    execFileSync('git', ['add', '--', '.gitignore', 'tracked.txt'], {
      cwd: fixtureRoot,
      stdio: ['ignore', 'ignore', 'pipe'],
    });

    const files = listRepositoryTextFiles(fixtureRoot);
    const relativeFiles = files.map((filePath) => toDisplayPath(fixtureRoot, filePath));
    const uniqueFiles = new Set(relativeFiles);
    const findings = [];
    for (const filePath of files) {
      scanFile(fixtureRoot, filePath, findings);
    }
    const findingFiles = new Set(findings.map((finding) => finding.filePath));

    const assertions = [
      {
        passed: relativeFiles.includes('untracked.txt') && findingFiles.has('untracked.txt'),
        message: 'untracked non-ignored files are enumerated and scanned',
      },
      {
        passed: !relativeFiles.includes('ignored.txt') && !findingFiles.has('ignored.txt'),
        message: 'ignored files remain excluded',
      },
      {
        passed: uniqueFiles.size === relativeFiles.length && relativeFiles.filter((filePath) => filePath === 'tracked.txt').length === 1,
        message: 'repository files are not scanned more than once',
      },
      {
        passed: relativeFiles.includes('recognised.template') && findingFiles.has('recognised.template'),
        message: '.template files are recognised and scanned',
      },
      {
        passed:
          relativeFiles.includes(
            'force-app/main/default/externalClientApps/Security_Observatory_Self_Client.eca-meta.xml',
          ) &&
          relativeFiles.includes(
            'force-app/main/default/extlClntAppOauthSettings/Security_Observatory_Self_Client_OAuth.ecaOauth-meta.xml',
          ) &&
          findingFiles.has(
            'force-app/main/default/externalClientApps/Security_Observatory_Self_Client.eca-meta.xml',
          ) &&
          findingFiles.has(
            'force-app/main/default/extlClntAppOauthSettings/Security_Observatory_Self_Client_OAuth.ecaOauth-meta.xml',
          ),
        message: 'obsolete source-org ECA linkage fields are rejected',
      },
    ];
    const failures = assertions.filter((assertion) => !assertion.passed);
    if (failures.length > 0) {
      throw new Error(`Sensitive-data enumeration regression failed: ${failures.map((failure) => failure.message).join('; ')}`);
    }

    console.log('Sensitive-data repository enumeration regression passed.');
    console.log(`Assertions: ${assertions.length}`);
    console.log('Covered: untracked non-ignored scanning, ignored-file exclusion, duplicate prevention, .template recognition, and obsolete structural ECA source-link rejection.');
  } finally {
    rmSync(fixtureRoot, { force: true, recursive: true });
  }
}

function collectFilesFromArgs(repoRoot, cliTargets) {
  const files = new Set();

  for (const cliTarget of cliTargets) {
    const targetPath = path.resolve(repoRoot, cliTarget);
    const stat = statSync(targetPath, { throwIfNoEntry: false });

    if (!stat) {
      throw new Error(`Path not found: ${cliTarget}`);
    }

    if (stat.isDirectory()) {
      walkDirectory(repoRoot, targetPath, files);
      continue;
    }

    if (stat.isFile() && shouldScanFile(repoRoot, targetPath, true)) {
      files.add(targetPath);
    }
  }

  return [...files].sort((left, right) => toDisplayPath(repoRoot, left).localeCompare(toDisplayPath(repoRoot, right)));
}

function walkDirectory(repoRoot, directoryPath, files) {
  const entries = readdirSync(directoryPath, { withFileTypes: true });

  for (const entry of entries) {
    if (entry.isDirectory() && IGNORED_DIR_NAMES.has(entry.name)) {
      continue;
    }

    const fullPath = path.join(directoryPath, entry.name);

    if (entry.isDirectory()) {
      walkDirectory(repoRoot, fullPath, files);
      continue;
    }

    if (entry.isFile() && shouldScanFile(repoRoot, fullPath, true)) {
      files.add(fullPath);
    }
  }
}

function shouldScanFile(repoRoot, filePath, explicitFile) {
  const relativePath = toDisplayPath(repoRoot, filePath);
  const pathSegments = relativePath.split('/');

  if (pathSegments.some((segment) => IGNORED_DIR_NAMES.has(segment))) {
    return explicitFile;
  }

  return explicitFile || TEXT_EXTENSIONS.has(path.extname(filePath).toLowerCase());
}

function scanFile(repoRoot, filePath, findings) {
  const contentBuffer = readFileSync(filePath);

  if (contentBuffer.includes(0)) {
    return;
  }

  const filePathForOutput = toDisplayPath(repoRoot, filePath);
  const lines = contentBuffer.toString('utf8').split(/\r?\n/);

  lines.forEach((line, index) => {
    // IP protection deliberately precedes the legacy whole-line ignore marker.
    for (const match of findIpLiterals(line)) {
      if (
        !isApprovedIpInput(filePathForOutput, line, match) &&
        !isProductVersion(line, match, filePathForOutput)
      ) {
        findings.push({
          filePath: redactIpDiagnostic(filePathForOutput),
          lineNumber: index + 1,
          ruleName: "raw-ipv" + match.family,
          reason:
            "Raw IP values are forbidden outside exact deliberate source-input declarations.",
          excerpt: "IP literal omitted from validation diagnostics."
        });
      }
    }
    if (line.includes(INLINE_IGNORE_MARKER)) {
      return;
    }

    const occupiedRanges = [];

    for (const rule of rules) {
      rule.pattern.lastIndex = 0;

      for (const match of line.matchAll(rule.pattern)) {
        const matchedText = match[0];
        const start = match.index ?? 0;
        const end = start + matchedText.length;

        if (isOverlapping(occupiedRanges, start, end)) {
          continue;
        }

        if (rule.shouldFlag && !rule.shouldFlag({ match, line, filePath: filePathForOutput })) {
          continue;
        }

        const replacementText =
          typeof rule.replacement === 'function' ? rule.replacement(match) : rule.replacement;

        findings.push({
          filePath: filePathForOutput,
          lineNumber: index + 1,
          ruleName: rule.name,
          reason: rule.reason,
          excerpt: buildExcerpt(line, start, end, replacementText),
        });

        occupiedRanges.push([start, end]);
      }
    }
  });
}

function buildExcerpt(line, start, end, replacementText) {
  let redactedLine = `${line.slice(0, start)}${replacementText}${line.slice(end)}`.replace(/\s+/g, ' ').trim();

  redactedLine = redactIpDiagnostic(redactedLine);

  if (redactedLine.length <= 180) {
    return redactedLine;
  }

  const excerptStart = Math.max(0, start - 70);
  const excerptEnd = Math.min(redactedLine.length, start + replacementText.length + 70);
  let excerpt = redactedLine.slice(excerptStart, excerptEnd).trim();

  if (excerptStart > 0) {
    excerpt = `...${excerpt}`;
  }

  if (excerptEnd < redactedLine.length) {
    excerpt = `${excerpt}...`;
  }

  return excerpt;
}

function isOverlapping(ranges, start, end) {
  return ranges.some(([existingStart, existingEnd]) => start < existingEnd && end > existingStart);
}

function firstDefined(...values) {
  return values.find((value) => typeof value === 'string' && value.length > 0) ?? '';
}

function looksLikeSanitizerRuleLine(line) {
  return line.includes('replaceAll(');
}

function isSafePlaceholder(rawValue) {
  const value = normaliseCandidateValue(rawValue);

  if (!value) {
    return true;
  }

  if (SAFE_PLACEHOLDER_VALUES.has(value)) {
    return true;
  }

  if (
    value === 'https://login.salesforce.com' ||
    value === 'https://test.salesforce.com' ||
    value.startsWith('https://<my-domain>.my.salesforce.com') ||
    value.startsWith('https://<my-domain>.lightning.force.com')
  ) {
    return true;
  }

  const placeholderPrefix = value.match(/^(<[^>]+>)(?:[#&/?].*)?$/);

  if (placeholderPrefix && SAFE_PLACEHOLDER_VALUES.has(placeholderPrefix[1])) {
    return true;
  }

  return /^(?:REDACTED|redacted|placeholder|example|changeme|null|undefined|\*{3,}|x{4,})$/i.test(value);
}

function normaliseCandidateValue(rawValue) {
  return String(rawValue ?? '')
    .trim()
    .replace(/^[("'`]+|[)"'`,;]+$/g, '');
}

function toDisplayPath(repoRoot, filePath) {
  return path.relative(repoRoot, filePath).split(path.sep).join('/');
}

try {
  main();
} catch (error) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`Sensitive data scan failed to run: ${message}`);
  process.exitCode = 1;
}
