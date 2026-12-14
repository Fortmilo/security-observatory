const ACTIVE_USER_CSV_COLUMNS = [
  { label: "Name", fieldName: "name" },
  { label: "Username", fieldName: "username" },
  { label: "Active", fieldName: "active" },
  { label: "Frozen", fieldName: "frozen" },
  { label: "Profile", fieldName: "profile" },
  { label: "User Type", fieldName: "userType" },
  { label: "Last Seen", fieldName: "lastSeen" },
  { label: "Risk", fieldName: "risk" },
  { label: "Status", fieldName: "status" },
  { label: "Evidence State", fieldName: "evidenceState" },
  { label: "Evidence Caveat", fieldName: "evidenceCaveat" },
  { label: "Scan Number", fieldName: "scanNumber" },
  { label: "Scan Timestamp", fieldName: "scanTimestamp" },
  { label: "Scan Timestamp ISO", fieldName: "scanTimestampIso" },
  { label: "Provenance", fieldName: "scanProvenance" }
];

const GENERIC_METRIC_CSV_COLUMNS = [
  { label: "Metric", fieldName: "metric" },
  { label: "Title", fieldName: "title" },
  { label: "Detail", fieldName: "detail" },
  { label: "Status", fieldName: "status" },
  { label: "Type", fieldName: "type" },
  { label: "Source", fieldName: "source" },
  { label: "Date", fieldName: "date" },
  { label: "Risk", fieldName: "risk" },
  { label: "Evidence State", fieldName: "evidenceState" },
  { label: "Evidence Caveat", fieldName: "evidenceCaveat" }
];

const SCAN_PROVENANCE_CSV_COLUMNS = [
  { label: "Scan Number", fieldName: "scanNumber" },
  { label: "Scan Timestamp", fieldName: "scanTimestamp" },
  { label: "Scan Timestamp ISO", fieldName: "scanTimestampIso" },
  { label: "Provenance", fieldName: "scanProvenance" }
];

const LIVE_POSTURE_CARD_CSV_COLUMNS = [
  { label: "Card Label", fieldName: "cardLabel" },
  { label: "Metric Key", fieldName: "metricKey" },
  { label: "Count", fieldName: "count" },
  { label: "Status", fieldName: "status" },
  { label: "Severity", fieldName: "severity" },
  { label: "Observed At", fieldName: "observedAt" },
  { label: "User Display Name", fieldName: "userDisplayName" },
  { label: "Profile / Category Summary", fieldName: "categorySummary" },
  { label: "Message / Summary", fieldName: "messageSummary" }
];
const ADMIN_SESSIONS_NOW_METRIC_KEY = "live.sessions.admin_now";
const ADMIN_SESSIONS_NOW_CSV_COLUMNS = [
  ...LIVE_POSTURE_CARD_CSV_COLUMNS.slice(0, 7),
  { label: "Salesforce Username", fieldName: "salesforceUsername" },
  ...LIVE_POSTURE_CARD_CSV_COLUMNS.slice(7)
];
const EXTERNAL_CONNECTIONS_SECTION_CSV_COLUMNS = [
  { label: "Section", fieldName: "section" },
  { label: "Record Type", fieldName: "recordType" },
  { label: "Name / Metric", fieldName: "name" },
  { label: "Value", fieldName: "value" },
  { label: "Detail", fieldName: "detail" },
  { label: "Status", fieldName: "status" },
  { label: "Source Type", fieldName: "sourceType" },
  { label: "Source", fieldName: "source" },
  { label: "Observed At", fieldName: "observedAt" },
  { label: "Evidence State", fieldName: "evidenceState" },
  { label: "Evidence Limitation", fieldName: "evidenceLimitation" },
  { label: "Export Scope / Limit", fieldName: "exportScopeLimit" }
];
const SBS_CONTROL_TRACEABILITY_COLUMNS = [
  { label: "Scan Number", fieldName: "scanNumber" },
  { label: "Retained Registry Key", fieldName: "registryKey" },
  { label: "Retained SBS Version", fieldName: "registryVersionLabel" },
  { label: "Retained Mapping Revision", fieldName: "mappingRevision" },
  { label: "Control Key", fieldName: "controlKey" },
  { label: "Control Title", fieldName: "controlTitle" },
  { label: "Domain", fieldName: "domainLabel" },
  { label: "Coverage Type", fieldName: "coverageType" },
  { label: "Mapped Scanner Families", fieldName: "mappedFamiliesLabel" },
  { label: "Retained Family Evidence State", fieldName: "familyStatesLabel" },
  { label: "Retained Control Outcome", fieldName: "presentationOutcome" },
  { label: "Retained family findings", fieldName: "retainedFindingCount" },
  { label: "Degraded Source", fieldName: "degraded" },
  { label: "Sanitised Cause", fieldName: "degradedCause" }
];
const SBS_SUPPORTING_EVIDENCE_COLUMNS = [
  ["Scan Number", "scanNumber"],
  ["SBS Control Key", "controlKey"],
  ["SBS Control Title", "controlTitle"],
  ["Evidence Type", "evidenceType"],
  ["Attributed Scanner Family", "attributedFamilyKey"],
  ["Rule Or Finding Title", "title"],
  ["Affected Item", "affectedItem"],
  ["Username", "username"],
  ["Profile", "profileName"],
  ["User Type", "userType"],
  ["Active", "activeState"],
  ["Permission Source", "permissionSource"],
  ["Source Type", "sourceType"],
  ["Severity Or Status", "severityOrStatus"],
  ["Observed Date", "observedDate"],
  ["Sanitised Evidence", "sanitisedEvidence"],
  ["Recommendation", "recommendation"],
  ["Evidence Limitation", "limitation"]
].map(([label, fieldName]) => ({ label, fieldName }));
const ENTITLEMENTS_LICENCE_HOLDINGS_CSV_COLUMNS = [
  { label: "Licence type", fieldName: "licenceType" },
  { label: "Licence", fieldName: "licence" },
  { label: "Total", fieldName: "total" },
  { label: "Assigned", fieldName: "assigned" },
  { label: "Available", fieldName: "available" },
  { label: "Allocation state", fieldName: "allocationState" },
  { label: "Expiry", fieldName: "expiry" },
  { label: "Review state", fieldName: "reviewState" }
];
const ENTITLEMENTS_LICENCE_ASSIGNMENT_CSV_COLUMNS = [
  { label: "Assignment capture state", fieldName: "assignmentCaptureState" },
  {
    label: "Expected assignment count",
    fieldName: "assignmentExpectedCount"
  },
  {
    label: "Captured assignment count",
    fieldName: "assignmentCapturedCount"
  }
];
const ENTITLEMENTS_ASSET_REGISTER_CSV_COLUMNS = [
  { label: "Asset", fieldName: "asset" },
  { label: "Type", fieldName: "type" },
  { label: "Status", fieldName: "status" },
  { label: "Risk", fieldName: "risk" },
  { label: "Cost type", fieldName: "costType" },
  { label: "Vendor", fieldName: "vendor" },
  { label: "Renewal", fieldName: "renewal" },
  { label: "Licences", fieldName: "licences" }
];
const ENTITLEMENTS_LINKED_RECORDS_CSV_COLUMNS = [
  { label: "Source name", fieldName: "sourceName" },
  { label: "Source type", fieldName: "sourceType" },
  { label: "Status", fieldName: "status" },
  { label: "Asset", fieldName: "asset" },
  { label: "Organisation", fieldName: "organisation" },
  { label: "Last seen", fieldName: "lastSeen" }
];
const SPREADSHEET_FORMULA_PREFIX_PATTERN = /^[=+\-@]/u;
const SENSITIVE_ASSIGNMENT_PATTERN =
  /(\b(?:access[_ -]?token|refresh[_ -]?token|session[_ -]?id|delete[_ -]?token|client[_ -]?secret|consumer[_ -]?secret|password|passwd|api[_ -]?key|private[_ -]?key|certificate[_ -]?body)\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&}]+)/giu;
const AUTHORIZATION_BEARER_PATTERN =
  /(\bauthorization\s*:\s*bearer\s+)(?:"[^"]*"|'[^']*'|[^\s,;]+)/giu;
const BEARER_VALUE_PATTERN = /(\bbearer\s+)(?:"[^"]*"|'[^']*'|[^\s,;]+)/giu;
const URL_USERINFO_PASSWORD_PATTERN =
  /(\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)[^@\s/]+(@)/giu;
const SENSITIVE_PEM_BLOCK_PATTERN =
  /-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|CERTIFICATE)-----[\s\S]*?-----END (?:[A-Z0-9 ]*PRIVATE KEY|CERTIFICATE)-----/giu;
const IPV4_LITERAL_PATTERN = /(?=((?:[0-9]{1,3}\.){3}[0-9]{1,3}))/gu;
const IPV6_CANDIDATE_PATTERN =
  /(?=((?:[0-9a-f]{0,4}:){2,8}(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f]{1,4})?))/giu;
const SBS_ATTRIBUTION_LICENCE_URL =
  "https://creativecommons.org/licenses/by-sa/4.0/";

function sanitiseCsvValue(value) {
  return redactIpLiterals(String(value ?? ""))
    .replace(SENSITIVE_PEM_BLOCK_PATTERN, "[redacted]")
    .replace(URL_USERINFO_PASSWORD_PATTERN, "$1[redacted]$2")
    .replace(AUTHORIZATION_BEARER_PATTERN, "$1[redacted]")
    .replace(SENSITIVE_ASSIGNMENT_PATTERN, "$1[redacted]")
    .replace(BEARER_VALUE_PATTERN, "$1[redacted]");
}

function redactIpLiterals(value) {
  if (!/[.:]/u.test(value)) return value;
  // Match Apex's sequential passes. IPv6 replacement can expose a shorter
  // valid IPv4 prefix, so IPv4 must inspect the resulting string.
  const ipv6Parts = [];
  let cursor = 0;
  for (const match of value.matchAll(IPV6_CANDIDATE_PATTERN)) {
    if (match.index < cursor) continue;
    const candidate = longestIpv6Prefix(match[1]);
    if (candidate === null) continue;
    ipv6Parts.push(value.slice(cursor, match.index), "[redacted]");
    cursor = match.index + candidate.length;
    const zone = value.slice(cursor).match(/^%[a-z0-9_.-]+/iu);
    if (zone) cursor += zone[0].length;
  }
  ipv6Parts.push(value.slice(cursor));
  const ipv6Output = ipv6Parts.join("");
  const ipv4Parts = [];
  cursor = 0;
  for (const match of ipv6Output.matchAll(IPV4_LITERAL_PATTERN)) {
    if (match.index < cursor) continue;
    const candidate = longestIpv4Prefix(match[1]);
    if (
      candidate === null ||
      isProductVersion(ipv6Output, match.index, candidate)
    )
      continue;
    ipv4Parts.push(ipv6Output.slice(cursor, match.index), "[redacted]");
    cursor = match.index + candidate.length;
  }
  ipv4Parts.push(ipv6Output.slice(cursor));
  return ipv4Parts.join("").replace(/\[\[redacted\]\]/gu, "[redacted]");
}

function longestIpv4Prefix(candidate) {
  // Discovery captures at most 15 chars; retry only the final octet.
  for (
    let end = candidate.length;
    end > candidate.lastIndexOf(".") + 1;
    end--
  ) {
    const prefix = candidate.slice(0, end);
    if (isIpv4Literal(prefix)) return prefix;
  }
  return null;
}

function longestIpv6Prefix(candidate) {
  // Explicit N1 text convention: preserve an alphabetic suffix on a numeric
  // final hextet, but only if the complete shorter address validates.
  if (!candidate.includes(".")) {
    const tail = candidate.slice(candidate.lastIndexOf(":") + 1);
    const suffix = tail.match(/^([0-9]+)[a-f]+$/iu);
    if (suffix) {
      const prefix =
        candidate.slice(0, candidate.length - tail.length) + suffix[1];
      if (isIpv6Literal(prefix)) candidate = prefix;
    }
  }
  // The 45-character IP limit bounds every retry independently of input size.
  for (let end = Math.min(45, candidate.length); end > 1; end--) {
    const prefix = candidate.slice(0, end);
    if (!isIpv6Literal(prefix) || !/[0-9a-f]/iu.test(prefix)) continue;
    return prefix;
  }
  return null;
}

function isProductVersion(value, index, candidate) {
  if (!/^(?:1\.0\.[01]|0\.1\.0)\.\d+$/u.test(candidate)) return false;
  const before = value.slice(Math.max(0, index - 48), index);
  const around = value.slice(
    Math.max(0, index - 32),
    index + candidate.length + 16
  );
  const after = value.slice(
    index + candidate.length,
    index + candidate.length + 48
  );
  return (
    !/sourceip|clientip|remoteaddr|ipaddress|raw.?ip|ipv[46]|\bip\s*[:=]/iu.test(
      around
    ) &&
    (/(?:\bversion|\bpackage|\bprepackage|\breleased?|\bunlocked|\bbeta|\blineage|\bbuild)[\s:=v`*"_-]{1,12}$/iu.test(
      before
    ) ||
      (before.endsWith("`") &&
        (after.startsWith("`") ||
          /^\s*(?:->|→)\s*(?:1\.0\.[01]|0\.1\.0)\.\d+`/u.test(after))) ||
      (after.startsWith("`") &&
        /`(?:1\.0\.[01]|0\.1\.0)\.\d+\s*(?:->|→)\s*$/u.test(before)))
  );
}

// Protect server/mock input before it becomes display state; never mutate a wire value.
export function sanitiseIpPayload(value, seen = new WeakMap()) {
  if (typeof value === "string") {
    return redactIpLiterals(value);
  }
  if (value === null || typeof value !== "object" || value instanceof Date) {
    return value;
  }
  if (value instanceof Error) {
    return {
      message: redactIpLiterals(value.message),
      name: redactIpLiterals(value.name)
    };
  }
  if (seen.has(value)) {
    return seen.get(value);
  }
  const output = Array.isArray(value) ? [] : {};
  seen.set(value, output);
  for (const [key, entry] of Object.entries(value)) {
    Object.defineProperty(output, redactIpLiterals(key), {
      value: sanitiseIpPayload(entry, seen),
      enumerable: true,
      configurable: true,
      writable: true
    });
  }
  return output;
}

export function sanitiseIpText(value) {
  return redactIpLiterals(String(value ?? ""));
}
function isIpv6Literal(candidate) {
  const address = String(candidate || "").split("%", 1)[0];
  const compressionIndex = address.indexOf("::");
  const compressed = compressionIndex >= 0;

  if (
    !address.includes(":") ||
    address.includes(":::") ||
    (address.startsWith(":") && !address.startsWith("::")) ||
    (address.endsWith(":") && !address.endsWith("::")) ||
    (compressed && address.slice(compressionIndex + 2).includes("::"))
  ) {
    return false;
  }

  let addressUnits = 0;
  let ipv4TailSeen = false;
  for (const segment of address.split(":")) {
    if (!segment) {
      continue;
    }
    if (segment.includes(".")) {
      if (ipv4TailSeen || !isIpv4Literal(segment)) {
        return false;
      }
      ipv4TailSeen = true;
      addressUnits += 2;
    } else {
      if (ipv4TailSeen || !/^[0-9a-f]{1,4}$/iu.test(segment)) {
        return false;
      }
      addressUnits += 1;
    }
  }

  return compressed ? addressUnits < 8 : addressUnits === 8;
}

function isIpv4Literal(candidate) {
  const octets = String(candidate || "").split(".");
  return (
    octets.length === 4 &&
    octets.every(
      (octet) => /^(?:0|[1-9]\d{0,2})$/u.test(octet) && Number(octet) <= 255
    )
  );
}

function normaliseCsvWhitespace(value) {
  return sanitiseCsvValue(value).replace(/[\t\r\n]+/gu, " ");
}

function hardenCsvCellValue(value) {
  const normalisedValue = normaliseCsvWhitespace(value);

  return SPREADSHEET_FORMULA_PREFIX_PATTERN.test(normalisedValue.trimStart())
    ? `'${normalisedValue}`
    : normalisedValue;
}

function escapeCsvValue(value) {
  const normalisedValue = hardenCsvCellValue(value).replace(/"/gu, '""');

  return `"${normalisedValue}"`;
}

function formatValue(value) {
  if (value === null || value === undefined || value === "") {
    return "0";
  }

  return Number(value).toLocaleString("en-GB");
}

function formatOptionalValue(value) {
  return value === null || value === undefined || value === ""
    ? "Not captured"
    : formatValue(value);
}

function buildCsvContent(rows, columns) {
  const csvRows = [
    columns.map((column) => escapeCsvValue(column.label)).join(","),
    ...rows.map((row) =>
      columns.map((column) => escapeCsvValue(row?.[column.fieldName])).join(",")
    )
  ];

  return csvRows.join("\r\n");
}

function buildSbsAttributionNotice(registryVersionLabel) {
  const retainedVersion = cleanMetricDetailDisplayValue(
    registryVersionLabel,
    "Not captured"
  );

  return `NOTICE - Attribution only and not scan evidence. Fortmilo includes modified text derived from Security Benchmark for Salesforce. Retained SBS version: ${retainedVersion}. Licensed under CC BY-SA 4.0: ${SBS_ATTRIBUTION_LICENCE_URL}`;
}

function buildSbsCsvContent(rows, columns, registryVersionLabel) {
  const attributionRow = {
    [columns[0].fieldName]: buildSbsAttributionNotice(registryVersionLabel)
  };

  return buildCsvContent([attributionRow, ...rows], columns);
}

export function cleanMetricDetailDisplayValue(value, fallback = "") {
  const cleanedValue = normaliseCsvWhitespace(value)
    .replace(/\s+/gu, " ")
    .trim();

  return cleanedValue || fallback;
}

export function getIsoDateStamp() {
  return new Date().toISOString().slice(0, 10);
}

export function sanitiseFileNameSegment(value) {
  return (
    redactIpLiterals(String(value || "metric"))
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/gu, "-")
      .replace(/^-+|-+$/gu, "")
      .slice(0, 80) || "metric"
  );
}

export function hasSbsAttributionAndEvidenceRows(csvContent) {
  return String(csvContent || "").split("\r\n").length > 2;
}

export function buildActiveUserCsvContent(rows) {
  return buildCsvContent(rows, ACTIVE_USER_CSV_COLUMNS);
}

export function buildGenericMetricCsvContent(
  rows,
  includeScanProvenance = false
) {
  return buildCsvContent(
    rows,
    includeScanProvenance
      ? [...GENERIC_METRIC_CSV_COLUMNS, ...SCAN_PROVENANCE_CSV_COLUMNS]
      : GENERIC_METRIC_CSV_COLUMNS
  );
}

export function buildExternalConnectionsSectionCsvContent(rows) {
  return buildCsvContent(rows, EXTERNAL_CONNECTIONS_SECTION_CSV_COLUMNS);
}

export function buildEntitlementsLicenceHoldingsCsvContent(rows) {
  const safeRows = (Array.isArray(rows) ? rows : []).map((row) => ({
    licenceType: row?.licenceFamily || row?.groupLabel,
    licence: row?.licenceName,
    total: row?.total,
    assigned: row?.assigned,
    available: row?.available,
    allocationState: row?.allocationLabel,
    expiry: row?.expiryLabel,
    reviewState: row?.reviewLabel,
    assignmentCaptureState:
      row?.assignmentCaptureState ?? row?.assignmentCaptureStatus,
    assignmentExpectedCount:
      row?.assignmentExpectedCount ?? row?.expectedAssignmentCount,
    assignmentCapturedCount:
      row?.assignmentCapturedCount ?? row?.capturedAssignmentCount
  }));
  const assignmentColumns = ENTITLEMENTS_LICENCE_ASSIGNMENT_CSV_COLUMNS.filter(
    (column) =>
      safeRows.some(
        (row) =>
          row[column.fieldName] !== null &&
          row[column.fieldName] !== undefined &&
          row[column.fieldName] !== ""
      )
  );

  return buildCsvContent(safeRows, [
    ...ENTITLEMENTS_LICENCE_HOLDINGS_CSV_COLUMNS,
    ...assignmentColumns
  ]);
}

export function buildEntitlementsAssetRegisterCsvContent(rows) {
  return buildCsvContent(
    (Array.isArray(rows) ? rows : []).map((row) => ({
      asset: row?.name,
      type: row?.assetType,
      status: row?.assetStatus,
      risk: row?.riskLevel,
      costType: row?.payType,
      vendor: row?.vendor,
      renewal: row?.renewalDateDisplay,
      licences: row?.licenceSummary
    })),
    ENTITLEMENTS_ASSET_REGISTER_CSV_COLUMNS
  );
}

export function buildEntitlementsLinkedRecordsCsvContent(rows) {
  return buildCsvContent(
    (Array.isArray(rows) ? rows : []).map((row) => ({
      sourceName: row?.sourceNameDisplay,
      sourceType: row?.sourceTypeDisplay,
      status: row?.sourceStatusDisplay,
      asset: row?.securityAssetName,
      organisation: row?.sourceOrgDisplay,
      lastSeen: row?.lastSeenDisplay
    })),
    ENTITLEMENTS_LINKED_RECORDS_CSV_COLUMNS
  );
}

export function buildSbsControlTraceabilityCsvContent(context) {
  if (context?.exportAvailable !== true || !Array.isArray(context?.rows)) {
    return "";
  }
  return buildSbsCsvContent(
    context.rows.map((row) => ({
      ...row,
      scanNumber: context.scanNumber,
      registryKey: context.registryKey,
      registryVersionLabel: context.registryVersionLabel,
      mappingRevision: context.mappingRevision,
      degraded: row?.degraded === true ? "Yes" : "No"
    })),
    SBS_CONTROL_TRACEABILITY_COLUMNS,
    context.registryVersionLabel
  );
}

export function buildSbsSupportingEvidenceCsvContent(evidence) {
  const notApplicable = "Not applicable";
  const common = {
    scanNumber: evidence?.scanNumber,
    controlKey: evidence?.controlKey,
    controlTitle: evidence?.controlTitle
  };
  const rows = [];
  const addRow = (row) =>
    rows.push(
      Object.fromEntries(
        SBS_SUPPORTING_EVIDENCE_COLUMNS.map(({ fieldName }) => [
          fieldName,
          row?.[fieldName] ?? common[fieldName] ?? notApplicable
        ])
      )
    );

  (evidence?.findingRows || []).forEach((finding) =>
    addRow({
      ...common,
      ...finding,
      evidenceType: finding.evidenceType || "Finding",
      severityOrStatus: finding.severityOrStatus ?? finding.severity
    })
  );
  [
    ...(evidence?.detailRows || []),
    ...(evidence?.unlinkedDetailRows || [])
  ].forEach((detail) =>
    addRow({
      ...common,
      ...detail,
      evidenceType: detail.evidenceType || "Detail"
    })
  );
  if (evidence?.limitation) {
    addRow({
      ...common,
      evidenceType: "Limitation",
      limitation: evidence.limitation
    });
  }
  if (!rows.length) {
    return "";
  }
  return buildSbsCsvContent(
    rows,
    SBS_SUPPORTING_EVIDENCE_COLUMNS,
    evidence?.registryVersionLabel
  );
}

export function buildLivePostureCardExportRows(card, rowLimit) {
  if (
    !card ||
    card.supportsDetail !== true ||
    !Array.isArray(card.detailRows) ||
    !card.detailRows.length
  ) {
    return [];
  }

  const messageSummary = cleanMetricDetailDisplayValue(
    card?.detailMessage ||
      (card?.warning
        ? `${card.summary || ""} Warning: ${card.warning}`
        : card?.summary || ""),
    ""
  );

  const cappedDetailRows =
    Number.isFinite(rowLimit) && rowLimit > 0
      ? card.detailRows.slice(0, Math.floor(rowLimit))
      : card.detailRows;
  const isAdminSessionsNow = card?.key === ADMIN_SESSIONS_NOW_METRIC_KEY;

  return cappedDetailRows.map((row) => ({
    cardLabel: cleanMetricDetailDisplayValue(card?.label, "Live posture card"),
    metricKey: card?.key || "",
    count: card?.displayValue || formatOptionalValue(card?.countValue),
    status: cleanMetricDetailDisplayValue(
      row?.status,
      card?.statusLabel || "Ready"
    ),
    severity: cleanMetricDetailDisplayValue(row?.risk, card?.severity || ""),
    observedAt: cleanMetricDetailDisplayValue(row?.observedAt, "Not captured"),
    userDisplayName: cleanMetricDetailDisplayValue(row?.title, ""),
    // Admin Sessions rows are server-filtered System Administrator sessions
    // whose detail is the selected User.Username. Sibling cards can fall back
    // to non-username detail text and therefore keep the generic schema.
    ...(isAdminSessionsNow
      ? {
          salesforceUsername: cleanMetricDetailDisplayValue(row?.detail, "")
        }
      : {}),
    categorySummary: cleanMetricDetailDisplayValue(
      [row?.type, row?.source].filter(Boolean).join(" | "),
      card?.windowLabel || ""
    ),
    messageSummary
  }));
}

export function buildLivePostureCardCsvContent(card, rowLimit) {
  return buildCsvContent(
    buildLivePostureCardExportRows(card, rowLimit),
    card?.key === ADMIN_SESSIONS_NOW_METRIC_KEY
      ? ADMIN_SESSIONS_NOW_CSV_COLUMNS
      : LIVE_POSTURE_CARD_CSV_COLUMNS
  );
}
