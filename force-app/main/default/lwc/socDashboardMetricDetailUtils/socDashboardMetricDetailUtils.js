// Presentation only: never change retained records or infer an old row's identity.
// Preserve the dashboard's en-GB, browser-local time contract; cache per module.
const evidenceDayFormatter = new Intl.DateTimeFormat("en-GB", {
  dateStyle: "long"
});
const evidenceTimeFormatter = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23"
});

const SESSION_EVENT_METRIC_KEYS = new Set([
  "sessionsactivecount",
  "sessionslowsecuritycount",
  "sessionsstandardsecuritycount",
  "sessionsoauthcount",
  "sessionsapicount",
  "sessionsauracount",
  "sessionsunknownsourcecount",
  "sessionssalesforceipcount",
  "sessionsexternalsourcecount"
]);
const SESSION_USER_METRIC_KEYS = new Set([
  "sessionsuniqueusercount",
  "sessionsinactiveusercurrentsessioncount"
]);

export function getSessionEvidenceGrain(metricKey) {
  const key = String(metricKey || "")
    .toLowerCase()
    .replace(/[^a-z0-9]/gu, "");
  if (SESSION_EVENT_METRIC_KEYS.has(key)) return "event";
  if (SESSION_USER_METRIC_KEYS.has(key)) return "user";
  return undefined;
}

const UNRESOLVED_EVIDENCE_USERNAMES = new Set([
  "unknown username",
  "unknown user",
  "unknown",
  "not captured",
  "not available",
  "username not captured",
  "username not exposed",
  "responsible user not exposed"
]);

function resolvedEvidenceUsername(value) {
  return value &&
    !UNRESOLVED_EVIDENCE_USERNAMES.has(String(value).trim().toLowerCase())
    ? value
    : undefined;
}

function evidenceUserPresentation(detail, username) {
  const resolved = Boolean(detail.subjectUserId || username);
  return {
    name: resolved
      ? detail.subjectName || username || "User not resolved"
      : "User not resolved",
    username: username || "Username not captured",
    state:
      !resolved ||
      detail.status === "User state unknown" ||
      detail.userActive == null
        ? "User state unknown"
        : detail.userActive === true
          ? "Active user"
          : "Inactive user",
    userType: detail.userType || "User type not captured",
    identityNote: resolved ? "" : "These events may belong to different users."
  };
}

// Allowlisted rows built from the already sanitised DTO, before generic flattening.
export function buildSessionEvidenceRow(detail) {
  const username = resolvedEvidenceUsername(detail.subjectUsername);
  const count = detail.countValue;
  const hasCount =
    count != null &&
    count !== "" &&
    Number.isFinite(Number(count)) &&
    Number(count) >= 0;
  return {
    key: detail.detailId,
    parentKey: detail.subjectUserId
      ? `user:${detail.subjectUserId}`
      : username
        ? `username:${username}`
        : "unresolved",
    parent: evidenceUserPresentation(detail, username),
    timestamp: detail.lastObservedAt,
    text: `Session ${detail.application || "Not captured"} · Login ${detail.loginType || "Not captured"} · Security ${detail.apiType || "Not captured"} · Source ${["Salesforce", "External", "Unknown"].includes(detail.platform) ? detail.platform : "Unknown"} · ${hasCount ? `Valid ${count}s` : "Duration not captured"}`,
    observedSessions: hasCount
      ? `${count} observed sessions`
      : "Observed session count not captured"
  };
}

export function buildSetupAuditEvidenceRow(detail) {
  const username = resolvedEvidenceUsername(detail.subjectUsername);
  const resolved = Boolean(username);
  return {
    key: detail.detailId,
    parentKey: resolved ? `actor:${username}` : "unresolved",
    parent: {
      name: resolved ? detail.subjectName || username : "Actor not resolved",
      username: resolved ? username : "Username not captured",
      identityNote: resolved
        ? ""
        : "These changes may belong to different actors."
    },
    timestamp: detail.lastObservedAt,
    text: `${detail.sourceRecordName || detail.loginType || "Setup change"} · ${detail.platform || "Setup"} · ${detail.application || "Review required"} · ${detail.riskLevel && !["Info", "None"].includes(detail.riskLevel) ? detail.riskLevel : detail.status || "Observed"}`
  };
}

function evidenceTime(value) {
  const date = value ? new Date(value) : null;
  if (!date || !Number.isFinite(date.getTime())) {
    return {
      timestamp: -Infinity,
      dateKey: "uncaptured",
      dateLabel: "Time not captured",
      time: "Time not captured"
    };
  }
  return {
    timestamp: date.getTime(),
    // The key and heading share the same local Date, never a UTC day slice.
    dateKey: `${date.getFullYear()}-${date.getMonth() + 1}-${date.getDate()}`,
    dateLabel: evidenceDayFormatter.format(date),
    time: evidenceTimeFormatter.format(date),
    datetime: date.toISOString()
  };
}

export function buildEvidenceCountText({
  count,
  latestTime,
  hasMore,
  isMatching,
  isRetained,
  noun = "events"
}) {
  const matching = isMatching ? "matching " : "";
  const countText = hasMore
    ? `${count} ${matching}loaded so far`
    : `${count} ${matching}${isRetained ? "retained " : ""}${noun}`;
  return latestTime
    ? `${countText} · latest ${hasMore ? "loaded " : isRetained ? "retained " : ""}${latestTime}`
    : `${countText} · Time not captured`;
}

// Shared event contract: grouping, local days, sorting and disclosure state.
// Inputs remain flat and immutable; equal visible events are never deduplicated.
export function buildGroupedEvidenceRows({
  rows = [],
  openState = {},
  pagingState = {},
  noun = "events"
}) {
  const parents = new Map();
  rows.forEach((row) => {
    if (!parents.has(row.parentKey)) {
      parents.set(row.parentKey, {
        key: row.parentKey,
        ...row.parent,
        events: []
      });
    }
    parents.get(row.parentKey).events.push({
      key: row.key,
      text: row.text,
      ...evidenceTime(row.timestamp)
    });
  });
  const compareKeys = (a, b) => String(a.key).localeCompare(String(b.key));
  const groups = [...parents.values()].map((parent) => {
    const events = parent.events.sort(
      (a, b) => b.timestamp - a.timestamp || compareKeys(a, b)
    );
    const days = new Map();
    events.forEach((event, index) => {
      // Ordinals describe this displayed population, never evidence identity.
      event.numberPrefix = `${index + 1}.`;
      if (!days.has(event.dateKey)) {
        days.set(event.dateKey, {
          key: `${parent.key}:${event.dateKey}`,
          label: event.dateLabel,
          events: []
        });
      }
      days.get(event.dateKey).events.push(event);
    });
    const isOpen = parents.size === 1 || openState[parent.key] === true;
    return {
      ...parent,
      events: undefined,
      latestTimestamp: events[0]?.timestamp ?? -Infinity,
      hasDisclosure: parents.size > 1,
      isOpen,
      headingClass: isOpen
        ? "evidence-parent-toggle evidence-parent-toggle-open"
        : "evidence-parent-toggle",
      showDateHeadings: true,
      days: [...days.values()],
      countText: buildEvidenceCountText({
        count: events.length,
        latestTime: events[0]?.datetime ? events[0].time : undefined,
        ...pagingState,
        noun
      })
    };
  });
  return groups
    .sort((a, b) => b.latestTimestamp - a.latestTimestamp || compareKeys(a, b))
    .map((group, index) => ({ ...group, numberPrefix: `${index + 1}.` }));
}

export function namedCredentialDetailPresentation(detail) {
  if (
    !["Named Credential Endpoint", "Named Credential Inventory"].includes(
      detail?.detailType
    )
  )
    return null;
  const retainedName = detail.sourceRecordName || detail.subjectName;
  const name =
    !retainedName ||
    retainedName === detail.sourceRecordId ||
    ["Unnamed Named Credential", "Unknown Named Credential"].includes(
      retainedName
    )
      ? "Name unavailable"
      : retainedName;
  const legacyEndpoint =
    !detail.subjectUsername ||
    detail.subjectUsername === "Endpoint not exposed";
  const endpoint = legacyEndpoint
    ? "Endpoint unavailable or not captured"
    : detail.subjectUsername;
  return {
    name,
    detail:
      detail.detailType === "Named Credential Inventory"
        ? `Named Credential | ${(detail.platform || "Endpoint unavailable or not captured").replace("Endpoint not exposed", "Endpoint unavailable or not captured")}`
        : `Named Credential | ${endpoint}`,
    status:
      detail.riskLevel &&
      detail.riskLevel !== "Info" &&
      detail.riskLevel !== "None"
        ? detail.riskLevel
        : "Observed"
  };
}

export function reconcileNamedCredentialMetrics(sections) {
  const all = sections.flatMap((section) => section.metrics);
  const tooling = all.find(
    (metric) => metric.metricKey === "namedcredential.total_count"
  );
  const endpoints = all.find(
    (metric) =>
      metric.metricKey === "external_endpoints.named_credentials_count"
  );
  if (!tooling && !endpoints) return sections;
  const count = (metric) => {
    return metric?.numberValue !== null &&
      metric?.numberValue !== undefined &&
      !["unavailable", "unknown_error", "not_assessed", "error"].includes(
        metric.evidenceState
      ) &&
      Number.isFinite(Number(metric.numberValue))
      ? Number(metric.numberValue)
      : null;
  };
  const toolCount = count(tooling);
  const endpointCount = count(endpoints);
  const primary =
    toolCount !== null
      ? tooling
      : endpointCount !== null
        ? endpoints
        : tooling || endpoints;
  const evidenceNotice =
    toolCount !== null && endpointCount !== null && toolCount !== endpointCount
      ? "Credential evidence requires review."
      : undefined;
  const hasCountMismatch = Boolean(evidenceNotice);
  return sections
    .map((section) => ({
      ...section,
      metrics: section.metrics
        .filter(
          (metric) =>
            ![tooling, endpoints].includes(metric) || metric === primary
        )
        .map((metric) => {
          return [tooling, endpoints].includes(metric)
            ? {
                ...metric,
                metricLabel: "Named Credentials",
                sourceComparison: evidenceNotice,
                ...(hasCountMismatch
                  ? {
                      displayValue: "Needs review",
                      evidenceState: "unavailable",
                      evidenceStateLabel: "Needs review",
                      evidenceStateTitle: evidenceNotice,
                      hasEvidenceStateBadge: true,
                      hasFooterDisplay: true,
                      canSelect: false,
                      isNotSelectable: true,
                      hasDetailRows: false
                    }
                  : {})
              }
            : metric;
        })
    }))
    .filter((section) => section.metrics.length > 0);
}

const PLACEHOLDER_METRIC_DETAIL_VALUES = new Set([
  "info",
  "none",
  "unknown",
  "not captured",
  "not available",
  "detail captured",
  "no risk level",
  "no detail evidence captured."
]);

function buildMetricDetailSearchText(values) {
  return (Array.isArray(values) ? values : [])
    .map((value) => String(value || ""))
    .join(" ")
    .toLowerCase();
}

function getCleanMetricDetailDisplayValue(cleanMetricDetailDisplayValue) {
  if (typeof cleanMetricDetailDisplayValue === "function") {
    return cleanMetricDetailDisplayValue;
  }

  return (value, fallback = "") => {
    const cleanedValue = String(value ?? "")
      .replace(/[\r\n]+/gu, " ")
      .replace(/\s+/gu, " ")
      .trim();

    return cleanedValue || fallback;
  };
}

function getFormatDateTime(formatDateTime) {
  if (typeof formatDateTime === "function") {
    return formatDateTime;
  }

  return (value) => String(value ?? "");
}

function getFormatRecordCount(formatRecordCount) {
  if (typeof formatRecordCount === "function") {
    return formatRecordCount;
  }

  return (value) => String(value ?? "0");
}

function getFormatValue(formatValue) {
  if (typeof formatValue === "function") {
    return formatValue;
  }

  return (value) => String(value ?? "0");
}

function getNormaliseMetricKey(normaliseMetricKey) {
  if (typeof normaliseMetricKey === "function") {
    return normaliseMetricKey;
  }

  return (value) => String(value || "");
}

function getMeaningfulMetricDetailValueResolver({
  cleanMetricDetailDisplayValue,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback
}) {
  if (typeof getMeaningfulMetricDetailValueCallback === "function") {
    return getMeaningfulMetricDetailValueCallback;
  }

  const cleanMetricDetailDisplayValueHelper = getCleanMetricDetailDisplayValue(
    cleanMetricDetailDisplayValue
  );

  return (value) =>
    getMeaningfulMetricDetailValue(value, cleanMetricDetailDisplayValueHelper);
}

export function formatAvailableMetricBoolean(value) {
  if (value === true) {
    return "Yes";
  }

  if (value === false) {
    return "No";
  }

  return "Not available";
}

export function getMeaningfulMetricDetailValue(
  value,
  cleanMetricDetailDisplayValue
) {
  const cleanMetricDetailDisplayValueHelper = getCleanMetricDetailDisplayValue(
    cleanMetricDetailDisplayValue
  );
  const cleanedValue = cleanMetricDetailDisplayValueHelper(value, "");
  const normalisedValue = cleanedValue.toLowerCase();

  return PLACEHOLDER_METRIC_DETAIL_VALUES.has(normalisedValue)
    ? ""
    : cleanedValue;
}

export function buildMetricDetailRow(row) {
  return {
    ...row,
    searchText: buildMetricDetailSearchText([
      row?.title,
      row?.subtitle,
      row?.status,
      row?.metaOne,
      row?.metaTwo
    ])
  };
}

export function buildMetricDetailResult(label, rows, formatRecordCount) {
  const formatRecordCountHelper = getFormatRecordCount(formatRecordCount);

  return {
    label,
    rows,
    status: formatRecordCountHelper((rows || []).length),
    statusClass: "metric-drilldown-status"
  };
}

export function buildSelectedMetricDetailCountDisplay({
  filteredMetricDetailRows = [],
  formatRecordCount,
  formatValue,
  isSelectedLazyMetricDetailSupported,
  metricDetailSearchTerm,
  selectedMetricRows = [],
  selectedMetricHasMore,
  selectedMetricTotal
}) {
  const formatRecordCountHelper = getFormatRecordCount(formatRecordCount);
  const formatValueHelper = getFormatValue(formatValue);

  if (isSelectedLazyMetricDetailSupported) {
    const loadedCount = filteredMetricDetailRows.length;
    const formattedCount = formatValueHelper(loadedCount);
    const rowLabel = loadedCount === 1 ? "detail row" : "detail rows";
    if (metricDetailSearchTerm) {
      return `${formattedCount} matching ${rowLabel} loaded${selectedMetricHasMore ? " so far" : ""}`;
    }
    if (selectedMetricHasMore) {
      return `${formattedCount} ${rowLabel} loaded so far`;
    }
    if (
      Number.isFinite(selectedMetricTotal) &&
      loadedCount < selectedMetricTotal
    ) {
      return `${formattedCount} retained ${rowLabel}; card count ${formatValueHelper(selectedMetricTotal)}`;
    }
    return `${formattedCount} ${rowLabel} loaded`;
  }

  return formatRecordCountHelper(selectedMetricRows.length);
}

export function buildDistinctUserMetricDetailCountDisplay({
  rows = [],
  metricCount,
  rowGrain,
  hasMore,
  formatValue
}) {
  const formatValueHelper = getFormatValue(formatValue);
  const distinctUsers = new Set(
    rows.map((row) => row.userIdentityKey).filter(Boolean)
  );
  const rowCount = rows.length;
  const unresolvedCount = rows.filter((row) => !row.userIdentityKey).length;
  const loadedText = hasMore
    ? `${formatValueHelper(rowCount)} loaded so far (${rowGrain} ${rowCount === 1 ? "row" : "rows"})`
    : `${formatValueHelper(rowCount)} ${rowGrain} ${rowCount === 1 ? "row" : "rows"} loaded`;
  return `${loadedText}; ${formatValueHelper(distinctUsers.size)} distinct ${distinctUsers.size === 1 ? "user" : "users"} with resolved identity in loaded rows; ${formatValueHelper(unresolvedCount)} loaded ${unresolvedCount === 1 ? "row has" : "rows have"} unresolved user identity; metric counts ${formatValueHelper(metricCount)} distinct ${metricCount === 1 ? "user" : "users"}`;
}

export function filterMetricDetailRows({
  isSelectedLazyMetricDetailSupported,
  metricDetailSearchTerm,
  selectedMetricRows = []
}) {
  if (isSelectedLazyMetricDetailSupported) {
    return selectedMetricRows;
  }

  const searchTerm = String(metricDetailSearchTerm || "")
    .trim()
    .toLowerCase();

  if (!searchTerm) {
    return selectedMetricRows;
  }

  return selectedMetricRows.filter((row) =>
    String(row?.searchText || "").includes(searchTerm)
  );
}

export function getSelectedMetricEmptyMessage({ isSelectedActiveUserMetric }) {
  return isSelectedActiveUserMetric
    ? "No detail rows found for this metric."
    : "No detail rows visible for this metric.";
}

export function buildActiveUserDetailRow({
  detail,
  formatAvailableBoolean,
  formatDateTime
}) {
  const formatDateTimeHelper = getFormatDateTime(formatDateTime);
  const formatAvailableBooleanHelper =
    typeof formatAvailableBoolean === "function"
      ? formatAvailableBoolean
      : formatAvailableMetricBoolean;
  const lastSeen = detail?.lastObservedAt
    ? formatDateTimeHelper(detail.lastObservedAt)
    : "No recent login";
  const name = detail?.subjectName || detail?.sourceRecordName || "Unknown";
  const username = detail?.subjectUsername || "Not available";
  const active = formatAvailableBooleanHelper(detail?.userActive);
  const frozen = "Not available";
  const profile = detail?.profileName || "Unknown";
  const userType = detail?.userType || "Unknown";
  const risk = detail?.riskLevel || "Not available";
  const status = detail?.status || "Not available";

  return {
    id: detail?.detailId,
    name,
    username,
    active,
    frozen,
    profile,
    userType,
    lastSeen,
    risk,
    status,
    searchText: buildMetricDetailSearchText([
      name,
      username,
      active,
      frozen,
      profile,
      userType,
      lastSeen,
      risk,
      status
    ])
  };
}

export function buildGenericMetricDetailRow({
  cleanMetricDetailDisplayValue,
  detail,
  formatDateTime,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback,
  getPermissionRiskDetailSource,
  getPermissionRiskDetailText,
  getPermissionRiskDetailTitle,
  getPermissionRiskDetailType,
  getScanDetailSource,
  getScanDetailStatus,
  getScanDetailSubtitle,
  getScanDetailTitle,
  isPermissionRiskDetail,
  normaliseMetricKey
}) {
  const cleanMetricDetailDisplayValueHelper = getCleanMetricDetailDisplayValue(
    cleanMetricDetailDisplayValue
  );
  const formatDateTimeHelper = getFormatDateTime(formatDateTime);
  const getMeaningfulMetricDetailValueHelper =
    getMeaningfulMetricDetailValueResolver({
      cleanMetricDetailDisplayValue: cleanMetricDetailDisplayValueHelper,
      getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback
    });
  const normaliseMetricKeyHelper = getNormaliseMetricKey(normaliseMetricKey);
  const hasPermissionRisk =
    typeof isPermissionRiskDetail === "function" &&
    isPermissionRiskDetail(detail);
  const fallbackTitle =
    detail?.subjectName || detail?.subjectUsername || detail?.sourceRecordName;
  const title = cleanMetricDetailDisplayValueHelper(
    hasPermissionRisk && typeof getPermissionRiskDetailTitle === "function"
      ? getPermissionRiskDetailTitle(detail)
      : typeof getScanDetailTitle === "function"
        ? getScanDetailTitle(detail)
        : fallbackTitle,
    "Unknown"
  );
  const detailText = cleanMetricDetailDisplayValueHelper(
    hasPermissionRisk && typeof getPermissionRiskDetailText === "function"
      ? getPermissionRiskDetailText(detail)
      : typeof getScanDetailSubtitle === "function"
        ? getScanDetailSubtitle(detail)
        : detail?.subjectUsername,
    "Not available"
  );
  const status = getMeaningfulMetricDetailValueHelper(
    typeof getScanDetailStatus === "function"
      ? getScanDetailStatus(detail)
      : detail?.status || detail?.riskLevel
  );
  const type = getMeaningfulMetricDetailValueHelper(
    hasPermissionRisk && typeof getPermissionRiskDetailType === "function"
      ? getPermissionRiskDetailType(detail)
      : detail?.detailType || detail?.apiType || detail?.loginType
  );
  const source = getMeaningfulMetricDetailValueHelper(
    hasPermissionRisk && typeof getPermissionRiskDetailSource === "function"
      ? getPermissionRiskDetailSource(detail, title)
      : typeof getScanDetailSource === "function"
        ? getScanDetailSource(detail)
        : detail?.application || detail?.platform || ""
  );
  const date = detail?.lastObservedAt
    ? cleanMetricDetailDisplayValueHelper(
        formatDateTimeHelper(detail.lastObservedAt),
        ""
      )
    : "";
  const risk = getMeaningfulMetricDetailValueHelper(
    detail?.riskLevel || detail?.severity
  );
  const id =
    detail?.detailId ||
    [normaliseMetricKeyHelper(detail?.metricKey), title, detailText, date].join(
      "-"
    );

  return {
    id,
    userIdentityKey: resolvedEvidenceUsername(detail?.subjectUsername)
      ? `username:${String(detail.subjectUsername).trim().toLowerCase()}`
      : "",
    title,
    detail: detailText,
    status,
    type,
    source,
    date,
    risk,
    hasStatus: Boolean(status),
    hasType: Boolean(type),
    hasSource: Boolean(source),
    hasDate: Boolean(date),
    hasRisk: Boolean(risk),
    hasMetadata: Boolean(status || type || source || date || risk),
    searchText: buildMetricDetailSearchText([
      title,
      detailText,
      status,
      type,
      source,
      date,
      risk
    ])
  };
}

export function buildStaticGenericMetricDetailRow({
  cleanMetricDetailDisplayValue,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback,
  row
}) {
  const cleanMetricDetailDisplayValueHelper = getCleanMetricDetailDisplayValue(
    cleanMetricDetailDisplayValue
  );
  const getMeaningfulMetricDetailValueHelper =
    getMeaningfulMetricDetailValueResolver({
      cleanMetricDetailDisplayValue: cleanMetricDetailDisplayValueHelper,
      getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback
    });
  const title = cleanMetricDetailDisplayValueHelper(row?.title, "Unknown");
  const detail = cleanMetricDetailDisplayValueHelper(
    row?.detail,
    "Not available"
  );
  const status = getMeaningfulMetricDetailValueHelper(row?.status);
  const type = getMeaningfulMetricDetailValueHelper(row?.type);
  const source = getMeaningfulMetricDetailValueHelper(row?.source);
  const date = getMeaningfulMetricDetailValueHelper(
    row?.date || row?.observedAt
  );
  const risk = getMeaningfulMetricDetailValueHelper(row?.risk);

  return {
    id: row?.id || `generic-detail-${title}-${detail}-${date}`,
    title,
    detail,
    status,
    type,
    source,
    date,
    risk,
    hasStatus: Boolean(status),
    hasType: Boolean(type),
    hasSource: Boolean(source),
    hasDate: Boolean(date),
    hasRisk: Boolean(risk),
    hasMetadata: Boolean(status || type || source || date || risk),
    searchText: buildMetricDetailSearchText([
      title,
      detail,
      status,
      type,
      source,
      date,
      risk
    ])
  };
}

export function buildEntitlementComparisonDetailRow({
  cleanMetricDetailDisplayValue,
  delta,
  getEntitlementComparisonRiskLabel,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback,
  index,
  metricKey,
  normaliseMetricKey
}) {
  const cleanMetricDetailDisplayValueHelper = getCleanMetricDetailDisplayValue(
    cleanMetricDetailDisplayValue
  );
  const normaliseMetricKeyHelper = getNormaliseMetricKey(normaliseMetricKey);
  const functionalRole = cleanMetricDetailDisplayValueHelper(
    delta?.functionalRole,
    "Not captured"
  );
  const assetName = cleanMetricDetailDisplayValueHelper(
    delta?.assetName,
    "Unknown entitlement"
  );
  const summary = cleanMetricDetailDisplayValueHelper(
    delta?.summary,
    "Entitlement variance observed."
  );

  return buildStaticGenericMetricDetailRow({
    row: {
      id:
        delta?.userId || delta?.assetId
          ? [
              normaliseMetricKeyHelper(metricKey),
              delta?.userId || "user",
              delta?.assetId || "asset",
              index
            ].join("-")
          : undefined,
      title: delta?.userName || "Unknown user",
      detail: `Functional role: ${functionalRole} | ${summary}`,
      status: delta?.status || "Review required",
      type: delta?.entitlementType || "Entitlement",
      source: assetName,
      risk:
        typeof getEntitlementComparisonRiskLabel === "function"
          ? getEntitlementComparisonRiskLabel(delta?.status)
          : ""
    },
    cleanMetricDetailDisplayValue: cleanMetricDetailDisplayValueHelper,
    getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback
  });
}

export function buildEntitlementComparisonWarningRows({
  cleanMetricDetailDisplayValue,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback,
  metricKey,
  normaliseMetricKey,
  warnings = []
}) {
  const normaliseMetricKeyHelper = getNormaliseMetricKey(normaliseMetricKey);

  return warnings.map((warning, index) =>
    buildStaticGenericMetricDetailRow({
      row: {
        id: `${normaliseMetricKeyHelper(metricKey)}-warning-${index}`,
        title: `Warning ${index + 1}`,
        detail: warning,
        status: "Review required",
        type: "Preview warning",
        source: "Entitlement comparison",
        risk: "Low"
      },
      cleanMetricDetailDisplayValue,
      getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback
    })
  );
}
