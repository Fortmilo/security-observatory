function getFormatDateTime(formatDateTime) {
  if (typeof formatDateTime === "function") {
    return formatDateTime;
  }

  return (value) => String(value ?? "");
}

function getFormatDate(formatDate) {
  if (typeof formatDate === "function") {
    return formatDate;
  }

  return (value) => String(value ?? "");
}

function getFormatOptionalValue(formatOptionalValue) {
  if (typeof formatOptionalValue === "function") {
    return formatOptionalValue;
  }

  return (value) => {
    return value === null || value === undefined || value === ""
      ? "Not captured"
      : String(value);
  };
}

function getBadgeClassHelper(getBadgeClass) {
  if (typeof getBadgeClass === "function") {
    return getBadgeClass;
  }

  return (severity) => {
    return `severity-badge severity-${String(severity || "unknown")
      .toLowerCase()
      .replaceAll(" ", "-")}`;
  };
}

function normaliseFindingSeverity(severity) {
  const severityKey = String(severity || "")
    .trim()
    .toLowerCase();

  if (severityKey === "critical") {
    return "Critical";
  }
  if (severityKey === "high") {
    return "High";
  }
  return "Moderate";
}

function getSourceObjectLabel(getSourceObjectLabelCallback) {
  if (typeof getSourceObjectLabelCallback === "function") {
    return getSourceObjectLabelCallback;
  }

  return (value) => String(value || "Not captured");
}

function getMeaningfulMetricDetailValue(
  getMeaningfulMetricDetailValueCallback
) {
  if (typeof getMeaningfulMetricDetailValueCallback === "function") {
    return getMeaningfulMetricDetailValueCallback;
  }

  return (value) => String(value || "");
}

function getNormaliseDetail(normaliseDetail) {
  if (typeof normaliseDetail === "function") {
    return normaliseDetail;
  }

  return (detail) => detail;
}

function getFindRelatedAssetName(findRelatedAssetName) {
  if (typeof findRelatedAssetName === "function") {
    return findRelatedAssetName;
  }

  return () => "No linked asset found";
}

function getSupportedFindingReviewStatuses(supportedStatuses) {
  return (Array.isArray(supportedStatuses) ? supportedStatuses : [])
    .map((status) => {
      return typeof status === "string" ? status : String(status?.value || "");
    })
    .filter(Boolean);
}

function normaliseDisplayComparisonValue(value) {
  return String(value || "")
    .trim()
    .toLowerCase();
}

function buildDistinctFindingSourceRecordDisplay({
  sourceObjectApiName,
  sourceObjectLabel,
  sourceRecordName,
  subjectUsernameDisplay
}) {
  const sourceRecordDisplay = String(sourceRecordName || "").trim();
  const subjectDisplay = normaliseDisplayComparisonValue(
    subjectUsernameDisplay
  );

  if (
    sourceRecordDisplay &&
    normaliseDisplayComparisonValue(sourceRecordDisplay) !== subjectDisplay
  ) {
    return sourceRecordDisplay;
  }

  if (sourceObjectApiName && sourceObjectLabel) {
    return sourceObjectLabel;
  }

  return sourceRecordDisplay ? "Source not captured" : "Not captured";
}

// Keep these bounded labels aligned with the Permission Risk reason
// presentation used by the dashboard family, metric, detail and CSV paths.
const PERMISSION_RISK_FINDING_REASON_DISPLAYS = {
  permission_fields_not_discoverable:
    "required high-risk permission fields were not discoverable safely",
  source_query_unavailable:
    "the required read-only source query did not complete",
  permission_set_group_component_unavailable:
    "Permission Set Group component visibility was unavailable",
  permission_set_group_component_query_unavailable:
    "the Permission Set Group component query did not complete",
  permission_set_group_component_unresolved:
    "risky Permission Set Group components could not be resolved safely",
  permission_set_group_name_unavailable:
    "one or more Permission Set Group names could not be resolved safely",
  permission_set_assignment_query_unavailable:
    "Permission Set assignment attribution did not complete",
  permission_set_group_assignment_query_unavailable:
    "direct Permission Set Group assignment attribution did not complete",
  permission_set_group_assignment_link_unavailable:
    "a safe assignee-to-group attribution path was unavailable",
  source_visibility_limited: "source visibility was limited",
  coverage_limited: "source coverage was limited"
};
const PERMISSION_RISK_UNKNOWN_REASON_DISPLAY = "Source coverage limitation";

function buildBoundedPermissionRiskFindingReasonDisplay(value) {
  const displayValue = String(value || "").trim();
  const reasonCode = displayValue.toLowerCase();

  if (
    Object.prototype.hasOwnProperty.call(
      PERMISSION_RISK_FINDING_REASON_DISPLAYS,
      reasonCode
    )
  ) {
    return PERMISSION_RISK_FINDING_REASON_DISPLAYS[reasonCode];
  }

  if (/^[a-z0-9]+(?:_[a-z0-9]+)+$/u.test(reasonCode)) {
    return PERMISSION_RISK_UNKNOWN_REASON_DISPLAY;
  }

  return displayValue;
}

export function buildPermissionRiskFindingPrincipalContext({
  detail,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback
}) {
  const getMeaningfulMetricDetailValueHelper = getMeaningfulMetricDetailValue(
    getMeaningfulMetricDetailValueCallback
  );

  return [detail?.profileName, detail?.userType]
    .map((value) => getMeaningfulMetricDetailValueHelper(value))
    .filter(Boolean)
    .join(" | ");
}

export function buildPermissionRiskFindingSourceDisplay({
  detail,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback,
  getSourceObjectLabel: getSourceObjectLabelCallback
}) {
  const getMeaningfulMetricDetailValueHelper = getMeaningfulMetricDetailValue(
    getMeaningfulMetricDetailValueCallback
  );
  const getSourceObjectLabelHelper = getSourceObjectLabel(
    getSourceObjectLabelCallback
  );
  const sourceRecordName = getMeaningfulMetricDetailValueHelper(
    detail?.sourceRecordName
  );

  if (sourceRecordName) {
    return sourceRecordName;
  }

  if (detail?.sourceObjectApiName) {
    return getSourceObjectLabelHelper(detail.sourceObjectApiName);
  }

  return "Source not captured";
}

export function buildPermissionRiskFindingAssignmentDisplay({
  detail,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback
}) {
  return getMeaningfulMetricDetailValue(getMeaningfulMetricDetailValueCallback)(
    detail?.loginType
  );
}

export function buildPermissionRiskFindingPermissionDisplay({
  detail,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback
}) {
  const displayValue = getMeaningfulMetricDetailValue(
    getMeaningfulMetricDetailValueCallback
  )(detail?.apiType);

  return buildBoundedPermissionRiskFindingReasonDisplay(displayValue);
}

export function buildPermissionRiskFindingSourceTypeDisplay({
  detail,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback,
  getSourceObjectLabel: getSourceObjectLabelCallback
}) {
  if (!detail?.sourceObjectApiName) {
    return "";
  }

  const getSourceObjectLabelHelper = getSourceObjectLabel(
    getSourceObjectLabelCallback
  );
  const sourceObjectLabel = getSourceObjectLabelHelper(
    detail.sourceObjectApiName
  );
  const sourceDisplay = buildPermissionRiskFindingSourceDisplay({
    detail,
    getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback,
    getSourceObjectLabel: getSourceObjectLabelCallback
  });

  return sourceObjectLabel === sourceDisplay ? "" : sourceObjectLabel;
}

export function buildNormalisedFindingDetail({
  detail,
  formatDateTime,
  getMeaningfulMetricDetailValue: getMeaningfulMetricDetailValueCallback,
  getSourceObjectLabel: getSourceObjectLabelCallback,
  isPermissionRiskDetail,
  permissionRiskAssignmentDisplay,
  permissionRiskFindingPrincipalContext,
  permissionRiskPermissionDisplay,
  permissionRiskSourceDisplay,
  permissionRiskSourceTypeDisplay
}) {
  const getMeaningfulMetricDetailValueHelper = getMeaningfulMetricDetailValue(
    getMeaningfulMetricDetailValueCallback
  );
  const getSourceObjectLabelHelper = getSourceObjectLabel(
    getSourceObjectLabelCallback
  );
  const formatDateTimeHelper = getFormatDateTime(formatDateTime);
  const sourceRecordName = getMeaningfulMetricDetailValueHelper(
    detail?.sourceRecordName
  );
  const sourceObjectLabel = detail?.sourceObjectApiName
    ? getSourceObjectLabelHelper(detail.sourceObjectApiName)
    : "";

  return {
    id: detail?.detailId || detail?.id,
    isPermissionRisk:
      typeof isPermissionRiskDetail === "function" &&
      isPermissionRiskDetail(detail),
    hasSubjectUser: Boolean(detail?.subjectUserId),
    subjectName: detail?.subjectName || "Unknown user",
    subjectUsername: detail?.subjectUsername || "Unknown username",
    countValue: detail?.countValue || 0,
    status: detail?.status || "Unknown",
    profileName: detail?.profileName || "Unknown profile",
    userType: detail?.userType || "Unknown type",
    browser: detail?.browser || "Not captured",
    platform: detail?.platform || "Not captured",
    application: detail?.application || "Not captured",
    loginType: detail?.loginType || "Not captured",
    apiType: detail?.apiType || "Not captured",
    sourceRecordName: sourceRecordName || "Not captured",
    sourceObjectLabel: sourceObjectLabel || "Not captured",
    permissionRiskPrincipalContext: permissionRiskFindingPrincipalContext,
    permissionRiskSourceDisplay: permissionRiskSourceDisplay,
    permissionRiskAssignmentDisplay: permissionRiskAssignmentDisplay,
    permissionRiskPermissionDisplay: permissionRiskPermissionDisplay,
    permissionRiskSourceTypeDisplay: permissionRiskSourceTypeDisplay,
    lastObservedAt: formatDateTimeHelper(detail?.lastObservedAt),
    evidence: detail?.evidence || "No detail evidence captured."
  };
}

export function buildNormalisedFindingDetailRows({
  detailRows = [],
  normaliseDetail
}) {
  const normaliseDetailHelper = getNormaliseDetail(normaliseDetail);

  return (detailRows || []).map((detail) => normaliseDetailHelper(detail));
}

export function buildFindingDetailsByKey({ details = [], normaliseDetail }) {
  const detailMap = new Map();
  const normaliseDetailHelper = getNormaliseDetail(normaliseDetail);

  (details || []).forEach((detail) => {
    if (!detail?.findingKey) {
      return;
    }

    if (!detailMap.has(detail.findingKey)) {
      detailMap.set(detail.findingKey, []);
    }

    detailMap.get(detail.findingKey).push(normaliseDetailHelper(detail));
  });

  return detailMap;
}

export function buildDashboardFindings({
  defaultFindingReviewStatus,
  detailsByFindingKey,
  findRelatedAssetName,
  findings = [],
  formatDate,
  formatDateTime,
  formatOptionalValue,
  getBadgeClass: getBadgeClassCallback,
  getSourceObjectLabel: getSourceObjectLabelCallback,
  normaliseDetailRows
}) {
  const detailMap =
    detailsByFindingKey instanceof Map ? detailsByFindingKey : new Map();
  const findRelatedAssetNameHelper =
    getFindRelatedAssetName(findRelatedAssetName);
  const formatDateHelper = getFormatDate(formatDate);
  const formatDateTimeHelper = getFormatDateTime(formatDateTime);
  const formatOptionalValueHelper = getFormatOptionalValue(formatOptionalValue);
  const getBadgeClassResolver = getBadgeClassHelper(getBadgeClassCallback);
  const getSourceObjectLabelHelper = getSourceObjectLabel(
    getSourceObjectLabelCallback
  );
  const normaliseDetailRowsHelper =
    typeof normaliseDetailRows === "function"
      ? normaliseDetailRows
      : (detailRows = []) => detailRows;

  return (findings || []).map((finding, index) => {
    const embeddedDetails = normaliseDetailRowsHelper(finding?.details || []);
    const linkedDetails =
      embeddedDetails.length > 0
        ? embeddedDetails
        : detailMap.get(finding?.findingKey) || [];
    const sourceObjectLabel = getSourceObjectLabelHelper(
      finding?.sourceObjectApiName
    );
    const subjectUsernameDisplay =
      linkedDetails.length > 0
        ? `${linkedDetails.length} affected users`
        : finding?.subjectUsername ||
          finding?.subjectName ||
          finding?.title ||
          "No linked user";
    const severity = normaliseFindingSeverity(finding?.severity);
    const sourceRecordName = buildDistinctFindingSourceRecordDisplay({
      sourceObjectApiName: finding?.sourceObjectApiName,
      sourceObjectLabel,
      sourceRecordName: finding?.sourceRecordName,
      subjectUsernameDisplay
    });

    return {
      id: finding?.findingId || `${finding?.title}-${index}`,
      findingKey: finding?.findingKey,
      securityAssetId: finding?.securityAssetId,
      hasSubjectUser: Boolean(finding?.subjectUserId),
      subjectUsernameDisplay,
      hasDetails: linkedDetails.length > 0,
      detailCount: linkedDetails.length,
      details: linkedDetails,
      severity,
      severityClass: getBadgeClassResolver(severity),
      checkOutcome: finding?.checkOutcome || "Risk evidence",
      coverageType: finding?.coverageType || "Not Covered",
      scannerFamilyKey: finding?.scannerFamilyKey,
      category: finding?.category || "Unknown",
      evidenceType: finding?.evidenceType || "Not captured",
      status: finding?.status || defaultFindingReviewStatus,
      riskScoreDisplay: formatOptionalValueHelper(finding?.riskScore),
      title: finding?.title || "Untitled finding",
      sourceObjectApiName: finding?.sourceObjectApiName,
      sourceObjectLabel,
      sourceRecordName,
      observedAt: formatDateTimeHelper(finding?.observedAt),
      evidence: finding?.evidence || "No evidence captured.",
      recommendation: finding?.recommendation || "No recommendation captured.",
      relatedAssetName: findRelatedAssetNameHelper(finding, linkedDetails),
      reviewNotes: finding?.reviewNotes || "",
      reviewNotesDisplay: finding?.reviewNotes || "No review notes recorded.",
      reviewedById: finding?.reviewedById,
      reviewedByName: finding?.reviewedByName || "Not reviewed",
      reviewedAt: finding?.reviewedAt,
      reviewedAtDisplay: finding?.reviewedAt
        ? formatDateTimeHelper(finding.reviewedAt)
        : "Not reviewed",
      riskAcceptedUntil: finding?.riskAcceptedUntil,
      riskAcceptedUntilDisplay: finding?.riskAcceptedUntil
        ? formatDateHelper(finding.riskAcceptedUntil)
        : "Not set",
      canEditReview: Boolean(finding?.canEditReview)
    };
  });
}

export function normaliseFindingReviewStatus({
  defaultStatus,
  status,
  supportedStatuses
}) {
  const normalisedStatus = String(status || "").trim();
  const supportedFindingReviewStatuses =
    getSupportedFindingReviewStatuses(supportedStatuses);

  return supportedFindingReviewStatuses.includes(normalisedStatus)
    ? normalisedStatus
    : defaultStatus;
}

export function buildFindingReviewState({
  defaultStatus,
  finding,
  supportedStatuses
}) {
  return {
    findingReviewStatus: normaliseFindingReviewStatus({
      defaultStatus,
      status: finding?.status,
      supportedStatuses
    }),
    findingReviewNotes: finding?.reviewNotes || "",
    findingRiskAcceptedUntil: finding?.riskAcceptedUntil || undefined
  };
}

export function applyFindingReviewResult({ findings = [], reviewResult }) {
  if (!Array.isArray(findings) || !reviewResult?.findingId) {
    return findings;
  }

  return findings.map((finding) => {
    if (finding?.findingId !== reviewResult.findingId) {
      return finding;
    }

    return {
      ...finding,
      status: reviewResult.reviewStatus,
      reviewNotes: reviewResult.reviewNotes,
      reviewedById: reviewResult.reviewedById,
      reviewedByName: reviewResult.reviewedByName,
      reviewedAt: reviewResult.reviewedAt,
      riskAcceptedUntil: reviewResult.riskAcceptedUntil
    };
  });
}
