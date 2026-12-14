function getFormatValue(formatValue) {
  if (typeof formatValue === "function") {
    return formatValue;
  }

  return (value) => String(value ?? "0");
}

function getFormatSignedValue(formatSignedValue) {
  if (typeof formatSignedValue === "function") {
    return formatSignedValue;
  }

  return (value) => String(value ?? "0");
}

function getFormatMetricDelta(formatMetricDelta) {
  if (typeof formatMetricDelta === "function") {
    return formatMetricDelta;
  }

  return () => "Not captured";
}

export function buildComparisonResult({
  comparisonNotice,
  isComparisonLoading,
  latestComparison
}) {
  if (latestComparison) {
    return latestComparison;
  }

  if (isComparisonLoading && !comparisonNotice) {
    return undefined;
  }

  return {
    status: "Unavailable",
    message:
      comparisonNotice ||
      "A previous successful scan is not available yet for this source org."
  };
}

export function isComparisonReady(result) {
  return (
    result?.status === "Ready" &&
    Boolean(result?.currentScanId) &&
    Boolean(result?.baselineScanId)
  );
}

export function buildComparisonStatusLabel({
  fallbackLabel,
  isLoading,
  isReady,
  loadingLabel,
  readyLabel,
  resultStatus
}) {
  if (isReady) {
    return readyLabel;
  }

  if (isLoading) {
    return loadingLabel;
  }

  return resultStatus || fallbackLabel;
}

export function buildComparisonStatusClass({ isLoading, isReady }) {
  if (isReady) {
    return "comparison-status comparison-status-ready";
  }

  if (isLoading) {
    return "comparison-status comparison-status-loading";
  }

  return "comparison-status comparison-status-unavailable";
}

export function buildComparisonStats({ formatValue, result }) {
  const comparison = result || {};
  const formatValueHelper = getFormatValue(formatValue);

  return [
    {
      key: "metric-deltas",
      label: "Metric deltas",
      value: formatValueHelper(comparison.metricDeltaCount),
      cssClass: "comparison-stat"
    },
    {
      key: "new-findings",
      label: "New findings",
      value: formatValueHelper(comparison.newFindingCount),
      cssClass: "comparison-stat comparison-stat-alert"
    },
    {
      key: "resolved-findings",
      label: "Resolved findings",
      value: formatValueHelper(comparison.resolvedFindingCount),
      cssClass: "comparison-stat comparison-stat-positive"
    },
    {
      key: "repeated-findings",
      label: "Repeated findings",
      value: formatValueHelper(comparison.repeatedFindingCount),
      cssClass: "comparison-stat"
    },
    {
      key: "worsened-findings",
      label: "Worsened findings",
      value: formatValueHelper(comparison.worsenedFindingCount),
      cssClass: "comparison-stat comparison-stat-alert"
    },
    {
      key: "improved-findings",
      label: "Improved findings",
      value: formatValueHelper(comparison.improvedFindingCount),
      cssClass: "comparison-stat comparison-stat-positive"
    },
    {
      key: "new-assets",
      label: "New assets",
      value: formatValueHelper(comparison.newAssetCount),
      cssClass: "comparison-stat"
    },
    {
      key: "removed-assets",
      label: "Removed assets",
      value: formatValueHelper(comparison.removedAssetCount),
      cssClass: "comparison-stat"
    },
    {
      key: "changed-assets",
      label: "Changed assets",
      value: formatValueHelper(comparison.changedAssetCount),
      cssClass: "comparison-stat"
    }
  ];
}

export function buildComparisonTruncationNotes(result) {
  const comparison = result || {};
  const notes = [];

  if (comparison.metricDeltasTruncated) {
    notes.push("Metric deltas were truncated to the latest 100 rows.");
  }

  if (comparison.findingDeltasTruncated) {
    notes.push("Finding deltas were truncated to the latest 200 rows.");
  }

  if (comparison.assetDeltasTruncated) {
    notes.push("Asset deltas were truncated to the latest 200 rows.");
  }

  return notes;
}

export function buildComparisonFindingHighlights({
  limit = 5,
  result,
  statuses
}) {
  if (!isComparisonReady(result)) {
    return [];
  }

  const allowedStatuses =
    Array.isArray(statuses) && statuses.length > 0
      ? new Set(statuses)
      : undefined;

  return (result?.findingDeltas || [])
    .filter((delta) => !allowedStatuses || allowedStatuses.has(delta?.status))
    .slice(0, limit)
    .map((delta, index) => ({
      id:
        delta?.currentFindingId ||
        delta?.baselineFindingId ||
        `comparison-finding-${index}`,
      title: delta?.title || "Security finding",
      status: delta?.status || "Changed",
      severity: delta?.currentSeverity || delta?.baselineSeverity || "Unknown",
      evidenceType: delta?.evidenceType || "Not captured",
      meta:
        delta?.sourceRecordName ||
        delta?.sourceObjectApiName ||
        "No linked record"
    }));
}

export function formatComparisonMetricDelta({
  delta,
  formatSignedValue,
  formatValue
}) {
  const formatSignedValueHelper = getFormatSignedValue(formatSignedValue);
  const formatValueHelper = getFormatValue(formatValue);

  if (!delta) {
    return "Not captured";
  }

  if (delta.direction === "New") {
    return `Now ${formatValueHelper(delta.currentValue)}`;
  }

  if (delta.direction === "Removed") {
    return `Was ${formatValueHelper(delta.baselineValue)}`;
  }

  return formatSignedValueHelper(delta.delta);
}

export function buildComparisonMetricHighlights({
  formatMetricDelta,
  limit = 5,
  result
}) {
  if (!isComparisonReady(result)) {
    return [];
  }

  const formatMetricDeltaHelper = getFormatMetricDelta(formatMetricDelta);

  return (result?.metricDeltas || [])
    .filter((delta) => delta?.direction && delta.direction !== "Unchanged")
    .slice(0, limit)
    .map((delta, index) => ({
      id:
        delta?.currentMetricId ||
        delta?.baselineMetricId ||
        `comparison-metric-${index}`,
      label: delta?.metricLabel || delta?.metricKey || "Metric",
      direction: delta?.direction || "Changed",
      value: formatMetricDeltaHelper(delta)
    }));
}

export function buildComparisonAssetHighlights({ limit = 10, result }) {
  if (!isComparisonReady(result)) {
    return [];
  }

  return (result?.assetDeltas || []).slice(0, limit).map((delta, index) => ({
    id:
      delta?.currentAssetId ||
      delta?.baselineAssetId ||
      `comparison-asset-${index}`,
    title: delta?.assetName || delta?.assetKey || "Security asset",
    status: delta?.status || "Changed",
    meta:
      delta?.changeSummary ||
      delta?.assetType ||
      delta?.assetKey ||
      "No linked asset"
  }));
}

export function buildComparisonScanOptionChoices(options = []) {
  return (options || []).map((option) => ({
    label: option?.label,
    value: option?.scanId
  }));
}

export function isSelectedComparisonActionDisabled({
  baselineScanId,
  currentScanId,
  isSelectedComparisonLoading
}) {
  return (
    !baselineScanId || !currentScanId || isSelectedComparisonLoading === true
  );
}

export function getSelectedComparisonValidationMessage({
  baselineScanId,
  currentScanId
}) {
  if (baselineScanId && currentScanId && baselineScanId === currentScanId) {
    return "Choose two different completed scans to compare.";
  }

  return undefined;
}
