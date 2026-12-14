function getFormatDateTime(formatDateTime) {
  if (typeof formatDateTime === "function") {
    return formatDateTime;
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

function getFormatValue(formatValue) {
  if (typeof formatValue === "function") {
    return formatValue;
  }

  return (value) => String(value ?? "0");
}

function isMissingValue(value) {
  return value === null || value === undefined || value === "";
}

function formatAssetLicenceValue(value, formatValue) {
  if (isMissingValue(value)) {
    return "Not captured";
  }

  if (
    typeof value === "string" &&
    ["not applicable", "n/a"].includes(value.trim().toLowerCase())
  ) {
    return "Not applicable";
  }

  return formatValue(value);
}

export function buildAssetLicenceSummary({ asset, formatValue }) {
  const formatValueHelper = getFormatValue(formatValue);
  const assigned = asset?.assignedLicenceCount;
  const purchased = asset?.purchasedLicenceCount;

  if (isMissingValue(assigned) && isMissingValue(purchased)) {
    return "Not captured";
  }

  return `${formatAssetLicenceValue(
    assigned,
    formatValueHelper
  )} / ${formatAssetLicenceValue(purchased, formatValueHelper)}`;
}

export function buildDashboardAssets({
  assets = [],
  formatOptionalValue,
  formatValue
}) {
  const formatOptionalValueHelper = getFormatOptionalValue(formatOptionalValue);
  const formatValueHelper = getFormatValue(formatValue);

  return (assets || []).map((asset, index) => {
    const normalisedAsset = {
      id: asset?.assetId || `${asset?.name}-${index}`,
      ...asset
    };

    return {
      ...normalisedAsset,
      licenceSummary: buildAssetLicenceSummary({
        asset: normalisedAsset,
        formatValue: formatValueHelper
      }),
      payTypeDisplay: normalisedAsset.payType || "Not captured",
      vendorDisplay: normalisedAsset.vendor || "Not captured",
      businessOwnerDisplay: normalisedAsset.businessOwnerName || "Not assigned",
      technicalOwnerDisplay:
        normalisedAsset.technicalOwnerName || "Not assigned",
      renewalDateDisplay: normalisedAsset.renewalDate || "Not captured",
      purchasedLicenceCountDisplay: formatOptionalValueHelper(
        normalisedAsset.purchasedLicenceCount
      ),
      assignedLicenceCountDisplay: formatOptionalValueHelper(
        normalisedAsset.assignedLicenceCount
      ),
      licenceModelDisplay: normalisedAsset.licenceModel || "Not captured",
      usageHealthDisplay: normalisedAsset.usageHealth || "Not captured",
      notesDisplay: normalisedAsset.notes || "No notes",
      purposeDisplay: normalisedAsset.purpose || "Not captured",
      reviewStatusDisplay: normalisedAsset.reviewStatus || "Not reviewed",
      lastReviewedDateDisplay:
        normalisedAsset.lastReviewedDate || "Not captured"
    };
  });
}

export function buildDashboardAssetSources({ sources = [], formatDateTime }) {
  const formatDateTimeHelper = getFormatDateTime(formatDateTime);

  return (sources || []).map((source, index) => ({
    id: source?.sourceId || `${source?.sourceRecordName}-${index}`,
    ...source,
    lastSeenDisplay: formatDateTimeHelper(source?.lastSeenAt),
    sourceNameDisplay:
      source?.sourceRecordName || source?.securityAssetName || "Unnamed source",
    sourceStatusDisplay:
      source?.sourceStatus || source?.licenceStatus || "Unknown",
    sourceTypeDisplay: source?.sourceType || "Source",
    sourceOrgDisplay: source?.sourceOrgName || "Current org"
  }));
}

export function buildDashboardAssetUsages({
  formatDateTime,
  formatOptionalValue,
  usages = []
}) {
  const formatDateTimeHelper = getFormatDateTime(formatDateTime);
  const formatOptionalValueHelper = getFormatOptionalValue(formatOptionalValue);

  return (usages || []).map((usage, index) => {
    const isAuthorisation = usage?.oauthEvidenceType === "authorisation";

    return {
      id: usage?.usageId || `${usage?.licenceName}-${usage?.username}-${index}`,
      ...usage,
      oauthEvidenceTypeDisplay: isAuthorisation
        ? "Observed authorisation"
        : "OAuth usage summary",
      usageNameDisplay:
        usage?.licenceName || usage?.securityAssetName || "Unknown app",
      usageUserDisplay: usage?.username || "Unknown user",
      usageStatusDisplay: usage?.usageStatus || "Unknown",
      usageRiskDisplay: usage?.riskLevel || "No risk level",
      usageCountDisplay: formatOptionalValueHelper(usage?.useCount),
      lastUsedDisplay: formatDateTimeHelper(usage?.lastUsedAt)
    };
  });
}

export function canEditAssetCommercialDetails(selectedAsset) {
  return Boolean(
    selectedAsset?.canEditCommercialDetails ||
    selectedAsset?.canEditGovernanceContext
  );
}

export function findAssetForSource({ assets = [], selectedSource }) {
  if (!selectedSource) {
    return undefined;
  }

  return (assets || []).find(
    (asset) =>
      asset?.assetId === selectedSource?.securityAssetId ||
      asset?.name === selectedSource?.securityAssetName ||
      asset?.name === selectedSource?.sourceRecordName
  );
}

export function findAssetUsagesForSource({ assetUsages = [], selectedSource }) {
  if (!selectedSource) {
    return [];
  }

  return (assetUsages || []).filter(
    (usage) =>
      usage?.securityAssetId === selectedSource?.securityAssetId ||
      usage?.securityAssetName === selectedSource?.securityAssetName ||
      usage?.licenceName === selectedSource?.sourceRecordName ||
      usage?.licenceName === selectedSource?.securityAssetName
  );
}

export function findAssetSourcesForAsset({ assetSources = [], selectedAsset }) {
  if (!selectedAsset) {
    return [];
  }

  return (assetSources || []).filter(
    (source) =>
      source?.securityAssetId === selectedAsset?.assetId ||
      source?.securityAssetName === selectedAsset?.name
  );
}

export function findAssetUsagesForAsset({ assetUsages = [], selectedAsset }) {
  if (!selectedAsset) {
    return [];
  }

  return (assetUsages || []).filter(
    (usage) =>
      usage?.securityAssetId === selectedAsset?.assetId ||
      usage?.securityAssetName === selectedAsset?.name ||
      usage?.licenceName === selectedAsset?.name
  );
}

export function getSelectedSourceAssetName({
  selectedSource,
  selectedSourceAsset
}) {
  return (
    selectedSourceAsset?.name ||
    selectedSource?.securityAssetName ||
    "No linked asset"
  );
}
