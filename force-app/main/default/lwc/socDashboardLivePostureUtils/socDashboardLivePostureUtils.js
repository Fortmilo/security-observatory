function getOptionalValueFormatter(formatOptionalValue) {
  if (typeof formatOptionalValue === "function") {
    return formatOptionalValue;
  }

  return (value) => {
    if (value === null || value === undefined || value === "") {
      return "Not captured";
    }

    return String(value);
  };
}
function getBadgeClassFormatter(getBadgeClass) {
  if (typeof getBadgeClass === "function") {
    return getBadgeClass;
  }

  return (severity) => {
    const normalisedSeverity = String(severity || "unknown").toLowerCase();
    return `severity-badge severity-${normalisedSeverity.replaceAll(" ", "-")}`;
  };
}

function isPartialLivePostureStatus(livePostureStatus) {
  return String(livePostureStatus || "").toLowerCase() === "partial";
}

function hasMeaningfulDisplayValue(value) {
  return value !== null && value !== undefined && String(value).trim() !== "";
}

function hasNumericCountValue(value) {
  return (
    value !== null &&
    value !== undefined &&
    value !== "" &&
    Number.isFinite(Number(value))
  );
}

const PROFILE_COVERAGE_WARNING_CARD_KEYS = new Set([
  "live.api.api_enabled_users_now",
  "live.identity.high_risk_permission_users_now"
]);

function compactProfileCoverageWarning(warning) {
  if (typeof warning !== "string" || !warning.trim()) {
    return warning;
  }

  const counts = warning.match(
    /^Profile-based\b[\s\S]*?\bcould not be checked for ([\d,]+) of ([\d,]+) active users\b/iu
  );
  if (counts) {
    const limited = Number(counts[1].replaceAll(",", ""));
    const total = Number(counts[2].replaceAll(",", ""));
    if (
      Number.isSafeInteger(limited) &&
      Number.isSafeInteger(total) &&
      limited > 0 &&
      total >= limited
    ) {
      return (
        "Profile checks unavailable for " +
        limited.toLocaleString("en-GB") +
        " of " +
        total.toLocaleString("en-GB") +
        " active users."
      );
    }
  }

  return warning.startsWith("Profile-based")
    ? "Profile checks unavailable for some active users."
    : warning;
}

function formatLiveCardDisplayValue(card, countValue, formatOptionalValue) {
  if (hasMeaningfulDisplayValue(card?.displayValue)) {
    return card.displayValue;
  }

  if (card?.isAvailable === false) {
    return "\u2014";
  }

  if (!hasNumericCountValue(countValue)) {
    return "\u2014";
  }

  return formatOptionalValue(countValue);
}

export function buildLivePostureCards({
  cards = [],
  formatOptionalValue,
  getBadgeClass
}) {
  const formatOptionalValueHelper =
    getOptionalValueFormatter(formatOptionalValue);
  const getBadgeClassHelper = getBadgeClassFormatter(getBadgeClass);

  return (cards || []).map((card) => {
    const countValue = card?.countValue;
    const hasNumericCount = hasNumericCountValue(countValue);
    const isCountPositive = hasNumericCount && Number(countValue) > 0;
    const hasSafeDetailRows =
      Array.isArray(card?.detailRows) && card.detailRows.length > 0;
    const supportsDetail =
      card?.supportsDetail === true &&
      card?.isAvailable !== false &&
      isCountPositive &&
      hasSafeDetailRows;
    const isInteractive = supportsDetail;
    const isUnavailable = card?.isAvailable === false;
    const hideExplanationOnCard = true;
    const isLimited = !isUnavailable && Boolean(card?.warning);
    const severity =
      card?.isAvailable === false
        ? "unavailable"
        : String(card?.severity || "none").toLowerCase();
    const classNames = [
      "live-posture-card",
      `live-posture-${severity.replaceAll(" ", "-")}`
    ];

    if (card?.isAvailable === false) {
      classNames.push("live-posture-card-unavailable");
    }

    if (isInteractive) {
      classNames.push("live-posture-card-interactive");
    }

    return {
      ...card,
      warningInfoText: card?.warning,
      warning:
        card?.isAvailable !== false &&
        PROFILE_COVERAGE_WARNING_CARD_KEYS.has(card?.key)
          ? compactProfileCoverageWarning(card?.warning)
          : card?.warning,
      hideExplanationOnCard,
      displayValue: formatLiveCardDisplayValue(
        card,
        countValue,
        formatOptionalValueHelper
      ),
      statusLabel:
        card?.isAvailable === false ? "Unavailable" : card?.severity || "Ready",
      badgeClass: getBadgeClassHelper(
        card?.isAvailable === false ? "Unknown" : card?.severity || "Info"
      ),
      isCountPositive,
      isInteractive,
      hasSafeDetailRows,
      supportsDetail,
      hasWarning: Boolean(card?.warning),
      showStateIcon: isUnavailable || isLimited,
      stateIconName: isUnavailable ? "utility:error" : "utility:warning",
      stateIconLabel: isUnavailable ? "Unavailable" : "Limited",
      stateIconClass: isUnavailable
        ? "live-posture-card-state-error"
        : "live-posture-card-state-limited",
      cardClass: classNames.join(" "),
      buttonClass: "live-posture-card-button",
      bodyClass: isInteractive
        ? "live-posture-card-body live-posture-card-body-interactive"
        : "live-posture-card-body"
    };
  });
}

export function getLivePostureStatusLabel({
  isLivePostureLoading,
  livePostureError,
  livePostureStatus
}) {
  if (isLivePostureLoading) {
    return "Loading";
  }

  if (livePostureError) {
    return "Unavailable";
  }

  if (isPartialLivePostureStatus(livePostureStatus)) {
    return "Some sources unavailable";
  }

  return livePostureStatus || "Not loaded";
}

export function getLivePostureStatusClass({
  isLivePostureLoading,
  livePostureError,
  livePostureStatus
}) {
  if (isLivePostureLoading) {
    return "comparison-status comparison-status-loading";
  }

  if (livePostureError || livePostureStatus === "Unavailable") {
    return "comparison-status comparison-status-unavailable";
  }

  if (isPartialLivePostureStatus(livePostureStatus)) {
    return "comparison-status comparison-status-warning";
  }

  if (livePostureStatus === "Ready") {
    return "comparison-status comparison-status-ready";
  }

  return "comparison-status comparison-status-unavailable";
}
