import { api, LightningElement } from "lwc";

const ASSESSED_EVIDENCE_STATES = new Set([
  "available",
  "complete",
  "nonefound",
  "observed",
  "zeroobserved"
]);
const ERROR_EVIDENCE_STATES = new Set([
  "error",
  "scannererror",
  "unavailable",
  "unknownerror"
]);
const NOT_ASSESSED_EVIDENCE_STATES = new Set([
  "notassessed",
  "notreturned",
  "skipped",
  "unknown",
  "unsupported"
]);
const STATIC_UNPINNED_EXTERNAL_ENDPOINT_METRIC_KEYS = new Set([
  "external_endpoints.hard_coded_apex_endpoint_count",
  "external_endpoints.non_named_credential_endpoint_count",
  "external_endpoints.http_endpoint_count"
]);
export default class SecurityObservatoryIntegrationMetricGroup extends LightningElement {
  @api sectionKey;
  @api sectionLabel;
  @api countLabel;
  @api contentDataId;
  @api metricsDataId;
  @api description;
  @api emptyStateMessage;
  @api metricSections = [];
  @api showConnectedAppInventory = false;
  @api connectedAppInventoryRows = [];
  @api connectedAppInventoryColumns = [];
  @api connectedAppInventoryCount = 0;
  @api applicationHasMore = false;
  @api applicationPageLoading = false;
  @api observedConnectedAppMetadataCount = 0;
  @api currentInventoryTimestamp;
  @api connectedAppInventoryHelpText;
  @api connectedAppInventoryEmptyStateMessage;
  @api showAssetUsage = false;
  @api assetUsages = [];
  @api usageColumns = [];
  @api usageCount = 0;
  @api oauthUsageHasMore = false;
  @api oauthUsagePageLoading = false;
  @api oauthAuthorizationObservedCount;
  @api oauthUsageRetainedCount;
  @api effectiveEvidenceLevel;
  @api hasLegacyOauthUsageSummaryRows = false;
  @api assetUsageEmptyStateMessage;
  @api exportInProgress = false;

  isOpen = false;

  get decoratedMetrics() {
    return this.normaliseArray(this.metricSections).flatMap((section) =>
      this.normaliseArray(section.metrics).map((metric) =>
        this.decorateMetric(metric)
      )
    );
  }

  get hasMetrics() {
    return this.decoratedMetrics.length > 0;
  }

  get connectedAppInventoryExportTitle() {
    return this.exportInProgress
      ? "Export current application inventory CSV. Export in progress."
      : "Export current application inventory CSV. Retrieves up to 5,000 current retained rows.";
  }

  get oauthUsageExportTitle() {
    return this.exportInProgress
      ? "Export selected-scan OAuth usage CSV. Export in progress."
      : "Export selected-scan OAuth usage CSV. Retrieves up to 5,000 retained rows for the selected scan.";
  }

  get sectionEvidenceWarning() {
    const decoratedMetrics = this.decoratedMetrics;
    const evidenceStates = decoratedMetrics
      .map((metric) => this.normaliseEvidenceState(metric))
      .filter(Boolean);

    if (evidenceStates.length === 0) {
      return null;
    }

    if (evidenceStates.some((state) => ERROR_EVIDENCE_STATES.has(state))) {
      return {
        label: "Error",
        message:
          "some evidence is unavailable because a scanner or source query did not complete reliably."
      };
    }

    if (evidenceStates.some((state) => state.startsWith("partial"))) {
      return {
        label: "Partial",
        message: "some retained evidence in this section is incomplete."
      };
    }

    if (evidenceStates.some((state) => state.startsWith("limited"))) {
      return {
        label: "Limited",
        message: "this section contains limited retained evidence."
      };
    }

    if (
      evidenceStates.some((state) =>
        Array.from(NOT_ASSESSED_EVIDENCE_STATES).some((candidate) =>
          state.startsWith(candidate)
        )
      )
    ) {
      const hasAssessedEvidence = evidenceStates.some((state) =>
        ASSESSED_EVIDENCE_STATES.has(state)
      );

      return hasAssessedEvidence
        ? {
            label: "Partial",
            message: "one or more sources in this section were not assessed."
          }
        : {
            label: "Not assessed",
            message:
              "reliable assessed evidence is unavailable for one or more sources in this section."
          };
    }

    return null;
  }

  get hasSectionEvidenceWarning() {
    return Boolean(this.sectionEvidenceWarning);
  }

  get sectionEvidenceWarningLabel() {
    return this.sectionEvidenceWarning?.label;
  }

  get sectionEvidenceWarningMessage() {
    return this.sectionEvidenceWarning?.message;
  }

  get assetUsageCount() {
    const numericCount = Number(this.usageCount);

    if (Number.isFinite(numericCount) && numericCount > 0) {
      return numericCount;
    }

    return this.normaliseArray(this.assetUsages).length;
  }

  get assetUsageCountLabel() {
    const count = this.assetUsageCount;
    return `${count} loaded retained OAuth ${count === 1 ? "row" : "rows"}`;
  }

  get hasLegacyOauthUsageRows() {
    return (
      this.hasLegacyOauthUsageSummaryRows === true ||
      this.normaliseArray(this.assetUsages).some(
        (usage) => usage?.oauthEvidenceType !== "authorisation"
      )
    );
  }

  get oauthAuthorisationRetentionLabel() {
    if (this.hasLegacyOauthUsageRows) {
      return this.assetUsageCountLabel;
    }

    const observed = Number(this.oauthAuthorizationObservedCount);
    const retained = Number(this.oauthUsageRetainedCount);
    if (
      !Number.isFinite(observed) ||
      observed < 0 ||
      !Number.isFinite(retained) ||
      retained < 0 ||
      retained > observed
    ) {
      return this.assetUsageCountLabel;
    }

    if (observed > 0 && retained === 0) {
      return "Aggregate only — no authorisation rows were retained for this scan.";
    }
    if (
      this.effectiveEvidenceLevel === "TopIssues" &&
      observed > 25 &&
      retained === 25
    ) {
      return `25 of ${observed.toLocaleString("en-GB")} authorisations retained by evidence-level policy; ${this.assetUsageCount} loaded.`;
    }
    return `${retained.toLocaleString("en-GB")} of ${observed.toLocaleString("en-GB")} authorisations retained; ${this.assetUsageCount} loaded.`;
  }

  get hasAssetUsageRows() {
    return this.normaliseArray(this.assetUsages).length > 0;
  }

  get connectedAppInventoryRowCount() {
    const numericCount = Number(this.connectedAppInventoryCount);

    if (Number.isFinite(numericCount) && numericCount > 0) {
      return numericCount;
    }

    return this.normaliseArray(this.connectedAppInventoryRows).length;
  }

  get connectedAppInventoryCountLabel() {
    const count = this.connectedAppInventoryRowCount;
    return `${count} inventory ${count === 1 ? "row" : "rows"}`;
  }

  get observedConnectedAppMetadataCountLabel() {
    const count = this.normaliseCount(this.observedConnectedAppMetadataCount);
    return `${count} metadata ${count === 1 ? "row" : "rows"}`;
  }

  get hasConnectedAppInventoryRows() {
    return this.normaliseArray(this.connectedAppInventoryRows).length > 0;
  }

  get showConnectedAppInventoryEmptyState() {
    return this.showConnectedAppInventory && !this.hasConnectedAppInventoryRows;
  }

  get resolvedConnectedAppInventoryEmptyStateMessage() {
    return (
      this.connectedAppInventoryEmptyStateMessage ||
      "No retained evidence — no current application inventory rows are retained."
    );
  }

  get showGroupEmptyState() {
    return (
      !this.hasMetrics &&
      !this.hasAssetUsageRows &&
      !this.showConnectedAppInventory
    );
  }

  get showAssetUsageEmptyState() {
    return this.showAssetUsage && !this.hasAssetUsageRows;
  }

  get groupEmptyStateMessage() {
    return (
      this.emptyStateMessage ||
      "No retained evidence — this family has no retained selected-scan rows."
    );
  }

  get resolvedAssetUsageEmptyStateMessage() {
    return (
      this.assetUsageEmptyStateMessage ||
      "No retained evidence — no OAuth Usage rows were retained for the selected scan."
    );
  }

  @api
  openConnectedAppInventory() {
    this.isOpen = true;
    this.focusConnectedAppInventory();
  }

  @api
  openSection() {
    this.isOpen = true;
    this.focusSection();
  }

  focusSection() {
    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const section = this.template.querySelector(
        '[data-section-focus-id="integration-metric-group-content"]'
      );

      if (section?.scrollIntoView) {
        section.scrollIntoView({ behavior: "smooth", block: "start" });
      }

      if (section?.focus) {
        section.focus();
      }
    }, 0);
  }

  focusConnectedAppInventory() {
    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const inventorySection = this.template.querySelector(
        '[data-id="connected-apps-inventory-subsection"]'
      );

      if (inventorySection?.scrollIntoView) {
        inventorySection.scrollIntoView({ behavior: "smooth", block: "start" });
      }

      if (inventorySection?.focus) {
        inventorySection.focus();
      }
    }, 0);
  }

  handleDisclosureToggle(event) {
    this.isOpen = event.detail?.open === true;
  }

  handleApplicationLoadMore() {
    this.dispatchEvent(new CustomEvent("applicationloadmore"));
  }

  handleOauthUsageLoadMore() {
    this.dispatchEvent(new CustomEvent("oauthusageloadmore"));
  }

  handleMetricSelect(event) {
    const metricKey = event.currentTarget?.dataset?.metricKey;

    if (
      !metricKey ||
      event.currentTarget?.disabled ||
      STATIC_UNPINNED_EXTERNAL_ENDPOINT_METRIC_KEYS.has(metricKey)
    ) {
      return;
    }

    this.dispatchEvent(
      new CustomEvent("metricselect", {
        detail: {
          metricKey
        }
      })
    );
  }

  handleConnectedAppInventoryExport() {
    this.dispatchEvent(
      new CustomEvent("tablecsvexport", {
        detail: {
          exportType: "currentApplicationInventory"
        }
      })
    );
  }

  handleOauthUsageExport() {
    this.dispatchEvent(
      new CustomEvent("tablecsvexport", {
        detail: {
          exportType: "selectedScanOauthUsage"
        }
      })
    );
  }

  handleConnectedAppInventoryRowAction(event) {
    if (this.isBlockedConnectedAppInventoryRowAction(event.detail)) {
      return;
    }

    this.dispatchEvent(
      new CustomEvent("connectedappinventoryrowaction", {
        detail: event.detail
      })
    );
  }

  isBlockedConnectedAppInventoryRowAction(detail) {
    if (detail?.action?.name === "open_connected_app_evidence_passport") {
      return (
        !detail?.row?.securityAssetId ||
        detail.row.isEvidencePassportActionDisabled === true
      );
    }

    if (detail?.action?.name !== "open_asset") {
      return false;
    }

    return (
      !detail?.row?.securityAssetId ||
      detail.row.isGovernanceContextActionDisabled === true
    );
  }

  decorateMetric(metric) {
    const isSelectable = this.isMetricSelectable(metric);

    return {
      ...metric,
      evidenceStateLabel: this.getEvidenceStateLabel(metric),
      isSelectable,
      isNotSelectable: !isSelectable,
      cssClass: isSelectable
        ? metric?.cssClass
        : this.removeSelectableClass(metric?.cssClass)
    };
  }

  getEvidenceStateLabel(metric) {
    if (metric?.evidenceState === "zero_observed") {
      return null;
    }

    if (metric?.evidenceState === "scanner_error") {
      return "Unavailable — the scanner did not complete reliably.";
    }

    if (metric?.evidenceState === "unavailable") {
      return "Unavailable — the source query was unavailable.";
    }

    return metric?.evidenceStateLabel;
  }

  isMetricSelectable(metric) {
    return (
      !STATIC_UNPINNED_EXTERNAL_ENDPOINT_METRIC_KEYS.has(metric?.metricKey) &&
      (metric?.canSelect === true || metric?.isNotSelectable === false)
    );
  }

  removeSelectableClass(className) {
    const classes = String(className || "metric")
      .split(/\s+/)
      .filter(
        (classValue) =>
          classValue &&
          classValue !== "metric-selectable" &&
          classValue !== "metric-selected"
      );

    return classes.length > 0 ? classes.join(" ") : "metric";
  }

  normaliseArray(value) {
    return Array.isArray(value) ? value : [];
  }

  normaliseCount(value) {
    const numericCount = Number(value);
    return Number.isFinite(numericCount) && numericCount >= 0
      ? numericCount
      : 0;
  }

  normaliseEvidenceState(metric) {
    return String(metric?.evidenceState || metric?.evidenceStateLabel || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]/gu, "");
  }

  normaliseBoolean(value) {
    return value === true || value === "true";
  }
}
