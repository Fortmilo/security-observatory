import { sanitiseIpPayload } from "c/socDashboardExportUtils";
import { api, LightningElement } from "lwc";
import { ShowToastEvent } from "lightning/platformShowToastEvent";
import getAssetSourcesByTypePage from "@salesforce/apex/SecurityObservatoryController.getAssetSourcesByTypePage";
import getOAuthAssetUsagesPage from "@salesforce/apex/SecurityObservatoryController.getOAuthAssetUsagesPage";
import getMetricDetailsPage from "@salesforce/apex/SecurityObservatoryController.getMetricDetailsPage";
import {
  buildExternalConnectionsSectionCsvContent,
  getIsoDateStamp,
  sanitiseFileNameSegment
} from "c/socDashboardExportUtils";

const CURRENT_APPLICATION_INVENTORY_EXPORT = "currentApplicationInventory";
const SELECTED_SCAN_OAUTH_USAGE_EXPORT = "selectedScanOauthUsage";
const CONNECTED_APP_SOURCE_TYPE = "Connected App";
const OAUTH_SOURCE_TYPE = "OAuth Token";
const EXTERNAL_CONNECTIONS_EXPORT_PAGE_SIZE = 50;
const EXTERNAL_CONNECTIONS_EXPORT_ROW_LIMIT = 5000;

const OAUTH_AGGREGATE_METRIC_KEYS = new Set([
  "oauthactivetokencount",
  "oauthstaletokencount",
  "oauthappswithtokenscount"
]);
const OAUTH_AGGREGATE_ONLY_EMPTY_STATE_MESSAGE =
  "No retained evidence — OAuth aggregates were observed, but no safe OAuth Usage rows were retained for the selected scan.";
const OAUTH_NO_RETAINED_ROWS_MESSAGE =
  "No retained evidence — no OAuth Usage rows were retained for the selected scan.";
const CONNECTED_APP_AGGREGATE_ONLY_EMPTY_STATE_MESSAGE =
  "No retained evidence — a Connected App aggregate was observed, but no safe current inventory rows are retained.";
const CONNECTED_APP_NO_RETAINED_ROWS_MESSAGE =
  "No retained evidence — no application inventory rows are currently retained.";

export default class SecurityObservatoryIntegrationSurfaceTab extends LightningElement {
  @api applicationHasMore = false;
  @api applicationPageLoading = false;
  @api oauthUsageHasMore = false;
  @api oauthUsagePageLoading = false;
  @api oauthAuthorizationObservedCount;
  @api oauthUsageRetainedCount;
  @api effectiveEvidenceLevel;
  @api hasLegacyOauthUsageSummaryRows = false;

  handleApplicationLoadMore() {
    this.dispatchEvent(new CustomEvent("applicationloadmore"));
  }

  handleOauthUsageLoadMore() {
    this.dispatchEvent(new CustomEvent("oauthusageloadmore"));
  }
  _connectedAppsOauthSectionLabel = "Applications & OAuth";
  @api
  get connectedAppsOauthSectionLabel() {
    return this._connectedAppsOauthSectionLabel;
  }
  set connectedAppsOauthSectionLabel(value) {
    this._connectedAppsOauthSectionLabel = sanitiseIpPayload(value);
  }
  _connectedAppsOauthMetricFamilyHelpText;
  @api
  get connectedAppsOauthMetricFamilyHelpText() {
    return this._connectedAppsOauthMetricFamilyHelpText;
  }
  set connectedAppsOauthMetricFamilyHelpText(value) {
    this._connectedAppsOauthMetricFamilyHelpText = sanitiseIpPayload(value);
  }
  _connectedAppsOauthMetricSections = [];
  @api
  get connectedAppsOauthMetricSections() {
    return this._connectedAppsOauthMetricSections;
  }
  set connectedAppsOauthMetricSections(value) {
    this._connectedAppsOauthMetricSections = sanitiseIpPayload(value);
  }
  _connectedAppInventoryRows = [];
  @api
  get connectedAppInventoryRows() {
    return this._connectedAppInventoryRows;
  }
  set connectedAppInventoryRows(value) {
    this._connectedAppInventoryRows = sanitiseIpPayload(value);
  }
  _connectedAppInventoryColumns = [];
  @api
  get connectedAppInventoryColumns() {
    return this._connectedAppInventoryColumns;
  }
  set connectedAppInventoryColumns(value) {
    this._connectedAppInventoryColumns = sanitiseIpPayload(value);
  }
  _connectedAppInventoryCount = 0;
  @api
  get connectedAppInventoryCount() {
    return this._connectedAppInventoryCount;
  }
  set connectedAppInventoryCount(value) {
    this._connectedAppInventoryCount = sanitiseIpPayload(value);
  }
  _observedConnectedAppMetadataCount = 0;
  @api
  get observedConnectedAppMetadataCount() {
    return this._observedConnectedAppMetadataCount;
  }
  set observedConnectedAppMetadataCount(value) {
    this._observedConnectedAppMetadataCount = sanitiseIpPayload(value);
  }
  _currentInventoryTimestamp;
  @api
  get currentInventoryTimestamp() {
    return this._currentInventoryTimestamp;
  }
  set currentInventoryTimestamp(value) {
    this._currentInventoryTimestamp = sanitiseIpPayload(value);
  }
  _selectedScanId;
  @api
  get selectedScanId() {
    return this._selectedScanId;
  }
  set selectedScanId(value) {
    if (value !== this._selectedScanId) this.exportGeneration += 1;
    this._selectedScanId = sanitiseIpPayload(value);
  }
  _selectedScanReference;
  @api
  get selectedScanReference() {
    return this._selectedScanReference;
  }
  set selectedScanReference(value) {
    this._selectedScanReference = sanitiseIpPayload(value);
  }
  _selectedScanTimestamp;
  @api
  get selectedScanTimestamp() {
    return this._selectedScanTimestamp;
  }
  set selectedScanTimestamp(value) {
    this._selectedScanTimestamp = sanitiseIpPayload(value);
  }
  _connectedAppInventoryHelpText =
    "Safe Connected App inventory retained by the Observatory. This inventory is current-state storage, not selected-scan evidence. Shows app/name label, source type, observed status and last observed date only.";
  @api
  get connectedAppInventoryHelpText() {
    return this._connectedAppInventoryHelpText;
  }
  set connectedAppInventoryHelpText(value) {
    this._connectedAppInventoryHelpText = sanitiseIpPayload(value);
  }
  _connectedAppInventoryEmptyStateMessage;
  @api
  get connectedAppInventoryEmptyStateMessage() {
    return this._connectedAppInventoryEmptyStateMessage;
  }
  set connectedAppInventoryEmptyStateMessage(value) {
    this._connectedAppInventoryEmptyStateMessage = sanitiseIpPayload(value);
  }
  _credentialsEndpointsSectionLabel = "Credentials & Endpoints";
  @api
  get credentialsEndpointsSectionLabel() {
    return this._credentialsEndpointsSectionLabel;
  }
  set credentialsEndpointsSectionLabel(value) {
    this._credentialsEndpointsSectionLabel = sanitiseIpPayload(value);
  }
  _credentialsEndpointsMetricFamilyHelpText;
  @api
  get credentialsEndpointsMetricFamilyHelpText() {
    return this._credentialsEndpointsMetricFamilyHelpText;
  }
  set credentialsEndpointsMetricFamilyHelpText(value) {
    this._credentialsEndpointsMetricFamilyHelpText = sanitiseIpPayload(value);
  }
  _credentialsEndpointsMetricSections = [];
  @api
  get credentialsEndpointsMetricSections() {
    return this._credentialsEndpointsMetricSections;
  }
  set credentialsEndpointsMetricSections(value) {
    this._credentialsEndpointsMetricSections = sanitiseIpPayload(value);
  }
  _sitesExternalAccessSectionLabel = "Sites & Public Access";
  @api
  get sitesExternalAccessSectionLabel() {
    return this._sitesExternalAccessSectionLabel;
  }
  set sitesExternalAccessSectionLabel(value) {
    this._sitesExternalAccessSectionLabel = sanitiseIpPayload(value);
  }
  _sitesExternalAccessMetricFamilyHelpText;
  @api
  get sitesExternalAccessMetricFamilyHelpText() {
    return this._sitesExternalAccessMetricFamilyHelpText;
  }
  set sitesExternalAccessMetricFamilyHelpText(value) {
    this._sitesExternalAccessMetricFamilyHelpText = sanitiseIpPayload(value);
  }
  _sitesExternalAccessMetricSections = [];
  @api
  get sitesExternalAccessMetricSections() {
    return this._sitesExternalAccessMetricSections;
  }
  set sitesExternalAccessMetricSections(value) {
    this._sitesExternalAccessMetricSections = sanitiseIpPayload(value);
  }
  _assetUsages = [];
  @api
  get assetUsages() {
    return this._assetUsages;
  }
  set assetUsages(value) {
    this._assetUsages = sanitiseIpPayload(value);
  }
  _usageColumns = [];
  @api
  get usageColumns() {
    return this._usageColumns;
  }
  set usageColumns(value) {
    this._usageColumns = sanitiseIpPayload(value);
  }
  _usageCount = 0;
  @api
  get usageCount() {
    return this._usageCount;
  }
  set usageCount(value) {
    this._usageCount = sanitiseIpPayload(value);
  }

  exportingSectionKey;
  exportGeneration = 0;

  @api
  refreshData() {
    // Display rows are owned by the parent. Invalidate an in-flight paged export
    // so it cannot combine old rows with a newly rendered scan heading.
    this.exportGeneration += 1;
  }

  disconnectedCallback() {
    this.exportGeneration += 1;
  }

  connectedAppsOauthEmptyStateMessage =
    "No retained evidence — no application or OAuth evidence was retained for the selected scan.";
  credentialsEndpointsEmptyStateMessage =
    "No retained evidence — no credential, endpoint or certificate evidence was retained for the selected scan.";
  sitesExternalAccessEmptyStateMessage =
    "No retained evidence — no Sites, Experience Cloud or public-access evidence was retained for the selected scan.";

  get connectedAppsOauthEvidenceHelpText() {
    return (
      this.connectedAppsOauthMetricFamilyHelpText ||
      "Selected-scan application and OAuth aggregates use retained evidence where available. Tokens, secrets and session identifiers are never retained."
    );
  }

  get credentialsEndpointsEvidenceHelpText() {
    return (
      this.credentialsEndpointsMetricFamilyHelpText ||
      "Selected-scan Named Credential, External Credential, certificate and endpoint evidence is shown only where retained. Secrets, credential values, certificate bodies and private keys are never shown."
    );
  }

  get sitesExternalAccessEvidenceHelpText() {
    return (
      this.sitesExternalAccessMetricFamilyHelpText ||
      "Selected-scan Sites, Experience Cloud and public-access evidence is limited to the sources returned by the existing scanners. Deep guest-user exposure is not assessed."
    );
  }

  get connectedAppsOauthExportInProgress() {
    return Boolean(this.exportingSectionKey);
  }

  get connectedAppsOauthCountLabel() {
    return this.formatSectionCount({
      metricCount: this.countMetrics(this.connectedAppsOauthMetricSections),
      inventoryCount: this.connectedAppInventoryCountValue,
      usageCount: this.assetUsageCount
    });
  }

  get credentialsEndpointsCountLabel() {
    return this.formatSectionCount({
      metricCount: this.countMetrics(this.credentialsEndpointsMetricSections)
    });
  }

  get sitesExternalAccessCountLabel() {
    return this.formatSectionCount({
      metricCount: this.sitesExternalAccessMetricCount
    });
  }

  get sitesExternalAccessMetricCount() {
    return this.countMetrics(this.sitesExternalAccessMetricSections);
  }

  get assetUsageCount() {
    const numericCount = Number(this.usageCount);

    if (Number.isFinite(numericCount) && numericCount > 0) {
      return numericCount;
    }

    return this.normaliseArray(this.assetUsages).length;
  }

  get connectedAppInventoryCountValue() {
    const numericCount = Number(this.connectedAppInventoryCount);

    if (Number.isFinite(numericCount) && numericCount > 0) {
      return numericCount;
    }

    return this.normaliseArray(this.connectedAppInventoryRows).length;
  }

  get connectedAppInventoryResolvedEmptyStateMessage() {
    if (this.connectedAppInventoryEmptyStateMessage) {
      return this.connectedAppInventoryEmptyStateMessage;
    }

    return this.connectedAppInventoryCountValue === 0 &&
      this.hasPositiveConnectedAppAggregateMetric
      ? CONNECTED_APP_AGGREGATE_ONLY_EMPTY_STATE_MESSAGE
      : CONNECTED_APP_NO_RETAINED_ROWS_MESSAGE;
  }

  get connectedAppsOauthAssetUsageEmptyStateMessage() {
    return this.assetUsageCount === 0 && this.hasPositiveOauthAggregateMetric
      ? OAUTH_AGGREGATE_ONLY_EMPTY_STATE_MESSAGE
      : OAUTH_NO_RETAINED_ROWS_MESSAGE;
  }

  get hasPositiveConnectedAppAggregateMetric() {
    return this.normaliseArray(this.connectedAppsOauthMetricSections).some(
      (section) =>
        this.normaliseArray(section.metrics).some(
          (metric) =>
            this.normaliseMetricKey(metric?.metricKey).startsWith(
              "connectedapp"
            ) && this.getMetricCount(metric) > 0
        )
    );
  }

  get hasPositiveOauthAggregateMetric() {
    return this.normaliseArray(this.connectedAppsOauthMetricSections).some(
      (section) =>
        this.normaliseArray(section.metrics).some(
          (metric) =>
            OAUTH_AGGREGATE_METRIC_KEYS.has(
              this.normaliseMetricKey(metric?.metricKey)
            ) && this.getMetricCount(metric) > 0
        )
    );
  }

  @api
  openConnectedAppInventory() {
    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const connectedAppsGroup = this.template.querySelector(
        '[data-id="integration-section-connected-apps-oauth"]'
      );

      if (connectedAppsGroup?.openConnectedAppInventory) {
        connectedAppsGroup.openConnectedAppInventory();
      }
    }, 0);
  }

  @api
  openSection(sectionKey) {
    const sectionDataIdByKey = {
      connectedAppsOAuth: "integration-section-connected-apps-oauth",
      credentialsEndpoints: "integration-section-credentials-endpoints",
      sitesExternalAccess: "integration-section-sites-external-access"
    };
    const sectionDataId = sectionDataIdByKey[sectionKey];

    if (!sectionDataId) {
      return;
    }

    // eslint-disable-next-line @lwc/lwc/no-async-operation
    window.setTimeout(() => {
      const section = this.template.querySelector(
        `[data-id="${sectionDataId}"]`
      );

      if (section?.openSection) {
        section.openSection();
      }
    }, 0);
  }

  handleMetricSelect(event) {
    this.dispatchEvent(
      new CustomEvent("metricselect", {
        detail: {
          metricKey: event.detail?.metricKey
        }
      })
    );
  }

  async handleTableCsvExport(event) {
    const generation = this.exportGeneration;
    const exportType = event.detail?.exportType;
    const sectionConfig = this.getTableExportConfig(exportType);

    if (!sectionConfig || this.exportingSectionKey) {
      return;
    }

    if (!this.hasSectionExportableRows(sectionConfig)) {
      this.showCsvExportToast(
        "No rows to export",
        `No exportable rows match ${sectionConfig.label}.`,
        "warning"
      );
      return;
    }

    if (sectionConfig.requiresSelectedScan && !this.selectedScanId) {
      this.showCsvExportToast(
        "Unable to export CSV",
        "A selected scan is required to retrieve the complete retained OAuth usage dataset.",
        "error"
      );
      return;
    }

    this.exportingSectionKey = exportType;
    this.showCsvExportToast(
      "CSV export started",
      `Retrieving the complete matching ${sectionConfig.label} dataset.`,
      "info"
    );

    try {
      const exportResult = await this.buildTableExport(sectionConfig);

      if (exportResult.rows.length === 0) {
        this.showCsvExportToast(
          "No rows to export",
          `No exportable rows match ${sectionConfig.label}.`,
          "warning"
        );
        return;
      }

      if (generation !== this.exportGeneration)
        throw new Error("Evidence changed during export");
      const exportRows = [
        this.buildExportMetadataRow(sectionConfig, exportResult),
        ...exportResult.rows
      ];
      const csvContent = buildExternalConnectionsSectionCsvContent(exportRows);
      const fileName = this.buildSectionExportFileName(sectionConfig.key);

      this.downloadCsv(csvContent, fileName);

      if (exportResult.wasCapped) {
        this.showCsvExportToast(
          "CSV export capped",
          `Exported the first ${this.formatRecordCount(exportResult.rows.length)}. The CSV metadata states the platform-safe ${this.formatRecordCount(EXTERNAL_CONNECTIONS_EXPORT_ROW_LIMIT)} limit.`,
          "warning"
        );
      } else {
        this.showCsvExportToast(
          "CSV export complete",
          `Exported ${this.formatRecordCount(exportResult.rows.length)}.`,
          "success"
        );
      }
    } catch (error) {
      (() => error)();
      this.showCsvExportToast(
        "Unable to export CSV",
        "The complete retained dataset could not be retrieved safely. No partial CSV was downloaded.",
        "error"
      );
    } finally {
      this.exportingSectionKey = undefined;
    }
  }

  getTableExportConfig(exportType) {
    if (exportType === CURRENT_APPLICATION_INVENTORY_EXPORT) {
      return {
        key: CURRENT_APPLICATION_INVENTORY_EXPORT,
        label: "current application inventory",
        recordType: "Current application inventory",
        requiresSelectedScan: false,
        evidenceLimitation:
          "Current-state sanitised inventory, not selected-scan evidence."
      };
    }

    if (exportType === SELECTED_SCAN_OAUTH_USAGE_EXPORT) {
      return {
        key: SELECTED_SCAN_OAUTH_USAGE_EXPORT,
        label: "selected-scan OAuth usage",
        recordType: "Selected-scan OAuth Usage",
        requiresSelectedScan: true,
        evidenceLimitation:
          "Sanitised retained OAuth Usage evidence; token and session values are not exported."
      };
    }

    return null;
  }

  hasSectionExportableRows(sectionConfig) {
    return sectionConfig?.key === CURRENT_APPLICATION_INVENTORY_EXPORT
      ? this.normaliseArray(this.connectedAppInventoryRows).length > 0
      : this.normaliseArray(this.assetUsages).length > 0;
  }

  async buildTableExport(sectionConfig) {
    if (sectionConfig.key === CURRENT_APPLICATION_INVENTORY_EXPORT) {
      const sourceResult = await this.fetchCompleteApplicationInventory(
        EXTERNAL_CONNECTIONS_EXPORT_ROW_LIMIT
      );
      const rows = this.buildApplicationInventoryExportRows(sourceResult.rows);

      return {
        rows: rows.slice(0, EXTERNAL_CONNECTIONS_EXPORT_ROW_LIMIT),
        wasCapped:
          sourceResult.wasCapped ||
          rows.length > EXTERNAL_CONNECTIONS_EXPORT_ROW_LIMIT
      };
    }

    const usageResult = await this.fetchAllPagedRows({
      rowLimit: EXTERNAL_CONNECTIONS_EXPORT_ROW_LIMIT,
      pageLabel: "OAuth Usage",
      fetchPage: (cursor) =>
        getOAuthAssetUsagesPage({
          scanId: this.selectedScanId,
          searchTerm: "",
          cursor,
          pageSize: EXTERNAL_CONNECTIONS_EXPORT_PAGE_SIZE
        })
    });

    return {
      rows: this.buildOauthUsageExportRows(usageResult.rows),
      wasCapped: usageResult.wasCapped
    };
  }

  async appendMetricDetailExportRows(sectionConfig, exportRows) {
    const metricContexts = this.normaliseArray(
      sectionConfig?.metricSections
    ).flatMap((metricSection) =>
      this.normaliseArray(metricSection?.metrics).map((metric) => ({
        metric,
        metricSection
      }))
    );

    for (const metricContext of metricContexts) {
      const remaining =
        EXTERNAL_CONNECTIONS_EXPORT_ROW_LIMIT - exportRows.length;

      if (remaining <= 0) {
        return { rows: exportRows, wasCapped: true };
      }

      // eslint-disable-next-line no-await-in-loop
      const detailResult = await this.fetchAllPagedRows({
        rowLimit: remaining,
        pageLabel: `${sectionConfig.label} metric detail`,
        fetchPage: (cursor) =>
          getMetricDetailsPage({
            scanId: this.selectedScanId,
            metricKey: metricContext.metric?.metricKey,
            searchTerm: "",
            cursor,
            pageSize: EXTERNAL_CONNECTIONS_EXPORT_PAGE_SIZE
          })
      });

      exportRows.push(
        ...this.buildMetricDetailExportRows(
          detailResult.rows,
          metricContext,
          sectionConfig
        )
      );

      if (detailResult.wasCapped) {
        return { rows: exportRows, wasCapped: true };
      }
    }

    return { rows: exportRows, wasCapped: false };
  }

  buildMetricDetailExportRows(detailRows, metricContext, sectionConfig) {
    const metric = metricContext?.metric;
    const metricSection = metricContext?.metricSection;

    return this.normaliseArray(detailRows).map((detail) => ({
      section: sectionConfig.label,
      recordType: "Selected-scan retained detail",
      name:
        detail?.subjectName ||
        detail?.sourceRecordName ||
        detail?.application ||
        detail?.detailType ||
        metric?.metricLabel ||
        metric?.metricKey ||
        "Retained detail",
      value: detail?.count ?? "",
      detail:
        detail?.subjectUsername || detail?.detailType || "Retained detail",
      status: detail?.status || "Not captured",
      sourceType:
        detail?.detailType || metricSection?.name || "Retained detail",
      source:
        detail?.sourceObjectApiName || metric?.sourceArea || "Selected scan",
      observedAt: detail?.lastObservedAt || "Not captured",
      evidenceState:
        detail?.evidenceType ||
        detail?.riskLevel ||
        detail?.status ||
        "Not captured",
      evidenceLimitation: sectionConfig.evidenceLimitation,
      exportScopeLimit: ""
    }));
  }

  buildMetricExportRows(sectionConfig) {
    return this.normaliseArray(sectionConfig?.metricSections).flatMap(
      (metricSection) =>
        this.normaliseArray(metricSection?.metrics).map((metric) => ({
          section: sectionConfig.label,
          recordType: "Selected-scan metric",
          name: metric?.metricLabel || metric?.metricKey || "Metric",
          value: metric?.displayValue ?? metric?.numberValue ?? "Not captured",
          detail: metricSection?.name || "Selected-scan metric summary",
          status: metric?.severityDisplay || "",
          sourceType: "Retained metric",
          source: metric?.sourceArea || metricSection?.name || "Selected scan",
          observedAt: this.selectedScanTimestamp || "Not captured",
          evidenceState: this.getMetricExportEvidenceState(metric),
          evidenceLimitation:
            metric?.aggregateOnlyMessage || sectionConfig.evidenceLimitation,
          exportScopeLimit: ""
        }))
    );
  }

  getMetricExportEvidenceState(metric) {
    if (metric?.evidenceState === "zero_observed") {
      return "None found";
    }

    return (
      metric?.evidenceStateLabel || metric?.evidenceState || "Not captured"
    );
  }

  async fetchCompleteApplicationInventory(rowLimit) {
    const connectedAppResult = await this.fetchAllPagedRows({
      rowLimit,
      pageLabel: "Connected application inventory",
      fetchPage: (cursor) =>
        getAssetSourcesByTypePage({
          sourceType: CONNECTED_APP_SOURCE_TYPE,
          searchTerm: "",
          cursor,
          pageSize: EXTERNAL_CONNECTIONS_EXPORT_PAGE_SIZE
        })
    });

    if (connectedAppResult.wasCapped) {
      return connectedAppResult;
    }

    const remaining = rowLimit - connectedAppResult.rows.length;

    if (remaining <= 0) {
      return {
        rows: connectedAppResult.rows,
        wasCapped: true
      };
    }

    const oauthSourceResult = await this.fetchAllPagedRows({
      rowLimit: remaining,
      pageLabel: "OAuth-observed application inventory",
      fetchPage: (cursor) =>
        getAssetSourcesByTypePage({
          sourceType: OAUTH_SOURCE_TYPE,
          searchTerm: "",
          cursor,
          pageSize: EXTERNAL_CONNECTIONS_EXPORT_PAGE_SIZE
        })
    });

    return {
      rows: this.deduplicateRowsById([
        ...connectedAppResult.rows,
        ...oauthSourceResult.rows
      ]),
      wasCapped: oauthSourceResult.wasCapped
    };
  }

  async fetchAllPagedRows({ rowLimit, pageLabel, fetchPage }) {
    const generation = this.exportGeneration;
    if (!Number.isFinite(rowLimit) || rowLimit <= 0) {
      return { rows: [], wasCapped: true };
    }

    let cursor = null;
    const rows = [];

    while (rows.length < rowLimit) {
      // eslint-disable-next-line no-await-in-loop
      const page = sanitiseIpPayload(await fetchPage(cursor));
      if (generation !== this.exportGeneration)
        throw new Error("Evidence changed during export");
      const pageRows = this.normaliseArray(page?.rows);
      const remaining = rowLimit - rows.length;

      rows.push(...pageRows.slice(0, remaining));

      if (pageRows.length > remaining) {
        return { rows, wasCapped: true };
      }

      if (!page?.hasMore) {
        return { rows, wasCapped: false };
      }

      if (rows.length >= rowLimit) {
        return { rows, wasCapped: true };
      }

      if (!page.nextCursor || page.nextCursor === cursor) {
        throw new Error(`Unable to continue the ${pageLabel} export safely.`);
      }

      cursor = page.nextCursor;
    }

    return { rows, wasCapped: true };
  }

  buildApplicationInventoryExportRows(sourceRows) {
    const connectedSourceCountByName = new Map();

    this.normaliseArray(sourceRows).forEach((source) => {
      if (!this.isConnectedApplicationSource(source)) {
        return;
      }

      const sourceName = this.normaliseSourceName(source?.sourceRecordName);

      if (sourceName) {
        connectedSourceCountByName.set(
          sourceName,
          (connectedSourceCountByName.get(sourceName) || 0) + 1
        );
      }
    });

    return this.normaliseArray(sourceRows)
      .filter((source) => {
        if (!this.isOauthObservedSource(source)) {
          return true;
        }

        const sourceName = this.normaliseSourceName(source?.sourceRecordName);
        return !sourceName || connectedSourceCountByName.get(sourceName) !== 1;
      })
      .map((source) => {
        const isOauthObserved = this.isOauthObservedSource(source);

        return {
          section: this.connectedAppsOauthSectionLabel,
          recordType: "Current application inventory",
          name:
            source?.sourceRecordName ||
            source?.securityAssetName ||
            (isOauthObserved
              ? "Unknown OAuth Client"
              : "Unknown Connected App"),
          value: "",
          detail: isOauthObserved ? "OAuth observed" : "Connected App",
          status: isOauthObserved
            ? "App metadata not found"
            : source?.sourceStatus || "Unknown",
          sourceType: source?.sourceType || "Source",
          source: source?.sourceObjectApiName || "ConnectedApplication",
          observedAt: source?.lastSeenAt || "Not captured",
          evidenceState: isOauthObserved ? "Limited" : "Observed",
          evidenceLimitation:
            "Current-state sanitised inventory, not selected-scan evidence.",
          exportScopeLimit: ""
        };
      });
  }

  buildOauthUsageExportRows(usageRows) {
    return this.normaliseArray(usageRows).map((usage) => ({
      section: this.connectedAppsOauthSectionLabel,
      recordType:
        usage?.oauthEvidenceType === "authorisation"
          ? "Selected-scan OAuth authorisation"
          : "Selected-scan OAuth usage summary",
      name:
        usage?.licenceName || usage?.securityAssetName || "Unknown application",
      value: usage?.useCount ?? "Not captured",
      detail: usage?.username || "Unknown user",
      status: usage?.usageStatus || "Unknown",
      sourceType:
        usage?.oauthEvidenceType === "authorisation"
          ? "Observed authorisation"
          : "OAuth usage summary",
      source: usage?.sourceObjectApiName || "OAuthToken",
      observedAt: usage?.lastUsedAt || "Not captured",
      evidenceState: usage?.riskLevel || usage?.usageStatus || "Not captured",
      evidenceLimitation:
        "Sanitised retained OAuth Usage evidence; token and session values are not exported.",
      exportScopeLimit: ""
    }));
  }

  buildExportMetadataRow(sectionConfig, exportResult) {
    const limitDisplay = this.formatRecordCount(
      EXTERNAL_CONNECTIONS_EXPORT_ROW_LIMIT
    );
    const completionLabel = exportResult.wasCapped
      ? `Capped at the first ${limitDisplay}; additional retained records may exist.`
      : "Complete for this table's current dataset.";

    return {
      section: this.connectedAppsOauthSectionLabel,
      recordType: "Export metadata",
      name: `${sectionConfig.recordType} export`,
      value: this.formatRecordCount(exportResult.rows.length),
      detail: `Selected scan reference: ${this.selectedScanReference || this.selectedScanId || "Not captured"}`,
      status: exportResult.wasCapped ? "Capped" : "Complete",
      sourceType: "Sanitised retained evidence",
      source: "Security Observatory",
      observedAt: `Export date: ${getIsoDateStamp()}`,
      evidenceState: "Evidence export",
      evidenceLimitation: sectionConfig.evidenceLimitation,
      exportScopeLimit: `Platform-safe maximum: ${limitDisplay}. ${completionLabel}`
    };
  }

  buildSectionExportFileName(sectionKey) {
    const sectionSegment = sanitiseFileNameSegment(sectionKey);
    const scanSegment = sanitiseFileNameSegment(
      this.selectedScanReference || this.selectedScanId || "no-scan"
    );

    return `external-connections-${sectionSegment}-${scanSegment}-${getIsoDateStamp()}.csv`;
  }

  deduplicateRowsById(rows) {
    const rowsById = new Map();

    this.normaliseArray(rows).forEach((row, index) => {
      const rowKey =
        row?.sourceId ||
        `${row?.sourceType || "source"}-${row?.sourceRecordName || index}`;

      if (!rowsById.has(rowKey)) {
        rowsById.set(rowKey, row);
      }
    });

    return Array.from(rowsById.values());
  }

  isConnectedApplicationSource(source) {
    return (
      source?.sourceType === CONNECTED_APP_SOURCE_TYPE ||
      source?.sourceObjectApiName === "ConnectedApplication"
    );
  }

  isOauthObservedSource(source) {
    return (
      source?.sourceType === OAUTH_SOURCE_TYPE &&
      source?.sourceObjectApiName === "OAuthToken"
    );
  }

  normaliseSourceName(value) {
    return String(value || "")
      .trim()
      .toLowerCase();
  }

  formatRecordCount(count) {
    const numericCount = Number(count);
    return `${Number.isFinite(numericCount) ? numericCount.toLocaleString("en-GB") : "0"} ${numericCount === 1 ? "record" : "records"}`;
  }

  showCsvExportToast(title, message, variant) {
    this.dispatchEvent(
      new ShowToastEvent({
        title,
        message,
        variant
      })
    );
  }

  downloadCsv(csvContent, filename) {
    if (
      typeof Blob === "undefined" ||
      typeof URL === "undefined" ||
      !URL.createObjectURL
    ) {
      throw new Error(
        "CSV download is blocked by this browser or Lightning runtime."
      );
    }

    const csvBlob = new Blob([csvContent], { type: "text/plain" });
    const objectUrl = URL.createObjectURL(csvBlob);

    if (!objectUrl) {
      throw new Error(
        "CSV download is blocked by this browser or Lightning runtime."
      );
    }

    const link = document.createElement("a");

    link.href = objectUrl;
    link.download = filename;
    link.target = "_self";
    link.style.display = "none";

    try {
      document.body.appendChild(link);
      link.click();
    } finally {
      if (link.parentNode) {
        link.parentNode.removeChild(link);
      }

      URL.revokeObjectURL(objectUrl);
    }
  }

  handleConnectedAppInventoryRowAction(event) {
    if (this.isBlockedConnectedAppInventoryRowAction(event.detail)) {
      return;
    }

    this.dispatchEvent(
      new CustomEvent("assetdetail", {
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

  countMetrics(sections) {
    return this.normaliseArray(sections).reduce(
      (total, section) => total + this.normaliseArray(section.metrics).length,
      0
    );
  }

  formatSectionCount({
    metricCount = 0,
    inventoryCount = 0,
    usageCount = 0
  } = {}) {
    const parts = [];
    const numericMetricCount = this.normaliseCount(metricCount);
    const numericInventoryCount = this.normaliseCount(inventoryCount);
    const numericUsageCount = this.normaliseCount(usageCount);

    if (numericMetricCount > 0) {
      parts.push(this.formatMetricCount(numericMetricCount));
    }

    if (numericInventoryCount > 0) {
      parts.push(this.formatInventoryRowCount(numericInventoryCount));
    }

    if (numericUsageCount > 0) {
      parts.push(this.formatUsageRowCount(numericUsageCount));
    }

    return parts.length > 0 ? parts.join(" · ") : "No retained evidence";
  }

  formatMetricCount(count) {
    return `${count} ${count === 1 ? "metric" : "metrics"}`;
  }

  formatInventoryRowCount(count) {
    return `${count} inventory ${count === 1 ? "row" : "rows"}`;
  }

  formatUsageRowCount(count) {
    return `${count} usage ${count === 1 ? "row" : "rows"}`;
  }

  normaliseCount(value) {
    const numericCount = Number(value);
    return Number.isFinite(numericCount) && numericCount > 0 ? numericCount : 0;
  }

  getMetricCount(metric) {
    return this.normaliseCount(
      metric?.numberValue ??
        metric?.count ??
        metric?.value ??
        metric?.numericValue ??
        metric?.total ??
        metric?.recordCount ??
        metric?.displayValue
    );
  }

  normaliseMetricKey(value) {
    return String(value || "")
      .toLowerCase()
      .replace(/[^a-z0-9]/g, "");
  }

  normaliseArray(value) {
    return Array.isArray(value) ? value : [];
  }
}
