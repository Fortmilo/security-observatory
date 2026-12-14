import { sanitiseIpPayload } from "c/socDashboardExportUtils";
import { api, LightningElement } from "lwc";
import { ShowToastEvent } from "lightning/platformShowToastEvent";
import getMetricDetailsPage from "@salesforce/apex/SecurityObservatoryController.getMetricDetailsPage";
import getRetainedLicenceAssignmentsPage from "@salesforce/apex/SecurityObservatoryController.getRetainedLicenceAssignmentsPage";
import {
  buildEntitlementsAssetRegisterCsvContent,
  buildEntitlementsLicenceHoldingsCsvContent,
  buildEntitlementsLinkedRecordsCsvContent,
  getIsoDateStamp
} from "c/socDashboardExportUtils";

const LICENCE_CAPACITY_SECTION = "licenceCapacity";
const ASSET_REGISTER_SECTION = "assetRegister";
const LINKED_SALESFORCE_RECORDS_SECTION = "linkedSalesforceRecords";
const DETAIL_PAGE_SIZE = 50;
const MAX_HOLDINGS_PER_GROUP = 1000;
const ASSIGNMENT_PAGE_SIZE = 25;
const SERVER_LIST_LIMIT = 200;
const EXPIRY_REVIEW_DAYS = 30;

const LICENCE_GROUP_CONFIG = [
  {
    key: "salesforce",
    label: "Salesforce licences",
    licenceFamily: "Salesforce User Licence",
    sourceObjectApiName: "UserLicense",
    metricKey: "salesforce_user_licences.total_count"
  },
  {
    key: "permission-set",
    label: "Permission Set licences",
    licenceFamily: "Permission Set Licence",
    sourceObjectApiName: "PermissionSetLicense",
    metricKey: "permission_set_licences.total_count"
  },
  {
    key: "package",
    label: "Package licences",
    licenceFamily: "Package Licence",
    sourceObjectApiName: "PackageLicense",
    metricKey: "package_licences.tracked_count"
  }
];

const APPROVED_SOURCE_OBJECTS = new Set(
  LICENCE_GROUP_CONFIG.map((group) => group.sourceObjectApiName)
);
const APPROVED_ASSET_TYPES = new Set([
  "managedpackage",
  "packagelicence",
  "permissionsetlicence",
  "salesforceuserlicence"
]);
const TYPE_FILTER_OPTIONS = [
  { label: "All licence types", value: "all" },
  ...LICENCE_GROUP_CONFIG.map((group) => ({
    label: group.label,
    value: group.key
  }))
];
const ALLOCATION_FILTER_OPTIONS = [
  { label: "All allocation states", value: "all" },
  { label: "Capacity available", value: "available" },
  { label: "Fully allocated", value: "fully-allocated" },
  { label: "Over-assigned", value: "over-assigned" },
  { label: "Not captured", value: "not-captured" },
  { label: "Not applicable", value: "not-applicable" }
];
const EXPIRY_FILTER_OPTIONS = [
  { label: "All expiry states", value: "all" },
  { label: "Expired", value: "expired" },
  { label: "Expires within 30 days", value: "expiring" },
  { label: "Later expiry", value: "later" },
  { label: "Not applicable", value: "not-applicable" }
];

export default class SecurityObservatoryEntitlementsAssetsTab extends LightningElement {
  @api licencesEntitlementsMetricSections = [];
  @api selectedScanReference;
  @api selectedScanTimestamp;
  @api assets = [];
  @api assetColumns = [];
  @api assetLoadState = "not_loaded";
  @api assetLoadReason;
  @api assetTotalCount;
  @api assetSources = [];
  @api assetSourceColumns = [];
  @api assetSourceLoadState = "not_loaded";
  @api assetSourceLoadReason;
  @api assetSourceTotalCount;

  _selectedScanId;
  isConnected = false;
  holdingRequestSequence = 0;
  assignmentRequestSequence = 0;
  openSections = [];
  holdings = [];
  holdingsLoadState = "not_loaded";
  holdingsLoadReason;
  holdingsTruncated = false;
  showAllHoldings = false;
  holdingSearchTerm = "";
  holdingTypeFilter = "all";
  holdingAllocationFilter = "all";
  holdingExpiryFilter = "all";
  assetSearchTerm = "";
  assetTypeFilter = "all";
  assetStatusFilter = "all";
  assetSourceSearchTerm = "";
  assetSourceTypeFilter = "all";
  assetSourceStatusFilter = "all";
  isAssignmentModalOpen = false;
  selectedHolding;
  assignmentRows = [];
  assignmentSearchTerm = "";
  assignmentNextCursor;
  assignmentHasMore = false;
  assignmentIsLoading = false;
  assignmentLoadError;
  assignmentReadFailed = false;
  holdingsReadFailed = false;
  assignmentReadPromise;
  refreshOperation;
  assignmentCaptureStatus;
  assignmentExpectedCount;
  assignmentCapturedCount = 0;
  assignmentTotalCount;
  assignmentLegacy = false;
  assignmentMessage;
  assignmentResponseReceived = false;
  assignmentTrigger;

  @api
  get selectedScanId() {
    return this._selectedScanId;
  }

  set selectedScanId(value) {
    const normalisedValue = value || undefined;

    if (normalisedValue === this._selectedScanId) {
      return;
    }

    this._selectedScanId = normalisedValue;
    this.resetHoldingState();

    if (this.isConnected) {
      // refreshData also invalidates an open assignment page before changing
      // its scan association; the loaders expose failures in their own views.
      this.refreshData().catch(() => {});
    }
  }

  connectedCallback() {
    this.isConnected = true;
    this.loadHoldings();
  }

  disconnectedCallback() {
    this.isConnected = false;
    this.holdingRequestSequence += 1;
    this.assignmentRequestSequence += 1;
  }

  @api
  refreshData() {
    this.refreshOperation = this.refreshRetainedData();
    return this.waitForCurrentRefresh();
  }

  async waitForCurrentRefresh() {
    let refresh = this.refreshOperation;
    while (refresh) {
      try {
        // eslint-disable-next-line no-await-in-loop -- Join newer refresh ownership without issuing reads.
        await refresh;
      } catch (error) {
        if (refresh === this.refreshOperation) throw error;
      }
      if (refresh === this.refreshOperation) return;
      refresh = this.refreshOperation;
    }
  }

  async refreshRetainedData() {
    // A completed scan may keep its ID. Preserve filters and open sections,
    // but discard pages/cursors and bind assignment reads to the new generation.
    this.assignmentRequestSequence += 1;
    this.assignmentReadPromise = undefined;
    this.assignmentReadFailed = false;
    this.assignmentLoadError = undefined;
    this.assignmentRows = [];
    this.assignmentNextCursor = undefined;
    this.assignmentHasMore = false;
    if (this.isAssignmentModalOpen) this.assignmentIsLoading = true;
    const expectedSequence = this.holdingRequestSequence + 1;
    await this.loadHoldings();
    if (!this.isConnected || expectedSequence !== this.holdingRequestSequence)
      return;
    if (this.isAssignmentModalOpen) {
      const currentHolding = this.holdings.find(
        (holding) =>
          holding.stableHoldingId === this.selectedHolding?.stableHoldingId &&
          holding.licenceFamily === this.selectedHolding?.licenceFamily
      );
      if (currentHolding) {
        this.selectedHolding = currentHolding;
        await this.loadAssignmentPage();
      } else {
        this.assignmentIsLoading = false;
        this.assignmentLoadError =
          "This holding is not available in the current scan. Close this detail and choose a current holding.";
      }
    }
    if (!this.isConnected || expectedSequence !== this.holdingRequestSequence)
      return;
    let assignmentRead = this.assignmentReadPromise;
    while (this.isAssignmentModalOpen && assignmentRead) {
      // eslint-disable-next-line no-await-in-loop -- A newer search owns the displayed assignment state.
      await assignmentRead;
      if (assignmentRead === this.assignmentReadPromise) break;
      assignmentRead = this.assignmentReadPromise;
    }
    if (!this.isConnected || expectedSequence !== this.holdingRequestSequence)
      return;
    if (
      this.holdingsReadFailed ||
      (this.isAssignmentModalOpen && this.assignmentReadFailed)
    ) {
      throw new Error("Retained licence evidence could not be refreshed.");
    }
  }

  @api
  openSection(sectionKey) {
    if (!sectionKey) {
      return;
    }

    const sections = new Set(this.openSections);
    sections.add(sectionKey);
    this.openSections = Array.from(sections);
    this.dispatchSectionToggle(sectionKey, true);
  }

  get isLicenceCapacityOpen() {
    return this.isSectionOpen(LICENCE_CAPACITY_SECTION);
  }

  get isAssetRegisterOpen() {
    return this.isSectionOpen(ASSET_REGISTER_SECTION);
  }

  get isLinkedSalesforceRecordsOpen() {
    return this.isSectionOpen(LINKED_SALESFORCE_RECORDS_SECTION);
  }

  get summaryCards() {
    if (this.holdingsLoadState !== "available") {
      const stateLabel = this.holdingsStateLabel;
      return [
        "Licence types observed",
        "Holdings requiring review",
        "Fully allocated holdings",
        "Capacity not captured"
      ].map((label) => ({
        key: this.normaliseText(label),
        label,
        value: stateLabel
      }));
    }

    return [
      {
        key: "licence-types-observed",
        label: "Licence types observed",
        value: this.formatSummaryCount(this.holdings.length)
      },
      {
        key: "holdings-requiring-review",
        label: "Holdings requiring review",
        value: this.formatSummaryCount(this.reviewHoldings.length)
      },
      {
        key: "fully-allocated-holdings",
        label: "Fully allocated holdings",
        value: this.formatSummaryCount(
          this.holdings.filter(
            (holding) => holding.allocationState === "fully-allocated"
          ).length
        )
      },
      {
        key: "capacity-not-captured",
        label: "Capacity not captured",
        value: this.formatSummaryCount(
          this.holdings.filter(
            (holding) => holding.allocationState === "not-captured"
          ).length
        )
      }
    ];
  }

  get holdingsStateLabel() {
    if (["not_loaded", "loading"].includes(this.holdingsLoadState)) {
      return "Not assessed";
    }

    if (this.holdingsLoadState === "not_retained") {
      return "No retained evidence";
    }

    if (this.holdingsLoadState === "not_assessed") {
      return "Not assessed";
    }

    if (this.holdingsLoadState === "unavailable") {
      return "Unavailable";
    }

    return "None found";
  }

  get holdingsStateMessage() {
    if (this.holdingsLoadState === "available" && !this.holdings.length) {
      return "None found";
    }

    return this.formatLoadStateMessage(
      this.holdingsLoadState,
      this.holdingsLoadReason,
      "selected-scan licence holdings could not be retrieved"
    );
  }

  get showHoldingsLoading() {
    return ["not_loaded", "loading"].includes(this.holdingsLoadState);
  }

  get showHoldingsState() {
    return !this.showHoldingsLoading && this.holdingsLoadState !== "available";
  }

  get showHoldingsEmpty() {
    return this.holdingsLoadState === "available" && !this.holdings.length;
  }

  get reviewHoldings() {
    return this.holdings.filter((holding) => holding.requiresReview);
  }

  get hasReviewHoldings() {
    return this.reviewHoldings.length > 0;
  }

  get showNoReviewFallback() {
    return (
      this.holdingsLoadState === "available" &&
      this.holdings.length > 0 &&
      !this.hasReviewHoldings &&
      !this.showAllHoldings
    );
  }

  get holdingViewToggleLabel() {
    return this.showAllHoldings || !this.hasReviewHoldings
      ? "Show review items"
      : "Show all";
  }

  get holdingViewToggleDisabled() {
    return !this.hasReviewHoldings && !this.showAllHoldings;
  }

  get holdingTypeFilterOptions() {
    return TYPE_FILTER_OPTIONS;
  }

  get holdingAllocationFilterOptions() {
    return ALLOCATION_FILTER_OPTIONS;
  }

  get holdingExpiryFilterOptions() {
    return EXPIRY_FILTER_OPTIONS;
  }

  get filteredHoldingGroups() {
    const useAllHoldings = this.showAllHoldings || !this.hasReviewHoldings;
    const baseRows = useAllHoldings ? this.holdings : this.reviewHoldings;
    const searchTerm = this.normaliseSearchTerm(this.holdingSearchTerm);

    return LICENCE_GROUP_CONFIG.map((group) => {
      const rows = baseRows.filter((holding) => {
        if (holding.groupKey !== group.key) {
          return false;
        }

        if (
          this.holdingTypeFilter !== "all" &&
          holding.groupKey !== this.holdingTypeFilter
        ) {
          return false;
        }

        if (
          this.holdingAllocationFilter !== "all" &&
          holding.allocationState !== this.holdingAllocationFilter
        ) {
          return false;
        }

        if (
          this.holdingExpiryFilter !== "all" &&
          holding.expiryState !== this.holdingExpiryFilter
        ) {
          return false;
        }

        return !searchTerm || holding.searchText.includes(searchTerm);
      });

      return {
        ...group,
        rows,
        countLabel: `${rows.length} ${rows.length === 1 ? "holding" : "holdings"}`
      };
    }).filter((group) => group.rows.length > 0);
  }

  get hasFilteredHoldings() {
    return this.visibleHoldings.length > 0;
  }

  get visibleHoldings() {
    return this.filteredHoldingGroups.flatMap((group) => group.rows);
  }

  get holdingsTruncationMessage() {
    return this.holdingsTruncated
      ? `Showing the first ${this.holdings.length} retained holdings — additional records may exist`
      : undefined;
  }

  get approvedAssetSources() {
    return this.normaliseArray(this.assetSources)
      .filter((source) =>
        APPROVED_SOURCE_OBJECTS.has(source?.sourceObjectApiName)
      )
      .map((source) => this.withoutHealthyJudgement(source));
  }

  get approvedAssets() {
    const approvedAssetIds = new Set(
      this.approvedAssetSources
        .map((source) => source?.securityAssetId)
        .filter(Boolean)
    );
    const approvedAssetNames = new Set(
      this.approvedAssetSources
        .map((source) => source?.securityAssetName)
        .filter(Boolean)
    );

    return this.normaliseArray(this.assets)
      .filter((asset) => {
        if (this.isConnectedAppAsset(asset)) {
          return false;
        }

        const keyPrefix = String(asset?.assetKey || "").split(":")[0];
        return (
          APPROVED_SOURCE_OBJECTS.has(keyPrefix) ||
          APPROVED_ASSET_TYPES.has(this.normaliseText(asset?.assetType)) ||
          approvedAssetIds.has(asset?.assetId || asset?.id) ||
          approvedAssetNames.has(asset?.name)
        );
      })
      .map((asset) => this.withoutHealthyJudgement(asset));
  }

  get visibleAssets() {
    const searchTerm = this.normaliseSearchTerm(this.assetSearchTerm);

    return this.approvedAssets.filter((asset) => {
      if (
        this.assetTypeFilter !== "all" &&
        this.normaliseText(asset?.assetType) !== this.assetTypeFilter
      ) {
        return false;
      }

      if (
        this.assetStatusFilter !== "all" &&
        this.normaliseText(asset?.assetStatus) !== this.assetStatusFilter
      ) {
        return false;
      }

      const rowText = this.normaliseSearchTerm(
        [
          asset?.name,
          asset?.assetType,
          asset?.assetStatus,
          asset?.riskLevel,
          asset?.payType,
          asset?.vendor,
          asset?.licenceSummary
        ].join(" ")
      );
      return !searchTerm || rowText.includes(searchTerm);
    });
  }

  get visibleAssetColumns() {
    return this.normaliseArray(this.assetColumns).filter(
      (column) =>
        this.normaliseText(column?.fieldName) !== "usagehealth" &&
        this.normaliseText(column?.label) !== "usagehealth"
    );
  }

  get visibleAssetSources() {
    const searchTerm = this.normaliseSearchTerm(this.assetSourceSearchTerm);

    return this.approvedAssetSources.filter((source) => {
      if (
        this.assetSourceTypeFilter !== "all" &&
        source?.sourceObjectApiName !== this.assetSourceTypeFilter
      ) {
        return false;
      }

      if (
        this.assetSourceStatusFilter !== "all" &&
        this.normaliseText(source?.sourceStatusDisplay) !==
          this.assetSourceStatusFilter
      ) {
        return false;
      }

      const rowText = this.normaliseSearchTerm(
        [
          source?.sourceNameDisplay,
          source?.sourceTypeDisplay,
          source?.sourceStatusDisplay,
          source?.securityAssetName,
          source?.sourceOrgDisplay
        ].join(" ")
      );
      return !searchTerm || rowText.includes(searchTerm);
    });
  }

  get assetTypeFilterOptions() {
    return this.buildFilterOptions(
      "All asset types",
      this.approvedAssets.map((asset) => asset?.assetType)
    );
  }

  get assetStatusFilterOptions() {
    return this.buildFilterOptions(
      "All asset states",
      this.approvedAssets.map((asset) => asset?.assetStatus)
    );
  }

  get assetSourceTypeFilterOptions() {
    return [
      { label: "All source types", value: "all" },
      ...LICENCE_GROUP_CONFIG.map((group) => ({
        label: group.label,
        value: group.sourceObjectApiName
      }))
    ];
  }

  get assetSourceStatusFilterOptions() {
    return this.buildFilterOptions(
      "All source states",
      this.approvedAssetSources.map((source) => source?.sourceStatusDisplay)
    );
  }

  get licenceCapacityCountLabel() {
    if (this.holdingsLoadState !== "available") {
      return this.holdingsStateLabel;
    }

    return this.formatRecordCountLabel({
      count: this.holdings.length,
      loadState: "available",
      singular: "holding",
      plural: "holdings"
    });
  }

  get assetRegisterCountLabel() {
    return this.formatRecordCountLabel({
      count: this.approvedAssets.length,
      loadState: this.assetLoadState
    });
  }

  get linkedSalesforceRecordsCountLabel() {
    return this.formatRecordCountLabel({
      count: this.approvedAssetSources.length,
      loadState: this.assetSourceLoadState
    });
  }

  get hasSelectedScanReference() {
    return Boolean(this.selectedScanReference);
  }

  get hasSelectedScanTimestamp() {
    return Boolean(this.selectedScanTimestamp);
  }

  get showAssetsLoading() {
    return ["not_loaded", "loading"].includes(this.assetLoadState);
  }

  get showAssetsUnavailable() {
    return ["unavailable", "not_retained", "not_assessed"].includes(
      this.assetLoadState
    );
  }

  get showAssetsTable() {
    return this.assetLoadState === "available" && this.visibleAssets.length > 0;
  }

  get showAssetsEmpty() {
    return (
      this.assetLoadState === "available" && this.visibleAssets.length === 0
    );
  }

  get assetLoadMessage() {
    return this.formatLoadStateMessage(
      this.assetLoadState,
      this.assetLoadReason,
      "current asset records could not be retrieved"
    );
  }

  get assetTruncationMessage() {
    return this.buildTruncationMessage(
      this.normaliseArray(this.assets).length,
      this.assetTotalCount,
      "assets"
    );
  }

  get showAssetSourcesLoading() {
    return ["not_loaded", "loading"].includes(this.assetSourceLoadState);
  }

  get showAssetSourcesUnavailable() {
    return ["unavailable", "not_retained", "not_assessed"].includes(
      this.assetSourceLoadState
    );
  }

  get showAssetSourcesTable() {
    return (
      this.assetSourceLoadState === "available" &&
      this.visibleAssetSources.length > 0
    );
  }

  get showAssetSourcesEmpty() {
    return (
      this.assetSourceLoadState === "available" &&
      this.visibleAssetSources.length === 0
    );
  }

  get assetSourceLoadMessage() {
    return this.formatLoadStateMessage(
      this.assetSourceLoadState,
      this.assetSourceLoadReason,
      "linked Salesforce records could not be retrieved"
    );
  }

  get assetSourceTruncationMessage() {
    return this.buildTruncationMessage(
      this.normaliseArray(this.assetSources).length,
      this.assetSourceTotalCount,
      "linked Salesforce records"
    );
  }

  get selectedHoldingName() {
    return this.selectedHolding?.licenceName || "Selected licence";
  }

  get showAssignmentRows() {
    return this.assignmentRows.length > 0;
  }

  get showAssignmentEmpty() {
    return (
      this.assignmentResponseReceived &&
      !this.assignmentIsLoading &&
      !this.assignmentLoadError &&
      !this.assignmentRows.length
    );
  }

  get assignmentEmptyMessage() {
    if (this.assignmentSearchTerm) {
      return "None found";
    }

    if (
      this.assignmentCaptureStatus === "Complete" &&
      this.assignmentCapturedCount === 0
    ) {
      return "0 — None found";
    }

    return (
      this.assignmentMessage ||
      "Unavailable — assignment identities were not retained for this scan"
    );
  }

  get assignmentCaptureMessage() {
    return this.assignmentLoadError ? undefined : this.assignmentMessage;
  }

  get assignmentResultMessage() {
    if (!this.assignmentRows.length) {
      return undefined;
    }

    if (Number.isFinite(Number(this.assignmentTotalCount))) {
      const totalCount = Number(this.assignmentTotalCount);
      return `Showing ${this.assignmentRows.length} of ${totalCount} retained ${
        totalCount === 1 ? "assignment" : "assignments"
      }${this.assignmentHasMore ? " — more available" : ""}`;
    }

    if (this.assignmentHasMore) {
      return `Showing the first ${this.assignmentRows.length} retained assignments — additional records may exist`;
    }

    return this.assignmentRows.length
      ? `Showing ${this.assignmentRows.length} retained ${
          this.assignmentRows.length === 1 ? "assignment" : "assignments"
        }`
      : undefined;
  }

  get assignmentLoadMoreDisabled() {
    return this.assignmentIsLoading || !this.assignmentHasMore;
  }

  async loadHoldings() {
    const scanId = this._selectedScanId;
    const requestSequence = ++this.holdingRequestSequence;
    this.holdingsReadFailed = false;

    if (!scanId) {
      this.holdingsLoadState = "not_assessed";
      this.holdingsLoadReason = "no selected scan is available";
      return;
    }

    this.holdingsLoadState = "loading";
    this.holdingsLoadReason = undefined;
    this.holdings = [];
    this.holdingsTruncated = false;

    try {
      const results = await Promise.all(
        LICENCE_GROUP_CONFIG.map((group) =>
          this.loadHoldingGroup(scanId, group)
        )
      );

      if (requestSequence !== this.holdingRequestSequence) {
        return;
      }

      this.holdings = results.flatMap((result) => result.rows);
      this.holdingsTruncated = results.some((result) => result.truncated);

      const states = results.map((result) => result.availabilityState);
      this.holdingsLoadState = this.resolveEmptyHoldingState(states);
      this.holdingsLoadReason = results
        .filter((result) => result.availabilityState === this.holdingsLoadState)
        .map((result) => result.unavailableReason)
        .find(Boolean);
    } catch (error) {
      if (requestSequence !== this.holdingRequestSequence) {
        return;
      }

      this.holdingsLoadState = "unavailable";
      this.holdingsReadFailed = true;
      this.holdingsLoadReason = this.reduceError(error);
    }
  }

  async loadHoldingGroup(scanId, group) {
    let cursor;
    let hasMore = true;
    let truncated = false;
    let availabilityState = "available";
    let unavailableReason;
    const rows = [];

    while (hasMore && rows.length < MAX_HOLDINGS_PER_GROUP) {
      // The cursor is supplied by the existing bounded Apex contract.
      const page = sanitiseIpPayload(
        // eslint-disable-next-line no-await-in-loop
        await getMetricDetailsPage({
          scanId,
          metricKey: group.metricKey,
          searchTerm: "",
          cursor: cursor || null,
          pageSize: DETAIL_PAGE_SIZE
        })
      );

      availabilityState = page?.availabilityState || availabilityState;
      unavailableReason = page?.unavailableReason || unavailableReason;
      rows.push(
        ...this.normaliseArray(page?.rows).map((row, index) =>
          this.decorateHolding(
            row,
            group,
            rows.length + index,
            page?.effectiveEvidenceLevel
          )
        )
      );
      hasMore = page?.hasMore === true;
      const nextCursor = page?.nextCursor;

      if (hasMore && (!nextCursor || nextCursor === cursor)) {
        truncated = true;
        break;
      }

      cursor = nextCursor;
    }

    if (hasMore) {
      truncated = true;
    }

    return {
      rows,
      truncated,
      availabilityState,
      unavailableReason
    };
  }

  decorateHolding(detail, group, index, effectiveEvidenceLevel) {
    const counts = this.extractLicenceDetailCounts(detail?.application);
    const total = this.numericOrUndefined(counts.total ?? counts.allowed);
    const assigned = this.numericOrUndefined(
      counts.used ?? counts.assigned ?? counts.assignments
    );
    const detailAvailable = this.numericOrUndefined(detail?.countValue);
    const available = this.numericOrUndefined(
      counts.available ?? detailAvailable
    );
    const summaryText = String(detail?.application || "");
    const allocationState = this.resolveAllocationState({
      total,
      assigned,
      available,
      summaryText
    });
    const expiry = this.resolveExpiry(detail?.platform);
    const licenceName =
      detail?.sourceRecordName || detail?.subjectName || "Unknown licence";
    const asset = this.findAssetForHolding({
      licenceName,
      sourceObjectApiName: group.sourceObjectApiName
    });
    const riskLevel = this.normaliseText(detail?.riskLevel);
    const requiresReview =
      ["fully-allocated", "over-assigned", "not-captured"].includes(
        allocationState
      ) ||
      ["expired", "expiring"].includes(expiry.state) ||
      ["high", "medium", "critical"].includes(riskLevel);
    const assignmentAction = this.resolveAssignmentAction({
      effectiveEvidenceLevel,
      captureStatus: detail?.assignmentCaptureStatus,
      capturedCount: detail?.assignmentCapturedCount,
      expectedCount: detail?.assignmentExpectedCount,
      legacy: detail?.assignmentLegacy === true,
      licenceName
    });

    return {
      id: detail?.detailId || `${group.key}-${index}-${licenceName}`,
      groupKey: group.key,
      groupLabel: group.label,
      metricKey: group.metricKey,
      licenceFamily: group.licenceFamily,
      sourceObjectApiName: group.sourceObjectApiName,
      stableHoldingId: detail?.sourceRecordId,
      licenceName,
      ...assignmentAction,
      total,
      assigned,
      available,
      allocationState,
      allocationLabel: this.formatAllocationLabel({
        allocationState,
        total,
        assigned,
        available
      }),
      expiryState: expiry.state,
      expiryLabel: expiry.label,
      reviewLabel: requiresReview ? "Requires review" : "Observed",
      requiresReview,
      assetId: asset?.assetId || asset?.id,
      searchText: this.normaliseSearchTerm(
        [
          licenceName,
          group.label,
          this.formatAllocationLabel({
            allocationState,
            total,
            assigned,
            available
          }),
          expiry.label,
          requiresReview ? "Requires review" : "Observed"
        ].join(" ")
      )
    };
  }

  resolveAssignmentAction({
    effectiveEvidenceLevel,
    captureStatus,
    capturedCount,
    expectedCount,
    legacy,
    licenceName
  }) {
    if (
      effectiveEvidenceLevel === "TopIssues" ||
      effectiveEvidenceLevel === "Balanced"
    ) {
      return {
        assignmentActionLabel: "Everything scan required",
        assignmentActionInteractive: false,
        assignmentActionState: "everything-required",
        assignmentAriaLabel: undefined
      };
    }

    if (!effectiveEvidenceLevel || legacy || captureStatus === "Not captured") {
      return {
        assignmentActionLabel: "Not retained for this scan",
        assignmentActionInteractive: false,
        assignmentActionState: "not-retained",
        assignmentAriaLabel: undefined
      };
    }

    if (effectiveEvidenceLevel !== "Everything") {
      return {
        assignmentActionLabel: "Not assessed",
        assignmentActionInteractive: false,
        assignmentActionState: "not-assessed",
        assignmentAriaLabel: undefined
      };
    }

    if (captureStatus === "Unavailable") {
      return {
        assignmentActionLabel: "Unavailable",
        assignmentActionInteractive: false,
        assignmentActionState: "unavailable",
        assignmentAriaLabel: undefined
      };
    }

    const retainedIdentityCount = this.numericOrUndefined(capturedCount);
    const expectedIdentityCount = this.numericOrUndefined(expectedCount);

    if (captureStatus === "Complete" && retainedIdentityCount === 0) {
      return {
        assignmentActionLabel: "0 assignments",
        assignmentActionInteractive: false,
        assignmentActionState: "complete-zero",
        assignmentAriaLabel: undefined
      };
    }

    if (captureStatus === "Complete" && retainedIdentityCount > 0) {
      return {
        assignmentActionLabel: "View assignments",
        assignmentActionInteractive: true,
        assignmentActionState: "complete",
        assignmentAriaLabel: `View assignments for ${licenceName}`
      };
    }

    if (captureStatus === "Incomplete" && retainedIdentityCount > 0) {
      return {
        assignmentActionLabel: "View captured assignments",
        assignmentActionInteractive: true,
        assignmentActionState: "incomplete-captured",
        assignmentAriaLabel: `View captured assignments for ${licenceName}`
      };
    }

    if (captureStatus === "Incomplete" && retainedIdentityCount === 0) {
      if (expectedIdentityCount !== undefined) {
        return {
          assignmentActionLabel: "Incomplete",
          assignmentActionInteractive: false,
          assignmentActionState: "incomplete-zero-known",
          assignmentAriaLabel: undefined
        };
      }

      return {
        assignmentActionLabel: "Incomplete",
        assignmentActionInteractive: false,
        assignmentActionState: "incomplete-zero-unknown",
        assignmentAriaLabel: undefined
      };
    }

    return {
      assignmentActionLabel: "Not assessed",
      assignmentActionInteractive: false,
      assignmentActionState: "not-assessed",
      assignmentAriaLabel: undefined
    };
  }

  findAssetForHolding({ licenceName, sourceObjectApiName }) {
    const source = this.approvedAssetSources.find(
      (candidate) =>
        candidate?.sourceObjectApiName === sourceObjectApiName &&
        (candidate?.sourceRecordName === licenceName ||
          candidate?.sourceNameDisplay === licenceName)
    );

    if (source) {
      return this.normaliseArray(this.assets).find(
        (asset) =>
          (asset?.assetId || asset?.id) === source?.securityAssetId ||
          asset?.name === source?.securityAssetName
      );
    }

    return this.normaliseArray(this.assets).find(
      (asset) =>
        asset?.name === licenceName &&
        String(asset?.assetKey || "").startsWith(`${sourceObjectApiName}:`)
    );
  }

  extractLicenceDetailCounts(summary) {
    return String(summary || "")
      .split("|")
      .reduce((values, segment) => {
        const match = segment
          .trim()
          .match(
            /^(Allowed|Total|Used|Assigned|Assignments|Available)\s+(.+)$/iu
          );

        if (match) {
          values[match[1].toLowerCase()] = match[2].trim();
        }

        return values;
      }, {});
  }

  resolveAllocationState({ total, assigned, available, summaryText }) {
    if (/unlimited|not meaningful/iu.test(summaryText)) {
      return "not-applicable";
    }

    if ([total, assigned, available].some((value) => value === undefined)) {
      return "not-captured";
    }

    if (assigned > total || available < 0) {
      return "over-assigned";
    }

    if (available === 0) {
      return "fully-allocated";
    }

    return "available";
  }

  formatAllocationLabel({ allocationState, total, assigned, available }) {
    if (allocationState === "fully-allocated") {
      return "Fully allocated";
    }

    if (allocationState === "over-assigned") {
      return "Over-assigned";
    }

    if (allocationState === "not-captured") {
      return "Not captured";
    }

    if (allocationState === "not-applicable") {
      return "Not applicable";
    }

    return `${assigned} of ${total} assigned · ${available} available`;
  }

  resolveExpiry(value) {
    const rawValue = String(value || "").trim();

    if (!/^\d{4}-\d{2}-\d{2}$/u.test(rawValue)) {
      return { state: "not-applicable", label: "Not applicable" };
    }

    const expiryDate = new Date(`${rawValue}T00:00:00Z`);
    const today = new Date();
    const todayUtc = Date.UTC(
      today.getUTCFullYear(),
      today.getUTCMonth(),
      today.getUTCDate()
    );
    const daysUntilExpiry = Math.ceil(
      (expiryDate.getTime() - todayUtc) / 86400000
    );

    if (daysUntilExpiry < 0) {
      return { state: "expired", label: `Expired ${rawValue}` };
    }

    if (daysUntilExpiry <= EXPIRY_REVIEW_DAYS) {
      return { state: "expiring", label: `Expires ${rawValue}` };
    }

    return { state: "later", label: rawValue };
  }

  handleDisclosureToggle(event) {
    const sectionKey = event.detail?.sectionKey;
    const isOpen = event.detail?.open === true;

    if (!sectionKey) {
      return;
    }

    const sections = new Set(this.openSections);

    if (isOpen) {
      sections.add(sectionKey);
    } else {
      sections.delete(sectionKey);
    }

    this.openSections = Array.from(sections);
    this.dispatchSectionToggle(sectionKey, isOpen);
  }

  handleHoldingViewToggle() {
    this.showAllHoldings = !this.showAllHoldings;
  }

  handleHoldingSearch(event) {
    this.holdingSearchTerm = event.target?.value || "";
  }

  handleHoldingTypeFilter(event) {
    this.holdingTypeFilter = event.target?.value || "all";
  }

  handleHoldingAllocationFilter(event) {
    this.holdingAllocationFilter = event.target?.value || "all";
  }

  handleHoldingExpiryFilter(event) {
    this.holdingExpiryFilter = event.target?.value || "all";
  }

  handleClearHoldingFilters() {
    this.holdingSearchTerm = "";
    this.holdingTypeFilter = "all";
    this.holdingAllocationFilter = "all";
    this.holdingExpiryFilter = "all";
    this.showAllHoldings = false;
  }

  handleAssetSearch(event) {
    this.assetSearchTerm = event.target?.value || "";
  }

  handleAssetTypeFilter(event) {
    this.assetTypeFilter = event.target?.value || "all";
  }

  handleAssetStatusFilter(event) {
    this.assetStatusFilter = event.target?.value || "all";
  }

  handleAssetSourceSearch(event) {
    this.assetSourceSearchTerm = event.target?.value || "";
  }

  handleAssetSourceTypeFilter(event) {
    this.assetSourceTypeFilter = event.target?.value || "all";
  }

  handleAssetSourceStatusFilter(event) {
    this.assetSourceStatusFilter = event.target?.value || "all";
  }

  handleExportLicenceHoldings() {
    this.exportVisibleRows({
      rows: this.visibleHoldings,
      buildCsvContent: buildEntitlementsLicenceHoldingsCsvContent,
      fileNamePrefix: "entitlements-licence-holdings-",
      datasetLabel: "licence holdings",
      isCapped: Boolean(this.holdingsTruncationMessage)
    });
  }

  handleExportAssetRegister() {
    this.exportVisibleRows({
      rows: this.visibleAssets,
      buildCsvContent: buildEntitlementsAssetRegisterCsvContent,
      fileNamePrefix: "entitlements-asset-register-",
      datasetLabel: "asset register",
      isCapped: Boolean(this.assetTruncationMessage)
    });
  }

  handleExportLinkedSalesforceRecords() {
    this.exportVisibleRows({
      rows: this.visibleAssetSources,
      buildCsvContent: buildEntitlementsLinkedRecordsCsvContent,
      fileNamePrefix: "entitlements-linked-salesforce-records-",
      datasetLabel: "linked Salesforce records",
      isCapped: Boolean(this.assetSourceTruncationMessage)
    });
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

  handleAssetRowAction(event) {
    this.dispatchEvent(
      new CustomEvent("assetrowaction", {
        detail: event.detail
      })
    );
  }

  handleOpenAssignments(event) {
    const holdingId = event.currentTarget?.dataset?.holdingId;
    const holding = this.holdings.find(
      (candidate) => String(candidate.id) === String(holdingId)
    );

    if (!holding?.assignmentActionInteractive) {
      return;
    }

    this.assignmentTrigger = event.currentTarget;
    this.selectedHolding = holding;
    this.assignmentRows = [];
    this.assignmentSearchTerm = "";
    this.assignmentNextCursor = undefined;
    this.assignmentHasMore = false;
    this.assignmentLoadError = undefined;
    this.assignmentCaptureStatus = undefined;
    this.assignmentExpectedCount = undefined;
    this.assignmentCapturedCount = 0;
    this.assignmentTotalCount = undefined;
    this.assignmentLegacy = false;
    this.assignmentMessage = undefined;
    this.assignmentResponseReceived = false;
    this.isAssignmentModalOpen = true;
    this.focusAssignmentDialog();
    this.loadAssignmentPage();
  }

  handleAssignmentSearch(event) {
    this.assignmentSearchTerm = event.target?.value || "";
    this.assignmentRows = [];
    this.assignmentNextCursor = undefined;
    this.assignmentHasMore = false;
    this.assignmentTotalCount = undefined;
    this.assignmentResponseReceived = false;
    this.loadAssignmentPage();
  }

  handleAssignmentLoadMore() {
    this.loadAssignmentPage(this.assignmentNextCursor);
  }

  handleAssignmentDialogKeydown(event) {
    if (event.key === "Escape") {
      event.preventDefault();
      this.closeAssignmentModal();
    }
  }

  handleCloseAssignments() {
    this.closeAssignmentModal();
  }

  loadAssignmentPage(cursor) {
    const read = this.readAssignmentPage(cursor);
    this.assignmentReadPromise = read;
    return read;
  }

  async readAssignmentPage(cursor) {
    const holding = this.selectedHolding;
    const requestSequence = ++this.assignmentRequestSequence;
    this.assignmentReadFailed = false;
    this.assignmentLoadError = undefined;

    if (
      !holding?.stableHoldingId ||
      !holding?.licenceFamily ||
      !this._selectedScanId
    ) {
      this.assignmentRows = [];
      this.assignmentHasMore = false;
      this.assignmentCaptureStatus = "Not captured";
      this.assignmentCapturedCount = 0;
      this.assignmentMessage =
        "Unavailable — assignment identities were not retained for this scan";
      this.assignmentResponseReceived = true;
      return;
    }

    this.assignmentIsLoading = true;
    this.assignmentLoadError = undefined;

    try {
      const page = sanitiseIpPayload(
        await getRetainedLicenceAssignmentsPage({
          scanId: this._selectedScanId,
          licenceFamily: holding.licenceFamily,
          holdingId: holding.stableHoldingId,
          searchTerm: this.assignmentSearchTerm || "",
          cursor: cursor || null,
          pageSize: ASSIGNMENT_PAGE_SIZE
        })
      );

      if (requestSequence !== this.assignmentRequestSequence) {
        return;
      }

      const rowIndexOffset = cursor ? this.assignmentRows.length : 0;
      const rows = this.normaliseArray(page?.rows).map((row, index) =>
        this.decorateAssignment(row, rowIndexOffset + index)
      );
      this.assignmentRows = cursor ? [...this.assignmentRows, ...rows] : rows;
      this.assignmentNextCursor = page?.nextCursor;
      this.assignmentHasMore = page?.hasMore === true;
      this.assignmentCaptureStatus = page?.captureStatus;
      this.assignmentExpectedCount = page?.expectedCount;
      this.assignmentCapturedCount = Number(page?.capturedCount || 0);
      this.assignmentTotalCount = page?.totalCount;
      this.assignmentLegacy = page?.legacy === true;
      this.assignmentMessage = page?.message;
      this.assignmentResponseReceived = true;
    } catch (error) {
      (() => error)();
      if (requestSequence !== this.assignmentRequestSequence) {
        return;
      }

      this.assignmentLoadError =
        "Unavailable — retained assignment evidence could not be retrieved";
      this.assignmentReadFailed = true;
      this.assignmentHasMore = false;
      this.assignmentNextCursor = undefined;
      this.assignmentResponseReceived = true;
    } finally {
      if (requestSequence === this.assignmentRequestSequence) {
        this.assignmentIsLoading = false;
      }
    }
  }

  decorateAssignment(row, index) {
    return {
      id: `assignment-${index}`,
      displayName: row?.displayName || "Not captured",
      username: row?.username || "Not captured",
      active: this.factualValue(row?.activeState),
      observed: row?.capturedAt || "Not captured"
    };
  }

  closeAssignmentModal() {
    this.assignmentRequestSequence += 1;
    this.assignmentReadPromise = undefined;
    this.assignmentReadFailed = false;
    this.assignmentLoadError = undefined;
    this.isAssignmentModalOpen = false;
    this.assignmentIsLoading = false;
    this.selectedHolding = undefined;
    const trigger = this.assignmentTrigger;
    this.assignmentTrigger = undefined;

    Promise.resolve().then(() => {
      if (typeof trigger?.focus === "function") {
        trigger.focus();
      }
    });
  }

  focusAssignmentDialog() {
    Promise.resolve().then(() => {
      const dialog = this.template.querySelector(
        '[data-id="assignment-dialog"]'
      );

      if (typeof dialog?.focus === "function") {
        dialog.focus();
      }
    });
  }

  dispatchSectionToggle(sectionKey, isOpen) {
    this.dispatchEvent(
      new CustomEvent("entitlementssectiontoggle", {
        detail: {
          sectionKey,
          open: isOpen
        }
      })
    );
  }

  exportVisibleRows({
    rows,
    buildCsvContent,
    fileNamePrefix,
    datasetLabel,
    isCapped
  }) {
    if (!Array.isArray(rows) || rows.length === 0) {
      return;
    }

    try {
      const csvContent = buildCsvContent(rows);
      this.downloadCsv(csvContent, `${fileNamePrefix}${getIsoDateStamp()}.csv`);

      if (isCapped) {
        this.showCsvExportToast(
          "CSV exported from visible rows",
          `Exported ${this.formatExportRowCount(rows.length)} from the visible ${datasetLabel} result. Additional records may exist.`,
          "warning"
        );
        return;
      }

      this.showCsvExportToast(
        "CSV export ready",
        `Exported ${this.formatExportRowCount(rows.length)} currently visible in ${datasetLabel}.`,
        "success"
      );
    } catch (error) {
      (() => error)();
      this.showCsvExportToast(
        "Unable to export CSV",
        "The CSV could not be prepared or downloaded safely. No CSV was downloaded.",
        "error"
      );
    }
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

  isSectionOpen(sectionKey) {
    return this.openSections.includes(sectionKey);
  }

  resetHoldingState() {
    this.holdingRequestSequence += 1;
    this.holdings = [];
    this.holdingsLoadState = "not_loaded";
    this.holdingsLoadReason = undefined;
    this.holdingsTruncated = false;
  }

  resolveEmptyHoldingState(states) {
    if (states.includes("unavailable")) {
      return "unavailable";
    }

    if (states.includes("not_retained")) {
      return "not_retained";
    }

    if (states.includes("not_assessed")) {
      return "not_assessed";
    }

    return "available";
  }

  buildFilterOptions(allLabel, values) {
    const uniqueValues = Array.from(
      new Set(values.filter(Boolean).map((value) => String(value).trim()))
    ).sort((left, right) => left.localeCompare(right));

    return [
      { label: allLabel, value: "all" },
      ...uniqueValues.map((value) => ({
        label: value,
        value: this.normaliseText(value)
      }))
    ];
  }

  buildTruncationMessage(returnedCount, totalCount, unit) {
    const total = this.numericOrUndefined(totalCount);

    if (total !== undefined && total > returnedCount) {
      return `Showing ${returnedCount} of ${total} ${unit} — results truncated`;
    }

    if (returnedCount === SERVER_LIST_LIMIT) {
      return `Showing the first ${SERVER_LIST_LIMIT} ${unit} — additional records may exist`;
    }

    return undefined;
  }

  withoutHealthyJudgement(row) {
    const cleaned = { ...row };

    ["assetStatus", "riskLevel", "sourceStatusDisplay", "sourceStatus"].forEach(
      (fieldName) => {
        if (this.normaliseText(cleaned[fieldName]) === "healthy") {
          cleaned[fieldName] = "Observed";
        }
      }
    );

    return cleaned;
  }

  isConnectedAppAsset(asset) {
    if (!asset) {
      return false;
    }

    return [
      asset.assetType,
      asset.assetTypeDisplay,
      asset.type,
      asset.sourceType,
      asset.sourceObjectApiName,
      String(asset.assetKey || "").split(":")[0]
    ].some((value) => this.normaliseSourceType(value) === "connectedapp");
  }

  normaliseSourceType(value) {
    const normalised = this.normaliseText(value);

    return ["connectedapps", "connectedapplication"].includes(normalised)
      ? "connectedapp"
      : normalised;
  }

  formatSummaryCount(count) {
    return count === 0 ? "0 — None found" : String(count);
  }

  formatRecordCountLabel({
    count,
    loadState,
    singular = "record",
    plural = "records"
  }) {
    if (loadState !== "available") {
      return undefined;
    }

    return count === 0
      ? "None found"
      : `${count} ${count === 1 ? singular : plural}`;
  }

  formatExportRowCount(count) {
    return `${count.toLocaleString("en-GB")} ${count === 1 ? "row" : "rows"}`;
  }

  formatLoadStateMessage(loadState, reason, fallbackReason) {
    const safeReason = String(reason || fallbackReason).trim();

    if (loadState === "not_retained") {
      return `No retained evidence — ${safeReason}`;
    }

    if (loadState === "not_assessed" || loadState === "not_loaded") {
      return `Not assessed — ${safeReason}`;
    }

    return `Unavailable — ${safeReason}`;
  }

  formatBooleanState(value) {
    if (value === true) {
      return "Active";
    }

    if (value === false) {
      return "Inactive";
    }

    return "Not captured";
  }

  factualValue(value) {
    if (value === null || value === undefined || value === "") {
      return "Not captured";
    }

    return this.normaliseText(value) === "healthy" ? "Observed" : String(value);
  }

  numericOrUndefined(value) {
    if (value === null || value === undefined || value === "") {
      return undefined;
    }

    const numericValue = Number(value);
    return Number.isFinite(numericValue) ? numericValue : undefined;
  }

  normaliseText(value) {
    return String(value || "")
      .toLowerCase()
      .replace(/[^a-z0-9]/gu, "");
  }

  normaliseSearchTerm(value) {
    return String(value || "")
      .trim()
      .toLowerCase();
  }

  normaliseArray(value) {
    return Array.isArray(value) ? value : [];
  }

  reduceError(error) {
    error = sanitiseIpPayload(error);
    return (
      error?.body?.message ||
      error?.message ||
      "retained assignment evidence could not be retrieved"
    );
  }
}
