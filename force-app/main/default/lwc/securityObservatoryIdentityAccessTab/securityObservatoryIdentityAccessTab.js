import { api, LightningElement } from "lwc";

const USER_EXPOSURE_SECTION = "userExposure";
const API_ENABLED_SECTION = "apiEnabled";
const OAUTH_USER_EXPOSURE_SECTION = "oauthUserExposure";
const PERMISSION_DATA_ACCESS_RISK_SECTION = "permissionDataAccessRisk";
const GENERIC_UNAVAILABLE_REASON =
  "This live check could not be queried safely right now.";
const DELEGATED_ADMIN_LIVE_CARD_KEY =
  "live.identity.delegated_admin_active_now";

export default class SecurityObservatoryIdentityAccessTab extends LightningElement {
  @api userExposureMetricSections = [];
  @api apiEnabledMetricSections = [];
  @api oauthUserExposureMetricSections = [];
  @api permissionDataAccessMetricSections = [];
  @api identityAccessMetricFamilyHelpText;
  @api permissionsDataExposureMetricFamilyHelpText;
  @api oauthUserExposureMetricFamilyHelpText;
  @api livePosturePanelHelpText;
  @api livePostureCardFamilyHelpText;
  @api isLivePostureLoading = false;
  @api livePostureError;
  @api livePostureCards = [];
  @api livePostureStatusLabel;
  @api livePostureStatusClass;
  @api canShowAutomatedFreezeAuditSection = false;
  @api automatedFreezeAuditSectionLabel;
  @api automatedFreezeAuditHelpText;
  @api automatedFreezeAuditStatusLabel;
  @api automatedFreezeAuditStatusClass;
  @api isAutomatedFreezeAuditLoading = false;
  @api showAutomatedFreezeAuditUnavailableState = false;
  @api automatedFreezeAuditUnavailableMessage;
  @api automatedFreezeAuditRows = [];
  @api showAutomatedFreezeAuditEmptyState = false;
  @api automatedFreezeAuditCaveatMessage;
  @api selectedScanReference;
  @api selectedScanTimestamp;
  @api latestScanStatusLabel = "Not captured";
  @api latestScanTimestampLabel = "Time not captured";
  @api livePostureTimestamp;

  openSections = [];

  @api
  openSection(sectionKey) {
    if (!sectionKey) {
      return;
    }

    const sections = new Set(this.openSections);
    sections.add(sectionKey);
    this.openSections = Array.from(sections);
    this.dispatchEvent(
      new CustomEvent("identitysectiontoggle", {
        detail: {
          sectionKey,
          open: true
        }
      })
    );
  }

  get showUserExposureSection() {
    return this.countMetrics(this.userExposureMetricSections) > 0;
  }

  get showApiEnabledSection() {
    return this.countMetrics(this.apiEnabledMetricSections) > 0;
  }

  get showOauthUserExposureSection() {
    return this.countMetrics(this.oauthUserExposureMetricSections) > 0;
  }

  get showPermissionDataAccessRiskSection() {
    return this.countMetrics(this.permissionDataAccessMetricSections) > 0;
  }

  get isUserExposureOpen() {
    return this.isSectionOpen(USER_EXPOSURE_SECTION);
  }

  get isApiEnabledOpen() {
    return this.isSectionOpen(API_ENABLED_SECTION);
  }

  get isOauthUserExposureOpen() {
    return this.isSectionOpen(OAUTH_USER_EXPOSURE_SECTION);
  }

  get isPermissionDataAccessRiskOpen() {
    return this.isSectionOpen(PERMISSION_DATA_ACCESS_RISK_SECTION);
  }

  get userExposureCountLabel() {
    return this.formatEvidenceCount(
      this.countMetrics(this.userExposureMetricSections)
    );
  }

  get apiEnabledCountLabel() {
    return this.formatEvidenceCount(
      this.countMetrics(this.apiEnabledMetricSections)
    );
  }

  get oauthUserExposureCountLabel() {
    return this.formatEvidenceCount(
      this.countMetrics(this.oauthUserExposureMetricSections)
    );
  }

  get permissionDataAccessRiskCountLabel() {
    return this.formatEvidenceCount(
      this.countMetrics(this.permissionDataAccessMetricSections)
    );
  }

  get hasLivePostureCards() {
    return this.visibleLivePostureCards.length > 0;
  }

  get visibleLivePostureCards() {
    return this.normaliseArray(this.livePostureCards)
      .filter(
        (card) =>
          card?.isAvailable !== false ||
          card?.key === DELEGATED_ADMIN_LIVE_CARD_KEY
      )
      .map((card) => {
        const isUnavailableDelegatedAdmin =
          card?.isAvailable === false &&
          card?.key === DELEGATED_ADMIN_LIVE_CARD_KEY;
        const warningHelpText =
          card?.warningInfoText ||
          card?.warning ||
          (isUnavailableDelegatedAdmin
            ? card?.detailMessage || card?.summary || GENERIC_UNAVAILABLE_REASON
            : "");

        return {
          ...card,
          showWarningHelpText:
            card?.isInteractive !== true &&
            Boolean(warningHelpText) &&
            (card?.hideExplanationOnCard === true ||
              isUnavailableDelegatedAdmin) &&
            (card?.isAvailable !== false || isUnavailableDelegatedAdmin),
          warningHelpText
        };
      });
  }

  get livePostureUnavailableCards() {
    return this.normaliseArray(this.livePostureCards).filter(
      (card) =>
        card?.isAvailable === false &&
        card?.key !== DELEGATED_ADMIN_LIVE_CARD_KEY
    );
  }

  get hasLivePostureUnavailableCards() {
    return this.livePostureUnavailableCards.length > 0;
  }

  get livePostureUnavailableSummaryLabel() {
    const unavailableCount = this.livePostureUnavailableCards.length;
    const totalCount = this.normaliseArray(this.livePostureCards).filter(
      (card) => card?.key !== DELEGATED_ADMIN_LIVE_CARD_KEY
    ).length;
    return `${unavailableCount} of ${totalCount} live checks could not be queried safely right now.`;
  }

  get livePostureUnavailableDetails() {
    return this.livePostureUnavailableCards.map((card) => ({
      key: card.key,
      label: card.label || "Live check",
      reason:
        card?.warning ||
        card?.detailMessage ||
        card?.summary ||
        GENERIC_UNAVAILABLE_REASON
    }));
  }

  get hasAutomatedFreezeAuditRows() {
    return this.normaliseArray(this.automatedFreezeAuditRows).length > 0;
  }

  get selectedScanReferenceDisplay() {
    return this.selectedScanReference || "Not captured";
  }

  get latestScanEvidenceTimestampDisplay() {
    if (this.latestScanTimestampLabel === "Time not captured") {
      return this.latestScanTimestampLabel;
    }

    return [this.latestScanTimestampLabel, this.selectedScanTimestamp]
      .filter(Boolean)
      .join(" ");
  }

  get livePostureTimestampDisplay() {
    return this.livePostureTimestamp || "Not captured";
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
    this.dispatchEvent(
      new CustomEvent("identitysectiontoggle", {
        detail: {
          sectionKey,
          open: isOpen
        }
      })
    );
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

  handleLivePostureSelect(event) {
    this.dispatchEvent(
      new CustomEvent("livepostureselect", {
        detail: {
          cardKey: event.currentTarget?.dataset?.cardKey
        }
      })
    );
  }

  handleAutomatedFreezeRefresh() {
    this.dispatchEvent(new CustomEvent("automatedfreezerefresh"));
  }

  isSectionOpen(sectionKey) {
    return this.openSections.includes(sectionKey);
  }

  countMetrics(sections) {
    return this.normaliseArray(sections).reduce(
      (total, section) => total + this.normaliseArray(section.metrics).length,
      0
    );
  }

  formatEvidenceCount(count) {
    const numericCount = Number(count) || 0;
    return `${numericCount} ${numericCount === 1 ? "metric" : "metrics"}`;
  }

  normaliseArray(value) {
    return Array.isArray(value) ? value : [];
  }
}
