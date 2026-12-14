import { sanitiseIpPayload } from "c/socDashboardExportUtils";
import { api, LightningElement } from "lwc";

const DEFAULT_EVIDENCE_GAPS = [
  "Not assessed \u2014 permitted-users policy, credential rotation, callback posture and IP relaxation are not evaluated in this slice. Review the relevant application policy in Salesforce Setup.",
  "Related findings are matched from retained dashboard evidence and may be incomplete where asset linkage is unavailable. Review linked source rows before relying on the correlation.",
  "No confident low-risk state is assigned from incomplete OAuth policy inputs."
];

const SHELL_ASSET_NOT_LOADED = "Not loaded in this view";
const SHELL_ASSET_CONTEXT_AVAILABLE =
  "Available from retained asset context when loaded";

export default class SecurityObservatoryConnectedAppEvidencePassport extends LightningElement {
  _app;

  @api
  get app() {
    return this._app;
  }

  set app(value) {
    this._app = sanitiseIpPayload(value);
  }
  _asset;

  @api
  get asset() {
    return this._asset;
  }

  set asset(value) {
    this._asset = sanitiseIpPayload(value);
  }
  _sources = [];

  @api
  get sources() {
    return this._sources;
  }

  set sources(value) {
    this._sources = sanitiseIpPayload(value);
  }
  _usages = [];

  @api
  get usages() {
    return this._usages;
  }

  set usages(value) {
    this._usages = sanitiseIpPayload(value);
  }
  _findings = [];

  @api
  get findings() {
    return this._findings;
  }

  set findings(value) {
    this._findings = sanitiseIpPayload(value);
  }
  _evidenceGaps = [];

  @api
  get evidenceGaps() {
    return this._evidenceGaps;
  }

  set evidenceGaps(value) {
    this._evidenceGaps = sanitiseIpPayload(value);
  }
  _helpText;

  @api
  get helpText() {
    return this._helpText;
  }

  set helpText(value) {
    this._helpText = sanitiseIpPayload(value);
  }

  get passportTitle() {
    return this.app?.passportTitle || "Connected App Evidence Passport";
  }

  get appName() {
    return this.app?.appName || this.asset?.name || "Connected App";
  }

  get sourceName() {
    return this.app?.sourceName || this.appName;
  }

  get sourceType() {
    return this.app?.sourceType || "Connected App";
  }

  get sourceObject() {
    return this.app?.sourceObject || "Connected App";
  }

  get sourceStatus() {
    return (
      this.app?.sourceStatus ||
      this.asset?.assetStatus ||
      "Not assessed \u2014 source status was not retained."
    );
  }

  get lastObserved() {
    return this.app?.lastObserved || "Not captured";
  }

  get sourceOrg() {
    return this.app?.sourceOrg || "Current org";
  }

  get evidenceState() {
    return (
      this.app?.evidenceState ||
      "Not assessed \u2014 no structured evidence state was retained."
    );
  }

  get nativeReference() {
    return this.app?.nativeReference || "No native setup link is available.";
  }

  get isShellAsset() {
    return this.asset?.isRetainedAssetShell === true;
  }

  get purpose() {
    if (this.isShellAsset) {
      return SHELL_ASSET_NOT_LOADED;
    }
    return this.asset?.purposeDisplay || "Not captured";
  }

  get reviewStatus() {
    if (this.isShellAsset) {
      return SHELL_ASSET_NOT_LOADED;
    }
    return this.asset?.reviewStatusDisplay || "Not reviewed";
  }

  get lastReviewedDate() {
    if (this.isShellAsset) {
      return SHELL_ASSET_NOT_LOADED;
    }
    return this.asset?.lastReviewedDateDisplay || "Not captured";
  }

  get businessOwner() {
    if (this.isShellAsset) {
      return SHELL_ASSET_CONTEXT_AVAILABLE;
    }
    return this.asset?.businessOwnerDisplay || "Not assigned";
  }

  get technicalOwner() {
    if (this.isShellAsset) {
      return SHELL_ASSET_CONTEXT_AVAILABLE;
    }
    return this.asset?.technicalOwnerDisplay || "Not assigned";
  }

  get retainedGrantSummary() {
    if (this.app?.retainedGrantSummary) {
      return this.app.retainedGrantSummary;
    }

    const count = this.usageRows.length;
    return count > 0
      ? `${count} retained OAuth ${count === 1 ? "row" : "rows"} requiring review`
      : "Not assessed \u2014 no safe OAuth rows were retained for this app.";
  }

  get principalSummary() {
    if (this.app?.principalSummary) {
      return this.app.principalSummary;
    }

    const principalCount = new Set(
      this.usageRows
        .map((usage) => String(usage?.usageUserDisplay || "").trim())
        .filter(
          (value) =>
            value &&
            !["unknown user", "not captured"].includes(value.toLowerCase())
        )
    ).size;

    return principalCount > 0
      ? `${principalCount} retained ${principalCount === 1 ? "principal/user" : "principals/users"}`
      : "Not assessed \u2014 no safe principal or user rows were retained for this app.";
  }

  get inactiveAssociationSummary() {
    return "Not assessed \u2014 no structured per-app inactive or frozen-user OAuth association result was retained.";
  }

  get governanceRotationSummary() {
    if (this.app?.governanceRotationSummary) {
      return this.app.governanceRotationSummary;
    }

    return this.isShellAsset
      ? "Not assessed \u2014 governance context was not loaded and credential rotation posture is not collected."
      : "Linked governance context is shown where retained; credential rotation posture is not collected.";
  }

  get sourceBoundarySummary() {
    return (
      this.app?.sourceBoundarySummary ||
      `${this.sourceStatus}; ${this.evidenceState}`
    );
  }

  get sourceBoundaryAction() {
    return (
      this.app?.sourceBoundaryAction ||
      "Review the linked source rows and application configuration in Salesforce Setup before relying on unavailable evidence."
    );
  }

  get credentialUsabilityBoundary() {
    return "Authorisation evidence shows observed usage; review current access in Salesforce Setup.";
  }

  get sourceRows() {
    return Array.isArray(this.sources) ? this.sources : [];
  }

  get hasSources() {
    return this.sourceRows.length > 0;
  }

  get usageRows() {
    return Array.isArray(this.usages) ? this.usages : [];
  }

  get hasUsages() {
    return this.usageRows.length > 0;
  }

  get findingRows() {
    return Array.isArray(this.findings) ? this.findings : [];
  }

  get hasFindings() {
    return this.findingRows.length > 0;
  }

  get gapRows() {
    const gaps =
      Array.isArray(this.evidenceGaps) && this.evidenceGaps.length > 0
        ? this.evidenceGaps
        : DEFAULT_EVIDENCE_GAPS;

    return gaps.map((gap, index) => ({
      key: `gap-${index}`,
      label: gap
    }));
  }

  handleClose() {
    this.dispatchEvent(new CustomEvent("close"));
  }
}
