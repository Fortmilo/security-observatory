import { sanitiseIpPayload } from "c/socDashboardExportUtils";
import { api, LightningElement } from "lwc";

export default class SecurityObservatorySourceDetailModal extends LightningElement {
  _source;

  @api
  get source() {
    return this._source;
  }

  set source(value) {
    this._source = sanitiseIpPayload(value);
  }
  _relatedAsset;

  @api
  get relatedAsset() {
    return this._relatedAsset;
  }

  set relatedAsset(value) {
    this._relatedAsset = sanitiseIpPayload(value);
  }
  _relatedUsages = [];

  @api
  get relatedUsages() {
    return this._relatedUsages;
  }

  set relatedUsages(value) {
    this._relatedUsages = sanitiseIpPayload(value);
  }
  _helpText;

  @api
  get helpText() {
    return this._helpText;
  }

  set helpText(value) {
    this._helpText = sanitiseIpPayload(value);
  }

  get sourceName() {
    return this.source?.sourceNameDisplay || "Source";
  }

  get linkedAssetName() {
    return this.source?.linkedAssetNameDisplay || "No linked asset";
  }

  get sourceType() {
    return this.source?.sourceTypeDisplay || "Source";
  }

  get sourceObjectLabel() {
    return this.source?.sourceObjectLabel || "Not captured";
  }

  get sourceStatus() {
    return (
      this.source?.sourceStatusDisplay ||
      "Not assessed \u2014 source status was not retained."
    );
  }

  get evidenceStateLabel() {
    return (
      this.source?.evidenceStateLabel ||
      "Not assessed \u2014 no structured source status was retained."
    );
  }

  get evidenceStateClass() {
    return (
      this.source?.evidenceStateClass ||
      "metric-evidence-state metric-evidence-state-unknown"
    );
  }

  get evidenceStateCaveat() {
    return (
      this.source?.evidenceStateCaveat ||
      "Evidence unavailable: verified retained output for this source. Next action: review the selected scan status and source access, then rerun the complete scan."
    );
  }

  get showEvidenceState() {
    return this.source?.showEvidenceState !== false;
  }

  get provenanceWarning() {
    return this.source?.provenanceWarning || "";
  }

  get showProvenanceWarning() {
    return Boolean(this.provenanceWarning);
  }

  get sourceOrg() {
    return this.source?.sourceOrgDisplay || "Current org";
  }

  get lastSeen() {
    return this.source?.lastSeenDisplay || "Not captured";
  }

  get hasRelatedAsset() {
    return Boolean(this.relatedAsset);
  }

  get usages() {
    return Array.isArray(this.relatedUsages) ? this.relatedUsages : [];
  }

  get hasRelatedUsages() {
    return this.usages.length > 0;
  }

  handleClose() {
    this.dispatchEvent(new CustomEvent("close"));
  }
}
