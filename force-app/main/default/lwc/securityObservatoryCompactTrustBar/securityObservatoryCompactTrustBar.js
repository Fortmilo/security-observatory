import { api, LightningElement } from "lwc";
import TIME_ZONE from "@salesforce/i18n/timeZone";

export default class SecurityObservatoryCompactTrustBar extends LightningElement {
  @api hasScan = false;
  @api scanId = "Not scanned yet";
  @api timestamp;
  @api timestampLabel = "Scan time";
  @api statusLabel = "Not captured";
  @api statusMeta = "Latest stored scan state.";
  @api statusHelpText;
  @api statusClass = "command-centre-status command-centre-status-default";
  @api evidenceHealthLabel = "Status unavailable";
  @api evidenceHealthMeta = "Evidence health is not available.";
  @api evidenceHealthClass =
    "dashboard-trust-state dashboard-trust-state-unknown";
  @api evidenceHealthHelpText;
  @api orgTypeLabel = "Org classification unavailable";
  @api orgTypeMeta =
    "Org classification is unavailable. Verify it outside the app before relying on this evidence.";
  @api orgTypeHelpText;
  @api orgTypeClass = "org-type-warning-caution";

  timeZone = TIME_ZONE;

  get hasTimestamp() {
    return this.hasScan && String(this.timestamp || "").trim().length > 0;
  }

  get showTimestampUnavailable() {
    return this.hasScan && !this.hasTimestamp;
  }

  get computedStatusClass() {
    return (
      this.statusClass || "command-centre-status command-centre-status-default"
    );
  }

  get computedEvidenceHealthClass() {
    return (
      this.evidenceHealthClass ||
      "dashboard-trust-state dashboard-trust-state-unknown"
    );
  }

  get computedOrgTypeClass() {
    return ["dashboard-trust-item", "org-type-warning", this.orgTypeClass]
      .filter(Boolean)
      .join(" ");
  }

  get computedStatusHelpText() {
    return this.statusHelpText || this.statusMeta;
  }

  get computedEvidenceHealthHelpText() {
    return this.evidenceHealthHelpText || this.evidenceHealthMeta;
  }

  get computedOrgTypeHelpText() {
    return this.orgTypeHelpText || this.orgTypeMeta;
  }
}
