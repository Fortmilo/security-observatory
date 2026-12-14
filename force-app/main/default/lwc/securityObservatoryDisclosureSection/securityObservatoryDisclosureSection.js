import { api, LightningElement } from "lwc";

export default class SecurityObservatoryDisclosureSection extends LightningElement {
  @api sectionKey;
  @api title;
  @api countLabel;
  @api stateBadge;
  @api helpText;
  @api showToggleState = false;
  @api actionLabel;
  @api actionAriaLabel;
  @api actionTitle;
  @api actionDisabled = false;
  @api actionDisabledText;

  _open = false;
  isHelpOpen = false;

  @api
  get open() {
    return this._open;
  }

  set open(value) {
    this._open = this.normaliseBoolean(value);
  }

  @api
  get defaultOpen() {
    return this._open;
  }

  set defaultOpen(value) {
    this._open = this.normaliseBoolean(value);
  }

  get isOpen() {
    return this._open;
  }

  get ariaExpanded() {
    return this.isOpen ? "true" : "false";
  }

  get chevronIconName() {
    return this.isOpen ? "utility:chevrondown" : "utility:chevronright";
  }

  get showToggleStateLabel() {
    return this.normaliseBoolean(this.showToggleState);
  }

  get toggleStateLabel() {
    return this.isOpen ? "Hide" : "Show";
  }

  get badgeLabel() {
    return this.stateBadge || this.countLabel;
  }

  get badgeClass() {
    return this.stateBadge
      ? "disclosure-badge disclosure-badge-state"
      : "disclosure-badge";
  }

  get showHelp() {
    return Boolean(this.helpText);
  }

  get showAction() {
    return Boolean(this.actionLabel);
  }

  get isActionDisabled() {
    return this.normaliseBoolean(this.actionDisabled);
  }

  get resolvedActionAriaLabel() {
    const actionLabel = this.actionAriaLabel || this.actionLabel;

    return this.isActionDisabled && this.actionDisabledText
      ? `${actionLabel}. ${this.actionDisabledText}`
      : actionLabel;
  }

  get resolvedActionTitle() {
    return (
      this.actionTitle ||
      (this.isActionDisabled
        ? this.actionDisabledText
        : this.actionAriaLabel || this.actionLabel)
    );
  }

  get showActionAssistiveText() {
    return Boolean(this.actionDisabledText);
  }

  get helpAriaExpanded() {
    return this.isHelpOpen ? "true" : "false";
  }

  handleToggle() {
    this._open = !this._open;
    this.dispatchEvent(
      new CustomEvent("sectiontoggle", {
        detail: {
          sectionKey: this.sectionKey,
          open: this._open
        }
      })
    );
  }

  @api
  focusToggle() {
    this.template.querySelector(".disclosure-toggle")?.focus();
  }

  handleHelpToggle() {
    this.isHelpOpen = !this.isHelpOpen;
  }

  handleAction() {
    if (this.isActionDisabled) {
      return;
    }

    this.dispatchEvent(
      new CustomEvent("sectionaction", {
        detail: {
          sectionKey: this.sectionKey
        }
      })
    );
  }

  normaliseBoolean(value) {
    return value === true || value === "true";
  }
}
