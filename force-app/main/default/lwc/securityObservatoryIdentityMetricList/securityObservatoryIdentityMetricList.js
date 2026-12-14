import { api, LightningElement } from "lwc";

export default class SecurityObservatoryIdentityMetricList extends LightningElement {
  @api listDataId;
  @api metricsDataId;
  @api metricFamilyContextDataId;
  @api metricFamilyHelpDataId;
  @api metricFamilyHelpText;
  @api hideHelpControls = false;
  @api flattenSections = false;
  @api description;
  @api metricSections = [];

  openMetricSections = [];

  get decoratedMetricSections() {
    return this.normaliseArray(this.metricSections).map((section) => {
      const isOpen = this.isMetricSectionOpen(section.key);
      return {
        ...section,
        isOpen,
        toggleStateLabel: isOpen ? "Hide metrics" : "Show metrics"
      };
    });
  }

  get hasMetricSections() {
    return this.normaliseArray(this.metricSections).length > 0;
  }

  get showFlattenedMetrics() {
    return this.flattenSections && this.flatMetrics.length > 0;
  }

  get flatMetrics() {
    return this.normaliseArray(this.metricSections).reduce(
      (metrics, section) => [
        ...metrics,
        ...this.normaliseArray(section?.metrics)
      ],
      []
    );
  }

  get flatSectionKey() {
    return this.normaliseArray(this.metricSections)[0]?.key || "metrics";
  }

  get showMetricFamilyHelp() {
    return Boolean(this.metricFamilyHelpText);
  }

  toggleMetricSection(event) {
    const sectionKey = event.currentTarget?.dataset?.sectionKey;

    if (!sectionKey) {
      return;
    }

    const sections = new Set(this.openMetricSections);

    if (sections.has(sectionKey)) {
      sections.delete(sectionKey);
    } else {
      sections.add(sectionKey);
    }

    this.openMetricSections = Array.from(sections);
  }

  handleMetricSelect(event) {
    const metricKey = event.currentTarget?.dataset?.metricKey;

    if (!metricKey || event.currentTarget?.disabled) {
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

  isMetricSectionOpen(sectionKey) {
    return this.openMetricSections.includes(sectionKey);
  }

  normaliseArray(value) {
    return Array.isArray(value) ? value : [];
  }
}
