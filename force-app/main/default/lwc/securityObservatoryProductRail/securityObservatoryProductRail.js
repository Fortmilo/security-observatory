import { api, LightningElement } from "lwc";

const EXTERNAL_LINK_TARGET = "_blank";
const EXTERNAL_LINK_REL = "noopener noreferrer";

const PRODUCT_RAIL_ITEMS = [
  {
    key: "overview",
    label: "Overview",
    iconName: "utility:home",
    helperText: "Security posture summary."
  },
  {
    key: "projectInformation",
    label: "Project information",
    iconName: "utility:info",
    helperText: "Project context and repository."
  },
  {
    key: "follow",
    label: "Follow us on YouTube",
    iconName: "utility:share",
    helperText: "Fortmilo YouTube channel.",
    url: "https://www.youtube.com/@fortmilo"
  },
  {
    key: "sbsHomepage",
    label: "SBS homepage",
    iconName: "utility:new_window",
    helperText: "Salesforce Security Benchmark homepage.",
    url: "https://www.securitybenchmark.org/"
  },
  {
    key: "settings",
    label: "Settings",
    iconName: "utility:settings",
    helperText: "Operational setup and scan controls."
  }
];

export default class SecurityObservatoryProductRail extends LightningElement {
  @api activeItem;
  @api showSettings = false;

  isCollapsed = true;

  get railClass() {
    return this.isCollapsed
      ? "product-rail product-rail-collapsed"
      : "product-rail";
  }

  get ariaExpanded() {
    return this.isCollapsed ? "false" : "true";
  }

  get collapseToggleLabel() {
    return this.isCollapsed ? "Expand product rail" : "Collapse product rail";
  }

  get collapseToggleIconName() {
    return this.isCollapsed ? "utility:chevronright" : "utility:chevronleft";
  }

  get items() {
    return PRODUCT_RAIL_ITEMS.filter(
      (item) => item.key !== "settings" || this.showSettings === true
    ).map((item) => {
      const isActive = this.activeItem === item.key;
      const isExternal = Boolean(item.url) && !item.disabled;
      const classNames = ["product-rail-item"];

      if (isActive) {
        classNames.push("product-rail-item-active");
      }

      if (isExternal) {
        classNames.push("product-rail-item-external");
      }

      if (item.disabled) {
        classNames.push("product-rail-item-disabled");
      }

      return {
        ...item,
        ariaCurrent: isActive ? "page" : undefined,
        buttonClass: classNames.join(" "),
        dataId: `product-rail-item-${item.key}`,
        helperDataId: `product-rail-item-${item.key}-helper`,
        isExternal,
        rel: isExternal ? EXTERNAL_LINK_REL : undefined,
        target: isExternal ? EXTERNAL_LINK_TARGET : undefined,
        title: item.disabled ? `${item.label}: ${item.helperText}` : item.label
      };
    });
  }

  handleCollapseToggle() {
    this.isCollapsed = !this.isCollapsed;
  }

  handleItemSelect(event) {
    const itemKey = event.currentTarget?.dataset?.itemKey;
    const item = PRODUCT_RAIL_ITEMS.find((entry) => entry.key === itemKey);

    if (!item || item.disabled) {
      return;
    }

    this.dispatchEvent(
      new CustomEvent("productrailselect", {
        detail: {
          itemKey
        }
      })
    );
  }
}
