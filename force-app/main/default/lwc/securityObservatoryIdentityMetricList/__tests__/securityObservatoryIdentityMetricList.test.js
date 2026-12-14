import { createElement } from "lwc";
import SecurityObservatoryIdentityMetricList from "c/securityObservatoryIdentityMetricList";

const flushPromises = () => Promise.resolve().then(() => Promise.resolve());

function createComponent(overrides = {}) {
  const element = createElement("c-security-observatory-identity-metric-list", {
    is: SecurityObservatoryIdentityMetricList
  });

  Object.assign(element, {
    listDataId: "identity-access-content",
    metricsDataId: "identity-access-metrics",
    metricFamilyContextDataId: "identity-access-metric-family-context",
    metricFamilyHelpDataId: "identity-access-metric-family-help",
    metricFamilyHelpText: "Source: retained identity scanner metrics.",
    description: "User posture from the latest scan.",
    metricSections: [
      {
        key: "identityAccess-users",
        name: "Users",
        metricCountLabel: "1 metric",
        contentDataId: "identityAccess-users-content",
        description: "User metrics.",
        metrics: [
          {
            metricKey: "users.active_count",
            metricLabel: "Active Users",
            displayValue: "5",
            cssClass: "metric metric-low metric-selectable",
            isNotSelectable: false,
            hasFooterDisplay: false,
            hasHelpText: false
          }
        ]
      }
    ],
    ...overrides
  });

  document.body.appendChild(element);
  return element;
}

describe("c-security-observatory-identity-metric-list", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("keeps metric bodies closed until expanded and emits metric selections", async () => {
    const element = createComponent({
      metricSections: [
        {
          key: "identityAccess-users",
          name: "Users",
          metricCountLabel: "1 metric",
          contentDataId: "identityAccess-users-content",
          description: "User metrics.",
          metrics: [
            {
              metricKey: "users.active_count",
              metricLabel: "Active Users",
              displayValue: "5",
              cssClass:
                "metric metric-low metric-selectable metric-state-limited",
              isNotSelectable: false,
              hasFooterDisplay: false,
              hasHelpText: false,
              showEvidenceIcon: true,
              evidenceIconName: "utility:warning",
              evidenceStateLabel: "Limited",
              evidenceStateTitle: "Caller-visible records only"
            }
          ]
        }
      ]
    });
    const metricSelectHandler = jest.fn();
    element.addEventListener("metricselect", metricSelectHandler);
    await flushPromises();

    expect(
      element.shadowRoot.querySelector('[data-id="identityAccess-users"]')
    ).not.toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="identityAccess-users-content"]'
      )
    ).toBeNull();

    element.shadowRoot
      .querySelector('[data-section-key="identityAccess-users"]')
      .click();
    await flushPromises();

    const metricButton = element.shadowRoot.querySelector(
      'button[data-metric-key="users.active_count"]'
    );

    expect(
      element.shadowRoot.querySelector(
        '[data-id="identityAccess-users-content"]'
      )
    ).not.toBeNull();
    expect(metricButton).not.toBeNull();
    expect(metricButton.querySelector("lightning-icon").iconName).toBe(
      "utility:chevronright"
    );
    expect(metricButton.querySelector(".metric-state-icon").iconName).toBe(
      "utility:warning"
    );
    expect(metricButton.textContent).not.toContain("Observed");

    metricButton.click();

    expect(metricSelectHandler).toHaveBeenCalledWith(
      expect.objectContaining({
        detail: {
          metricKey: "users.active_count"
        }
      })
    );
  });

  it("renders a sectioned zero Limited metric as a static warning-icon card", async () => {
    const element = createComponent({
      metricSections: [
        {
          key: "identityAccess-users",
          name: "Users",
          metricCountLabel: "1 metric",
          contentDataId: "identityAccess-users-content",
          description: "User metrics.",
          metrics: [
            {
              metricKey: "users.active_count",
              metricLabel: "Active Users",
              displayValue: "0",
              cssClass: "metric metric-none metric-state-limited",
              isNotSelectable: true,
              hasFooterDisplay: false,
              hasHelpText: false,
              showEvidenceIcon: true,
              evidenceIconName: "utility:warning",
              evidenceStateLabel: "Limited",
              evidenceStateTitle: "Caller-visible records only"
            }
          ]
        }
      ]
    });
    await flushPromises();

    element.shadowRoot
      .querySelector('[data-section-key="identityAccess-users"]')
      .click();
    await flushPromises();

    const metricDisplay = element.shadowRoot.querySelector(
      '[data-metric-key="users.active_count"]'
    );

    expect(metricDisplay.tagName).toBe("DIV");
    expect(metricDisplay.querySelector(".metric-state-icon").iconName).toBe(
      "utility:warning"
    );
    expect(
      metricDisplay.querySelector(
        'lightning-icon[icon-name="utility:chevronright"]'
      )
    ).toBeNull();
    expect(metricDisplay.querySelector("button")).toBeNull();
  });

  it("renders flattened metric sections without a duplicate section toggle", async () => {
    const element = createComponent({
      flattenSections: true
    });
    const metricSelectHandler = jest.fn();
    element.addEventListener("metricselect", metricSelectHandler);
    await flushPromises();

    expect(
      element.shadowRoot.querySelector(
        '[data-section-key="identityAccess-users"]'
      )
    ).not.toBeNull();
    expect(
      element.shadowRoot.querySelector(".metric-section-toggle")
    ).toBeNull();

    const metricButton = element.shadowRoot.querySelector(
      'button[data-metric-key="users.active_count"]'
    );

    expect(metricButton).not.toBeNull();
    metricButton.click();

    expect(metricSelectHandler).toHaveBeenCalledWith(
      expect.objectContaining({
        detail: {
          metricKey: "users.active_count"
        }
      })
    );
  });

  it("renders a positive aggregate-only metric as a quiet static card", async () => {
    const aggregateOnlyMessage =
      "Aggregate count only; no safe detail rows were retained for this scan.";
    const element = createComponent({
      flattenSections: true,
      metricSections: [
        {
          key: "identityAccess-users",
          name: "Users",
          metricCountLabel: "1 metric",
          contentDataId: "identityAccess-users-content",
          description: "User metrics.",
          metrics: [
            {
              metricKey: "users.inactive_count",
              metricLabel: "Inactive Users",
              displayValue: "3",
              cssClass: "metric metric-low",
              isNotSelectable: true,
              hasFooterDisplay: true,
              showAggregateOnlyMessage: false,
              aggregateOnlyMessage,
              hasHelpText: false
            }
          ]
        }
      ]
    });
    const metricSelectHandler = jest.fn();
    element.addEventListener("metricselect", metricSelectHandler);
    await flushPromises();

    const metricDisplay = element.shadowRoot.querySelector(
      '[data-metric-key="users.inactive_count"]'
    );

    expect(metricDisplay).not.toBeNull();
    expect(metricDisplay.tagName).toBe("DIV");
    expect(metricDisplay.getAttribute("role")).toBeNull();
    expect(metricDisplay.getAttribute("tabindex")).toBeNull();
    expect(metricDisplay.textContent).not.toContain(aggregateOnlyMessage);
    expect(
      metricDisplay.querySelector(
        'lightning-icon[icon-name="utility:chevronright"]'
      )
    ).toBeNull();

    metricDisplay.click();

    expect(metricSelectHandler).not.toHaveBeenCalled();
  });

  it("keeps a zero safe-detail metric disabled without dispatching a selection", async () => {
    const element = createComponent({
      flattenSections: true,
      metricSections: [
        {
          key: "identityAccess-identity",
          name: "Identity",
          metricCountLabel: "1 metric",
          contentDataId: "identityAccess-identity-content",
          description: "Identity metrics.",
          metrics: [
            {
              metricKey: "identity.mfa_sensitive_permission_count",
              metricLabel: "Sensitive Permission Grants",
              displayValue: "0",
              cssClass: "metric metric-none",
              isNotSelectable: true,
              hasFooterDisplay: false,
              hasHelpText: false
            }
          ]
        }
      ]
    });
    const metricSelectHandler = jest.fn();
    element.addEventListener("metricselect", metricSelectHandler);
    await flushPromises();

    const metricDisplay = element.shadowRoot.querySelector(
      '[data-metric-key="identity.mfa_sensitive_permission_count"]'
    );

    expect(metricDisplay).not.toBeNull();
    expect(metricDisplay.tagName).toBe("DIV");
    expect(metricDisplay.getAttribute("role")).toBeNull();
    expect(metricDisplay.getAttribute("tabindex")).toBeNull();
    expect(metricDisplay.textContent).not.toContain("None found");
    expect(metricDisplay.querySelector("lightning-icon")).toBeNull();

    metricDisplay.click();

    expect(metricSelectHandler).not.toHaveBeenCalled();
  });

  it.each([
    ["limited", "utility:warning", "7"],
    ["unavailable", "utility:error", "\u2014"],
    ["not-assessed", "utility:dash", "\u2014"]
  ])(
    "renders the %s exception as a static icon state",
    async (_state, iconName, displayValue) => {
      const element = createComponent({
        flattenSections: true,
        metricSections: [
          {
            key: "identityAccess-state",
            metrics: [
              {
                metricKey: `identity.${_state}`,
                metricLabel: "Evidence state",
                displayValue,
                cssClass: `metric metric-state-${_state}`,
                isNotSelectable: true,
                showEvidenceIcon: true,
                evidenceIconName: iconName,
                evidenceStateLabel: _state,
                evidenceStateTitle: "Underlying caveat remains available"
              }
            ]
          }
        ]
      });
      await flushPromises();

      const card = element.shadowRoot.querySelector("[data-metric-key]");
      expect(card.tagName).toBe("DIV");
      expect(card.textContent).toContain(displayValue);
      expect(card.querySelector("lightning-icon").iconName).toBe(iconName);
      expect(card.querySelector("button")).toBeNull();
    }
  );

  it("renders no button anywhere in an isNotSelectable metric article", async () => {
    const element = createComponent({
      flattenSections: true,
      metricSections: [
        {
          key: "permissionsDataExposure-apiaccess",
          name: "API access",
          metricCountLabel: "1 metric",
          contentDataId: "permissionsDataExposure-apiaccess-content",
          description: "API access metrics.",
          metrics: [
            {
              metricKey: "api_access.users_with_api_enabled_count",
              metricLabel: "API Enabled Users",
              displayValue: "6",
              cssClass: "metric metric-high",
              isNotSelectable: true,
              hasFooterDisplay: true,
              showAggregateOnlyMessage: true,
              aggregateOnlyMessage:
                "Not assessed — no structured source status was retained.",
              hasHelpText: false
            }
          ]
        }
      ]
    });
    await flushPromises();

    const metricDisplay = element.shadowRoot.querySelector(
      '[data-metric-key="api_access.users_with_api_enabled_count"]'
    );
    const metricArticle = metricDisplay?.closest("article");

    expect(metricDisplay).not.toBeNull();
    expect(metricDisplay.tagName).toBe("DIV");
    expect(metricArticle).not.toBeNull();
    expect(metricArticle.querySelector("button")).toBeNull();
  });
});
