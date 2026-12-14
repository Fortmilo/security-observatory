import { createElement } from "lwc";
import { readFileSync } from "fs";
import { join } from "path";
import SecurityObservatoryIdentityAccessTab from "c/securityObservatoryIdentityAccessTab";

const flushPromises = () => Promise.resolve().then(() => Promise.resolve());

function metricSection(key, name, metricKey, metricLabel = "Metric") {
  return {
    key,
    name,
    metricCountLabel: "1 metric",
    contentDataId: `${key}-content`,
    metrics: [
      {
        metricKey,
        metricLabel,
        displayValue: "1",
        cssClass: "metric metric-high metric-selectable",
        isNotSelectable: false,
        hasFooterDisplay: false,
        hasHelpText: false
      }
    ]
  };
}

function createComponent(overrides = {}) {
  const element = createElement("c-security-observatory-identity-access-tab", {
    is: SecurityObservatoryIdentityAccessTab
  });

  Object.assign(element, {
    userExposureMetricSections: [
      metricSection("identityAccess-users", "Users", "users.active_count")
    ],
    apiEnabledMetricSections: [
      metricSection(
        "permissionsDataExposure-apienabled",
        "API Enabled",
        "api_access.enabled_user_count",
        "API Enabled users"
      )
    ],
    oauthUserExposureMetricSections: [
      metricSection(
        "identityAccess-oauthuserexposure",
        "OAuth user exposure",
        "oauth.inactive_user_authorized_user_count",
        "Inactive user OAuth exposure"
      )
    ],
    permissionDataAccessMetricSections: [
      metricSection(
        "permissionsDataExposure-permissionsets",
        "Permission Sets",
        "permission_risk.high_risk_permission_set_assignment_count",
        "High-risk permission set assignments"
      )
    ],
    identityAccessMetricFamilyHelpText: "Source: retained identity metrics.",
    permissionsDataExposureMetricFamilyHelpText:
      "Source: retained permission and data exposure metrics.",
    oauthUserExposureMetricFamilyHelpText:
      "Source: retained OAuth user exposure metrics.",
    livePosturePanelHelpText: "Live posture help.",
    livePostureCardFamilyHelpText: "Live posture cards help.",
    livePostureStatusLabel: "Not loaded",
    livePostureStatusClass: "status",
    automatedFreezeAuditSectionLabel:
      "User freeze audit events (Automated Process user)",
    automatedFreezeAuditHelpText: "Automated freeze help.",
    automatedFreezeAuditStatusLabel: "Not loaded",
    automatedFreezeAuditStatusClass: "status",
    automatedFreezeAuditCaveatMessage: "No raw audit rows are stored.",
    ...overrides
  });

  document.body.appendChild(element);
  return element;
}

describe("c-security-observatory-identity-access-tab", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("renders Identity and Access first paint as closed disclosure sections", async () => {
    const element = createComponent();
    await flushPromises();

    const sections = [
      {
        dataId: "identity-section-user-exposure",
        title: "Users, identity, sessions and logins"
      },
      {
        dataId: "identity-section-api-enabled",
        title: "API access"
      },
      {
        dataId: "identity-section-oauth-user-exposure",
        title: "OAuth authorisations"
      },
      {
        dataId: "identity-section-permission-data-access-risk",
        title: "Permissions and data access"
      }
    ].map(({ dataId, title }) => ({
      section: element.shadowRoot.querySelector(`[data-id="${dataId}"]`),
      title
    }));

    expect(
      element.shadowRoot.querySelector('[data-id="identity-access-intro"]')
    ).not.toBeNull();
    expect(element.shadowRoot.querySelector("h2")).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="identity-live-posture-zone"] h3'
      ).textContent
    ).toBe("Current live posture");
    expect(
      Array.from(element.shadowRoot.querySelectorAll(".label")).some(
        (label) => label.textContent.trim() === "Selected scan evidence"
      )
    ).toBe(false);
    sections.forEach(({ section, title }) => {
      expect(section).not.toBeNull();
      expect(section.open).toBe(false);
      expect(
        section.shadowRoot.querySelector('[data-id="disclosure-help"]')
      ).toBeNull();
      expect(section.shadowRoot.textContent).toContain(title);
      expect(
        section.shadowRoot.querySelector(".disclosure-chevron")
      ).not.toBeNull();
      expect(
        section.shadowRoot
          .querySelector('[data-id="disclosure-badge"]')
          .textContent.trim()
      ).toBe("1 metric");
    });
    expect(
      element.shadowRoot.querySelector('[data-id="identity-access-content"]')
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="permissions-data-exposure-content"]'
      )
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="identity-section-origin-availability-advisory"]'
      )
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="identity-origin-availability-advisory"]'
      )
    ).toBeNull();
  });

  it.each([
    ["Completed", ""],
    ["Running", "Started"],
    ["Queued", "Started"],
    ["Failed", "Ended"],
    ["Failed", "Scan date"],
    ["Completed with warnings", ""]
  ])(
    "#172 renders the latest checkpoint as %s using %s time",
    async (status, timestampLabel) => {
      const element = createComponent({
        selectedScanReference: "SCAN-000006",
        selectedScanTimestamp: "02/10/2026, 21:42",
        latestScanStatusLabel: status,
        latestScanTimestampLabel: timestampLabel,
        livePostureTimestamp: "03/10/2026, 10:14"
      });
      await flushPromises();
      const zone = element.shadowRoot.querySelector(
        '[data-id="selected-scan-evidence-zone"]'
      );
      expect(zone.getAttribute("aria-label")).toBe("Latest scan evidence");
      expect(zone.querySelector("h3").textContent).toBe("Latest scan evidence");
      expect(
        zone
          .querySelector('[data-id="selected-scan-reference"]')
          .textContent.replace(/\s+/gu, " ")
          .trim()
      ).toBe(
        `SCAN-000006 · ${status} · ${timestampLabel ? `${timestampLabel} ` : ""}02/10/2026, 21:42`
      );
      expect(
        zone
          .querySelector('[data-id="latest-scan-explanation"]')
          .textContent.replace(/\s+/gu, " ")
          .trim()
      ).toBe(
        "Retained checkpoint from the latest scan — not live data or cumulative history."
      );
      expect(zone.textContent).not.toContain("Positive counts");
      expect(
        element.shadowRoot.querySelector('[data-id="identity-access-intro"]')
          .textContent
      ).toContain("latest scan");
      expect(element.shadowRoot.textContent).not.toContain(
        "Selected scan evidence"
      );
      expect(
        element.shadowRoot.querySelector(
          '[data-id="identity-live-posture-zone"] h3'
        ).textContent
      ).toBe("Current live posture");
      expect(
        element.shadowRoot.querySelector(
          '[data-id="identity-live-posture-timestamp"]'
        ).textContent
      ).toContain("Checked 03/10/2026, 10:14.");
    }
  );

  it("#172 keeps missing checkpoint values explicit", async () => {
    const element = createComponent();
    await flushPromises();
    expect(
      element.shadowRoot
        .querySelector('[data-id="selected-scan-reference"]')
        .textContent.replace(/\s+/gu, " ")
        .trim()
    ).toBe("Not captured · Not captured · Time not captured");
  });

  it("emits section, metric, live posture and refresh events after expansion", async () => {
    const element = createComponent({
      canShowAutomatedFreezeAuditSection: true,
      automatedFreezeAuditRows: [
        {
          rowKey: "row-1",
          observedAtDisplay: "22/05/2026, 15:05",
          user: "Automated Process",
          action: "Froze user account for Example User",
          section: "Manage Users"
        }
      ],
      livePostureCards: [
        {
          key: "active-sessions",
          cardClass:
            "live-posture-card live-posture-high live-posture-card-interactive",
          windowLabel: "Now",
          label: "Active Sessions Now",
          badgeClass: "severity-badge severity-high",
          statusLabel: "Observed",
          isInteractive: true,
          buttonClass: "live-posture-card-button",
          bodyClass:
            "live-posture-card-body live-posture-card-body-interactive",
          displayValue: "3",
          summary: "Active sessions.",
          hasWarning: false
        },
        {
          key: "live.logins.failed_24h",
          cardClass:
            "live-posture-card live-posture-unavailable live-posture-card-unavailable",
          windowLabel: "Now",
          label: "Failed Logins",
          badgeClass: "severity-badge severity-none",
          statusLabel: "Unavailable",
          isInteractive: false,
          buttonClass: "live-posture-card-button",
          bodyClass: "live-posture-card-body",
          displayValue: "Unavailable",
          summary: "Source could not be read right now.",
          hasWarning: true,
          isAvailable: false,
          warning: "Live login posture is temporarily unavailable."
        }
      ]
    });
    const sectionHandler = jest.fn();
    const metricHandler = jest.fn();
    const liveHandler = jest.fn();
    const refreshHandler = jest.fn();
    element.addEventListener("identitysectiontoggle", sectionHandler);
    element.addEventListener("metricselect", metricHandler);
    element.addEventListener("livepostureselect", liveHandler);
    element.addEventListener("automatedfreezerefresh", refreshHandler);
    await flushPromises();

    element.shadowRoot
      .querySelector('[data-id="identity-section-user-exposure"]')
      .shadowRoot.querySelector("button")
      .click();
    await flushPromises();

    const expandedIdentitySection = element.shadowRoot.querySelector(
      '[data-id="identity-section-user-exposure"]'
    );
    expect(expandedIdentitySection.open).toBe(true);
    expect(
      expandedIdentitySection.shadowRoot.querySelector(".disclosure-chevron")
        .iconName
    ).toBe("utility:chevrondown");
    expect(
      expandedIdentitySection.shadowRoot.querySelector(
        '[data-id="disclosure-badge"]'
      )
    ).not.toBeNull();
    expect(sectionHandler).toHaveBeenCalledWith(
      expect.objectContaining({
        detail: {
          sectionKey: "userExposure",
          open: true
        }
      })
    );
    expect(
      element.shadowRoot.querySelector('[data-id="live-posture-panel"]')
    ).not.toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="live-posture-card-family-help"]'
      )
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="automated-freeze-audit-table"]'
      )
    ).not.toBeNull();

    const interactiveCard = element.shadowRoot.querySelector(
      '[data-id="active-sessions"]'
    );
    const interactiveButton = element.shadowRoot.querySelector(
      'button[data-card-key="active-sessions"]'
    );
    const unavailableCard = element.shadowRoot.querySelector(
      '[data-id="live.logins.failed_24h"]'
    );
    const unavailableSummary = element.shadowRoot.querySelector(
      '[data-id="live-posture-unavailable-summary"]'
    );

    expect(interactiveCard.classList).toContain(
      "live-posture-card-interactive"
    );
    expect(interactiveButton.classList).toContain("live-posture-card-button");
    expect(interactiveButton.classList).not.toContain("live-posture-button");
    expect(
      interactiveButton.querySelector(".live-posture-card-header")
    ).not.toBeNull();
    expect(interactiveButton.textContent).toContain("Active Sessions Now");
    expect(
      interactiveButton.querySelector(".live-posture-card-body-interactive")
    ).not.toBeNull();
    expect(unavailableCard).toBeNull();
    expect(unavailableSummary).not.toBeNull();
    expect(unavailableSummary.textContent).toContain(
      "1 of 2 live checks could not be queried safely right now."
    );
    expect(unavailableSummary.textContent).toContain(
      "Failed Logins: Live login posture is temporarily unavailable."
    );
    expect(
      element.shadowRoot.querySelector(
        'button[data-card-key="live.logins.failed_24h"]'
      )
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="automated-freeze-audit-panel"]'
      ).textContent
    ).toContain("User freeze audit events (Automated Process user)");
    expect(
      element.shadowRoot.querySelector(
        '[data-id="automated-freeze-audit-caveat"]'
      )
    ).toBeNull();

    interactiveButton.click();
    element.shadowRoot
      .querySelector('[data-id="automated-freeze-refresh-button"]')
      .click();

    expect(liveHandler).toHaveBeenCalledWith(
      expect.objectContaining({
        detail: {
          cardKey: "active-sessions"
        }
      })
    );
    expect(refreshHandler).toHaveBeenCalled();

    const identityMetricList = Array.from(
      element.shadowRoot.querySelectorAll(
        "c-security-observatory-identity-metric-list"
      )
    ).find((metricList) =>
      metricList.shadowRoot.querySelector('[data-id="identityAccess-users"]')
    );

    identityMetricList.shadowRoot
      .querySelector('[data-id="identityAccess-users"] button')
      .click();
    await flushPromises();
    identityMetricList.shadowRoot
      .querySelector('button[data-metric-key="users.active_count"]')
      .click();

    expect(metricHandler).toHaveBeenCalledWith(
      expect.objectContaining({
        detail: {
          metricKey: "users.active_count"
        }
      })
    );
  });

  it("keeps clickable and static live posture cards on the same full-card geometry", async () => {
    const element = createComponent({
      livePostureCards: [
        {
          key: "active-sessions",
          cardClass: "live-posture-card live-posture-card-interactive",
          windowLabel: "Now",
          label: "Active Sessions Now",
          isInteractive: true,
          buttonClass: "live-posture-card-button",
          bodyClass:
            "live-posture-card-body live-posture-card-body-interactive",
          displayValue: "3",
          summary: "Active sessions.",
          showStateIcon: false,
          hasWarning: false
        },
        {
          key: "delegated-admin",
          cardClass: "live-posture-card",
          windowLabel: "Now",
          label: "Delegated Admin Access",
          isInteractive: false,
          bodyClass: "live-posture-card-body",
          displayValue: "0",
          summary: "No matching users.",
          showStateIcon: false,
          hasWarning: false
        }
      ]
    });
    await flushPromises();

    const interactiveCard = element.shadowRoot.querySelector(
      '[data-id="active-sessions"]'
    );
    const interactiveButton = interactiveCard.querySelector("button");
    const staticCard = element.shadowRoot.querySelector(
      '[data-id="delegated-admin"]'
    );
    const staticContent = staticCard.querySelector(
      ".live-posture-card-content"
    );

    expect(interactiveCard.children).toHaveLength(1);
    expect(
      interactiveButton.querySelector(".live-posture-card-header")
    ).not.toBeNull();
    expect(
      interactiveButton.querySelector(".live-posture-card-body")
    ).not.toBeNull();
    expect(
      Array.from(interactiveButton.querySelectorAll("lightning-icon")).some(
        (icon) => icon.iconName === "utility:chevronright"
      )
    ).toBe(true);
    expect(staticCard.children).toHaveLength(1);
    expect(
      staticContent.querySelector(".live-posture-card-header")
    ).not.toBeNull();
    expect(
      staticContent.querySelector(".live-posture-card-body")
    ).not.toBeNull();
    expect(staticCard.querySelector("button")).toBeNull();
    expect(
      Array.from(staticCard.querySelectorAll("lightning-icon")).find(
        (icon) => icon.iconName === "utility:chevronright"
      )
    ).toBeUndefined();
  });

  it.each([
    {
      key: "live.certificates.expiring_24h",
      label: "Certificates Expiring Next 24 Hours",
      warning:
        "Bounded certificate evidence found no certificates expiring in the next 24 hours."
    },
    {
      key: "live.licences.pressure_now",
      label: "Immediate Licence Pressure",
      warning:
        "Licence coverage is partial; zero immediate pressure is confirmed in the evaluated licences."
    },
    {
      key: "live.api.api_enabled_users_now",
      label: "API-Enabled Active Users",
      warning: "Profile checks unavailable for 3 of 7 active users."
    },
    {
      key: "live.identity.high_risk_permission_users_now",
      label: "High-Risk Permission Users",
      warning: "Profile checks unavailable for 3 of 7 active users."
    },
    {
      key: "live.setup.sensitive_changes_24h",
      label: "Sensitive Setup Changes",
      warning:
        "Bounded evidence: 1,000 of 2,046 Setup Audit Trail entries were evaluated."
    }
  ])(
    "discloses limited zero-value evidence for $key",
    async ({ key, label, warning }) => {
      const element = createComponent({
        livePostureCards: [
          {
            key,
            label,
            windowLabel: "Current",
            displayValue: "0",
            countValue: 0,
            summary: "Original compact-card summary.",
            warning,
            warningInfoText: warning,
            hasWarning: true,
            hideExplanationOnCard: true,
            isAvailable: true,
            isInteractive: false,
            showStateIcon: true,
            stateIconName: "utility:warning",
            cardClass: "live-posture-card",
            bodyClass: "live-posture-card-body"
          }
        ]
      });
      await flushPromises();

      const card = element.shadowRoot.querySelector('[data-id="' + key + '"]');
      const helptext = card.querySelector(
        '[data-id="live-posture-warning-helptext"]'
      );

      expect(card.querySelector("h4").textContent).toBe(label);
      expect(card.querySelector(".live-posture-value").textContent).toBe("0");
      expect(card.querySelector("button")).toBeNull();
      expect(card.querySelector(".live-posture-summary")).toBeNull();
      expect(card.querySelector(".comparison-inline-note")).toBeNull();
      expect(card.querySelector("button")).toBeNull();
      expect(card.querySelector("details")).toBeNull();
      expect(helptext.tagName).toBe("LIGHTNING-HELPTEXT");
      expect(helptext.content).toBe(warning);
      expect(helptext.alternativeText).toBe("Show warning details");
      expect(
        card.querySelector(".live-posture-value-actions").contains(helptext)
      ).toBe(true);
      expect(
        card.querySelector(".live-posture-value-actions lightning-icon")
          .iconName
      ).toBe("utility:warning");
      expect(
        element.shadowRoot.querySelector(
          '[data-id="live-posture-unavailable-summary"]'
        )
      ).toBeNull();
    }
  );

  it("keeps all 13 first-paint cards compact and exposes static warnings through helptext", async () => {
    const catalogue = [
      ["live.sessions.active_now", "Active Sessions Now"],
      ["live.sessions.admin_now", "Admin Sessions Now"],
      [
        "live.sessions.inactive_user_now",
        "Inactive Users With Active Sessions"
      ],
      ["live.users.frozen_now", "Frozen Users Now"],
      ["live.users.locked_now", "Locked Users Now"],
      ["live.logins.failed_24h", "Failed Logins"],
      ["live.setup.sensitive_changes_24h", "Sensitive Setup Changes"],
      ["live.certificates.expiring_24h", "Certificates Expiring Next 24 Hours"],
      ["live.certificates.expired_today", "Certificates Expired As Of Today"],
      ["live.licences.pressure_now", "Immediate Licence Pressure"],
      ["live.api.api_enabled_users_now", "API-Enabled Active Users"],
      [
        "live.identity.high_risk_permission_users_now",
        "High-Risk Permission Users"
      ],
      ["live.identity.delegated_admin_active_now", "Delegated Admin Access"]
    ];
    const livePostureCards = catalogue.map(([key, label], index) => {
      const isInteractive = index < 6;
      const hasWarning = index >= 6;
      const isUnavailableDelegatedAdmin = index === 12;
      return {
        key,
        label,
        windowLabel: "Current",
        displayValue: isUnavailableDelegatedAdmin
          ? "Unavailable"
          : isInteractive
            ? "1"
            : "0",
        countValue: isInteractive ? 1 : isUnavailableDelegatedAdmin ? null : 0,
        summary: "Long explanation for " + label + ".",
        warning: hasWarning
          ? "Limited source evidence for " + label + "."
          : null,
        hasWarning,
        hideExplanationOnCard: true,
        isAvailable: !isUnavailableDelegatedAdmin,
        isInteractive,
        showStateIcon: hasWarning || isUnavailableDelegatedAdmin,
        stateIconName: isUnavailableDelegatedAdmin
          ? "utility:error"
          : "utility:warning",
        cardClass: "live-posture-card",
        buttonClass: "live-posture-card-button",
        bodyClass: "live-posture-card-body"
      };
    });
    const element = createComponent({ livePostureCards });
    await flushPromises();

    const cards = Array.from(
      element.shadowRoot.querySelectorAll(".live-posture-card")
    );
    expect(cards).toHaveLength(13);
    for (const card of cards) {
      expect(card.querySelector(".live-posture-summary")).toBeNull();
      expect(card.querySelector(".comparison-inline-note")).toBeNull();
      expect(card.querySelector("details")).toBeNull();
      const helptext = card.querySelector(
        '[data-id="live-posture-warning-helptext"]'
      );
      if (card.querySelector("button")) {
        expect(helptext).toBeNull();
      } else {
        expect(helptext.tagName).toBe("LIGHTNING-HELPTEXT");
        expect(helptext.alternativeText).toBe("Show warning details");
        expect(helptext.content).toBe(
          card.dataset.id === "live.identity.delegated_admin_active_now"
            ? "Limited source evidence for Delegated Admin Access."
            : `Limited source evidence for ${card.querySelector("h4").textContent}.`
        );
        expect(
          card.querySelector(".live-posture-value-actions").contains(helptext)
        ).toBe(true);
      }
    }
  });

  it("hides explanations on only the API and high-risk cards while retaining count, icons and actionability", async () => {
    const limitedIcon = {
      showStateIcon: true,
      stateIconName: "utility:warning",
      stateIconLabel: "Limited",
      stateIconClass: "live-posture-card-state-limited"
    };
    const element = createComponent({
      livePostureCards: [
        {
          key: "live.api.api_enabled_users_now",
          windowLabel: "CURRENT",
          label: "API-Enabled Active Users",
          displayValue: "4",
          summary: "Active users with API access.",
          warning: "Profile coverage limited: 3 of 7 users.",
          hasWarning: true,
          hideExplanationOnCard: true,
          isInteractive: true,
          ...limitedIcon
        },
        {
          key: "live.identity.high_risk_permission_users_now",
          windowLabel: "CURRENT",
          label: "High-Risk Permission Users",
          displayValue: "2",
          summary: "Active users with high-risk permissions.",
          warning: "Profile coverage limited: 3 of 7 users.",
          hasWarning: true,
          hideExplanationOnCard: true,
          isInteractive: false,
          ...limitedIcon
        },
        {
          key: "live.sessions.active_now",
          windowLabel: "CURRENT",
          label: "Active Sessions Now",
          displayValue: "3",
          summary: "Current sessions summary.",
          warning: "Session warning remains visible.",
          hasWarning: true,
          isInteractive: false,
          ...limitedIcon
        }
      ]
    });
    await flushPromises();

    for (const [key, label, count, interactive] of [
      ["live.api.api_enabled_users_now", "API-Enabled Active Users", "4", true],
      [
        "live.identity.high_risk_permission_users_now",
        "High-Risk Permission Users",
        "2",
        false
      ]
    ]) {
      const card = element.shadowRoot.querySelector(`[data-id="${key}"]`);
      expect(card.querySelector(".label").textContent).toBe("CURRENT");
      expect(card.querySelector("h4").textContent).toBe(label);
      expect(card.querySelector(".live-posture-value").textContent).toBe(count);
      expect(card.querySelector(".live-posture-summary")).toBeNull();
      expect(card.querySelector(".comparison-inline-note")).toBeNull();
      expect(
        Array.from(card.querySelectorAll("lightning-icon")).map(
          (icon) => icon.iconName
        )
      ).toEqual(
        interactive
          ? ["utility:warning", "utility:chevronright"]
          : ["utility:warning"]
      );
      expect(Boolean(card.querySelector("button"))).toBe(interactive);
      const warningHelptext = card.querySelector(
        '[data-id="live-posture-warning-helptext"]'
      );
      if (interactive) {
        expect(warningHelptext).toBeNull();
      } else {
        expect(warningHelptext.tagName).toBe("LIGHTNING-HELPTEXT");
        expect(warningHelptext.alternativeText).toBe("Show warning details");
        expect(warningHelptext.content).toBe(
          "Profile coverage limited: 3 of 7 users."
        );
      }
    }

    const unrelated = element.shadowRoot.querySelector(
      '[data-id="live.sessions.active_now"]'
    );
    expect(unrelated.querySelector(".live-posture-summary").textContent).toBe(
      "Current sessions summary."
    );
    expect(unrelated.querySelector(".comparison-inline-note").textContent).toBe(
      "Session warning remains visible."
    );
  });

  it("renders fixed non-count grant coverage disclosure", async () => {
    const element = createComponent({ livePostureCards: [] });
    await flushPromises();

    const disclosure = element.shadowRoot.querySelector(
      '[data-id="live-posture-coverage-disclosure"]'
    );
    expect(disclosure.tagName).toBe("P");
    expect(disclosure.textContent).toContain(
      "Security Observatory does not currently verify individual Grant Account Login Access grants."
    );
    expect(disclosure.textContent).not.toMatch(/\d+\s+of\s+\d+\s+live checks/u);
    expect(element.shadowRoot.textContent).not.toContain(
      "Delegated Admin Access"
    );
    expect(element.shadowRoot.textContent).not.toContain(
      "Login Access Currently Granted"
    );
  });

  it("preserves fixed copy for an unrelated unavailable card", async () => {
    const element = createComponent({
      livePostureCards: [
        {
          key: "live.logins.failed_24h",
          label: "Failed Logins",
          isAvailable: false,
          warning: "Live login posture is temporarily unavailable."
        }
      ]
    });
    await flushPromises();

    const disclosure = element.shadowRoot.querySelector(
      '[data-id="live-posture-unavailable-summary"]'
    );
    expect(disclosure.textContent).toContain(
      "Failed Logins: Live login posture is temporarily unavailable."
    );
  });

  it("keeps the unavailable summary as a static native disclosure with visible focus", async () => {
    const element = createComponent({
      livePostureCards: [
        {
          key: "live.logins.failed_24h",
          label: "Failed Logins",
          isAvailable: false,
          warning: "Live login posture is temporarily unavailable."
        }
      ]
    });
    await flushPromises();

    const disclosure = element.shadowRoot.querySelector(
      '[data-id="live-posture-unavailable-summary"]'
    );
    const summary = disclosure.querySelector("summary");
    const collapsedAction = summary.querySelector(
      ".live-posture-disclosure-action-collapsed"
    );
    const expandedAction = summary.querySelector(
      ".live-posture-disclosure-action-expanded"
    );
    const action = summary.querySelector(".live-posture-disclosure-action");
    const css = readFileSync(
      join(__dirname, "..", "securityObservatoryIdentityAccessTab.css"),
      "utf8"
    );

    expect(disclosure.tagName).toBe("DETAILS");
    expect(summary.tagName).toBe("SUMMARY");
    expect(disclosure.firstElementChild).toBe(summary);
    expect(disclosure.open).toBe(false);
    expect(summary.getAttribute("role")).toBeNull();
    expect(summary.getAttribute("tabindex")).toBeNull();
    expect(summary.getAttribute("onclick")).toBeNull();
    expect(summary.querySelector("button")).toBeNull();
    expect(action.getAttribute("aria-hidden")).toBeNull();
    expect(collapsedAction.textContent.trim()).toBe("Show details");
    expect(expandedAction.textContent.trim()).toBe("Hide details");
    expect(css).toMatch(
      /\.live-posture-unavailable-summary summary:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--soc-link-strong\);[^}]*outline-offset:\s*-2px;/u
    );
  });

  it("reports the unavailable count for remaining live checks", async () => {
    const element = createComponent({
      livePostureCards: [
        {
          key: "live.sessions.active_now",
          label: "Active Sessions Now",
          isAvailable: true
        },
        {
          key: "live.logins.failed_24h",
          label: "Failed Logins",
          isAvailable: false,
          warning: "Live login posture is temporarily unavailable."
        }
      ]
    });
    await flushPromises();

    const disclosure = element.shadowRoot.querySelector(
      '[data-id="live-posture-unavailable-summary"]'
    );
    expect(disclosure.textContent).toContain(
      "1 of 2 live checks could not be queried safely right now."
    );
  });

  it("keeps Delegated Admin visible for zero, positive, and unavailable live results without a yellow warning", async () => {
    const delegatedKey = "live.identity.delegated_admin_active_now";
    const element = createComponent({
      livePostureCards: [
        {
          key: delegatedKey,
          label: "Delegated Admin Access",
          displayValue: "0",
          statusLabel: "Observed",
          summary: "No matching users.",
          isAvailable: true
        }
      ]
    });
    await flushPromises();

    let delegatedCard = element.shadowRoot.querySelector(
      `[data-id="${delegatedKey}"]`
    );
    expect(delegatedCard).not.toBeNull();
    expect(delegatedCard.textContent).toContain("0");
    expect(
      element.shadowRoot.querySelector(
        '[data-id="live-posture-unavailable-summary"]'
      )
    ).toBeNull();

    element.livePostureCards = [
      {
        key: delegatedKey,
        label: "Delegated Admin Access",
        displayValue: "3",
        statusLabel: "Observed",
        summary: "3 matching users.",
        isAvailable: true
      }
    ];
    await flushPromises();
    delegatedCard = element.shadowRoot.querySelector(
      `[data-id="${delegatedKey}"]`
    );
    expect(delegatedCard.textContent).toContain("3");
    expect(delegatedCard.textContent).toContain("3 matching users.");

    element.livePostureCards = [
      {
        key: delegatedKey,
        label: "Delegated Admin Access",
        displayValue: "Unavailable",
        statusLabel: "Unavailable",
        summary: "Delegated Admin source is unavailable.",
        warning: "Delegated Admin source is unavailable.",
        isAvailable: false
      },
      {
        key: "live.logins.failed_24h",
        label: "Failed Logins",
        displayValue: "Unavailable",
        statusLabel: "Unavailable",
        summary: "Login source is unavailable.",
        warning: "Live login posture is temporarily unavailable.",
        isAvailable: false
      }
    ];
    await flushPromises();

    delegatedCard = element.shadowRoot.querySelector(
      `[data-id="${delegatedKey}"]`
    );
    expect(delegatedCard).not.toBeNull();
    expect(delegatedCard.textContent).toContain("Unavailable");
    const unavailableSummary = element.shadowRoot.querySelector(
      '[data-id="live-posture-unavailable-summary"]'
    );
    expect(unavailableSummary.textContent).toContain(
      "1 of 1 live checks could not be queried safely right now."
    );
    expect(unavailableSummary.textContent).toContain("Failed Logins");
    expect(unavailableSummary.textContent).not.toContain("Delegated Admin");
    const delegatedReason = delegatedCard.querySelector(
      '[data-id="live-posture-warning-helptext"]'
    );
    expect(delegatedReason.tagName).toBe("LIGHTNING-HELPTEXT");
    expect(delegatedReason.alternativeText).toBe("Show warning details");
    expect(delegatedReason.content).toBe(
      "Delegated Admin source is unavailable."
    );
    expect(delegatedCard.querySelector("details")).toBeNull();
  });
});
