import { buildLivePostureCards } from "c/socDashboardLivePostureUtils";

const LIVE_POSTURE_CARD_CATALOGUE = [
  {
    key: "live.sessions.active_now",
    label: "Active Sessions Now",
    windowLabel: "Current"
  },
  {
    key: "live.sessions.admin_now",
    label: "Admin Sessions Now",
    windowLabel: "Current"
  },
  {
    key: "live.sessions.inactive_user_now",
    label: "Inactive Users With Active Sessions",
    windowLabel: "Current"
  },
  {
    key: "live.users.frozen_now",
    label: "Frozen Users Now",
    windowLabel: "Current"
  },
  {
    key: "live.users.locked_now",
    label: "Locked Users Now",
    windowLabel: "Current"
  },
  {
    key: "live.logins.failed_24h",
    label: "Failed Logins",
    windowLabel: "Last 24 Hours"
  },
  {
    key: "live.setup.sensitive_changes_24h",
    label: "Sensitive Setup Changes",
    windowLabel: "Last 24 Hours"
  },
  {
    key: "live.certificates.expiring_24h",
    label: "Certificates Expiring Next 24 Hours",
    windowLabel: "Next 24 Hours"
  },
  {
    key: "live.certificates.expired_today",
    label: "Certificates Expired As Of Today",
    windowLabel: "Today"
  },
  {
    key: "live.licences.pressure_now",
    label: "Immediate Licence Pressure",
    windowLabel: "Current"
  },
  {
    key: "live.api.api_enabled_users_now",
    label: "API-Enabled Active Users",
    windowLabel: "Current"
  },
  {
    key: "live.identity.high_risk_permission_users_now",
    label: "High-Risk Permission Users",
    windowLabel: "Current"
  },
  {
    key: "live.identity.delegated_admin_active_now",
    label: "Delegated Admin Access",
    windowLabel: "Current"
  }
];

const sourceSummary = "Original card summary with its full explanation.";
const sourceWarning = "Original warning with its complete coverage caveat.";
const sourceDetailMessage =
  "Original detail message with its full limitation and row-cap context.";
const profileCoverageWarning =
  "Profile-based API access could not be checked for 3 of 7 active users (AutomatedProcess: 2, CloudIntegrationUser: 1). Permission Set evidence was still checked, so this count may be understated.";

function decorate(card) {
  return buildLivePostureCards({ cards: [card] })[0];
}

describe("buildLivePostureCards first-paint presentation", () => {
  it.each(LIVE_POSTURE_CARD_CATALOGUE)(
    "keeps $key compact while preserving scope, title, value, and source payload",
    ({ key, label, windowLabel }) => {
      const detailRows = [{ id: `safe-detail-${key}` }];
      const sourceCard = {
        key,
        label,
        windowLabel,
        displayValue: "7+",
        countValue: 7,
        severity: "Medium",
        status: "Ready",
        summary: sourceSummary,
        warning: sourceWarning,
        detailMessage: sourceDetailMessage,
        isAvailable: true,
        supportsDetail: true,
        detailRows
      };

      const card = decorate(sourceCard);

      expect(card.windowLabel).toBe(windowLabel);
      expect(card.label).toBe(label);
      expect(card.displayValue).toBe("7+");
      expect(card.hideExplanationOnCard).toBe(true);
      expect(card.summary).toBe(sourceSummary);
      expect(card.warning).toBe(sourceWarning);
      expect(card.warningInfoText).toBe(sourceWarning);
      expect(card.detailMessage).toBe(sourceDetailMessage);
      expect(card.detailRows).toBe(detailRows);
      expect(card.isInteractive).toBe(true);
      expect(card.showStateIcon).toBe(true);
      expect(card.stateIconName).toBe("utility:warning");
      expect(card.stateIconLabel).toBe("Limited");
      expect(sourceCard.summary).toBe(sourceSummary);
      expect(sourceCard.warning).toBe(sourceWarning);
      expect(sourceCard.detailMessage).toBe(sourceDetailMessage);
    }
  );

  it.each([
    "live.api.api_enabled_users_now",
    "live.identity.high_risk_permission_users_now"
  ])(
    "compacts only the decorated profile warning for %s while preserving server evidence",
    (key) => {
      const detailRows = [{ id: "safe-profile-detail" }];
      const serverDetailMessage =
        profileCoverageWarning + " Showing the first 100 safe rows.";
      const sourceCard = {
        key,
        isAvailable: true,
        countValue: 0,
        summary: sourceSummary,
        warning: profileCoverageWarning,
        detailMessage: serverDetailMessage,
        detailRows
      };

      const card = decorate(sourceCard);

      expect(card.warning).toBe(
        "Profile checks unavailable for 3 of 7 active users."
      );
      expect(card.warningInfoText).toBe(profileCoverageWarning);
      expect(card.summary).toBe(sourceSummary);
      expect(card.detailMessage).toBe(serverDetailMessage);
      expect(card.detailRows).toBe(detailRows);
      expect(sourceCard.warning).toBe(profileCoverageWarning);
      expect(sourceCard.summary).toBe(sourceSummary);
      expect(sourceCard.detailMessage).toBe(serverDetailMessage);
    }
  );

  it("leaves profile warning formatting unchanged for other card keys", () => {
    const card = decorate({
      key: "live.certificates.expiring_24h",
      isAvailable: true,
      countValue: 0,
      warning: profileCoverageWarning,
      detailMessage: profileCoverageWarning
    });

    expect(card.warning).toBe(profileCoverageWarning);
    expect(card.detailMessage).toBe(profileCoverageWarning);
  });

  it("keeps positive cards actionable only when safe detail rows are available", () => {
    const detailRows = [{ id: "safe-detail" }];
    const positive = decorate({
      key: "live.sessions.active_now",
      countValue: 1,
      isAvailable: true,
      supportsDetail: true,
      detailRows
    });
    const noRows = decorate({
      key: "live.sessions.active_now",
      countValue: 1,
      isAvailable: true,
      supportsDetail: true,
      detailRows: []
    });

    expect(positive.isInteractive).toBe(true);
    expect(positive.detailRows).toBe(detailRows);
    expect(noRows.isInteractive).toBe(false);
    expect(noRows.hasSafeDetailRows).toBe(false);
  });

  it("keeps zero values static even when detail support is supplied", () => {
    const card = decorate({
      key: "live.sessions.active_now",
      countValue: 0,
      displayValue: "0",
      isAvailable: true,
      supportsDetail: true,
      detailRows: [{ id: "safe-detail" }],
      summary: sourceSummary,
      warning: sourceWarning,
      detailMessage: sourceDetailMessage
    });

    expect(card.displayValue).toBe("0");
    expect(card.hideExplanationOnCard).toBe(true);
    expect(card.isInteractive).toBe(false);
    expect(card.showStateIcon).toBe(true);
    expect(card.stateIconLabel).toBe("Limited");
    expect(card.summary).toBe(sourceSummary);
    expect(card.warning).toBe(sourceWarning);
    expect(card.detailMessage).toBe(sourceDetailMessage);
  });

  it("keeps unavailable and not-assessed cards static with their visual state", () => {
    const unavailable = decorate({
      key: "live.logins.failed_24h",
      displayValue: "Unavailable",
      countValue: null,
      severity: "Low",
      status: "Unavailable",
      isAvailable: false,
      supportsDetail: true,
      detailRows: [{ id: "safe-detail" }],
      summary: sourceSummary,
      warning: sourceWarning,
      detailMessage: sourceDetailMessage
    });
    const notAssessed = decorate({
      key: "live.certificates.expired_today",
      displayValue: "—",
      countValue: null,
      severity: "Not assessed",
      status: "Not assessed",
      isAvailable: true,
      supportsDetail: true,
      detailRows: [{ id: "safe-detail" }],
      summary: sourceSummary,
      warning: null,
      detailMessage: sourceDetailMessage
    });

    expect(unavailable.hideExplanationOnCard).toBe(true);
    expect(unavailable.displayValue).toBe("Unavailable");
    expect(unavailable.status).toBe("Unavailable");
    expect(unavailable.isInteractive).toBe(false);
    expect(unavailable.showStateIcon).toBe(true);
    expect(unavailable.stateIconLabel).toBe("Unavailable");
    expect(unavailable.summary).toBe(sourceSummary);
    expect(unavailable.warning).toBe(sourceWarning);
    expect(unavailable.detailMessage).toBe(sourceDetailMessage);

    expect(notAssessed.hideExplanationOnCard).toBe(true);
    expect(notAssessed.displayValue).toBe("—");
    expect(notAssessed.status).toBe("Not assessed");
    expect(notAssessed.severity).toBe("Not assessed");
    expect(notAssessed.isInteractive).toBe(false);
    expect(notAssessed.showStateIcon).toBe(false);
    expect(notAssessed.summary).toBe(sourceSummary);
    expect(notAssessed.detailMessage).toBe(sourceDetailMessage);
  });

  it("keeps unrelated live-posture status formatting and values unchanged", () => {
    const card = decorate({
      key: "live.identity.delegated_admin_active_now",
      countValue: 0,
      displayValue: "0",
      severity: "None",
      status: "Ready",
      isAvailable: true,
      supportsDetail: false,
      detailRows: [],
      summary: sourceSummary,
      warning: null,
      detailMessage: null
    });

    expect(card.displayValue).toBe("0");
    expect(card.statusLabel).toBe("None");
    expect(card.badgeClass).toContain("none");
    expect(card.isInteractive).toBe(false);
    expect(card.hasWarning).toBe(false);
    expect(card.showStateIcon).toBe(false);
    expect(card.summary).toBe(sourceSummary);
    expect(card.warning).toBeNull();
    expect(card.detailMessage).toBeNull();
  });
});
