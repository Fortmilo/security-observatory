import IP_INPUTS from "../../../../../../scripts/fixtures/ip-source-inputs.json";
import { createElement } from "lwc";
import SecurityObservatoryConnectedAppEvidencePassport from "c/securityObservatoryConnectedAppEvidencePassport";

const flushPromises = () => Promise.resolve().then(() => Promise.resolve());
const sensitiveFieldName = (...fragments) => fragments.join("");

const DEFAULT_APP = {
  appName: "Example Connected App",
  sourceName: "Example Connected App",
  sourceType: "Connected App",
  sourceObject: "Connected App",
  sourceStatus: "Observed",
  lastObserved: "20/05/2026, 11:00:00 BST",
  sourceOrg: "Current org",
  evidenceState: "Observed",
  nativeReference: "No native setup link is available."
};

const DEFAULT_ASSET = {
  name: "Example Connected App",
  purposeDisplay: "Supports approved integration review.",
  reviewStatusDisplay: "Reviewed",
  lastReviewedDateDisplay: "2026-07-05",
  businessOwnerDisplay: "Business Owner",
  technicalOwnerDisplay: "Technical Owner"
};

const DEFAULT_SOURCE = {
  id: "source-1",
  sourceNameDisplay: "Example Connected App",
  sourceTypeDisplay: "Connected App",
  sourceStatusDisplay: "Observed",
  sourceOrgDisplay: "Current org",
  lastSeenDisplay: "20/05/2026, 11:00:00 BST",
  sourceObjectLabel: "Connected App"
};

const DEFAULT_USAGE = {
  id: "usage-1",
  usageNameDisplay: "Example Connected App",
  usageUserDisplay: "user@example.test",
  usageStatusDisplay: "Active",
  usageContextDisplay: "OAuth",
  usageCountDisplay: "2",
  lastUsedDisplay: "20/05/2026, 11:00:00 BST"
};

const DEFAULT_FINDING = {
  id: "finding-1",
  title: "Inactive user OAuth exposure",
  category: "OAuth",
  categoryDisplay: "OAuth",
  severity: "High",
  evidenceType: "Observed",
  evidenceStatusDisplay: "Observed | New",
  sourceRecordDisplay: "Example Connected App",
  sourceContextDisplay: "OAuthToken",
  status: "New"
};

function createComponent(overrides = {}) {
  const element = createElement(
    "c-security-observatory-connected-app-evidence-passport",
    {
      is: SecurityObservatoryConnectedAppEvidencePassport
    }
  );

  Object.assign(element, {
    app: DEFAULT_APP,
    asset: DEFAULT_ASSET,
    sources: [DEFAULT_SOURCE],
    usages: [DEFAULT_USAGE],
    findings: [DEFAULT_FINDING],
    evidenceGaps: [
      "Not assessed \u2014 permitted-users policy, credential rotation, callback posture and IP relaxation are not evaluated in this slice. Review the relevant application policy in Salesforce Setup.",
      "Related findings are matched from retained dashboard evidence and may be incomplete where asset linkage is unavailable. Review linked source rows before relying on the correlation.",
      "No confident low-risk state is assigned from incomplete OAuth policy inputs."
    ],
    helpText:
      "Read-only retained evidence for a linked Connected App source. This view composes existing asset, source, OAuth usage and safely matched finding rows.",
    ...overrides
  });

  document.body.appendChild(element);
  return element;
}

describe("c-security-observatory-connected-app-evidence-passport", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("sanitises both IP input families before rendering retained evidence", async () => {
    const pair = IP_INPUTS.IPV4 + " / " + IP_INPUTS.IPV6;
    const input = {
      app: { ...DEFAULT_APP, appName: pair },
      sources: [{ ...DEFAULT_SOURCE, sourceNameDisplay: pair }],
      findings: [{ ...DEFAULT_FINDING, title: pair }],
      helpText: "External"
    };
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const element = createComponent(input);
    await flushPromises();
    const output = element.shadowRoot.textContent;
    expect(output).toContain("[redacted]");
    for (const value of [
      IP_INPUTS.IPV4,
      IP_INPUTS.IPV6,
      "203.0.113",
      "85a3",
      "8a2e"
    ]) {
      expect(output).not.toContain(value);
    }
  });

  it("renders read-only identity, governance, usage, related evidence and coverage-gap sections", async () => {
    const element = createComponent();
    await flushPromises();

    const text = element.shadowRoot.textContent;
    const body = element.shadowRoot.querySelector(".slds-modal__content");
    const help = element.shadowRoot.querySelector(
      '[data-id="connected-app-evidence-passport-help"]'
    );

    expect(body.classList).toContain("slds-p-around_medium");
    expect(text).toContain("Connected App Evidence Passport");
    expect(text).toContain("Example Connected App");
    expect(text).toContain("Identity and retained source");
    expect(text).toContain("Governance context");
    expect(text).toContain("OAuth and usage context");
    expect(text).toContain("Related evidence");
    expect(text).toContain("Coverage and evidence limitations");
    expect(text).toContain("Supports approved integration review.");
    expect(text).toContain("Reviewed");
    expect(text).toContain("Business Owner");
    expect(text).toContain("Technical Owner");
    expect(text).toContain("user@example.test");
    expect(text).toContain("Inactive user OAuth exposure");
    expect(text).toContain("High");
    expect(text).toContain("Observed");
    expect(text).toContain("New");
    expect(text).toContain("Retained grants requiring review");
    expect(text).toContain("Principals / Users");
    expect(text).toContain("Inactive / Frozen Associations");
    expect(text).not.toContain("OAuth Scopes");
    expect(text).toContain("Governance / Rotation Posture");
    expect(text).toContain("Source Status / Limitation");
    expect(text).toContain(
      "Authorisation evidence shows observed usage; review current access in Salesforce Setup"
    );
    expect(text).not.toContain("OAuth scopes are not retained");
    expect(text).toContain(
      "Related findings are matched from retained dashboard evidence and may be incomplete where asset linkage is unavailable. Review linked source rows before relying on the correlation."
    );
    expect(text).toContain("No confident low-risk state is assigned");
    expect(help.textContent).toContain("Read-only retained evidence");
    expect(text).toContain("Evidence and limitations");
  });

  it("uses not-loaded wording for shell asset governance fields", async () => {
    const element = createComponent({
      asset: {
        name: "Example Connected App",
        isRetainedAssetShell: true
      }
    });
    await flushPromises();

    const text = element.shadowRoot.textContent;

    expect(text).toContain("Not loaded in this view");
    expect(text).toContain("Available from retained asset context when loaded");
    expect(text).not.toContain("Not reviewed");
  });

  it("renders OAuth-only metadata-gap wording for a limited passport", async () => {
    const element = createComponent({
      app: {
        appName: "Trailhead Connected App",
        sourceName: "Trailhead Connected App",
        sourceType: "OAuth usage observed",
        sourceObject: "OAuth usage observed",
        sourceStatus:
          "Not assessed \u2014 App metadata not found; ConnectedApplication metadata was not returned.",
        lastObserved: "20/05/2026, 11:00:00 BST",
        sourceOrg: "Current org",
        evidenceState:
          "Not assessed \u2014 only OAuth-observed source evidence is available.",
        nativeReference:
          "App metadata not found \u2014 ConnectedApplication metadata was not returned",
        passportTitle: "Connected App Evidence Passport",
        sourceBoundarySummary:
          "Not assessed \u2014 App metadata not found; ConnectedApplication metadata and policy evidence were not returned.",
        sourceBoundaryAction:
          "Review the observed application name and OAuth context in Salesforce Setup; do not infer complete Connected App or External Client App metadata."
      },
      asset: {
        name: "Trailhead Connected App",
        assetType: "OAuth Client",
        purposeDisplay: "Review observed OAuth use.",
        reviewStatusDisplay: "In Review"
      },
      sources: [
        {
          ...DEFAULT_SOURCE,
          sourceNameDisplay: "Trailhead Connected App",
          sourceTypeDisplay: "OAuth usage observed",
          sourceStatusDisplay: "App metadata not found",
          sourceObjectLabel: "OAuth usage observed"
        }
      ],
      evidenceGaps: [
        "Not assessed \u2014 App metadata not found. Review the observed application name in Salesforce Setup.",
        "Not assessed \u2014 Connected App and External Client App policy evidence is unavailable in this view. Review the application configuration manually.",
        "The retained shell was matched by observed application name; this does not prove a complete or unique native metadata match.",
        "No confident low-risk state is assigned from incomplete OAuth policy inputs."
      ],
      helpText:
        "View limited evidence for OAuth usage observed without returned ConnectedApplication metadata."
    });
    await flushPromises();

    const text = element.shadowRoot.textContent;
    const help = element.shadowRoot.querySelector(
      '[data-id="connected-app-evidence-passport-help"]'
    );

    expect(text).toContain("Connected App Evidence Passport");
    expect(text).toContain("OAuth usage observed");
    expect(text).toContain(
      "Not assessed \u2014 App metadata not found; ConnectedApplication metadata was not returned"
    );
    expect(text).toContain(
      "App metadata not found \u2014 ConnectedApplication metadata was not returned"
    );
    expect(text).toContain(
      "retained shell was matched by observed application name"
    );
    expect(text).toContain("Next action:");
    expect(help.textContent).toContain("View limited evidence");
    expect(text).toContain("External Client App metadata");
    expect(text).not.toMatch(/\bpass\b/i);
    expect(text).not.toMatch(/\bclean\b/i);
    expect(text).not.toMatch(/\bsecure\b/i);
    expect(text).not.toMatch(/\bcompliant\b/i);
    expect(text).not.toMatch(/\blow risk\b/i);
    [
      "access_token",
      "refresh_token",
      "session id",
      IP_INPUTS.IPV4,
      "client_secret"
    ].forEach((forbiddenValue) => {
      expect(text.toLowerCase()).not.toContain(forbiddenValue);
    });
  });

  it("renders honest empty states when no related usage or finding rows are passed", async () => {
    const element = createComponent({
      usages: [],
      findings: []
    });
    await flushPromises();

    const text = element.shadowRoot.textContent;

    expect(text).toContain(
      "No retained OAuth usage rows are available for this Connected App evidence view."
    );
    expect(text).toContain(
      "No linked findings are available for this retained Connected App evidence view."
    );
  });

  it("does not infer per-app inactive or frozen OAuth associations from finding text", async () => {
    const element = createComponent({
      app: {
        ...DEFAULT_APP,
        inactiveAssociationSummary: "3 retained inactive/frozen-user findings"
      },
      findings: [
        {
          ...DEFAULT_FINDING,
          id: "finding-inactive-session",
          title: "Inactive Auth Sessions require review",
          categoryDisplay: "Auth Sessions"
        },
        {
          ...DEFAULT_FINDING,
          id: "finding-frozen-delegated-admin",
          title: "Frozen Delegated Admin member",
          categoryDisplay: "Delegated Administration"
        },
        {
          ...DEFAULT_FINDING,
          id: "finding-deactivated-source",
          title: "Deactivated integration source",
          categoryDisplay: "Integration Inventory"
        }
      ]
    });
    await flushPromises();

    const associationTerm = Array.from(
      element.shadowRoot.querySelectorAll("dt")
    ).find((term) =>
      term.textContent.includes("Inactive / Frozen Associations")
    );
    const associationSummary =
      associationTerm.parentElement.querySelector("dd");

    expect(associationSummary.textContent.trim()).toBe(
      "Not assessed \u2014 no structured per-app inactive or frozen-user OAuth association result was retained."
    );
    expect(associationSummary.textContent).not.toContain(
      "retained inactive/frozen-user findings"
    );
  });

  it("stays read-only and dispatches close from both close controls", async () => {
    const element = createComponent();
    const closeHandler = jest.fn();
    element.addEventListener("close", closeHandler);
    await flushPromises();

    expect(
      element.shadowRoot.querySelector("lightning-input-field")
    ).toBeNull();
    expect(element.shadowRoot.querySelector("lightning-input")).toBeNull();
    expect(element.shadowRoot.querySelector("lightning-textarea")).toBeNull();

    element.shadowRoot.querySelector('button[title="Close"]').click();
    element.shadowRoot.querySelector("lightning-button").click();

    expect(closeHandler).toHaveBeenCalledTimes(2);
  });

  it("does not render sensitive fields or overclaim wording", async () => {
    const element = createComponent({
      app: {
        ...DEFAULT_APP,
        [sensitiveFieldName("access_", "token")]: "unsafe",
        [sensitiveFieldName("refresh_", "token")]: "unsafe",
        [sensitiveFieldName("session_", "id")]: "unsafe",
        rawIp: "RAW_IP_VALUE_PLACEHOLDER",
        certificateBody: "unsafe"
      },
      asset: {
        ...DEFAULT_ASSET,
        secret: "unsafe"
      },
      usages: [
        {
          ...DEFAULT_USAGE,
          [sensitiveFieldName("access_", "token")]: "unsafe",
          [sensitiveFieldName("session_", "id")]: "unsafe"
        }
      ]
    });
    await flushPromises();

    const text = element.shadowRoot.textContent;

    [
      "access_token",
      "refresh_token",
      "session_id",
      "RAW_IP_VALUE_PLACEHOLDER",
      "raw IP",
      "secret",
      "certificate body",
      "App Risk Passport",
      "OBOM",
      "risk score",
      "Live token",
      "breach",
      "compromise"
    ].forEach((blockedText) => {
      expect(text).not.toContain(blockedText);
    });
    expect(text).not.toMatch(/\bpass\b/i);
    expect(text).not.toMatch(/\bclean\b/i);
    expect(text).not.toMatch(/\bsecure\b/i);
    expect(text).not.toMatch(/\bcompliant\b/i);
  });
});
