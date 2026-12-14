import IP_INPUTS from "../../../../../../scripts/fixtures/ip-source-inputs.json";
import { createElement } from "lwc";
import SecurityObservatorySourceDetailModal from "c/securityObservatorySourceDetailModal";

const flushPromises = () => Promise.resolve().then(() => Promise.resolve());

const DEFAULT_SOURCE = {
  sourceNameDisplay: "Example Package Licence",
  linkedAssetNameDisplay: "Example Package Licence",
  sourceTypeDisplay: "Package License",
  sourceObjectLabel: "Package Licence",
  sourceStatusDisplay: "Observed",
  evidenceStateLabel: "Observed",
  evidenceStateClass: "metric-evidence-state metric-evidence-state-observed",
  evidenceStateCaveat:
    "Structured scanner-family evidence was retained for this family. Evidence availability only.",
  sourceOrgDisplay: "Current org",
  lastSeenDisplay: "20/05/2026, 11:00:00 BST"
};

const DEFAULT_ASSET = {
  payTypeDisplay: "Paid",
  vendorDisplay: "Example Vendor",
  businessOwnerDisplay: "Business Owner",
  technicalOwnerDisplay: "Technical Owner",
  renewalDateDisplay: "2026-12-31",
  licenceModelDisplay: "Seat",
  licenceSummary: "2 / 10",
  usageHealthDisplay: "In use"
};

const DEFAULT_USAGE = {
  id: "usage-1",
  usageNameDisplay: "Example Connected App",
  usageUserDisplay: "user@example.test",
  usageStatusDisplay: "Active",
  usageRiskDisplay: "Medium",
  usageCountDisplay: "2",
  lastUsedDisplay: "20/05/2026, 11:00:00 BST"
};

function createComponent(overrides = {}) {
  const element = createElement("c-security-observatory-source-detail-modal", {
    is: SecurityObservatorySourceDetailModal
  });

  Object.assign(element, {
    source: DEFAULT_SOURCE,
    relatedAsset: DEFAULT_ASSET,
    relatedUsages: [DEFAULT_USAGE],
    helpText:
      "Source: Selected stored Security_Asset_Source__c record with related safe Security_Asset__c and usage context where available.",
    ...overrides
  });

  document.body.appendChild(element);
  return element;
}

describe("c-security-observatory-source-detail-modal", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("sanitises both IP input families before rendering retained evidence", async () => {
    const pair = IP_INPUTS.IPV4 + " / " + IP_INPUTS.IPV6;
    const input = {
      source: { ...DEFAULT_SOURCE, sourceNameDisplay: pair },
      relatedAsset: { ...DEFAULT_ASSET, vendorDisplay: pair },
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

  it("renders summary fields from display-shaped source props", async () => {
    const element = createComponent();
    await flushPromises();

    const text = element.shadowRoot.textContent;
    const help = element.shadowRoot.querySelector(
      '[data-id="source-detail-help"]'
    );

    expect(text).toContain("Example Package Licence");
    expect(text).toContain("Linked Asset");
    expect(text).toContain("Package License");
    expect(text).toContain("Package Licence");
    expect(text).toContain("Observed");
    expect(text).toContain("Current org");
    expect(text).toContain("20/05/2026, 11:00:00 BST");
    expect(help.content).toContain("Security_Asset_Source__c");
  });

  it("renders evidence-state label, class and caveat honestly", async () => {
    const element = createComponent();
    await flushPromises();

    const badge = element.shadowRoot.querySelector(
      '[data-id="source-detail-evidence-state"]'
    );
    const caveat = element.shadowRoot.querySelector(
      '[data-id="source-detail-evidence-caveat"]'
    );

    expect(badge.textContent).toBe("Observed");
    expect(badge.classList.contains("metric-evidence-state-observed")).toBe(
      true
    );
    expect(badge.getAttribute("title")).toBe(
      DEFAULT_SOURCE.evidenceStateCaveat
    );
    expect(caveat.textContent).toContain(DEFAULT_SOURCE.evidenceStateCaveat);
  });

  it("keeps skipped or unknown-style caveat copy conservative", async () => {
    const skippedCaveat =
      "Not assessed \u2014 evidence was not retained for this selected scan. Evidence unavailable: usable retained output for this family. Next action: review the evidence level and run a current complete scan if deeper evidence is required.";
    const element = createComponent({
      source: {
        ...DEFAULT_SOURCE,
        evidenceStateLabel:
          "Not assessed \u2014 evidence was not retained for this selected scan.",
        evidenceStateClass:
          "metric-evidence-state metric-evidence-state-skipped",
        evidenceStateCaveat: skippedCaveat
      }
    });
    await flushPromises();

    const badge = element.shadowRoot.querySelector(
      '[data-id="source-detail-evidence-state"]'
    );
    const caveat = element.shadowRoot.querySelector(
      '[data-id="source-detail-evidence-caveat"]'
    );

    expect(badge.textContent).toBe(
      "Not assessed \u2014 evidence was not retained for this selected scan."
    );
    expect(badge.classList.contains("metric-evidence-state-skipped")).toBe(
      true
    );
    expect(caveat.textContent).toContain("Evidence unavailable:");
    expect(caveat.textContent).toContain("Next action:");
    expect(caveat.textContent).not.toContain("Pass");
    expect(caveat.textContent).not.toContain("Clean");
  });

  it("renders an actionable Not assessed fallback when source state is missing", async () => {
    const element = createComponent({
      source: {
        ...DEFAULT_SOURCE,
        sourceStatusDisplay: undefined,
        evidenceStateLabel: undefined,
        evidenceStateCaveat: undefined
      }
    });
    await flushPromises();

    const text = element.shadowRoot.textContent;

    expect(text).toContain(
      "Not assessed \u2014 source status was not retained."
    );
    expect(text).toContain(
      "Not assessed \u2014 no structured source status was retained."
    );
    expect(text).toContain("Evidence unavailable:");
    expect(text).toContain("Next action:");
  });

  it("renders related asset details when present", async () => {
    const element = createComponent();
    await flushPromises();

    const text = element.shadowRoot.textContent;

    expect(text).toContain("Related Asset Details");
    expect(text).toContain("Paid");
    expect(text).toContain("Example Vendor");
    expect(text).toContain("Business Owner");
    expect(text).toContain("Technical Owner");
    expect(text).toContain("2 / 10");
    expect(text).not.toContain("No related asset details found.");
  });

  it("renders the existing related asset empty copy when absent", async () => {
    const element = createComponent({ relatedAsset: undefined });
    await flushPromises();

    expect(element.shadowRoot.textContent).toContain(
      "No related asset details found."
    );
  });

  it("renders related OAuth usage rows when present", async () => {
    const element = createComponent();
    await flushPromises();

    const text = element.shadowRoot.textContent;

    expect(text).toContain("Related OAuth Usage");
    expect(text).toContain("Example Connected App");
    expect(text).toContain("user@example.test");
    expect(text).toContain("Active");
    expect(text).toContain("Medium");
    expect(text).not.toContain("No related OAuth usage rows found.");
  });

  it("renders the existing related OAuth usage empty copy when absent", async () => {
    const element = createComponent({ relatedUsages: [] });
    await flushPromises();

    expect(element.shadowRoot.textContent).toContain(
      "No related OAuth usage rows found."
    );
  });

  it("dispatches close from header and footer close controls", async () => {
    const element = createComponent();
    const closeHandler = jest.fn();
    element.addEventListener("close", closeHandler);
    await flushPromises();

    element.shadowRoot.querySelector('button[title="Close"]').click();
    element.shadowRoot.querySelector("lightning-button").click();

    expect(closeHandler).toHaveBeenCalledTimes(2);
  });

  it("does not render raw source evidence or sensitive unused fields", async () => {
    const element = createComponent({
      source: {
        ...DEFAULT_SOURCE,
        evidence:
          "access_token session_id " +
          IP_INPUTS.IPV4 +
          " private key secret certificate body",
        sourceRecordId: "RAW_SOURCE_RECORD_ID_PLACEHOLDER"
      },
      relatedAsset: {
        ...DEFAULT_ASSET,
        secret: "secret"
      }
    });
    await flushPromises();

    const text = element.shadowRoot.textContent;

    [
      "access_token",
      "session_id",
      IP_INPUTS.IPV4,
      "private key",
      "secret",
      "certificate body",
      "RAW_SOURCE_RECORD_ID_PLACEHOLDER"
    ].forEach((unsafeText) => {
      expect(text).not.toContain(unsafeText);
    });
  });
});
