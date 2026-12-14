import { createElement } from "lwc";
import { readFileSync } from "fs";
import { join } from "path";
import SecurityObservatoryCompactTrustBar from "c/securityObservatoryCompactTrustBar";

jest.mock(
  "@salesforce/i18n/timeZone",
  () => ({ default: "America/Los_Angeles" }),
  { virtual: true }
);

function createComponent(overrides = {}) {
  const element = createElement("c-security-observatory-compact-trust-bar", {
    is: SecurityObservatoryCompactTrustBar
  });
  Object.assign(element, {
    hasScan: true,
    scanId: "SCAN-000001",
    timestampLabel: "Completed",
    ...overrides
  });
  document.body.appendChild(element);
  return element;
}

describe("c-security-observatory-compact-trust-bar", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("passes the raw timestamp and Salesforce user timezone to native formatting", () => {
    const rawTimestamp = "2026-05-20T10:05:00.000Z";
    const element = createComponent({ timestamp: rawTimestamp });
    const time = element.shadowRoot.querySelector("time");
    const formatted = element.shadowRoot.querySelector(
      '[data-id="trust-timestamp-value"]'
    );

    expect(time.getAttribute("datetime")).toBe(rawTimestamp);
    expect(formatted.value).toBe(rawTimestamp);
    expect(formatted.timeZone).toBe("America/Los_Angeles");
    expect(formatted.timeZoneName).toBe("short");
    expect(formatted.year).toBe("numeric");
    expect(formatted.month).toBe("short");
    expect(formatted.day).toBe("numeric");
    expect(formatted.hour).toBe("numeric");
    expect(formatted.minute).toBe("2-digit");
  });

  it("keeps an unavailable retained timestamp truthful and static", () => {
    const element = createComponent({ timestamp: null });
    const unavailable = element.shadowRoot.querySelector(
      '[data-id="trust-timestamp-unavailable"]'
    );

    expect(unavailable.textContent).toContain("Completed");
    expect(unavailable.textContent).toContain("Not captured");
    expect(
      element.shadowRoot.querySelector("lightning-formatted-date-time")
    ).toBeNull();
  });

  it("omits timestamp presentation before the first scan", () => {
    const element = createComponent({
      hasScan: false,
      timestamp: "2026-05-20T10:05:00.000Z"
    });

    expect(
      element.shadowRoot.querySelector('[data-id="trust-timestamp"]')
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="trust-timestamp-unavailable"]'
      )
    ).toBeNull();
  });

  it("uses the native Salesforce timezone contract without a hard-coded locale", () => {
    const source = readFileSync(
      join(__dirname, "..", "securityObservatoryCompactTrustBar.js"),
      "utf8"
    );
    const template = readFileSync(
      join(__dirname, "..", "securityObservatoryCompactTrustBar.html"),
      "utf8"
    );

    expect(source).toContain("@salesforce/i18n/timeZone");
    expect(source).not.toContain("en-GB");
    expect(source).not.toContain("Intl.DateTimeFormat");
    expect(template).toContain("time-zone={timeZone}");
    expect(template).toContain('time-zone-name="short"');
  });
});
