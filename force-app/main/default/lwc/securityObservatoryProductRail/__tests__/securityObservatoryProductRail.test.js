import { createElement } from "lwc";
import SecurityObservatoryProductRail from "c/securityObservatoryProductRail";

const YOUTUBE_URL = "https://www.youtube.com/@fortmilo";
const PERSONAL_LINKEDIN_URL = "https://www.linkedin.com/in/lpacini/";
const flushPromises = () => Promise.resolve().then(() => Promise.resolve());

function createComponent({ showSettings = true } = {}) {
  const element = createElement("c-security-observatory-product-rail", {
    is: SecurityObservatoryProductRail
  });
  element.showSettings = showSettings;
  document.body.appendChild(element);
  return element;
}

function getRailItems(element) {
  return Array.from(
    element.shadowRoot.querySelectorAll(
      'button[data-id^="product-rail-item-"], a[data-id^="product-rail-item-"]'
    )
  );
}

function getRailLinkHrefs(element) {
  return Array.from(element.shadowRoot.querySelectorAll("a")).map((link) =>
    link.getAttribute("href")
  );
}

function expectSafeExternalLink(link, href) {
  expect(link).not.toBeNull();
  expect(link.getAttribute("href")).toBe(href);
  expect(link.getAttribute("target")).toBe("_blank");
  expect(link.getAttribute("rel")).toBe("noopener noreferrer");
}

describe("c-security-observatory-product-rail", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("renders only the approved v1 product rail items", async () => {
    const element = createComponent();

    await flushPromises();

    const labels = getRailItems(element).map((item) =>
      item.querySelector(".product-rail-item-label").textContent.trim()
    );

    expect(
      element.shadowRoot.querySelector(".product-rail-brand-text").textContent
    ).toContain("Security Observatory");
    expect(
      element.shadowRoot
        .querySelector(".product-rail-items")
        .getAttribute("aria-label")
    ).toBe("Security Observatory product rail");
    expect(labels).toEqual([
      "Overview",
      "Project information",
      "Follow us on YouTube",
      "SBS homepage",
      "Settings"
    ]);
    expect(element.shadowRoot.textContent).not.toContain("The creator");
    expect(getRailLinkHrefs(element)).not.toContain(PERSONAL_LINKEDIN_URL);
    expect(element.shadowRoot.textContent).toContain(
      "Salesforce Security Benchmark homepage."
    );
    expect(element.shadowRoot.textContent).not.toContain(
      ["Download latest SBS controls", " XML"].join("")
    );
    expect(getRailLinkHrefs(element)).not.toContain(
      [
        "https://github.com/Salesforce-Security-Benchmark/docs-site/releases/latest/download/",
        "sbs-controls.xml"
      ].join("")
    );
    expect(element.shadowRoot.textContent).not.toContain(
      "Info / Docs / How to use"
    );
    expect(element.shadowRoot.textContent).not.toContain("Scans");
    expect(element.shadowRoot.textContent).not.toContain("Benchmarks");
    expect(element.shadowRoot.textContent).not.toContain("Reports");
  });

  it("hides Settings when the parent exposes no supported Settings surface", async () => {
    const element = createComponent({ showSettings: false });

    await flushPromises();

    expect(
      element.shadowRoot.querySelector('[data-id="product-rail-item-settings"]')
    ).toBeNull();
    expect(
      getRailItems(element).map((item) =>
        item.querySelector(".product-rail-item-label").textContent.trim()
      )
    ).toEqual([
      "Overview",
      "Project information",
      "Follow us on YouTube",
      "SBS homepage"
    ]);
  });

  it("renders collapsed by default and expands or collapses manually", async () => {
    const element = createComponent();

    await flushPromises();

    const rail = element.shadowRoot.querySelector('[data-id="product-rail"]');
    const toggle = element.shadowRoot.querySelector(
      '[data-id="product-rail-collapse-toggle"]'
    );
    const settings = element.shadowRoot.querySelector(
      '[data-id="product-rail-item-settings"]'
    );

    expect(rail.classList.contains("product-rail-collapsed")).toBe(true);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(toggle.title).toBe("Expand product rail");
    expect(settings.title).toBe("Settings");

    toggle.click();
    await flushPromises();

    expect(rail.classList.contains("product-rail-collapsed")).toBe(false);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(toggle.title).toBe("Collapse product rail");

    toggle.click();
    await flushPromises();

    expect(rail.classList.contains("product-rail-collapsed")).toBe(true);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
  });

  it("enables Project information and renders safe external links", async () => {
    const element = createComponent();

    await flushPromises();

    const projectInformation = element.shadowRoot.querySelector(
      '[data-id="product-rail-item-projectInformation"]'
    );
    const follow = element.shadowRoot.querySelector(
      '[data-id="product-rail-item-follow"]'
    );
    const sbsHomepage = element.shadowRoot.querySelector(
      '[data-id="product-rail-item-sbsHomepage"]'
    );

    expect(projectInformation.tagName.toLowerCase()).toBe("button");
    expect(projectInformation.disabled).toBe(false);
    expect(projectInformation.textContent).toContain(
      "Project context and repository."
    );

    expect(
      element.shadowRoot.querySelector('[data-id="product-rail-item-creator"]')
    ).toBeNull();
    expect(getRailLinkHrefs(element)).not.toContain(PERSONAL_LINKEDIN_URL);
    expect(getRailLinkHrefs(element)).not.toContain(
      "https://www.youtube.com/@SecuredForceLab"
    );
    expectSafeExternalLink(follow, YOUTUBE_URL);
    expect(
      getRailLinkHrefs(element).filter((href) => href === YOUTUBE_URL)
    ).toHaveLength(1);
    expect(follow.textContent).toContain("Follow us on YouTube");
    expect(follow.textContent).toContain("Fortmilo YouTube channel.");
    expectSafeExternalLink(sbsHomepage, "https://www.securitybenchmark.org/");
    expect(sbsHomepage.textContent).toContain("SBS homepage");
    expect(sbsHomepage.textContent).toContain(
      "Salesforce Security Benchmark homepage."
    );
    expect(element.shadowRoot.textContent).not.toContain(
      ["Download latest SBS controls", " XML"].join("")
    );
    expect(getRailLinkHrefs(element)).not.toContain(
      [
        "https://github.com/Salesforce-Security-Benchmark/docs-site/releases/latest/download/",
        "sbs-controls.xml"
      ].join("")
    );
  });

  it("emits selection events for internal rail routes", async () => {
    const element = createComponent();
    const handler = jest.fn();
    element.addEventListener("productrailselect", handler);

    await flushPromises();

    element.shadowRoot
      .querySelector('[data-id="product-rail-item-overview"]')
      .click();
    element.shadowRoot
      .querySelector('[data-id="product-rail-item-projectInformation"]')
      .click();
    element.shadowRoot
      .querySelector('[data-id="product-rail-item-settings"]')
      .click();

    element.shadowRoot
      .querySelector('[data-id="product-rail-collapse-toggle"]')
      .click();
    await flushPromises();
    element.shadowRoot
      .querySelector('[data-id="product-rail-item-settings"]')
      .click();

    expect(handler).toHaveBeenCalledTimes(4);
    expect(handler.mock.calls[0][0].detail).toEqual({
      itemKey: "overview"
    });
    expect(handler.mock.calls[1][0].detail).toEqual({
      itemKey: "projectInformation"
    });
    expect(handler.mock.calls[2][0].detail).toEqual({
      itemKey: "settings"
    });
    expect(handler.mock.calls[3][0].detail).toEqual({
      itemKey: "settings"
    });
  });
});
