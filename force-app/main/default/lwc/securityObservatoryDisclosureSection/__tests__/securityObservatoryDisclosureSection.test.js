import { createElement } from "lwc";
import SecurityObservatoryDisclosureSection from "c/securityObservatoryDisclosureSection";

const flushPromises = () => Promise.resolve().then(() => Promise.resolve());

function createComponent(overrides = {}) {
  const element = createElement("c-security-observatory-disclosure-section", {
    is: SecurityObservatoryDisclosureSection
  });

  Object.assign(element, {
    sectionKey: "applications",
    title: "Applications & OAuth",
    countLabel: "2 metrics",
    ...overrides
  });
  document.body.appendChild(element);
  return element;
}

describe("c-security-observatory-disclosure-section", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("normalises open state and emits the keyed toggle contract", async () => {
    const element = createComponent({
      defaultOpen: "true",
      showToggleState: "true"
    });
    const toggleHandler = jest.fn();
    element.addEventListener("sectiontoggle", toggleHandler);
    await flushPromises();

    const toggle = element.shadowRoot.querySelector(".disclosure-toggle");

    expect(element.open).toBe(true);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(toggle.textContent).toContain("Hide");
    expect(
      element.shadowRoot.querySelector('[data-id="disclosure-badge"]')
        .textContent
    ).toContain("2 metrics");

    toggle.click();
    await flushPromises();

    expect(element.open).toBe(false);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(toggle.textContent).toContain("Show");
    expect(toggleHandler).toHaveBeenCalledWith(
      expect.objectContaining({
        detail: { sectionKey: "applications", open: false }
      })
    );
  });

  it("keeps help and state-badge behavior available to existing consumers", async () => {
    const element = createComponent({
      stateBadge: "Partial",
      helpText: "Retained evidence is incomplete."
    });
    await flushPromises();

    const help = element.shadowRoot.querySelector(
      '[data-id="disclosure-help"]'
    );
    const badge = element.shadowRoot.querySelector(
      '[data-id="disclosure-badge"]'
    );

    expect(badge.textContent).toContain("Partial");
    expect(badge.className).toContain("disclosure-badge-state");
    expect(help.getAttribute("aria-expanded")).toBe("false");

    help.click();
    await flushPromises();
    expect(help.getAttribute("aria-expanded")).toBe("true");
    expect(
      element.shadowRoot.querySelector('[data-id="disclosure-help-content"]')
        .textContent
    ).toContain("Retained evidence is incomplete");

    help.click();
    await flushPromises();
    expect(
      element.shadowRoot.querySelector('[data-id="disclosure-help-content"]')
    ).toBeNull();
  });

  it("uses accessible action fallbacks and blocks a disabled action", async () => {
    const disabledElement = createComponent({
      actionLabel: "Export CSV",
      actionDisabled: "true",
      actionDisabledText: "Disabled because no rows match."
    });
    const disabledHandler = jest.fn();
    disabledElement.addEventListener("sectionaction", disabledHandler);
    await flushPromises();

    const disabledAction = disabledElement.shadowRoot.querySelector(
      '[data-id="disclosure-action"]'
    );
    expect(disabledAction.disabled).toBe(true);
    expect(disabledAction.getAttribute("aria-label")).toBe(
      "Export CSV. Disabled because no rows match."
    );
    expect(disabledAction.getAttribute("title")).toBe(
      "Disabled because no rows match."
    );
    disabledAction.click();
    expect(disabledHandler).not.toHaveBeenCalled();

    document.body.removeChild(disabledElement);
    const enabledElement = createComponent({
      actionLabel: "Export CSV",
      actionAriaLabel: "Export Applications CSV",
      actionTitle: "Download the complete matching data"
    });
    const enabledHandler = jest.fn();
    enabledElement.addEventListener("sectionaction", enabledHandler);
    await flushPromises();

    const enabledAction = enabledElement.shadowRoot.querySelector(
      '[data-id="disclosure-action"]'
    );
    expect(enabledAction.getAttribute("aria-label")).toBe(
      "Export Applications CSV"
    );
    expect(enabledAction.getAttribute("title")).toBe(
      "Download the complete matching data"
    );
    enabledAction.click();
    expect(enabledHandler).toHaveBeenCalledWith(
      expect.objectContaining({ detail: { sectionKey: "applications" } })
    );
  });
});
