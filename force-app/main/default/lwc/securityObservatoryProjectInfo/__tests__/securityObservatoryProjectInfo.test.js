import { createElement } from "lwc";
import SecurityObservatoryProjectInfo from "c/securityObservatoryProjectInfo";

const GITHUB_URL = "https://github.com/Fortmilo/security-observatory";
const YOUTUBE_URL = "https://www.youtube.com/@fortmilo";
const SUPPORT_EMAIL = "info@fortmilo.co.uk";

function createComponent() {
  const element = createElement("c-security-observatory-project-info", {
    is: SecurityObservatoryProjectInfo
  });
  element.githubUrl = GITHUB_URL;
  document.body.appendChild(element);
  return element;
}

function normaliseText(element) {
  return element.textContent.replace(/\s+/g, " ").trim();
}

describe("c-security-observatory-project-info", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("renders the simplified project details and GitHub link contract", () => {
    const element = createComponent();
    const definitionList = element.shadowRoot.querySelector(
      "dl.project-info-list"
    );
    const terms = Array.from(definitionList.querySelectorAll("dt")).map(
      normaliseText
    );
    const definitions = Array.from(definitionList.querySelectorAll("dd")).map(
      normaliseText
    );
    const links = element.shadowRoot.querySelectorAll("a");

    expect(terms).toEqual(["GitHub", "Support", "Release version"]);
    expect(definitions).toEqual(["Repository", SUPPORT_EMAIL, "v1"]);
    expect(element.shadowRoot.textContent).not.toContain("Project");
    expect(element.shadowRoot.textContent).not.toContain(
      "Security Observatory"
    );
    expect(element.shadowRoot.textContent).not.toContain("Purpose");
    expect(element.shadowRoot.textContent).not.toContain(
      "Clear read-only Salesforce security visibility for admins and architects."
    );
    expect(links).toHaveLength(1);
    expect(links[0]).toBe(definitionList.querySelector("a"));
    expect(normaliseText(links[0])).toBe("Repository");
    expect(links[0].getAttribute("href")).toBe(GITHUB_URL);
    expect(links[0].getAttribute("target")).toBe("_blank");
    expect(links[0].getAttribute("rel")).toBe("noopener noreferrer");
    expect(element.shadowRoot.textContent).not.toContain("SecuredForce");
    expect(element.shadowRoot.textContent).not.toContain(YOUTUBE_URL);
    expect(
      Array.from(links).filter(
        (link) => link.getAttribute("href") === GITHUB_URL
      )
    ).toHaveLength(1);
  });

  it("renders Fortmilo support without personal attribution", () => {
    const element = createComponent();
    const forbiddenPersonalCopy = [
      "Special thanks",
      "wife",
      "son",
      "Ali",
      "Daniel",
      "Lucas",
      "Jakub",
      "Gerry",
      "John"
    ];

    expect(element.shadowRoot.textContent).toContain(SUPPORT_EMAIL);
    expect(
      element.shadowRoot.querySelector('[data-id="special-thanks"]')
    ).toBeNull();
    forbiddenPersonalCopy.forEach((copy) => {
      expect(element.shadowRoot.textContent).not.toContain(copy);
    });
  });
});
