import { createElement } from "lwc";
import SocTableShell from "c/socTableShell";

describe("c-soc-table-shell", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("renders empty, short and populated rows inside the bounded table shell", async () => {
    const element = createElement("c-soc-table-shell", {
      is: SocTableShell
    });
    const columns = [{ label: "Name", fieldName: "name", type: "text" }];

    element.columns = columns;
    element.rows = [];
    document.body.appendChild(element);
    await Promise.resolve();

    const tableShell = element.shadowRoot.querySelector(
      '[data-id="table-shell"]'
    );
    const datatable = element.shadowRoot.querySelector("lightning-datatable");

    expect(tableShell).not.toBeNull();
    expect(datatable.keyField).toBe("id");
    expect(datatable.columns).toEqual(columns);
    expect(datatable.data).toEqual([]);

    element.rows = [{ id: "row-1", name: "Example" }];
    await Promise.resolve();

    expect(datatable.data).toEqual([{ id: "row-1", name: "Example" }]);
  });

  it("forwards datatable row actions without changing their detail", () => {
    const element = createElement("c-soc-table-shell", {
      is: SocTableShell
    });
    const listener = jest.fn();
    const detail = {
      action: { name: "open_asset" },
      row: { id: "asset-1" }
    };

    element.addEventListener("rowaction", listener);
    document.body.appendChild(element);

    element.shadowRoot
      .querySelector("lightning-datatable")
      .dispatchEvent(new CustomEvent("rowaction", { detail }));

    expect(listener).toHaveBeenCalledTimes(1);
    expect(listener.mock.calls[0][0].detail).toEqual(detail);
  });
});
