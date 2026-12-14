import { api, LightningElement } from "lwc";

export default class SocTableShell extends LightningElement {
  @api keyField = "id";
  @api rows = [];
  @api columns = [];

  handleRowAction(event) {
    this.dispatchEvent(
      new CustomEvent("rowaction", {
        detail: event.detail
      })
    );
  }
}
