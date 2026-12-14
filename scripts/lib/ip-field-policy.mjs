import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";

export function readProductFields(root) {
  const result = {};
  for (const object of readdirSync(root)
    .filter((name) => name.endsWith("__c"))
    .sort()) {
    const folder = path.join(root, object);
    const xml = readFileSync(
      path.join(folder, object + ".object-meta.xml"),
      "utf8"
    );
    const nameField = xml.match(/<nameField>([\s\S]*?)<\/nameField>/u)[1];
    result[object] = {
      Name: {
        type: nameField.match(/<type>(.*?)<\/type>/u)[1],
        calculated: false
      }
    };
    for (const file of readdirSync(path.join(folder, "fields")).sort()) {
      const field = readFileSync(path.join(folder, "fields", file), "utf8");
      result[object][file.split(".")[0]] = {
        type: field.match(/<type>(.*?)<\/type>/u)[1],
        calculated: /<formula>/u.test(field),
        restricted: /<restricted>true<\/restricted>/u.test(field)
      };
    }
  }
  return result;
}

// Deterministic source fragment; the structural test compares this with Apex.
// Do not derive policy automatically from names: every schema field is reviewed
// in ip-field-classification.json, including explicit not-applicable entries.
export function renderApexFieldPolicy(policy) {
  return Object.entries(policy)
    .map(([object, fields]) => {
      const active = Object.entries(fields)
        .filter(([, info]) => info.policy !== "NOT_APPLICABLE_TYPE")
        .map(([field]) => field);
      return (
        "        '" +
        object +
        "' => new Set<String>{" +
        active.map((field) => "'" + field + "'").join(", ") +
        "}"
      );
    })
    .join(",\n");
}
