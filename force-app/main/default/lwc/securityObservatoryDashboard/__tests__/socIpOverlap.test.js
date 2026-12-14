import IP_MATRIX from "../../../../../../scripts/fixtures/ip-behaviour-matrix.json";
import {
  sanitiseIpText,
  sanitiseIpPayload,
  buildGenericMetricCsvContent
} from "c/socDashboardExportUtils";

// Independent IPv4 residual oracle: validate every dotted candidate, including
// shorter final octets exposed by an overlapping IPv6 replacement.
function rawIpv4s(value) {
  const found = [];
  for (const match of value.matchAll(/(?=((?:\d{1,3}\.){3}\d{1,3}))/gu)) {
    for (
      let end = match[1].length;
      end > match[1].lastIndexOf(".") + 1;
      end--
    ) {
      const candidate = match[1].slice(0, end);
      if (
        candidate
          .split(".")
          .every(
            (octet) => /^(0|[1-9]\d{0,2})$/u.test(octet) && Number(octet) <= 255
          )
      )
        found.push(candidate);
    }
  }
  return found;
}

describe("H-NEW sequential IPv6 then IPv4 overlap regression", () => {
  it.each(IP_MATRIX.overlapCases)(
    "$id through actual text, payload and CSV",
    ({ octets, suffixParts, beforeParts, after, expected }) => {
      const input =
        beforeParts.join(":") +
        octets.join(".") +
        suffixParts.join(":") +
        after;
      const text = sanitiseIpText(input);
      expect(text).toBe(expected);
      const payload = sanitiseIpPayload({
        detail: input,
        nested: [{ [input]: input }]
      });
      expect(payload).toEqual({
        detail: expected,
        nested: [{ [expected]: expected }]
      });
      const csv = buildGenericMetricCsvContent([{ detail: input }]);
      expect(csv).toContain('"' + expected + '"');
      for (const output of [text, JSON.stringify(payload), csv])
        expect(rawIpv4s(output)).toEqual([]);
    }
  );
});
