import IP_INPUTS from "../../../../../../scripts/fixtures/ip-source-inputs.json";
import IP_MATRIX from "../../../../../../scripts/fixtures/ip-behaviour-matrix.json";
import {
  buildGenericMetricCsvContent,
  buildActiveUserCsvContent,
  buildExternalConnectionsSectionCsvContent,
  buildEntitlementsLicenceHoldingsCsvContent,
  buildEntitlementsAssetRegisterCsvContent,
  buildEntitlementsLinkedRecordsCsvContent,
  buildSbsControlTraceabilityCsvContent,
  buildSbsSupportingEvidenceCsvContent,
  buildLivePostureCardCsvContent,
  sanitiseIpPayload,
  sanitiseIpText,
  sanitiseFileNameSegment
} from "c/socDashboardExportUtils";
const MATRIX_INPUTS = {
  ...IP_INPUTS,
  ...Object.fromEntries(
    Object.entries(IP_MATRIX.derivedAddressParts).map(([name, parts]) => [
      name,
      parts.join(":")
    ])
  )
};
const pair = IP_INPUTS.IPV4 + " / " + IP_INPUTS.IPV6;
describe("Claude adversarial behaviour matrix", () => {
  it.each(IP_MATRIX.provenanceCases)(
    "M-5 strict user/source text: $id",
    ({ prefix, parts, expected }) => {
      const value = prefix + parts.join(":");
      expect(sanitiseIpText(value)).toBe(expected);
      expect(
        sanitiseIpPayload({
          reviewNotes: value,
          evidence: value,
          controlKey: value,
          registryKey: value
        })
      ).toEqual({
        reviewNotes: expected,
        evidence: expected,
        controlKey: expected,
        registryKey: expected
      });
      expect(sanitiseIpPayload({ [value]: value })).toEqual({
        [expected]: expected
      });
      expect(buildGenericMetricCsvContent([{ detail: value }])).toContain(
        '"' + expected + '"'
      );
      expect(
        buildSbsControlTraceabilityCsvContent({
          exportAvailable: true,
          rows: [{ controlKey: value }]
        })
      ).not.toContain(value);
      expect(
        buildSbsSupportingEvidenceCsvContent({
          controlKey: value,
          findingRows: [{ sanitisedEvidence: value }]
        })
      ).not.toContain(value);
    }
  );
  it.each(IP_MATRIX.machineKeyParts)(
    "actual SBS exports preserve separate registry/control components for %s",
    (registry, control) => {
      const payload = sanitiseIpPayload({
        registryKey: registry,
        controlKey: control,
        evidence: registry + "::" + control
      });
      expect(payload.registryKey).toBe(registry);
      expect(payload.controlKey).toBe(control);
      expect(payload.evidence).toBe(sanitiseIpText(registry + "::" + control));
      const csv = buildSbsControlTraceabilityCsvContent({
        exportAvailable: true,
        registryKey: registry,
        rows: [{ controlKey: control }]
      });
      expect(csv).toContain('"' + registry + '"');
      expect(csv).toContain('"' + control + '"');
      expect(
        buildSbsSupportingEvidenceCsvContent({
          controlKey: control,
          findingRows: [{ title: "Retained" }]
        })
      ).toContain('"' + control + '"');
    }
  );
  it.each(IP_MATRIX.benignWordContexts)(
    "preserves existing benign word context %s",
    (value) => expect(sanitiseIpText(value)).toBe(value)
  );
  it.each(IP_MATRIX.exactCases)(
    "preserves the exact safe remainder for $id",
    ({ input, expected }) => {
      const value = input.replace(
        /\{(\w+)\}/gu,
        (_, name) => MATRIX_INPUTS[name]
      );
      expect(sanitiseIpText(value)).toBe(expected);
      expect(sanitiseIpPayload({ reviewNotes: value })).toEqual({
        reviewNotes: expected
      });
      expect(buildGenericMetricCsvContent([{ detail: value }])).toContain(
        '"' + expected + '"'
      );
    }
  );
  it.each(IP_MATRIX.addresses)(
    "removes %s in every left/right context from UI and CSV",
    (name) => {
      for (const left of IP_MATRIX.left)
        for (const right of IP_MATRIX.right) {
          const value = left + IP_INPUTS[name] + right;
          expect(sanitiseIpText(value)).not.toContain(IP_INPUTS[name]);
          expect(
            JSON.stringify(sanitiseIpPayload({ evidence: value }))
          ).not.toContain(IP_INPUTS[name]);
          expect(
            buildGenericMetricCsvContent([{ detail: value }])
          ).not.toContain(IP_INPUTS[name]);
        }
    }
  );
  it.each(IP_MATRIX.sentences)(
    "removes realistic labelled input %s",
    (template) => {
      const value = template.replace(
        /\{(\w+)\}/gu,
        (_, name) => MATRIX_INPUTS[name]
      );
      const output = sanitiseIpText(value);
      for (const name of IP_MATRIX.addresses)
        expect(output).not.toContain(IP_INPUTS[name]);
    }
  );
  it("keeps narrow approved version context and removes IP-labelled or out-of-series values", () => {
    const version = [1, 0, 0, 3].join(".");
    for (const text of [
      "`" + version + "`",
      "`" + version + " -> " + version + "`",
      "`" + version + " → " + version + "`",
      "prepackage-" + version + "-integration"
    ])
      expect(sanitiseIpText(text)).toBe(text);
    for (const prefix of IP_MATRIX.preserveVersionPrefixes) {
      const value = prefix + version + " for this org";
      expect(sanitiseIpText(value)).toBe(value);
      expect(buildGenericMetricCsvContent([{ detail: value }])).toContain(
        value
      );
    }
    for (const value of [
      "SourceIp=" + version,
      "version " + "unrelated ".repeat(20) + version
    ])
      expect(sanitiseIpText(value)).not.toContain(version);
    const otherVersion = [1, 2, 3, 4].join(".");
    expect(sanitiseIpText("build version " + otherVersion)).not.toContain(
      otherVersion
    );
    expect(sanitiseIpText(["abc", "", "def"].join(":"))).toBe("[redacted]");
  });
});
function expectAbsent(output) {
  for (const value of [
    IP_INPUTS.IPV4,
    IP_INPUTS.IPV6,
    "203.0.113",
    "85a3",
    "8a2e"
  ]) {
    expect(output).not.toContain(value);
  }
}
describe("REQ-049D both-family output matrix", () => {
  it("excludes both families from generic metric CSV", () => {
    const input = [{ metric: "External", detail: pair }];
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildGenericMetricCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from finding/detail CSV", () => {
    const input = [
      { metric: "External", title: pair, detail: pair, source: pair }
    ];
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildGenericMetricCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from comparison CSV", () => {
    const input = [
      { metric: "External", title: pair, detail: pair, status: "Changed" }
    ];
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildGenericMetricCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from active users CSV", () => {
    const input = [{ name: pair, username: "External", profile: pair }];
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildActiveUserCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from external connections CSV", () => {
    const input = [
      {
        section: "External",
        name: pair,
        detail: pair,
        evidenceLimitation: pair
      }
    ];
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildExternalConnectionsSectionCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from licence holdings CSV", () => {
    const input = [{ licenceFamily: "External", licenceName: pair }];
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildEntitlementsLicenceHoldingsCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from asset register CSV", () => {
    const input = [{ name: pair, vendor: "External", licenceSummary: pair }];
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildEntitlementsAssetRegisterCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from linked records CSV", () => {
    const input = [{ sourceNameDisplay: pair, sourceTypeDisplay: "External" }];
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildEntitlementsLinkedRecordsCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from SBS traceability CSV", () => {
    const input = {
      exportAvailable: true,
      scanNumber: "External",
      rows: [{ controlKey: pair, controlTitle: pair }]
    };
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildSbsControlTraceabilityCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from SBS supporting evidence CSV", () => {
    const input = {
      scanNumber: "External",
      findingRows: [{ title: pair, sanitisedEvidence: pair }],
      detailRows: [{ affectedItem: pair }],
      unlinkedDetailRows: [{ title: pair }]
    };
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildSbsSupportingEvidenceCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("excludes both families from live posture CSV", () => {
    const input = {
      supportsDetail: true,
      label: "External",
      summary: pair,
      detailRows: [{ title: pair, source: pair }]
    };
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV4);
    expect(JSON.stringify(input)).toContain(IP_INPUTS.IPV6);
    const output = buildLivePostureCardCsvContent(input);
    expectAbsent(output);
    expect(output).toContain("External");
    expect(output).toContain("[redacted]");
    expect(output.split("\r\n").length).toBeGreaterThan(1);
  });
  it("sanitises nested UI input, keys and error messages without mutating safe data", () => {
    const input = {
      findings: [{ title: pair, evidence: pair }],
      details: [{ sourceRecordName: pair }],
      status: "External",
      count: 2,
      rawIpCopy: pair
    };
    const output = sanitiseIpPayload(input);
    expectAbsent(JSON.stringify(output));
    expect(output.status).toBe("External");
    expect(output.count).toBe(2);
    expect(input.rawIpCopy).toBe(pair);
    expectAbsent(JSON.stringify(sanitiseIpPayload(new Error(pair))));
    expectAbsent(sanitiseFileNameSegment(pair));
    expect(
      sanitiseIpPayload("SourceIp raw IP 1.0.3 at 2026-09-05T12:30:00Z")
    ).toBe("SourceIp raw IP 1.0.3 at 2026-09-05T12:30:00Z");
    const keyed = Object.fromEntries([
      [pair, pair],
      ["__proto__", { polluted: true }]
    ]);
    const safeKeyed = sanitiseIpPayload(keyed);
    expectAbsent(JSON.stringify(safeKeyed));
    expect(Object.getPrototypeOf(safeKeyed)).toBe(Object.prototype);
  });
  it.each(Object.keys(IP_INPUTS))(
    "removes complete %s without residual host fragments",
    (name) => {
      const output = sanitiseIpPayload("External " + IP_INPUTS[name]);
      expect(output).toBe("External [redacted]");
    }
  );
});
