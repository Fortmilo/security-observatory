import IP_INPUTS from "../../../../../../scripts/fixtures/ip-source-inputs.json";
import {
  buildSbsSupportingEvidenceCsvContent,
  buildSbsControlTraceabilityCsvContent,
  buildActiveUserCsvContent,
  buildEntitlementsAssetRegisterCsvContent,
  buildEntitlementsLicenceHoldingsCsvContent,
  buildEntitlementsLinkedRecordsCsvContent,
  buildExternalConnectionsSectionCsvContent,
  buildGenericMetricCsvContent,
  buildLivePostureCardCsvContent,
  buildLivePostureCardExportRows,
  cleanMetricDetailDisplayValue,
  getIsoDateStamp,
  hasSbsAttributionAndEvidenceRows,
  sanitiseFileNameSegment
} from "c/socDashboardExportUtils";

const secretKey = (...parts) => parts.join("");
const secretPair = (keyParts, delimiter, value) =>
  `${secretKey(...keyParts)}${delimiter}${value}`;
const bearerCredential = (value) =>
  ["Authorization:", "Bearer", value].join(" ");
const pemCredential = (kind, value) =>
  `-----BEGIN ${kind}-----${value}-----END ${kind}-----`;

describe("c/socDashboardExportUtils CSV hardening", () => {
  it("neutralises spreadsheet formula prefixes, tabs, and carriage-return/newline values while leaving safe values unchanged", () => {
    const csvContent = buildGenericMetricCsvContent([
      {
        metric: "=cmd",
        title: "+cmd",
        detail: "-cmd",
        status: "@cmd",
        type: "\t=cmd",
        source: "line 1\r\nline 2",
        date: "safe value",
        risk: null
      }
    ]);

    expect(csvContent).toContain(`"'=cmd"`);
    expect(csvContent).toContain(`"'+cmd"`);
    expect(csvContent).toContain(`"'-cmd"`);
    expect(csvContent).toContain(`"'@cmd"`);
    expect(csvContent).toContain(`"' =cmd"`);
    expect(csvContent).toContain(`"line 1 line 2"`);
    expect(csvContent).toContain(`"safe value"`);
    expect(csvContent).toContain(`""`);
    expect(csvContent).not.toContain("Security Benchmark for Salesforce");
    expect(csvContent).not.toContain("CC BY-SA 4.0");
    expect(csvContent).not.toContain('"\t=cmd"');
    expect(csvContent).not.toContain("\r\nline 2");
  });

  it("caps live-posture export rows at the provided limit", () => {
    const card = {
      key: "live.sessions.active_now",
      label: "Active Sessions Now",
      displayValue: "3",
      summary: "Current sessions",
      supportsDetail: true,
      detailRows: [
        {
          title: "User One",
          status: "Ready",
          type: "Session",
          source: "AuthSession",
          observedAt: "2026-06-13 09:00",
          risk: "Info"
        },
        {
          title: "User Two",
          status: "Ready",
          type: "Session",
          source: "AuthSession",
          observedAt: "2026-06-13 09:01",
          risk: "Info"
        },
        {
          title: "User Three",
          status: "Ready",
          type: "Session",
          source: "AuthSession",
          observedAt: "2026-06-13 09:02",
          risk: "Info"
        }
      ]
    };

    const exportRows = buildLivePostureCardExportRows(card, 2);
    const csvContent = buildLivePostureCardCsvContent(card, 2);

    expect(exportRows).toHaveLength(2);
    expect(csvContent).toContain("User One");
    expect(csvContent).toContain("User Two");
    expect(csvContent).not.toContain("User Three");
    expect(csvContent.split("\r\n")[0]).toBe(
      '"Card Label","Metric Key","Count","Status","Severity","Observed At","User Display Name","Profile / Category Summary","Message / Summary"'
    );
    expect(csvContent).not.toContain("Salesforce Username");
    expect(csvContent.split("\r\n")).toHaveLength(3);
  });

  it("adds Salesforce Username only to Admin Sessions Now without changing rows or count", () => {
    const userId = "005000000000001AAA";
    const authSessionId = "0Ak000000000001AAA";
    const card = {
      key: "live.sessions.admin_now",
      label: "Admin Sessions Now",
      displayValue: "2",
      supportsDetail: true,
      detailRows: [
        {
          id: `session:${userId}:0`,
          userId,
          authSessionId,
          title: "Example Admin",
          detail: "example.admin@example.invalid",
          status: "Active user",
          type: "Administrator session",
          source: "AuthSession",
          observedAt: "2026-09-14 09:00",
          risk: "Medium"
        },
        {
          id: "session-without-username",
          title: "Admin Without Username",
          detail: null,
          status: "Active user",
          type: "Administrator session",
          source: "AuthSession",
          observedAt: "2026-09-14 09:01",
          risk: "Medium"
        }
      ]
    };

    const exportRows = buildLivePostureCardExportRows(card, 100);
    const csvContent = buildLivePostureCardCsvContent(card, 100);
    const csvLines = csvContent.split("\r\n");

    expect(csvLines[0]).toBe(
      '"Card Label","Metric Key","Count","Status","Severity","Observed At","User Display Name","Salesforce Username","Profile / Category Summary","Message / Summary"'
    );
    expect(exportRows).toHaveLength(2);
    expect(exportRows[0]).toEqual(
      expect.objectContaining({
        count: "2",
        userDisplayName: "Example Admin",
        salesforceUsername: "example.admin@example.invalid"
      })
    );
    expect(exportRows[1]).toEqual(
      expect.objectContaining({
        count: "2",
        userDisplayName: "Admin Without Username",
        salesforceUsername: ""
      })
    );
    expect(csvLines).toHaveLength(3);
    expect(csvLines[1]).toContain(
      '"Example Admin","example.admin@example.invalid"'
    );
    expect(csvLines[2]).toContain('"Admin Without Username",""');
    expect(csvContent).not.toContain("Unknown username");
    expect(csvContent).not.toContain("N/A");
    expect(csvContent).not.toContain("hidden user");
    expect(csvContent).not.toContain(userId);
    expect(csvContent).not.toContain(authSessionId);
  });

  it("applies shared formula, whitespace, sensitive-value, and IP hardening to the Salesforce Username cell", () => {
    const unsafeUsername =
      "=" +
      secretPair(["access", "_token"], "=", "TOP_SECRET") +
      " " +
      IP_INPUTS.IPV4 +
      ",\r\nexample.admin@example.invalid";
    const csvContent = buildLivePostureCardCsvContent({
      key: "live.sessions.admin_now",
      label: "Admin Sessions Now",
      displayValue: "1",
      supportsDetail: true,
      detailRows: [
        {
          title: "Example Admin",
          detail: unsafeUsername,
          status: "Active user",
          type: "Administrator session",
          source: "AuthSession",
          observedAt: "2026-09-14 09:00",
          risk: "Medium"
        }
      ]
    });

    expect(csvContent).toContain(
      `"'=${secretPair(["access", "_token"], "=", "[redacted]")} [redacted], example.admin@example.invalid"`
    );
    expect(csvContent).not.toContain("TOP_SECRET");
    expect(csvContent).not.toContain(IP_INPUTS.IPV4);
    expect(csvContent).not.toContain("\r\nexample.admin@example.invalid");
    expect(csvContent.split("\r\n")).toHaveLength(2);
  });

  it("uses stable External Connections columns with formula and sensitive-value protection", () => {
    const csvContent = buildExternalConnectionsSectionCsvContent([
      {
        section: "Applications & OAuth",
        recordType: "Selected-scan OAuth Usage",
        name: "=Formula application",
        value: 2,
        detail: "+formula-user@example.test",
        status: "Observed\r\nReview",
        sourceType: "OAuth Token",
        source: "OAuthToken",
        observedAt: "2026-07-22",
        evidenceState: "Review",
        evidenceLimitation:
          secretPair(["access", "_token"], "=", "TOKEN_VALUE") +
          " " +
          secretPair(["session", "Id"], "=", "SESSION_VALUE") +
          " " +
          IP_INPUTS.IPV4 +
          " " +
          IP_INPUTS.IPV6 +
          " " +
          IP_INPUTS.MAPPED_IPV6 +
          " " +
          IP_INPUTS.MAPPED_IPV6 +
          " " +
          IP_INPUTS.NAT64_IPV6 +
          " " +
          IP_INPUTS.MAPPED_ZERO_IPV6 +
          " " +
          secretPair(["private", "_key"], "=", "KEY_VALUE") +
          " " +
          secretPair(["certificate", "_body"], "=", "CERT_VALUE") +
          " SBS_V0_4_0_M1::SBS-ACS-001",
        exportScopeLimit: "Platform-safe maximum: 5,000 records.",
        internalOnlyValue: "must-not-export"
      }
    ]);

    expect(csvContent).toContain('"\'=Formula application"');
    expect(csvContent).toContain('"\'+formula-user@example.test"');
    expect(csvContent).toContain('"Observed Review"');
    expect(csvContent).toContain("[redacted]");
    expect(csvContent).toContain(
      secretPair(["access", "_token"], "=", "[redacted]")
    );
    expect(csvContent).toContain(
      secretPair(["session", "Id"], "=", "[redacted]")
    );
    expect(csvContent).not.toContain("TOKEN_VALUE");
    expect(csvContent).not.toContain("SESSION_VALUE");
    expect(csvContent).not.toContain(IP_INPUTS.IPV4);
    expect(csvContent).not.toContain(IP_INPUTS.IPV6);
    expect(csvContent).not.toContain("51.100.12");
    expect(csvContent).not.toContain("168.1.1");
    expect(csvContent).not.toContain("0.2.33");
    expect(csvContent).not.toContain("255.255.255");
    expect(csvContent).not.toContain("KEY_VALUE");
    expect(csvContent).not.toContain("CERT_VALUE");
    expect(csvContent).toContain("SBS_V0_4_0_M[redacted]SBS-ACS-001");
    expect(csvContent).not.toContain("must-not-export");
    expect(csvContent.split("\r\n")).toHaveLength(2);
  });

  it("carries the fixed retained-evidence read limitation in the existing Evidence Limitation column without exporting the reason code", () => {
    const limitation =
      "Some retained scanner-family evidence could not be read for this scan. Affected families are shown as Unknown and no clean or zero result is implied.";
    const reasonCode = "family_evidence_read_failed";
    const csvContent = buildExternalConnectionsSectionCsvContent([
      {
        section: "Applications & OAuth",
        recordType: "Selected-scan metric",
        name: "Retained application evidence",
        evidenceState: "Not assessed",
        evidenceLimitation: limitation,
        safeReasonCode: reasonCode
      }
    ]);

    expect(csvContent).toContain('"Evidence Limitation"');
    expect(csvContent).toContain(`"${limitation}"`);
    expect(csvContent).not.toContain(reasonCode);
  });

  it("builds licence-holdings rows from safe fields and adds assignment capture columns only when present", () => {
    const csvContent = buildEntitlementsLicenceHoldingsCsvContent([
      {
        id: "detail-must-not-export",
        stableHoldingId: "050000000000001AAA",
        licenceFamily: "Package Licence",
        licenceName: "=Formula holding",
        total: 5,
        assigned: 7,
        available: -2,
        allocationLabel: "Over-assigned\r\nReview",
        expiryLabel: "Expired 2026-07-01",
        reviewLabel: "Requires review",
        assignmentCaptureStatus: "Incomplete",
        assignmentExpectedCount: 7,
        assignmentCapturedCount: 5,
        internalRowAction: "open_assignments"
      }
    ]);

    expect(csvContent).toContain(
      '"Licence type","Licence","Total","Assigned","Available","Allocation state","Expiry","Review state","Assignment capture state","Expected assignment count","Captured assignment count"'
    );
    expect(csvContent).toContain(`"'=Formula holding"`);
    expect(csvContent).toContain('"Over-assigned Review"');
    expect(csvContent).toContain('"Incomplete","7","5"');
    expect(csvContent).not.toContain("050000000000001AAA");
    expect(csvContent).not.toContain("open_assignments");
    expect(
      buildEntitlementsLicenceHoldingsCsvContent([
        {
          licenceFamily: "Salesforce User Licence",
          licenceName: "Salesforce"
        }
      ]).split("\r\n")[0]
    ).not.toContain("Assignment capture state");
  });

  it("builds asset-register CSV from display fields without IDs or row actions", () => {
    const csvContent = buildEntitlementsAssetRegisterCsvContent([
      {
        id: "asset-must-not-export",
        assetId: "a0B000000000001AAA",
        assetKey: "PackageLicense:must-not-export",
        name: "+Formula asset",
        assetType: "Managed Package",
        assetStatus: "Observed",
        riskLevel: "Review",
        payType: "Paid",
        vendor:
          secretPair(["session", "Id"], "=", "SESSION_VALUE") +
          " " +
          IP_INPUTS.IPV4,
        renewalDateDisplay: "2026-12-01",
        licenceSummary: "5 assigned",
        rowAction: "open_asset"
      }
    ]);

    expect(csvContent).toContain(
      '"Asset","Type","Status","Risk","Cost type","Vendor","Renewal","Licences"'
    );
    expect(csvContent).toContain(`"'+Formula asset"`);
    expect(csvContent).toContain("[redacted]");
    expect(csvContent).not.toContain("a0B000000000001AAA");
    expect(csvContent).not.toContain("PackageLicense:must-not-export");
    expect(csvContent).not.toContain("open_asset");
  });

  it("builds linked-record CSV from display fields without source-record IDs", () => {
    const csvContent = buildEntitlementsLinkedRecordsCsvContent([
      {
        id: "source-must-not-export",
        sourceRecordId: "0PL000000000001AAA",
        securityAssetId: "a0B000000000001AAA",
        sourceNameDisplay: "@Formula source",
        sourceTypeDisplay: "Permission set licence",
        sourceStatusDisplay: "Observed",
        securityAssetName: "Analytics licence",
        sourceOrgDisplay: "Current org",
        lastSeenDisplay: "2026-07-28",
        sourceObjectApiName: "PermissionSetLicense"
      }
    ]);

    expect(csvContent).toContain(
      '"Source name","Source type","Status","Asset","Organisation","Last seen"'
    );
    expect(csvContent).toContain(`"'@Formula source"`);
    expect(csvContent).not.toContain("0PL000000000001AAA");
    expect(csvContent).not.toContain("a0B000000000001AAA");
    expect(csvContent).not.toContain("PermissionSetLicense");
  });

  it("keeps shared date, filename, fallback, and active-user CSV helpers stable", () => {
    const isoDateSpy = jest
      .spyOn(Date.prototype, "toISOString")
      .mockReturnValue("2026-07-22T12:00:00.000Z");

    try {
      expect(getIsoDateStamp()).toBe("2026-07-22");
      expect(sanitiseFileNameSegment(" SCAN / 1001 ")).toBe("scan-1001");
      expect(sanitiseFileNameSegment("***")).toBe("metric");
      expect(sanitiseFileNameSegment()).toBe("metric");
      expect(cleanMetricDetailDisplayValue("  first\nsecond  ")).toBe(
        "first second"
      );
      expect(cleanMetricDetailDisplayValue("\t", "Not captured")).toBe(
        "Not captured"
      );

      const activeUserCsv = buildActiveUserCsvContent([
        {
          name: "Example User",
          username: "user@example.test",
          active: true,
          frozen: false
        }
      ]);
      expect(activeUserCsv).toContain("Example User");
      expect(activeUserCsv).toContain("user@example.test");
    } finally {
      isoDateSpy.mockRestore();
    }
  });

  it.each([
    null,
    { supportsDetail: false, detailRows: [{}] },
    { supportsDetail: true, detailRows: null },
    { supportsDetail: true, detailRows: [] }
  ])(
    "returns no live-posture rows for an unavailable detail contract",
    (card) => {
      expect(buildLivePostureCardExportRows(card, 10)).toEqual([]);
    }
  );

  it("uses live-posture warning and row fallbacks without an unsafe cap", () => {
    const rows = buildLivePostureCardExportRows(
      {
        supportsDetail: true,
        detailRows: [{}, { status: "Observed", risk: "Review" }],
        summary: "Current evidence",
        warning: "Source may be delayed",
        countValue: null,
        statusLabel: "Ready",
        severity: "Info",
        windowLabel: "Current window"
      },
      Number.NaN
    );

    expect(rows).toHaveLength(2);
    expect(rows[0]).toEqual(
      expect.objectContaining({
        cardLabel: "Live posture card",
        metricKey: "",
        count: "Not captured",
        status: "Ready",
        severity: "Info",
        observedAt: "Not captured",
        categorySummary: "Current window",
        messageSummary: "Current evidence Warning: Source may be delayed"
      })
    );
    expect(rows[1].status).toBe("Observed");
    expect(rows[1].severity).toBe("Review");
  });

  it("exports one quoted, sanitised row per retained SBS control and suppresses legacy export", () => {
    const context = {
      exportAvailable: true,
      scanNumber: "SCAN-1",
      registryKey: "M1",
      registryVersionLabel: "1.0",
      mappingRevision: 1,
      rows: [
        {
          controlKey: "SBS-ACS-004",
          controlTitle: "=formula",
          domainLabel: "Access",
          coverageType: "Partial Evidence",
          mappedFamiliesLabel: "permission_risk, data_exfiltration",
          familyStatesLabel: "permission_risk: observed",
          presentationOutcome: "Risk evidence surfaced",
          retainedFindingCount: 2,
          findingsRouteLabel:
            "View findings for scanner family permission_risk, mapped to SBS-ACS-004",
          degraded: false,
          degradedCause:
            secretPair(["session", "Id"], "=", "SESSION_VALUE") +
            " " +
            IP_INPUTS.IPV4
        }
      ]
    };

    const csv = buildSbsControlTraceabilityCsvContent(context);
    const lines = csv.split("\r\n");
    expect(lines).toHaveLength(3);
    expect(lines[0].split(",")).toHaveLength(14);
    expect(lines[1].split(",")).toHaveLength(14);
    expect(lines[1]).toContain(
      "NOTICE - Attribution only and not scan evidence"
    );
    expect(lines[1]).toContain("Security Benchmark for Salesforce");
    expect(lines[1]).toContain("Retained SBS version: 1.0");
    expect(lines[1]).toContain("CC BY-SA 4.0");
    expect(lines[1]).toContain(
      "https://creativecommons.org/licenses/by-sa/4.0/"
    );
    expect(lines[1]).toContain("modified text");
    expect(lines[1]).toContain("Fortmilo");
    expect(csv).toContain(`"'=formula"`);
    expect(csv).toContain("[redacted]");
    expect(csv).toContain('"Retained family findings"');
    expect(csv).not.toContain('"Safe Finding Reference"');
    expect(csv).not.toContain("View findings");
    expect(
      buildSbsControlTraceabilityCsvContent({
        ...context,
        exportAvailable: false
      })
    ).toBe("");
  });

  it("exports stable supporting-evidence finding, linked, unlinked, and limitation rows safely", () => {
    const csv = buildSbsSupportingEvidenceCsvContent({
      scanNumber: "SCAN/1",
      controlKey: "SBS-ACS-007",
      controlTitle: "Access control",
      registryVersionLabel: "Manual SBS v1",
      findingRows: [
        {
          findingKey: "F1",
          attributedFamilyKey: "permission_risk",
          title: "=Formula",
          severity: "High",
          sanitisedEvidence: "session id " + IP_INPUTS.IPV4
        }
      ],
      detailRows: [
        {
          detailKey: "D1",
          findingKey: "F1",
          attributedFamilyKey: "permission_risk",
          username: "+actual@example.test",
          affectedItem: "Permission"
        }
      ],
      unlinkedDetailRows: [
        {
          detailKey: "D2",
          attributedFamilyKey: "permission_risk",
          username: "real@example.test",
          affectedItem: "Profile"
        }
      ],
      limitation: "Family evidence does not prove the exact control population."
    });
    const lines = csv.split("\r\n");
    expect(lines).toHaveLength(6);
    expect(lines[0].split(",")).toHaveLength(18);
    expect(lines[1].split(",")).toHaveLength(18);
    expect(lines[1]).toContain(
      "NOTICE - Attribution only and not scan evidence"
    );
    expect(lines[1]).toContain("Security Benchmark for Salesforce");
    expect(lines[1]).toContain("Retained SBS version: Manual SBS v1");
    expect(lines[1]).toContain("CC BY-SA 4.0");
    expect(lines[1]).toContain(
      "https://creativecommons.org/licenses/by-sa/4.0/"
    );
    expect(lines[1]).toContain("modified text");
    expect(lines[1]).toContain("Fortmilo");
    expect(csv).toContain('"Not applicable"');
    expect(csv).toContain('"\'+actual@example.test"');
    expect(csv).toContain('"real@example.test"');
    expect(csv).toContain("[redacted]");
    expect(csv).not.toContain(IP_INPUTS.IPV4);
  });

  it("preserves safe password terminology while redacting complete secret values and credential forms", () => {
    const csv = buildGenericMetricCsvContent([
      {
        metric: "Password",
        title: "Password History",
        detail: [
          "Minimum Password Length",
          "Enforce Password History",
          "Password Policies",
          "Username Password",
          "Minimum Password Length: 8",
          "password=SecretValue",
          "password: AnotherSecret",
          "passwd=PasswdSecret",
          '"password": "SuperSecretValue123"',
          "'password': 'SingleQuotedSecret123'",
          '"client_secret":"ClientJsonSecret123"',
          '"access_token": "AccessJsonSecret123"',
          '"refresh_token": "RefreshJsonSecret123"',
          '"sessionId": "SessionJsonSecret123"',
          '"api_key": "ApiJsonSecret123"',
          secretPair(["client", "_secret"], "=", "ClientSecretValue"),
          secretPair(["consumer", "_secret"], "=", "ConsumerSecretValue"),
          secretPair(["access", "_token"], "=", "AccessTokenValue"),
          secretPair(["refresh", "_token"], "=", "RefreshTokenValue"),
          "delete_token=DeleteTokenValue",
          secretPair(["session", "Id"], "=", "SessionValue"),
          "api_key=ApiKeyValue",
          bearerCredential("HeaderBearerValue"),
          "Bearer StandaloneBearerValue",
          "https://example-user:UrlPassword@example.test/path",
          pemCredential("PRIVATE KEY", "PRIVATE_KEY_VALUE"),
          pemCredential("CERTIFICATE", "CERTIFICATE_VALUE"),
          IP_INPUTS.IPV4,
          IP_INPUTS.IPV6
        ].join("; "),
        status: "Observed",
        type: "Security metadata",
        source: "Password Policies",
        date: "2026-09-21",
        risk: "Info"
      }
    ]);

    [
      "Password",
      "Password History",
      "Minimum Password Length",
      "Enforce Password History",
      "Password Policies",
      "Username Password",
      "Minimum Password Length: 8"
    ].forEach((safeLabel) => expect(csv).toContain(safeLabel));
    expect(csv).toContain("password=[redacted]");
    expect(csv).toContain("password: [redacted]");
    expect(csv).toContain('""password"": [redacted]');
    expect(csv).toContain("'password': [redacted]");
    expect(csv).toContain('""client_secret"":[redacted]');
    expect(csv).toContain('""access_token"": [redacted]');
    expect(csv).toContain('""refresh_token"": [redacted]');
    expect(csv).toContain('""sessionId"": [redacted]');
    expect(csv).toContain('""api_key"": [redacted]');
    expect(csv).toContain(bearerCredential("[redacted]"));
    expect(csv).toContain("Bearer [redacted]");
    expect(csv).toContain("https://example-user:[redacted]@example.test/path");
    [
      "SecretValue",
      "AnotherSecret",
      "PasswdSecret",
      "SuperSecretValue123",
      "SingleQuotedSecret123",
      "ClientJsonSecret123",
      "AccessJsonSecret123",
      "RefreshJsonSecret123",
      "SessionJsonSecret123",
      "ApiJsonSecret123",
      "ClientSecretValue",
      "ConsumerSecretValue",
      "AccessTokenValue",
      "RefreshTokenValue",
      "DeleteTokenValue",
      "SessionValue",
      "ApiKeyValue",
      "HeaderBearerValue",
      "StandaloneBearerValue",
      "UrlPassword",
      "PRIVATE_KEY_VALUE",
      "CERTIFICATE_VALUE",
      IP_INPUTS.IPV4,
      IP_INPUTS.IPV6
    ].forEach((secretValue) => expect(csv).not.toContain(secretValue));
  });

  it("preserves finding severityOrStatus and falls back to severity without header-only output", () => {
    const csv = buildSbsSupportingEvidenceCsvContent({
      scanNumber: "SCAN-1",
      controlKey: "SBS-ACS-004",
      controlTitle: "Access control",
      findingRows: [
        {
          findingKey: "F1",
          title: "Explicit status",
          severityOrStatus: "Needs administrator review",
          severity: "High"
        },
        {
          findingKey: "F2",
          title: "Severity fallback",
          severity: "Moderate"
        }
      ],
      detailRows: [],
      unlinkedDetailRows: []
    });
    const lines = csv.split("\r\n");

    expect(lines).toHaveLength(4);
    expect(lines[2]).toContain('"Needs administrator review"');
    expect(lines[2]).not.toContain('"High"');
    expect(lines[3]).toContain('"Moderate"');
    expect(
      buildSbsSupportingEvidenceCsvContent({
        scanNumber: "SCAN-1",
        controlKey: "SBS-ACS-004",
        findingRows: [],
        detailRows: [],
        unlinkedDetailRows: []
      })
    ).toBe("");
  });

  it("degrades a missing retained SBS version to Not captured and retains attribution for truncated evidence", () => {
    const csv = buildSbsSupportingEvidenceCsvContent({
      scanNumber: "SCAN-1",
      controlKey: "SBS-ACS-004",
      controlTitle: "Access control",
      registryVersionLabel: " ",
      findingRowsTruncated: true,
      detailRowsTruncated: true,
      findingRows: [{ title: "Bounded returned finding" }],
      detailRows: [],
      unlinkedDetailRows: []
    });
    const lines = csv.split("\r\n");

    expect(lines[1]).toContain("Retained SBS version: Not captured");
    expect(lines[1]).toContain("Security Benchmark for Salesforce");
    expect(lines[2]).toContain("Bounded returned finding");
  });

  it("rejects empty and header-plus-NOTICE-only SBS CSV payloads", () => {
    const noticeOnlyCsv = [
      '"Header one","Header two"',
      '"NOTICE - Attribution only and not scan evidence.",""'
    ].join("\r\n");

    expect(hasSbsAttributionAndEvidenceRows("")).toBe(false);
    expect(hasSbsAttributionAndEvidenceRows(noticeOnlyCsv)).toBe(false);
    expect(
      hasSbsAttributionAndEvidenceRows(
        `${noticeOnlyCsv}\r\n"retained evidence","observed"`
      )
    ).toBe(true);
  });
});
