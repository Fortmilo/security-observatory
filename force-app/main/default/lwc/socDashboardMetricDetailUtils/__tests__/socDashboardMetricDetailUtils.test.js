import {
  buildDistinctUserMetricDetailCountDisplay,
  buildGenericMetricDetailRow,
  buildGroupedEvidenceRows,
  buildSelectedMetricDetailCountDisplay,
  buildSessionEvidenceRow,
  buildSetupAuditEvidenceRow,
  getSessionEvidenceGrain
} from "c/socDashboardMetricDetailUtils";

// #167 inventory: grain governs presentation; Changed refers to this slice.
const SURFACE_MATRIX = [
  [
    "Selected Metric Details",
    "mixed",
    "A/B where justified",
    "YES",
    "shared cached presentation and server-search debounce"
  ],
  [
    "Session event metrics",
    "event / user parent",
    "A: grouped",
    "YES",
    "nine explicit event metrics repeat user identity"
  ],
  [
    "Session user metrics",
    "distinct user",
    "B: compact flat",
    "YES",
    "one retained row remains one user"
  ],
  [
    "Login metric details",
    "distinct failed-login user; others aggregate only",
    "B/D: existing list/static",
    "NO",
    "Login Slice 2B is absent; do not invent events"
  ],
  [
    "OAuth metric details",
    "application/user summary or authorisation",
    "D: existing evidence rows",
    "NO",
    "an authorisation is not a Session event"
  ],
  [
    "Permission/data-exposure metric details",
    "user/grant/source relationship",
    "D: existing evidence rows",
    "NO",
    "preserve assignment and permission grain"
  ],
  [
    "Licence metric details",
    "licence holding / user assignment",
    "C: inventory/list",
    "NO",
    "existing structured fields and distinct assignments"
  ],
  [
    "Setup Audit metric details",
    "change / actor username",
    "A: grouped",
    "YES",
    "structured actor, action and timestamp already retained"
  ],
  [
    "Live Posture Details",
    "presentation summary row",
    "D: existing evidence rows",
    "YES",
    "cache row mapping; reliable structured parent key unavailable"
  ],
  [
    "Findings supporting detail",
    "finding-specific affected record/source",
    "D: existing detail",
    "NO",
    "parent finding already supplies scope; preserve evidence association"
  ],
  [
    "Source Detail",
    "source plus OAuth usage summary",
    "D: existing compact list",
    "NO",
    "no repeated-parent event DTO"
  ],
  [
    "Connected App Evidence Passport",
    "app usage summaries / linked sources/findings",
    "C/D: compact lists",
    "NO",
    "already scoped to one app; no event timestamps to parse"
  ],
  [
    "Identity Access freeze audit",
    "live audit record",
    "C: existing table",
    "NO",
    "already compact date/user/action/section columns"
  ],
  [
    "Integration Surface",
    "application inventory / OAuth usage",
    "C: existing tables",
    "NO",
    "inventory has different natural grain"
  ],
  [
    "Entitlements & Assets",
    "holding / assignment / asset / linked source",
    "C: existing tables/list",
    "NO",
    "assignment search uses a separate endpoint and lifecycle, not Metric Details"
  ]
];

const session = (id, timestamp, overrides = {}) =>
  buildSessionEvidenceRow({
    detailId: id,
    subjectUserId: "internal-user",
    subjectName: "Evidence User",
    subjectUsername: "user@example.test",
    userActive: true,
    userType: "Standard",
    application: "API",
    loginType: "Application",
    apiType: "LOW",
    platform: "External",
    countValue: 3600,
    lastObservedAt: timestamp,
    ...overrides
  });

describe("#167 shared evidence presentation", () => {
  it("discloses partial loading and fully loaded retained shortfall without claiming completeness early", () => {
    const base = {
      isSelectedLazyMetricDetailSupported: true,
      filteredMetricDetailRows: [{}, {}],
      selectedMetricTotal: 5
    };
    expect(
      buildSelectedMetricDetailCountDisplay({
        ...base,
        selectedMetricHasMore: true
      })
    ).toBe("2 detail rows loaded so far");
    expect(
      buildSelectedMetricDetailCountDisplay({
        ...base,
        selectedMetricHasMore: false
      })
    ).toBe("2 retained detail rows; card count 5");
    expect(
      buildSelectedMetricDetailCountDisplay({
        ...base,
        selectedMetricTotal: 2,
        selectedMetricHasMore: false
      })
    ).toBe("2 detail rows loaded");
  });

  it("separates permission-source and OAuth usage rows from loaded distinct users", () => {
    const rows = [
      buildGenericMetricDetailRow({
        detail: { subjectUsername: "user@example.test" }
      }),
      buildGenericMetricDetailRow({
        detail: { subjectUsername: "user@example.test" }
      }),
      buildGenericMetricDetailRow({
        detail: { subjectUsername: "other@example.test" }
      })
    ];
    expect(
      buildDistinctUserMetricDetailCountDisplay({
        rows,
        metricCount: 2,
        rowGrain: "permission-source evidence"
      })
    ).toBe(
      "3 permission-source evidence rows loaded; 2 distinct users with resolved identity in loaded rows; 0 loaded rows have unresolved user identity; metric counts 2 distinct users"
    );
    expect(
      buildDistinctUserMetricDetailCountDisplay({
        rows: rows.slice(0, 2),
        metricCount: 1,
        rowGrain: "OAuth usage-summary",
        hasMore: true
      })
    ).toBe(
      "2 loaded so far (OAuth usage-summary rows); 1 distinct user with resolved identity in loaded rows; 0 loaded rows have unresolved user identity; metric counts 1 distinct user"
    );
  });

  it("discloses unresolved user rows without merging or treating their marker as a user", () => {
    const rows = [
      buildGenericMetricDetailRow({
        detail: { subjectUsername: "known@example.test" }
      }),
      buildGenericMetricDetailRow({
        detail: { subjectUsername: "Unknown username", subjectUserId: "opaque" }
      }),
      buildGenericMetricDetailRow({ detail: { subjectUsername: null } })
    ];
    expect(
      buildDistinctUserMetricDetailCountDisplay({
        rows,
        metricCount: 2,
        rowGrain: "permission-source evidence"
      })
    ).toBe(
      "3 permission-source evidence rows loaded; 1 distinct user with resolved identity in loaded rows; 2 loaded rows have unresolved user identity; metric counts 2 distinct users"
    );
    expect(rows[1].userIdentityKey).toBe("");
  });
  it("records the audited current-surface grain matrix without forcing one hierarchy", () => {
    expect(SURFACE_MATRIX).toHaveLength(15);
    expect(SURFACE_MATRIX.every((row) => row.length === 5 && row[4])).toBe(
      true
    );
    expect(getSessionEvidenceGrain("sessions.active_count")).toBe("event");
    expect(getSessionEvidenceGrain("sessions.unique_user_count")).toBe("user");
    expect(
      getSessionEvidenceGrain("sessions.inactive_user_current_session_count")
    ).toBe("user");
    expect(getSessionEvidenceGrain("sessions.future_count")).toBeUndefined();
  });

  it("sorts parents and events by newest loaded time and preserves identical visible rows", () => {
    const rows = Object.freeze([
      Object.freeze(session("event-b", "2026-10-02T10:00:07Z")),
      Object.freeze(session("event-a", "2026-10-02T10:00:07Z")),
      Object.freeze(
        session("event-c", "2026-10-02T11:00:09Z", { subjectUserId: "other" })
      )
    ]);
    const groups = buildGroupedEvidenceRows({ rows });
    expect(groups[0].key).toBe("user:other");
    expect(groups.map((group) => group.numberPrefix)).toEqual(["1.", "2."]);
    expect(groups[0].days[0].events[0].numberPrefix).toBe("1.");
    expect(groups[1].days[0].events.map((row) => row.key)).toEqual([
      "event-a",
      "event-b"
    ]);
    expect(groups[1].days[0].events[0].text).toBe(
      groups[1].days[0].events[1].text
    );
    expect(groups[1].days[0].events.map((row) => row.numberPrefix)).toEqual([
      "1.",
      "2."
    ]);
    expect(rows.map((row) => row.key)).toEqual([
      "event-b",
      "event-a",
      "event-c"
    ]);
  });

  it("uses local calendar days for both headings and keys, including a UTC day crossing", () => {
    const first = new Date(2026, 9, 2, 23, 59, 59);
    const next = new Date(2026, 9, 3, 0, 0, 1);
    const group = buildGroupedEvidenceRows({
      rows: [
        session("late", first.toISOString()),
        session("early", next.toISOString())
      ]
    })[0];
    expect(group.showDateHeadings).toBe(true);
    expect(group.days.map((day) => day.key)).toEqual([
      "user:internal-user:2026-10-3",
      "user:internal-user:2026-10-2"
    ]);
    expect(group.days[0].label).toBe(
      new Intl.DateTimeFormat("en-GB", { dateStyle: "long" }).format(next)
    );
    expect(group.days[0].events[0].time).toBe("00:00:01");
    expect(
      buildGroupedEvidenceRows({
        rows: [session("only", first.toISOString())]
      })[0].showDateHeadings
    ).toBe(true);
    expect(
      group.days.flatMap((day) => day.events.map((event) => event.numberPrefix))
    ).toEqual(["1.", "2."]);
  });

  it("numbers one user's nine displayed events and recalculates after filtering or a newer page", () => {
    const rows = Array.from({ length: 9 }, (_, index) =>
      session(
        `event-${index}`,
        new Date(2026, 9, 2, 10, 0, index).toISOString()
      )
    );
    const group = buildGroupedEvidenceRows({ rows })[0];
    expect(group.numberPrefix).toBe("1.");
    expect(group.days[0].events.map((event) => event.numberPrefix)).toEqual([
      "1.",
      "2.",
      "3.",
      "4.",
      "5.",
      "6.",
      "7.",
      "8.",
      "9."
    ]);
    const filtered = buildGroupedEvidenceRows({ rows: [rows[0], rows[3]] })[0];
    expect(
      filtered.days[0].events.map((event) => [event.key, event.numberPrefix])
    ).toEqual([
      ["event-3", "1."],
      ["event-0", "2."]
    ]);
    const paged = buildGroupedEvidenceRows({
      rows: [...rows, session("newer", new Date(2026, 9, 3, 10).toISOString())]
    })[0];
    expect(paged.days[0].events[0]).toMatchObject({
      key: "newer",
      numberPrefix: "1."
    });
    expect(paged.days[1].events[0]).toMatchObject({
      key: "event-8",
      numberPrefix: "2."
    });
    expect(rows.every((row) => row.numberPrefix === undefined)).toBe(true);
  });

  it.each([
    [{ hasMore: true }, "2 loaded so far · latest loaded"],
    [{}, "2 sessions · latest"],
    [{ isRetained: true }, "2 retained sessions · latest retained"],
    [
      { hasMore: true, isMatching: true },
      "2 matching loaded so far · latest loaded"
    ],
    [
      { isRetained: true, isMatching: true },
      "2 matching retained sessions · latest retained"
    ]
  ])(
    "uses loaded, complete, retained and matching truth for %j",
    (pagingState, expected) => {
      const group = buildGroupedEvidenceRows({
        rows: [
          session("a", "2026-10-02T10:00:07Z"),
          session("b", "2026-10-02T10:00:09Z")
        ],
        pagingState,
        noun: "sessions"
      })[0];
      expect(group.countText).toContain(expected);
    }
  );

  it("keeps missing and invalid times visible in a neutral unresolved bucket", () => {
    const rows = [
      session("a", "invalid", {
        subjectUserId: null,
        subjectName: "Unknown",
        subjectUsername: null
      }),
      session("b", null, { subjectUserId: null, subjectUsername: null })
    ];
    const group = buildGroupedEvidenceRows({ rows })[0];
    expect(group.name).toBe("User not resolved");
    expect(group.identityNote).toContain("different users");
    expect(group.days[0].events).toHaveLength(2);
    expect(group.days[0].label).toBe("Time not captured");
    expect(group.days[0].events[0].datetime).toBeUndefined();
    expect(group.showDateHeadings).toBe(true);
    expect(group.days[0].events.map((event) => event.numberPrefix)).toEqual([
      "1.",
      "2."
    ]);
    expect(
      session("placeholder", null, {
        subjectUserId: null,
        subjectUsername: "Unknown username"
      }).parentKey
    ).toBe("unresolved");
  });

  it("shares the grouping core with retained Setup Audit actors without needing server fields", () => {
    const rows = ["b", "a"].map((detailId) =>
      buildSetupAuditEvidenceRow({
        detailId,
        subjectUsername: "actor@example.test",
        subjectName: "Audit Actor",
        sourceRecordName: "Changed setting",
        platform: "Security",
        lastObservedAt: "2026-10-02T10:00:07Z"
      })
    );
    const groups = buildGroupedEvidenceRows({
      rows,
      noun: "changes",
      pagingState: { isRetained: true }
    });
    expect(groups[0].name).toBe("Audit Actor");
    expect(groups[0].countText).toContain("2 retained changes");
    expect(groups[0].days[0].events).toHaveLength(2);
    expect(
      buildSetupAuditEvidenceRow({ subjectUsername: "Username not exposed" })
        .parent.name
    ).toBe("Actor not resolved");
  });

  it("defaults multiple parents closed, expands a single parent, and preserves explicit plain-object state", () => {
    const first = session("a", "2026-10-02T10:00:07Z");
    const second = session("b", "2026-10-02T11:00:07Z", {
      subjectUserId: "other"
    });
    expect(buildGroupedEvidenceRows({ rows: [first] })[0]).toMatchObject({
      hasDisclosure: false,
      isOpen: true
    });
    expect(
      buildGroupedEvidenceRows({ rows: [first, second] }).every(
        (group) => !group.isOpen
      )
    ).toBe(true);
    expect(
      buildGroupedEvidenceRows({
        rows: [first, second],
        openState: { [first.parentKey]: true }
      }).find((group) => group.key === first.parentKey).isOpen
    ).toBe(true);
  });
});
