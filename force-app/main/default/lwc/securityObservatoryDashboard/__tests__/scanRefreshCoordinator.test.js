import {
  ScanRefreshCoordinator,
  DASHBOARD_SCAN_DISCOVERY_INTERVAL,
  SCAN_POLL_INTERVAL,
  SCAN_POLL_TIMEOUT
} from "../scanRefreshCoordinator";

const scan = (scanStatus, scanId = "current") => ({ scanId, scanStatus });
const deferred = () => {
  let resolve;
  let reject;
  const promise = new Promise((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
};
const settle = () =>
  Array.from({ length: 20 }).reduce(
    (pending) => pending.then(() => Promise.resolve()),
    Promise.resolve()
  );

describe("#63 bounded scan observation", () => {
  let coordinator;
  let read;
  let refresh;
  let notify;
  beforeEach(() => {
    jest.useFakeTimers();
    read = jest.fn().mockResolvedValue(scan("Running"));
    refresh = jest.fn().mockResolvedValue();
    notify = jest.fn();
    coordinator = new ScanRefreshCoordinator({ read, refresh, notify });
    coordinator.connect();
  });
  afterEach(() => {
    coordinator.disconnect();
    jest.useRealTimers();
  });

  it("observes Queued -> Running -> same-ID completion and refreshes once", async () => {
    read
      .mockResolvedValueOnce(scan("Queued"))
      .mockResolvedValueOnce(scan("Running"))
      .mockResolvedValueOnce(scan("Completed"));
    coordinator.start("current");
    await coordinator.request();
    jest.advanceTimersByTime(SCAN_POLL_INTERVAL);
    await settle();
    expect(refresh).not.toHaveBeenCalled();
    jest.advanceTimersByTime(SCAN_POLL_INTERVAL);
    await settle();
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(read.mock.calls).toEqual([["current"], ["current"], ["current"]]);
    expect(jest.getTimerCount()).toBe(1);
    read.mockResolvedValue(scan("Completed"));
    jest.advanceTimersByTime(DASHBOARD_SCAN_DISCOVERY_INTERVAL - 1);
    await settle();
    expect(read).toHaveBeenCalledTimes(3);
    jest.advanceTimersByTime(1);
    await settle();
    expect(read).toHaveBeenLastCalledWith(null);
    expect(read).toHaveBeenCalledTimes(4);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(jest.getTimerCount()).toBe(1);
  });

  it.each(["Completed", "Completed With Warnings", "Failed"])(
    "refreshes an immediate %s result",
    async (status) => {
      coordinator.start("current");
      read.mockResolvedValue(scan(status));
      await coordinator.request();
      expect(refresh).toHaveBeenCalledTimes(1);
      expect(notify).toHaveBeenCalledWith({
        kind: "refreshed",
        scan: scan(status)
      });
      expect(jest.getTimerCount()).toBe(1);
    }
  );

  it("mount discovers an active scan through a fresh read", async () => {
    await coordinator.request();
    expect(read).toHaveBeenCalledWith(null);
    expect(coordinator.scanId).toBe("current");
    expect(jest.getTimerCount()).toBe(1);
    expect(refresh).not.toHaveBeenCalled();
  });

  it.each(["Queued", "Running"])(
    "seeding %s immediately publishes the server-backed active state",
    (status) => {
      const active = scan(status);
      coordinator.seed(active);
      expect(notify).toHaveBeenCalledWith({ kind: "status", scan: active });
      expect(coordinator.observing).toBe(true);
      expect(jest.getTimerCount()).toBe(1);
    }
  );

  it("does not let a stale same-scan active seed overwrite terminal knowledge", () => {
    coordinator.seed(scan("Completed", "settled"));
    coordinator.seed(scan("Running", "settled"));
    expect(coordinator.lastSeen).toEqual(scan("Completed", "settled"));
    expect(coordinator.observing).toBe(false);
    expect(notify).not.toHaveBeenCalled();
    expect(jest.getTimerCount()).toBe(0);
  });

  it("can adopt a different active scan after the prior scan is terminal", () => {
    coordinator.seed(scan("Completed", "settled"));
    coordinator.seed(scan("Running", "new"));
    expect(coordinator.lastSeen).toEqual(scan("Running", "new"));
    expect(coordinator.scanId).toBe("new");
    expect(coordinator.observing).toBe(true);
    expect(notify).toHaveBeenCalledWith({
      kind: "status",
      scan: scan("Running", "new")
    });
    expect(jest.getTimerCount()).toBe(1);
  });

  it("cached previous completion cannot terminate the newly queued scan", async () => {
    coordinator.seed(scan("Completed", "previous"));
    coordinator.start("current");
    coordinator.seed(scan("Completed", "previous"));
    read.mockResolvedValueOnce(scan("Completed", "previous"));
    await coordinator.request();
    expect(coordinator.observing).toBe(true);
    expect(refresh).not.toHaveBeenCalled();
    jest.advanceTimersByTime(SCAN_POLL_INTERVAL);
    await settle();
    expect(read).toHaveBeenLastCalledWith("current");
    expect(coordinator.observing).toBe(true);
  });

  it("joins manual refresh, repeated clicks and resume to the in-flight poll", async () => {
    const pending = deferred();
    read.mockReturnValueOnce(pending.promise);
    coordinator.start("current");
    const request = coordinator.request();
    expect(coordinator.request({ full: true })).toBe(request);
    expect(coordinator.request({ full: true })).toBe(request);
    coordinator.setHidden(true);
    coordinator.setHidden(false);
    jest.advanceTimersByTime(30000);
    expect(read).toHaveBeenCalledTimes(1);
    pending.resolve(scan("Running"));
    await request;
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(jest.getTimerCount()).toBe(1);
  });

  it("waits for completion refresh before scheduling anything else", async () => {
    const pending = deferred();
    refresh.mockReturnValue(pending.promise);
    coordinator.start("current");
    read.mockResolvedValue(scan("Completed"));
    const request = coordinator.request();
    await settle();
    coordinator.request({ full: true });
    jest.advanceTimersByTime(30000);
    expect(read).toHaveBeenCalledTimes(1);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(jest.getTimerCount()).toBe(0);
    pending.resolve();
    await request;
    expect(jest.getTimerCount()).toBe(1);
  });

  it("stops at the finite timeout and permits explicit retry", async () => {
    coordinator.start("current");
    jest.setSystemTime(Date.now() + SCAN_POLL_TIMEOUT);
    await coordinator.request();
    expect(read).not.toHaveBeenCalled();
    expect(notify).toHaveBeenCalledWith({ kind: "timeout" });
    expect(jest.getTimerCount()).toBe(0);
    coordinator.seed(scan("Running"));
    expect(coordinator.stopped).toBe(true);
    expect(coordinator.observing).toBe(false);
    expect(jest.getTimerCount()).toBe(0);
    jest.advanceTimersByTime(DASHBOARD_SCAN_DISCOVERY_INTERVAL * 3);
    await settle();
    expect(read).not.toHaveBeenCalled();
    await coordinator.request();
    expect(read).not.toHaveBeenCalled();
    await coordinator.request({ full: true, retry: true });
    expect(read).toHaveBeenCalledTimes(1);
    expect(coordinator.observing).toBe(true);
    expect(jest.getTimerCount()).toBe(1);
  });

  it("retries transient errors and resets the consecutive failure bound", async () => {
    coordinator.start("current");
    read.mockRejectedValueOnce(new Error("offline"));
    await coordinator.request();
    expect(refresh).not.toHaveBeenCalled();
    expect(coordinator.failures).toBe(1);
    jest.advanceTimersByTime(SCAN_POLL_INTERVAL);
    await settle();
    expect(coordinator.failures).toBe(0);
    expect(coordinator.observing).toBe(true);
  });

  it("stops after three permanent read failures without inventing scan failure", async () => {
    coordinator.start("current");
    read.mockRejectedValue(new Error("offline"));
    await coordinator.request();
    jest.advanceTimersByTime(SCAN_POLL_INTERVAL);
    await settle();
    jest.advanceTimersByTime(SCAN_POLL_INTERVAL);
    await settle();
    expect(read).toHaveBeenCalledTimes(3);
    expect(coordinator.observing).toBe(false);
    expect(jest.getTimerCount()).toBe(0);
    expect(notify).toHaveBeenLastCalledWith({
      kind: "read-error",
      stopped: true
    });
    expect(refresh).not.toHaveBeenCalled();
    coordinator.seed(scan("Running"));
    expect(coordinator.stopped).toBe(true);
    expect(coordinator.observing).toBe(false);
    expect(jest.getTimerCount()).toBe(0);
    read.mockResolvedValue(scan("Running"));
    jest.advanceTimersByTime(DASHBOARD_SCAN_DISCOVERY_INTERVAL * 3);
    await settle();
    expect(read).toHaveBeenCalledTimes(3);
    await coordinator.setHidden(true);
    await coordinator.setHidden(false);
    await coordinator.request();
    expect(jest.getTimerCount()).toBe(0);
    expect(read).toHaveBeenCalledTimes(3);
    await coordinator.request({ full: true, retry: true });
    expect(read).toHaveBeenCalledTimes(4);
    expect(read).toHaveBeenLastCalledWith("current");
    expect(coordinator.observing).toBe(true);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(jest.getTimerCount()).toBe(1);
  });

  it("recovers a stopped coordinator when a new scan is intentionally started", async () => {
    coordinator.start("current");
    read.mockRejectedValue(new Error("offline"));
    await coordinator.request();
    jest.advanceTimersByTime(SCAN_POLL_INTERVAL);
    await settle();
    jest.advanceTimersByTime(SCAN_POLL_INTERVAL);
    await settle();
    expect(coordinator.stopped).toBe(true);

    const newScan = scan("Queued", "new");
    coordinator.start("new", newScan);
    expect(coordinator.stopped).toBe(false);
    expect(coordinator.observing).toBe(true);
    expect(notify).toHaveBeenLastCalledWith({ kind: "status", scan: newScan });
    expect(jest.getTimerCount()).toBe(1);
    read.mockResolvedValue(scan("Running", "new"));
    await coordinator.request();
    expect(read).toHaveBeenLastCalledWith("new");
    expect(coordinator.observing).toBe(true);
  });

  it("bounds failed idle discovery reads until explicit retry", async () => {
    read.mockRejectedValue(new Error("offline"));
    await coordinator.request();
    expect(notify).toHaveBeenLastCalledWith({
      kind: "read-error",
      stopped: false
    });
    jest.advanceTimersByTime(DASHBOARD_SCAN_DISCOVERY_INTERVAL);
    await settle();
    expect(notify).toHaveBeenLastCalledWith({
      kind: "read-error",
      stopped: false
    });
    jest.advanceTimersByTime(DASHBOARD_SCAN_DISCOVERY_INTERVAL);
    await settle();
    expect(read).toHaveBeenCalledTimes(3);
    expect(notify).toHaveBeenLastCalledWith({
      kind: "read-error",
      stopped: true
    });
    expect(jest.getTimerCount()).toBe(0);
    jest.advanceTimersByTime(DASHBOARD_SCAN_DISCOVERY_INTERVAL * 3);
    await settle();
    expect(read).toHaveBeenCalledTimes(3);
    read.mockResolvedValue(scan("Running"));
    await coordinator.request({ retry: true });
    expect(read).toHaveBeenCalledTimes(4);
    expect(read).toHaveBeenLastCalledWith(null);
    expect(coordinator.observing).toBe(true);
    expect(jest.getTimerCount()).toBe(1);
  });

  it("refresh failure preserves terminal status and manual retry recovers", async () => {
    coordinator.start("current");
    read.mockResolvedValue(scan("Completed"));
    refresh.mockRejectedValueOnce(new Error("refresh"));
    await coordinator.request();
    expect(notify).toHaveBeenLastCalledWith({
      kind: "refresh-error",
      scan: scan("Completed")
    });
    expect(jest.getTimerCount()).toBe(0);
    jest.advanceTimersByTime(DASHBOARD_SCAN_DISCOVERY_INTERVAL * 3);
    await settle();
    expect(read).toHaveBeenCalledTimes(1);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(jest.getTimerCount()).toBe(0);
    await coordinator.request({ full: true, retry: true });
    expect(notify).toHaveBeenLastCalledWith({
      kind: "refreshed",
      scan: scan("Completed")
    });
  });

  it("pauses hidden pages and checks same-ID completion on resume", async () => {
    coordinator.start("current");
    await coordinator.request();
    coordinator.setHidden(true);
    jest.advanceTimersByTime(30000);
    await settle();
    expect(read).toHaveBeenCalledTimes(1);
    read.mockResolvedValue(scan("Completed"));
    await coordinator.setHidden(false);
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("disconnect discards pending results and reconnect has one timer", async () => {
    const pending = deferred();
    read.mockReturnValueOnce(pending.promise);
    coordinator.start("current");
    const request = coordinator.request();
    coordinator.disconnect();
    pending.resolve(scan("Completed"));
    await request;
    expect(refresh).not.toHaveBeenCalled();
    expect(notify).not.toHaveBeenCalled();
    coordinator.connect();
    await coordinator.request();
    coordinator.connect();
    await coordinator.request();
    expect(jest.getTimerCount()).toBe(1);
  });

  it("does not refresh settled unchanged history on an idle check", async () => {
    coordinator.seed(scan("Completed"));
    read.mockResolvedValue(scan("Completed"));
    await coordinator.request();
    expect(refresh).not.toHaveBeenCalled();
    expect(jest.getTimerCount()).toBe(1);
  });

  it("refreshes initial historical terminal truth without a live completion status", async () => {
    read.mockResolvedValue(scan("Completed", "historical"));
    await coordinator.request();
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(notify).not.toHaveBeenCalledWith({
      kind: "status",
      scan: scan("Completed", "historical")
    });
    expect(notify).toHaveBeenLastCalledWith({
      kind: "refreshed",
      scan: scan("Completed", "historical")
    });
  });
  it("retains completion refresh when the page hides during a status read", async () => {
    const pending = deferred();
    read.mockReturnValueOnce(pending.promise);
    coordinator.start("current");
    const request = coordinator.request();
    coordinator.setHidden(true);
    pending.resolve(scan("Completed"));
    await request;
    expect(refresh).not.toHaveBeenCalled();
    read.mockResolvedValue(scan("Completed"));
    await coordinator.setHidden(false);
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("reconnect while an old request is unresolved queues a fresh check", async () => {
    const pending = deferred();
    read.mockReturnValueOnce(pending.promise);
    coordinator.start("current");
    const request = coordinator.request();
    coordinator.disconnect();
    coordinator.connect();
    coordinator.request();
    pending.resolve(scan("Completed"));
    await request;
    await settle();
    expect(read).toHaveBeenCalledTimes(2);
    expect(coordinator.observing).toBe(true);
    expect(jest.getTimerCount()).toBe(1);
  });

  it("does not publish a stale running response after terminal refresh", async () => {
    const stale = deferred();
    read
      .mockReturnValueOnce(stale.promise)
      .mockResolvedValueOnce(scan("Completed"));
    coordinator.start("current");
    const firstRequest = coordinator.request();
    coordinator.start("current");
    coordinator.request();
    stale.resolve(scan("Running"));
    await firstRequest;
    await settle();
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(notify).toHaveBeenCalledWith({
      kind: "refreshed",
      scan: scan("Completed")
    });
    expect(notify).not.toHaveBeenCalledWith({
      kind: "status",
      scan: scan("Running")
    });
    expect(coordinator.observing).toBe(false);
    expect(jest.getTimerCount()).toBe(1);
  });
});
