// REQ-061 / #63: one settled request sequence, five-second observation,
// ten-minute deadline, and at most three consecutive status-read failures.
export const SCAN_POLL_INTERVAL = 5000;
export const DASHBOARD_SCAN_DISCOVERY_INTERVAL = 10000;
export const SCAN_POLL_TIMEOUT = 600000;
export const SCAN_READ_FAILURE_LIMIT = 3;
export const isActiveScan = (status) => ["Queued", "Running"].includes(status);
export const isTerminalScan = (status) =>
  ["Completed", "Completed With Warnings", "Failed"].includes(status);

export class ScanRefreshCoordinator {
  constructor({ read, refresh, notify, now = () => Date.now() }) {
    Object.assign(this, { read, refresh, notify, now });
    this.connected = false;
    this.hidden = false;
    this.observing = false;
    this.stopped = false;
    this.failures = 0;
    this.epoch = 0;
  }

  connect(hidden = false) {
    this.connected = true;
    this.hidden = hidden;
  }

  disconnect() {
    this.connected = false;
    this.pendingFull = this.pendingFull || Boolean(this.inFlight);
    this.epoch += 1;
    this.clearTimer();
  }

  setHidden(hidden) {
    this.hidden = hidden;
    this.clearTimer();
    if (!hidden) return this.request({ full: true });
    return Promise.resolve();
  }

  seed(scan) {
    if (this.stopped) return;
    if (
      !this.observing &&
      isActiveScan(scan?.scanStatus) &&
      scan?.scanId === this.lastSeen?.scanId &&
      isTerminalScan(this.lastSeen?.scanStatus)
    ) {
      return;
    }
    if (!this.scanId && !this.observing) this.lastSeen = scan;
    if (!this.observing && isActiveScan(scan?.scanStatus)) {
      this.start(scan.scanId, scan);
    }
  }

  start(scanId, initialScan) {
    if (!scanId) return;
    this.scanId = scanId;
    this.observing = true;
    this.stopped = false;
    this.deadline = this.now() + SCAN_POLL_TIMEOUT;
    this.failures = 0;
    this.epoch += 1;
    this.clearTimer();
    if (
      initialScan?.scanId === scanId &&
      isActiveScan(initialScan.scanStatus)
    ) {
      this.lastSeen = initialScan;
      this.notify({ kind: "status", scan: initialScan });
    }
    this.schedule();
  }

  clearTimer() {
    clearTimeout(this.timer);
    this.timer = undefined;
  }

  schedule() {
    this.clearTimer();
    if (
      this.connected &&
      !this.hidden &&
      !this.stopped &&
      (this.observing || !this.completionPending)
    ) {
      // Keep discovering background scans while idle; known scans retain the
      // existing faster cadence. Scheduling after settlement prevents overlap.
      // eslint-disable-next-line @lwc/lwc/no-async-operation -- Bounded scan observation; cleared on hide and disconnect.
      this.timer = setTimeout(
        () => this.request(),
        this.observing ? SCAN_POLL_INTERVAL : DASHBOARD_SCAN_DISCOVERY_INTERVAL
      );
    }
  }

  request({ full = false, retry = false } = {}) {
    if (this.stopped && !retry) return Promise.resolve();
    this.pendingFull = this.pendingFull || full;
    if (retry) {
      this.stopped = false;
      this.failures = 0;
      if (this.scanId) {
        this.observing = true;
        this.deadline = this.now() + SCAN_POLL_TIMEOUT;
      }
    }
    if (!this.connected || this.hidden) return Promise.resolve();
    if (this.inFlight) {
      if (this.runningEpoch !== this.epoch) this.followUp = true;
      return this.inFlight;
    }
    this.followUp = false;
    this.clearTimer();
    this.inFlight = this.run().finally(() => {
      this.inFlight = undefined;
      if (this.followUp && this.connected && !this.hidden) {
        this.followUp = false;
        this.request();
      } else {
        this.schedule();
      }
    });
    return this.inFlight;
  }

  async run() {
    const epoch = this.epoch;
    this.runningEpoch = epoch;
    let terminal = false;
    let refreshNeeded = this.pendingFull;
    this.pendingFull = false;
    if (this.observing && this.now() >= this.deadline) {
      this.observing = false;
      this.stopped = true;
      this.notify({ kind: "timeout" });
      return;
    }
    try {
      const scan = await this.read(this.scanId || null);
      if (!this.connected || epoch !== this.epoch) return;
      if (!scan?.scanId || (this.scanId && scan.scanId !== this.scanId)) {
        if (this.observing) throw new Error("Matching scan unavailable");
      } else {
        if (
          !isActiveScan(scan.scanStatus) &&
          !isTerminalScan(scan.scanStatus)
        ) {
          throw new Error("Scan status unavailable");
        }
        const changed =
          this.lastSeen?.scanId !== scan.scanId ||
          this.lastSeen?.scanStatus !== scan.scanStatus;
        terminal = isTerminalScan(scan.scanStatus);
        const historicalTerminalDiscovery =
          terminal && !this.scanId && !this.observing && !this.lastSeen;
        this.completionPending =
          this.completionPending || (terminal && (changed || this.observing));
        refreshNeeded =
          refreshNeeded || (terminal && (changed || this.observing));
        this.lastSeen = scan;
        this.failures = 0;
        if (!historicalTerminalDiscovery) {
          this.notify({ kind: "status", scan });
        }
        if (isActiveScan(scan.scanStatus) && !this.observing) {
          this.scanId = scan.scanId;
          this.observing = true;
          this.deadline = this.now() + SCAN_POLL_TIMEOUT;
        } else if (terminal) {
          this.observing = false;
        } else if (!isActiveScan(scan.scanStatus)) {
          throw new Error("Scan status unavailable");
        }
      }
    } catch (error) {
      (() => error)();
      if (!this.connected || epoch !== this.epoch) return;
      this.failures += 1;
      if (this.failures >= SCAN_READ_FAILURE_LIMIT) {
        this.observing = false;
        this.stopped = true;
      }
      this.notify({ kind: "read-error", stopped: this.stopped });
    }
    refreshNeeded = refreshNeeded || this.pendingFull || this.completionPending;
    this.pendingFull = false;
    if (refreshNeeded && this.hidden) this.pendingFull = true;
    if (refreshNeeded && this.connected && !this.hidden) {
      try {
        await this.refresh();
        if (!this.connected || epoch !== this.epoch) return;
        this.completionPending = false;
        this.notify({ kind: "refreshed", scan: this.lastSeen });
        if (terminal) this.scanId = undefined;
      } catch (error) {
        (() => error)();
        if (this.connected && epoch === this.epoch) {
          this.notify({ kind: "refresh-error", scan: this.lastSeen });
        }
      }
      // Clicks during the same refresh join it; they do not launch another one.
      this.pendingFull = false;
    }
  }
}
