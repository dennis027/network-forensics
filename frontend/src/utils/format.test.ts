import { describe, expect, it } from "vitest";
import { describeAction, formatDateTime, relativeTime } from "./format";
import { isPrivileged, needsReason } from "./workflow";
import type { Workflow } from "@/api/types";

describe("format", () => {
  it("formats UTC timestamps", () => {
    expect(formatDateTime("2026-01-02T03:04:05.678Z")).toBe("2026-01-02 03:04:05Z");
    expect(formatDateTime(null)).toBe("—");
  });

  it("renders relative time", () => {
    const now = new Date("2026-01-01T12:00:00Z");
    expect(relativeTime("2026-01-01T11:59:50Z", now)).toBe("just now");
    expect(relativeTime("2026-01-01T11:00:00Z", now)).toBe("1 hour ago");
    expect(relativeTime("2025-12-29T12:00:00Z", now)).toBe("3 days ago");
  });

  it("describes audit actions", () => {
    expect(describeAction("investigation.status_changed", { from: "open", to: "investigating" })).toBe(
      "changed status: open → investigating",
    );
    expect(describeAction("investigation.member_added", { user: "sam" })).toBe("added member sam");
  });
});

describe("workflow helpers", () => {
  const wf: Workflow = {
    statuses: [],
    transitions: {} as Workflow["transitions"],
    reason_required: [["open", "closed"]],
    privileged: [["closed", "investigating"]],
  };
  it("detects reason-required and privileged transitions", () => {
    expect(needsReason(wf, "open", "closed")).toBe(true);
    expect(needsReason(wf, "open", "investigating")).toBe(false);
    expect(isPrivileged(wf, "closed", "investigating")).toBe(true);
  });
});
