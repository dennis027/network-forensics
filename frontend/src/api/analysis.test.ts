import { describe, expect, it } from "vitest";
import { CLOSED_TRIAGE, SEVERITIES, pivotQuery } from "./analysis";

describe("pivotQuery", () => {
  it("builds an explorer URL scoped to the detection's evidence", () => {
    const q = pivotQuery({ investigation: "inv-1", evidence: "ev-1", pivot: { tab: "dns", src_ip: "10.0.0.5", port: 53 } });
    expect(q).toEqual({ path: "/traffic", query: { investigation: "inv-1", evidence: "ev-1", tab: "dns", src_ip: "10.0.0.5", port: "53" } });
  });
});

describe("constants", () => {
  it("orders severities from worst to least", () => {
    expect(SEVERITIES[0]).toBe("critical");
    expect(SEVERITIES.at(-1)).toBe("info");
  });
  it("treats only verdicts as closed", () => {
    expect(CLOSED_TRIAGE).not.toContain("open");
    expect(CLOSED_TRIAGE).not.toContain("investigating");
  });
});
