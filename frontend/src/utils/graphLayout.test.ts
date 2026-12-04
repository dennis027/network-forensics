import { describe, expect, it } from "vitest";
import type { GraphData, GraphEdge, GraphNode } from "@/api/analysis";
import { ipRange, layout } from "./graphLayout";

const node = (id: string, internal: boolean, extra: Partial<GraphNode> = {}): GraphNode => ({
  id, name: null, internal, connections: 1, bytes: 100, degree: 1, detections: 0, max_severity: null, rules: [], ...extra,
});
const edge = (src: string, dst: string, extra: Partial<GraphEdge> = {}): GraphEdge => ({
  src, dst, connections: 1, bytes: 100, first: null, last: null, detections: null, ...extra,
});

function fixture(): GraphData {
  const scanned = Array.from({ length: 6 }, (_, i) => `10.20.1.${i + 1}`);
  return {
    nodes: [
      node("10.20.0.66", true, { detections: 1, max_severity: "medium", rules: ["port_scan"], degree: 6 }),
      node("10.20.0.23", true, { detections: 1, max_severity: "high", rules: ["beaconing"] }),
      node("203.0.113.50", false, { name: "c2.example.net", detections: 1, max_severity: "high", rules: ["beaconing"] }),
      node("10.20.0.30", true),
      node("198.51.100.7", false, { name: "updates.vendor.test" }),
      ...scanned.map((ip) => node(ip, true)),
    ],
    edges: [
      edge("10.20.0.23", "203.0.113.50", { bytes: 5000, detections: { count: 1, max_severity: "high", rules: ["beaconing"] } }),
      edge("10.20.0.30", "198.51.100.7", { connections: 40, bytes: 90000 }),
      ...scanned.map((ip) => edge("10.20.0.66", ip)),
    ],
    rule_names: { beaconing: "Periodic beaconing", port_scan: "Port scan / host sweep" },
    truncated: false,
    total_edges: 8,
  };
}

describe("graph layout", () => {
  it("puts inside hosts left, outside right, flagged and loud first", () => {
    const v = layout(fixture(), "all");
    const c2 = v.cards.find((c) => c.id === "203.0.113.50")!;
    const beacon = v.cards.find((c) => c.id === "10.20.0.23")!;
    expect(c2.label).toBe("c2.example.net");
    expect(c2.sub).toBe("203.0.113.50");
    expect(beacon.x).toBeLessThan(c2.x);
    const inside = v.cards.filter((c) => c.internal).map((c) => c.id);
    expect(inside[0]).toBe("10.20.0.23"); // high before medium
    expect(inside[1]).toBe("10.20.0.66");
    expect(v.cards.filter((c) => !c.internal)[0].id).toBe("203.0.113.50"); // sits opposite its peer
  });

  it("folds a fan-out into one group card and one link", () => {
    const v = layout(fixture(), "all");
    const group = v.cards.find((c) => c.kind === "group")!;
    expect(group.members).toHaveLength(6);
    expect(group.sub).toBe("10.20.1.1 – 10.20.1.6");
    expect(group.hub).toBe("10.20.0.66");
    const links = v.links.filter((l) => l.a === group.id || l.b === group.id);
    expect(links).toHaveLength(1);
    expect(links[0].edges).toHaveLength(6);
    expect(links[0].path.startsWith(`M${group.x}`) || links[0].path.includes(`${group.x},`)).toBe(true);
  });

  it("flagged mode hides unrelated traffic and colours flagged links", () => {
    const v = layout(fixture(), "flagged");
    expect(v.cards.some((c) => c.id === "198.51.100.7")).toBe(false);
    expect(v.hidden).toBe(1);
    const flagged = v.links.find((l) => l.rules.length)!;
    expect(flagged.severity).toBe("high");
    expect(v.links[v.links.length - 1]).toBe(flagged); // drawn on top
  });

  it("falls back to all traffic when nothing is flagged", () => {
    const quiet: GraphData = { ...fixture(), nodes: fixture().nodes.map((n) => ({ ...n, detections: 0, max_severity: null, rules: [] })),
      edges: fixture().edges.map((e) => ({ ...e, detections: null })) };
    const v = layout(quiet, "flagged");
    expect(v.fallback).toBe(true);
    expect(v.cards.length).toBeGreaterThan(3);
  });

  it("sorts address ranges numerically", () => {
    expect(ipRange(["10.0.0.10", "10.0.0.9", "10.0.0.100"])).toBe("10.0.0.9 – 10.0.0.100");
  });
});
