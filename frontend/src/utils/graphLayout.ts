// Layout for the Network Graph: hosts inside the home network on the left, the outside
// world on the right, links between them in the middle. Deterministic (no physics), so the
// same capture always draws the same picture and labels never collide.
import type { GraphData, GraphEdge, GraphNode, Severity } from "@/api/analysis";

export type GraphMode = "flagged" | "all";

export interface Card {
  id: string;
  kind: "host" | "group";
  internal: boolean;
  label: string;
  sub: string | null;
  severity: Severity | null;
  rules: string[];
  bytes: number;
  connections: number;
  node: GraphNode | null; // set for hosts
  members: GraphNode[]; // set for groups
  hub: string | null; // the host a group fans out from
  x: number;
  y: number;
}

export interface Link {
  id: string;
  a: string; // card ids
  b: string;
  edges: GraphEdge[];
  connections: number;
  bytes: number;
  severity: Severity | null;
  rules: string[];
  path: string;
  mid: { x: number; y: number; anchor: "middle" | "end" | "start" };
}

export interface Layout {
  cards: Card[];
  links: Link[];
  width: number;
  height: number;
  fallback: boolean; // flagged mode asked for, but nothing was flagged
  hidden: number; // host pairs left out by the mode
}

export const CARD_W = 236;
export const CARD_H = 46;
const GAP = 12;
const TOP = 44;
const ARC_ROOM = 100; // space beside a column for arcs between hosts on the same side
const LEFT_X = ARC_ROOM;
const RIGHT_X = LEFT_X + CARD_W + 204; // the middle holds the rule labels
export const WIDTH = RIGHT_X + CARD_W + 24;
export const COLUMNS = { inside: LEFT_X, outside: RIGHT_X };
const MIN_GROUP = 4;

export const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#dc2626",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
  info: "#64748b",
};

const rank = (s: Severity | null | undefined) => (s ? SEVERITY_RANK[s] + 1 : 0);
const worse = (a: Severity | null, b: Severity | null | undefined): Severity | null => (rank(b) > rank(a) ? b ?? null : a);

export function ipKey(ip: string): string {
  const v4 = ip.split(".");
  if (v4.length === 4 && v4.every((p) => /^\d+$/.test(p))) return v4.map((p) => p.padStart(3, "0")).join(".");
  return `~${ip}`;
}

export function ipRange(ips: string[]): string {
  const sorted = [...ips].sort((a, b) => ipKey(a).localeCompare(ipKey(b)));
  return sorted.length > 1 ? `${sorted[0]} – ${sorted[sorted.length - 1]}` : sorted[0] ?? "";
}

export function edgesFor(data: GraphData, mode: GraphMode): { edges: GraphEdge[]; fallback: boolean } {
  if (mode === "all") return { edges: data.edges, fallback: false };
  const flagged = new Set(data.nodes.filter((n) => n.detections).map((n) => n.id));
  const edges = data.edges.filter((e) => e.detections || flagged.has(e.src) || flagged.has(e.dst));
  return edges.length ? { edges, fallback: false } : { edges: data.edges, fallback: true };
}

export function layout(data: GraphData, mode: GraphMode): Layout {
  const { edges, fallback } = edgesFor(data, mode);
  const byId = new Map(data.nodes.map((n) => [n.id, n]));
  const degree = new Map<string, number>();
  for (const e of edges) for (const ip of [e.src, e.dst]) degree.set(ip, (degree.get(ip) ?? 0) + 1);

  // Fan-out: unflagged hosts that only talked to one hub collapse into one card per hub and side.
  const leavesOf = new Map<string, GraphNode[]>();
  for (const e of edges) {
    for (const [leaf, hub] of [[e.src, e.dst], [e.dst, e.src]]) {
      const n = byId.get(leaf);
      if (!n || n.detections || degree.get(leaf) !== 1 || (degree.get(hub) ?? 0) < MIN_GROUP) continue;
      const key = `${hub}|${n.internal ? "in" : "out"}`;
      leavesOf.set(key, [...(leavesOf.get(key) ?? []), n]);
    }
  }
  const cardOf = new Map<string, string>();
  const cards = new Map<string, Card>();
  for (const [key, members] of leavesOf) {
    if (members.length < MIN_GROUP) continue;
    const [hub, side] = key.split("|");
    const id = `group:${key}`;
    for (const m of members) cardOf.set(m.id, id);
    cards.set(id, {
      id, kind: "group", internal: side === "in", label: `${members.length} hosts`, sub: ipRange(members.map((m) => m.id)),
      severity: null, rules: [], bytes: members.reduce((s, m) => s + m.bytes, 0),
      connections: members.reduce((s, m) => s + m.connections, 0), node: null, members, hub, x: 0, y: 0,
    });
  }
  for (const ip of degree.keys()) {
    if (cardOf.has(ip)) continue;
    const n = byId.get(ip) ?? { id: ip, name: null, internal: false, connections: 0, bytes: 0, degree: 0, detections: 0, max_severity: null, rules: [] };
    cardOf.set(ip, ip);
    cards.set(ip, {
      id: ip, kind: "host", internal: n.internal, label: n.name || ip, sub: n.name ? ip : null, severity: n.max_severity,
      rules: n.rules ?? [], bytes: n.bytes, connections: n.connections, node: n, members: [], hub: null, x: 0, y: 0,
    });
  }

  const links = new Map<string, Link>();
  for (const e of edges) {
    const a = cardOf.get(e.src)!;
    const b = cardOf.get(e.dst)!;
    const id = a < b ? `${a}~${b}` : `${b}~${a}`;
    const l = links.get(id) ?? { id, a, b, edges: [], connections: 0, bytes: 0, severity: null, rules: [], path: "", mid: { x: 0, y: 0, anchor: "middle" as const } };
    l.edges.push(e);
    l.connections += e.connections;
    l.bytes += e.bytes;
    if (e.detections) {
      l.severity = worse(l.severity, e.detections.max_severity);
      for (const r of e.detections.rules) if (!l.rules.includes(r)) l.rules.push(r);
    }
    links.set(id, l);
  }

  // Order: inside by severity then volume; outside by where their inside peers sit (fewer crossings).
  const bySeverity = (x: Card, y: Card) => rank(y.severity) - rank(x.severity) || y.bytes - x.bytes || x.id.localeCompare(y.id);
  const inside = [...cards.values()].filter((c) => c.internal).sort(bySeverity);
  const row = new Map(inside.map((c, i) => [c.id, i]));
  const peersRow = (c: Card) => {
    const rows = [...links.values()].flatMap((l) => (l.a === c.id ? [l.b] : l.b === c.id ? [l.a] : [])).map((p) => row.get(p)).filter((r): r is number => r !== undefined);
    return rows.length ? rows.reduce((s, r) => s + r, 0) / rows.length : Number.POSITIVE_INFINITY;
  };
  const outside = [...cards.values()].filter((c) => !c.internal)
    .map((c) => ({ c, at: peersRow(c) }))
    .sort((p, q) => (p.at === q.at ? bySeverity(p.c, q.c) : p.at - q.at) || bySeverity(p.c, q.c))
    .map((p) => p.c);
  inside.forEach((c, i) => Object.assign(c, { x: LEFT_X, y: TOP + i * (CARD_H + GAP) }));
  outside.forEach((c, i) => Object.assign(c, { x: RIGHT_X, y: TOP + i * (CARD_H + GAP) }));

  for (const l of links.values()) route(l, cards.get(l.a)!, cards.get(l.b)!);
  const rows = Math.max(inside.length, outside.length, 1);
  const rightArcs = [...links.values()].some((l) => !cards.get(l.a)!.internal && !cards.get(l.b)!.internal);
  return {
    cards: [...inside, ...outside],
    links: [...links.values()].sort((x, y) => rank(x.severity) - rank(y.severity)), // flagged drawn last, on top
    width: rightArcs ? RIGHT_X + CARD_W + ARC_ROOM : WIDTH,
    height: TOP + rows * (CARD_H + GAP) + 8,
    fallback,
    hidden: data.edges.length - edges.length,
  };
}

function route(l: Link, p: Card, q: Card) {
  const py = p.y + CARD_H / 2;
  const qy = q.y + CARD_H / 2;
  if (p.internal !== q.internal) {
    const [left, ly, ry] = p.internal ? [p, py, qy] : [q, qy, py];
    const x1 = left.x + CARD_W;
    const x2 = RIGHT_X;
    const c = (x2 - x1) / 2;
    l.path = `M${x1},${ly} C${x1 + c},${ly} ${x2 - c},${ry} ${x2},${ry}`;
    l.mid = { x: (x1 + x2) / 2, y: (ly + ry) / 2, anchor: "middle" };
    return;
  }
  // Same side: an arc bulging outwards from the column edge.
  const leftSide = p.internal;
  const x = leftSide ? p.x : p.x + CARD_W;
  const bulge = Math.min(ARC_ROOM - 12, 22 + Math.abs(qy - py) * 0.25) * (leftSide ? -1 : 1);
  l.path = `M${x},${py} C${x + bulge},${py} ${x + bulge},${qy} ${x},${qy}`;
  l.mid = { x: x + bulge * 0.75 + (leftSide ? -4 : 4), y: (py + qy) / 2, anchor: leftSide ? "end" : "start" };
}

export function linksOf(layout: Layout, cardId: string): Link[] {
  return layout.links.filter((l) => l.a === cardId || l.b === cardId);
}
