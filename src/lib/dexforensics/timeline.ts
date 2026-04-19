import type { ForensicsCase } from "./types";

export interface MergedTimelineRow {
  ts: string;
  kind: "MFT" | "EVTX" | "MEM";
  title: string;
  detail: string;
  artifactIds?: string[];
}

function normalizeTs(ts: string): string {
  return ts.replace(" ", "T");
}

export function buildMergedTimeline(c: ForensicsCase): MergedTimelineRow[] {
  const rows: MergedTimelineRow[] = [
    ...c.mftTimeline.map((m) => ({
      ts: normalizeTs(m.ts),
      kind: "MFT" as const,
      title: m.path,
      detail: m.action,
      artifactIds: m.artifactIds,
    })),
    ...c.logLines.map((l) => ({
      ts: normalizeTs(l.ts),
      kind: "EVTX" as const,
      title: `${l.source} · EID ${l.eventId}`,
      detail: l.message,
      artifactIds: l.artifactIds,
    })),
    ...c.memoryHits.map((h) => ({
      ts: normalizeTs(h.ts),
      kind: "MEM" as const,
      title: h.offset,
      detail: h.preview,
      artifactIds: h.artifactIds,
    })),
  ];
  rows.sort((a, b) => a.ts.localeCompare(b.ts));
  return rows;
}
