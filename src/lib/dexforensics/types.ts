/**
 * Shared types for DexForensics simulated cases (educational fixtures only).
 */

export type ArtifactKind = "persistence" | "lateral_movement" | "credential_access" | "collection" | "initial_access";

export interface FsNode {
  id: string;
  name: string;
  type: "dir" | "file";
  children?: FsNode[];
  content?: string;
  artifactIds?: string[];
}

export interface ArtifactFinding {
  id: string;
  title: string;
  kind: ArtifactKind;
  summary: string;
  iocs: string[];
  mitre: string[];
}

export interface MemoryHit {
  offset: string;
  preview: string;
  artifactIds?: string[];
  /** Timeline sort key (YYYY-MM-DD HH:mm:ss) */
  ts: string;
}

export interface LogLine {
  ts: string;
  source: string;
  eventId: string;
  message: string;
  artifactIds?: string[];
}

export interface MftTimelineRow {
  ts: string;
  path: string;
  action: string;
  artifactIds?: string[];
}

export interface YaraRuleDef {
  id: string;
  name: string;
  /** Plain substring, "/body/flags" string, or RegExp */
  pattern: string | RegExp;
}

export interface VolatilityHint {
  plugin: string;
  commandExample: string;
  teachHint: string;
}

export type CaseScenarioId = "ransomware_prep" | "insider_threat" | "bec_invoice";

export interface ForensicsCase {
  id: CaseScenarioId;
  title: string;
  tagline: string;
  caseId: string;
  imageSha256: string;
  fileTree: FsNode;
  memoryHits: MemoryHit[];
  logLines: LogLine[];
  artifacts: ArtifactFinding[];
  mftTimeline: MftTimelineRow[];
  yaraRules: YaraRuleDef[];
  volatilityHints: VolatilityHint[];
  reportIntro: string;
  analystNotesTemplate: string;
  minTaggedForReport: number;
}
