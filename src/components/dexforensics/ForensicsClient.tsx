"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import ForensicsHeaderWidget from "@/components/dexforensics/ForensicsHeaderWidget";
import PortfolioBridgeButton from "@/components/PortfolioBridgeButton";
import {
  FORENSICS_CASE_LIST,
  allMitreTechniqueIds,
  artifactById,
  collectArtifactIdsFromSelection,
  getForensicsCase,
} from "@/lib/dexforensics/cases";
import { buildMergedTimeline } from "@/lib/dexforensics/timeline";
import { buildShareableSummary, buildStixBundle } from "@/lib/dexforensics/stixExport";
import type { CaseScenarioId, FsNode } from "@/lib/dexforensics/types";
import { SITE_BUILD_VERSION } from "@/lib/buildVersion";
import { DEXFORENSICS_LAB_VERSION } from "@/lib/dexforensics/version";
import { flattenFileCorpus, runYaraScan } from "@/lib/dexforensics/yaraScan";
import type { CSSProperties, ReactNode } from "react";

type LabTab = "disk" | "memory" | "logs";

function findNode(root: FsNode, id: string): FsNode | null {
  if (root.id === id) return root;
  if (!root.children) return null;
  for (const c of root.children) {
    const f = findNode(c, id);
    if (f) return f;
  }
  return null;
}

function kindLabel(k: string): string {
  const map: Record<string, string> = {
    persistence: "Persistence",
    lateral_movement: "Lateral movement",
    credential_access: "Credential access",
    collection: "Collection",
    initial_access: "Initial access",
  };
  return map[k] ?? k;
}

/** DexSec-style section card (num / TITLE + rule line). */
function LabCard({
  num,
  title,
  children,
  id,
  className = "",
}: {
  num: string;
  title: string;
  children: ReactNode;
  id?: string;
  className?: string;
}) {
  return (
    <div
      id={id}
      className={`dexforensics-card ${className}`.trim()}
      style={{
        border: "1px solid var(--sec-rule)",
        borderRadius: 10,
        background: "var(--sec-surface)",
        padding: "24px 28px",
        marginBottom: 16,
      }}
    >
      <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 16 }}>
        <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "var(--accent)", fontWeight: 700 }}>
          {num} /
        </span>
        <h2
          style={{
            fontSize: 14,
            fontWeight: 800,
            letterSpacing: "0.05em",
            textTransform: "uppercase",
            color: "var(--sec-ink)",
            margin: 0,
          }}
        >
          {title}
        </h2>
        <div style={{ flex: 1, height: 1, background: "var(--sec-rule)", marginLeft: 8 }} />
      </div>
      {children}
    </div>
  );
}

function FileTreeRow({
  node,
  depth,
  expanded,
  toggle,
  selectedId,
  onSelect,
}: {
  node: FsNode;
  depth: number;
  expanded: Set<string>;
  toggle: (id: string) => void;
  selectedId: string | null;
  onSelect: (n: FsNode) => void;
  onNoiseFile?: () => void;
}) {
  const isDir = node.type === "dir";
  const isOpen = expanded.has(node.id);
  const pad = 8 + depth * 14;
  return (
    <div>
      <button
        type="button"
        onClick={() => {
          if (isDir) toggle(node.id);
          else {
            onSelect(node);
          }
        }}
        style={{
          display: "flex",
          alignItems: "center",
          gap: 8,
          width: "100%",
          textAlign: "left",
          padding: "6px 8px 6px " + pad + "px",
          border: "none",
          borderRadius: 4,
          background: selectedId === node.id ? "var(--accent-pale)" : "transparent",
          color: "var(--sec-ink)",
          fontFamily: "var(--font-mono)",
          fontSize: 12,
          cursor: "pointer",
          borderBottom: "1px solid var(--sec-rule)",
        }}
      >
        <span style={{ opacity: 0.7, width: 14 }}>{isDir ? (isOpen ? "▼" : "▶") : "·"}</span>
        <span style={{ fontWeight: node.type === "file" ? 600 : 500 }}>{node.name}</span>
        {node.artifactIds?.length ? (
          <span style={{ marginLeft: "auto", fontSize: 9, color: "var(--warn)" }}>IOC</span>
        ) : null}
      </button>
      {isDir &&
        isOpen &&
        node.children?.map((c) => (
          <FileTreeRow
            key={c.id}
            node={c}
            depth={depth + 1}
            expanded={expanded}
            toggle={toggle}
            selectedId={selectedId}
            onSelect={onSelect}
          />
        ))}
    </div>
  );
}

export default function ForensicsClient() {
  const [caseId, setCaseId] = useState<CaseScenarioId>("ransomware_prep");
  const activeCase = useMemo(() => getForensicsCase(caseId), [caseId]);
  const mergedTimeline = useMemo(() => buildMergedTimeline(activeCase), [activeCase]);

  // Mobile detection
  const [isMobile, setIsMobile] = useState(false);

  useEffect(() => {
    const checkMobile = () => setIsMobile(window.innerWidth < 768);
    checkMobile();
    window.addEventListener("resize", checkMobile);
    return () => window.removeEventListener("resize", checkMobile);
  }, []);

  const [tab, setTab] = useState<LabTab>("disk");
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set(["root"]));
  const [selectedFileId, setSelectedFileId] = useState<string | null>(null);
  const [selectedMemIdx, setSelectedMemIdx] = useState<number | null>(null);
  const [selectedLogIdx, setSelectedLogIdx] = useState<number | null>(null);

  const [hashVerified, setHashVerified] = useState(false);
  const [custodyLogged, setCustodyLogged] = useState(false);
  const [custodyLines, setCustodyLines] = useState<string[]>([]);
  const [tagged, setTagged] = useState<Set<string>>(() => new Set());
  const [strayClicks, setStrayClicks] = useState(0);
  const [pinnedIocs, setPinnedIocs] = useState<Set<string>>(() => new Set());
  const [manualIoc, setManualIoc] = useState("");
  const [yaraRan, setYaraRan] = useState(false);
  const [analystName, setAnalystName] = useState("");

  useEffect(() => {
    setTab("disk");
    setExpanded(new Set(["root"]));
    setSelectedFileId(null);
    setSelectedMemIdx(null);
    setSelectedLogIdx(null);
    setHashVerified(false);
    setCustodyLogged(false);
    setCustodyLines([]);
    setTagged(new Set());
    setStrayClicks(0);
    setPinnedIocs(new Set());
    setYaraRan(false);
  }, [caseId]);

  const selectedFile = selectedFileId ? findNode(activeCase.fileTree, selectedFileId) : null;
  const selectedMem = selectedMemIdx !== null ? activeCase.memoryHits[selectedMemIdx] ?? null : null;
  const selectedLog = selectedLogIdx !== null ? activeCase.logLines[selectedLogIdx] ?? null : null;

  const onSelectFile = useCallback((n: FsNode) => {
    setSelectedFileId(n.id);
    if (n.type === "file" && !n.artifactIds?.length) setStrayClicks((s) => s + 1);
  }, []);

  const selectMem = useCallback(
    (i: number) => {
      setSelectedMemIdx(i);
      const h = activeCase.memoryHits[i];
      if (h && !h.artifactIds?.length) setStrayClicks((s) => s + 1);
    },
    [activeCase.memoryHits],
  );

  const selectLog = useCallback(
    (i: number) => {
      setSelectedLogIdx(i);
      const l = activeCase.logLines[i];
      if (l && !l.artifactIds?.length) setStrayClicks((s) => s + 1);
    },
    [activeCase.logLines],
  );

  const currentArtifactIds = useMemo(
    () => collectArtifactIdsFromSelection(selectedFile, selectedMem, selectedLog),
    [selectedFile, selectedMem, selectedLog],
  );

  const toggleExpand = useCallback((id: string) => {
    setExpanded((prev) => {
      const n = new Set(prev);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  }, []);

  const logCustody = useCallback(() => {
    const line = `${new Date().toISOString()} — Analyst session · ${activeCase.caseId} · browser lab`;
    setCustodyLines((p) => [...p, line]);
    setCustodyLogged(true);
  }, [activeCase.caseId]);

  const tagArtifact = useCallback((id: string) => {
    setTagged((prev) => new Set(prev).add(id));
  }, []);

  const taggedFindings = useMemo(
    () => activeCase.artifacts.filter((a) => tagged.has(a.id)),
    [activeCase.artifacts, tagged],
  );

  const allMitre = useMemo(() => allMitreTechniqueIds(activeCase.artifacts), [activeCase.artifacts]);
  const mitreTagged = useMemo(() => {
    const s = new Set<string>();
    for (const f of taggedFindings) {
      for (const m of f.mitre) {
        const id = m.split("—")[0]?.trim() ?? m;
        if (id) s.add(id);
      }
    }
    return s;
  }, [taggedFindings]);

  const analysisComplete = tagged.size >= activeCase.minTaggedForReport;
  const reportReady = hashVerified && custodyLogged && analysisComplete;
  const caseComplete = tagged.size >= activeCase.artifacts.length;
  const scorePoints = tagged.size * 25 + (caseComplete ? 100 : 0) + mitreTagged.size * 5;

  const yaraMatches = useMemo(() => {
    if (!yaraRan) return [];
    const files = flattenFileCorpus(activeCase.fileTree);
    const mem = activeCase.memoryHits.map((h, i) => ({
      label: `MEM:${h.offset}`,
      text: h.preview,
    }));
    return runYaraScan(files, mem, activeCase.yaraRules);
  }, [yaraRan, activeCase]);

  const reportBody = useMemo(() => {
    const lines: string[] = [
      `INCIDENT SUMMARY (SIMULATED)`,
      `Scenario: ${activeCase.title}`,
      `Case: ${activeCase.caseId}`,
      `${activeCase.reportIntro}`,
      ``,
      `Evidence image SHA-256 (fixture): ${activeCase.imageSha256}`,
      ``,
      `CHAIN OF CUSTODY (excerpt)`,
      ...custodyLines.map((l) => `  • ${l}`),
      ``,
      `TAGGED FINDINGS (${taggedFindings.length})`,
      ...taggedFindings.flatMap((f) => [
        `  [${kindLabel(f.kind)}] ${f.title}`,
        `    ${f.summary}`,
        `    IOCs: ${f.iocs.join("; ")}`,
        `    MITRE: ${f.mitre.join("; ")}`,
        ``,
      ]),
      `ANALYST NOTES`,
      `  ${activeCase.analystNotesTemplate}`,
      ``,
      `Scoring: ${scorePoints} pts · MITRE techniques tagged: ${mitreTagged.size}/${allMitre.length}`,
      ``,
      `--- DexForensics lab v${DEXFORENSICS_LAB_VERSION} · ${new Date().toISOString()}`,
    ];
    return lines.join("\n");
  }, [
    activeCase,
    custodyLines,
    taggedFindings,
    scorePoints,
    mitreTagged.size,
    allMitre.length,
  ]);

  const custodyFormBody = useMemo(() => {
    const lines = [
      `CHAIN OF CUSTODY — PRINTABLE FORM (SIMULATED)`,
      ``,
      `Organization: _____________________________`,
      `Case / matter: ${activeCase.caseId}`,
      `Scenario: ${activeCase.title}`,
      `Evidence ID: IMG-${activeCase.caseId}`,
      `SHA-256 (catalog): ${activeCase.imageSha256}`,
      ``,
      `Analyst of record: ${analystName || "_____________________________"}`,
      ``,
      `Transfer log:`,
      ...custodyLines.map((l) => `  • ${l}`),
      ``,
      `Signatures`,
      `  Received by: _________________  Date: _________`,
      `  Released by: _________________  Date: _________`,
      ``,
      `DexForensics lab v${DEXFORENSICS_LAB_VERSION} — training artifact only`,
    ];
    return lines.join("\n");
  }, [activeCase, custodyLines, analystName]);

  const copyReport = () => void navigator.clipboard.writeText(reportBody);
  const copyStix = () =>
    void navigator.clipboard.writeText(JSON.stringify(buildStixBundle([...pinnedIocs], activeCase.caseId), null, 2));
  const copyShare = () =>
    void navigator.clipboard.writeText(
      buildShareableSummary({
        caseId: activeCase.caseId,
        scenarioTitle: activeCase.title,
        taggedTitles: taggedFindings.map((t) => t.title),
        iocs: [...pinnedIocs],
        labVersion: DEXFORENSICS_LAB_VERSION,
        buildVersion: SITE_BUILD_VERSION,
      }),
    );

  const addIocsFromFindings = () => {
    const next = new Set(pinnedIocs);
    for (const f of taggedFindings) for (const i of f.iocs) next.add(i);
    setPinnedIocs(next);
  };

  const printAll = () => window.print();

  return (
    <>
      {/* Print-only branding header */}
      <div
        className="print-only"
        style={{
          display: "none",
          borderBottom: "2px solid #000",
          marginBottom: 40,
          paddingBottom: 20,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
          <h1 style={{ fontSize: 24, fontWeight: 900, margin: 0 }}>DexForensics.</h1>
          <span style={{ fontSize: 10, fontFamily: "var(--font-mono)", opacity: 0.6 }}>
            Report generated via Lab v{DEXFORENSICS_LAB_VERSION}
          </span>
        </div>
        <p style={{ fontSize: 14, fontWeight: 700, margin: "8px 0 0" }}>Incident Investigation Report</p>
        <div style={{ fontSize: 10, fontFamily: "var(--font-mono)", marginTop: 16 }}>
          Outcome: {caseComplete ? "Case cleared" : "Partial investigation"}
        </div>
      </div>

      <section className="hero-section no-print" style={{ padding: isMobile ? "40px 0 32px" : "60px 0 48px", overflowX: "hidden" }}>
        <div className="forensics-hero-row" style={{ padding: isMobile ? "0 16px" : 0 }}>
          <div className="forensics-hero-copy">
            <p
              style={{
                fontFamily: "var(--font-mono)",
                fontSize: 10,
                textTransform: "uppercase",
                letterSpacing: "0.3em",
                color: "var(--accent)",
                marginBottom: 16,
              }}
            >
              Digital forensics lab
            </p>
            <h2
              className="forensics-hero-title"
              style={{
                fontFamily: "var(--font-inter), sans-serif",
                fontSize: "clamp(2.4rem, 10vw, 5.5rem)",
                fontWeight: 900,
                letterSpacing: "-0.04em",
                color: "#ffffff",
                lineHeight: 0.9,
                marginBottom: 20,
              }}
            >
              Dex<span style={{ color: "var(--accent)" }}>Forensics.</span>
            </h2>
            <h1
              style={{
                fontSize: "clamp(1.2rem, 3vw, 1.8rem)",
                fontWeight: 800,
                letterSpacing: "-0.02em",
                color: "var(--sec-ink)",
                lineHeight: 1.2,
                marginBottom: 20,
                maxWidth: 440,
              }}
            >
              Blue-team investigations
              <br />
              <span style={{ opacity: 0.6 }}>in the browser.</span>
            </h1>
            <p
              style={{
                fontSize: 13,
                color: "var(--sec-muted)",
                maxWidth: 460,
                lineHeight: 1.8,
                fontFamily: "var(--font-mono)",
                marginBottom: 24,
              }}
            >
              Guided disk, memory, and EVTX fixtures with MFT-style timelines, IOC workspace, and YARA-style rules — all
              client-side. Lab v{DEXFORENSICS_LAB_VERSION}.
            </p>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "center" }} className="no-print">
              <div
                style={{
                  padding: "12px 20px",
                  borderRadius: 999,
                  border: "1px solid var(--sec-rule)",
                  background: "rgba(34,211,238,0.04)",
                  fontFamily: "var(--font-mono)",
                  fontSize: 11,
                  boxShadow: "0 0 20px rgba(34,211,238,0.06)",
                }}
              >
                <span style={{ color: "var(--sec-muted)" }}>Score </span>
                <strong style={{ color: "var(--accent)" }}>{scorePoints}</strong>
                <span style={{ color: "var(--sec-muted)", marginLeft: 12 }}>MITRE </span>
                <strong style={{ color: "var(--sec-ink)" }}>
                  {mitreTagged.size}/{allMitre.length}
                </strong>
                {caseComplete ? (
                  <span style={{ marginLeft: 12, color: "var(--safe)", fontWeight: 800 }}>★ Case cleared</span>
                ) : null}
              </div>
            </div>
            {strayClicks >= 3 ? (
              <p className="no-print" style={{ marginTop: 16, fontSize: 12, color: "var(--warn)", fontFamily: "var(--font-mono)" }}>
                Hint: prioritize IOC-marked entries and timeline rows tied to findings — noise files train triage discipline.
              </p>
            ) : null}
          </div>
          <div className="forensics-hero-aside no-print">
            <ForensicsHeaderWidget />
          </div>
        </div>
      </section>

      <LabCard num="01" title="Guided case" className="no-print">
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12 }}>
          {FORENSICS_CASE_LIST.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => setCaseId(c.id)}
              style={{
                textAlign: "left",
                padding: "16px 18px",
                borderRadius: 10,
                border: caseId === c.id ? "1px solid var(--accent)" : "1px solid var(--sec-rule)",
                background: caseId === c.id ? "var(--accent-pale)" : "rgba(34,211,238,0.03)",
                cursor: "pointer",
                color: "var(--sec-ink)",
                boxShadow: caseId === c.id ? "0 0 20px rgba(34,211,238,0.12)" : "none",
                transition: "border-color 0.2s, box-shadow 0.2s",
              }}
            >
              <div style={{ fontWeight: 800, fontSize: 13, marginBottom: 6 }}>{c.title}</div>
              <div style={{ fontSize: 11, color: "var(--sec-muted)", lineHeight: 1.5 }}>{c.tagline}</div>
              <div style={{ marginTop: 8, fontSize: 10, color: "var(--accent)", fontFamily: "var(--font-mono)" }}>
                {c.caseId}
              </div>
            </button>
          ))}
        </div>
      </LabCard>

      <div style={{ padding: "40px 0 60px" }} className="no-print">
        <PortfolioBridgeButton variant="dexforensics" />
      </div>

      <LabCard num="02" title="Chain of custody" className="no-print">
        <p style={{ fontSize: 11, color: "var(--sec-muted)", marginBottom: 16 }}>
          Analyst name (for printable form):{" "}
          <input
            value={analystName}
            onChange={(e) => setAnalystName(e.target.value)}
            placeholder="Optional"
            style={{
              marginLeft: 8,
              padding: "6px 10px",
              borderRadius: 6,
              border: "1px solid var(--sec-rule)",
              background: "var(--sec-bg)",
              color: "var(--sec-ink)",
              fontFamily: "var(--font-mono)",
              fontSize: 11,
              minWidth: 200,
            }}
          />
        </p>
        <ol style={{ margin: 0, paddingLeft: 20, display: "flex", flexDirection: "column", gap: 16 }}>
          <li style={{ color: "var(--sec-muted)", fontSize: 12, lineHeight: 1.6 }}>
            <strong style={{ color: "var(--sec-ink)" }}>Integrity</strong>
            <div style={{ marginTop: 10 }}>
              <button
                type="button"
                disabled={hashVerified}
                onClick={() => setHashVerified(true)}
                style={{
                  fontFamily: "var(--font-mono)",
                  fontSize: 11,
                  fontWeight: 700,
                  textTransform: "uppercase",
                  letterSpacing: "0.08em",
                  padding: "8px 16px",
                  borderRadius: 6,
                  border: "1px solid var(--sec-rule)",
                  background: hashVerified ? "var(--accent-pale)" : "var(--sec-bg)",
                  color: hashVerified ? "var(--safe)" : "var(--accent)",
                  cursor: hashVerified ? "default" : "pointer",
                }}
              >
                {hashVerified ? "SHA-256 match (simulated)" : "Verify SHA-256"}
              </button>
              {hashVerified && (
                <code
                  style={{ display: "block", marginTop: 8, fontSize: 10, wordBreak: "break-all", color: "var(--accent)" }}
                >
                  {activeCase.imageSha256}
                </code>
              )}
            </div>
          </li>
          <li style={{ color: "var(--sec-muted)", fontSize: 12, lineHeight: 1.6 }}>
            <strong style={{ color: "var(--sec-ink)" }}>Access log</strong>
            <div style={{ marginTop: 10 }}>
              <button
                type="button"
                disabled={!hashVerified || custodyLogged}
                onClick={logCustody}
                style={{
                  fontFamily: "var(--font-mono)",
                  fontSize: 11,
                  fontWeight: 700,
                  textTransform: "uppercase",
                  letterSpacing: "0.08em",
                  padding: "8px 16px",
                  borderRadius: 6,
                  border: "1px solid var(--sec-rule)",
                  background: "var(--sec-bg)",
                  color: custodyLogged ? "var(--sec-muted)" : "var(--accent)",
                  cursor: !hashVerified || custodyLogged ? "not-allowed" : "pointer",
                  opacity: !hashVerified ? 0.5 : 1,
                }}
              >
                {custodyLogged ? "Session logged" : "Log analyst session"}
              </button>
            </div>
          </li>
          <li style={{ color: "var(--sec-muted)", fontSize: 12, lineHeight: 1.6 }}>
            <strong style={{ color: "var(--sec-ink)" }}>Analysis</strong> — tag {activeCase.minTaggedForReport}+ findings.
            <div style={{ marginTop: 8, fontFamily: "var(--font-mono)", fontSize: 11, color: "var(--accent)" }}>
              Progress: {tagged.size} / {activeCase.minTaggedForReport}
            </div>
          </li>
        </ol>
        {custodyLines.length > 0 && (
          <pre
            style={{
              marginTop: 20,
              padding: 12,
              background: "#020602",
              borderRadius: 6,
              border: "1px solid var(--sec-rule)",
              fontSize: 10,
              color: "var(--sec-muted)",
              overflowX: "auto",
            }}
          >
            {custodyLines.join("\n")}
          </pre>
        )}
      </LabCard>

      <LabCard num="03" title="Timeline (MFT · EVTX · memory)" className="no-print">
        <p className="no-print" style={{ fontSize: 11, color: "var(--sec-muted)", margin: "0 0 12px" }}>
          Synthetic timestamps for training — correlate FILE_SYSTEM with Security and strings.
        </p>
        <div style={{ maxHeight: 280, overflowY: "auto", border: "1px solid var(--sec-rule)", borderRadius: 8 }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 10, fontFamily: "var(--font-mono)" }}>
            <thead>
              <tr style={{ background: "#020602", color: "var(--sec-muted)", textAlign: "left" }}>
                <th style={{ padding: 8 }}>Time</th>
                <th style={{ padding: 8 }}>Src</th>
                <th style={{ padding: 8 }}>Summary</th>
              </tr>
            </thead>
            <tbody>
              {mergedTimeline.map((row, idx) => (
                <tr key={idx} style={{ borderBottom: "1px solid var(--sec-rule)", color: "var(--sec-ink)" }}>
                  <td style={{ padding: 8, whiteSpace: "nowrap", color: "var(--accent)" }}>{row.ts.replace("T", " ")}</td>
                  <td style={{ padding: 8 }}>{row.kind}</td>
                  <td style={{ padding: 8 }}>
                    <div style={{ fontWeight: 700 }}>{row.title}</div>
                    <div style={{ opacity: 0.85, marginTop: 4 }}>{row.detail}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </LabCard>

      <LabCard num="04" title="Evidence lab" className="no-print">
        <div className="no-print" style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 20 }}>
          {(["disk", "memory", "logs"] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTab(t)}
              style={{
                fontFamily: "var(--font-mono)",
                fontSize: 11,
                fontWeight: 700,
                textTransform: "uppercase",
                letterSpacing: "0.1em",
                padding: "8px 18px",
                borderRadius: 999,
                border: "1px solid var(--sec-rule)",
                background: tab === t ? "var(--accent)" : "transparent",
                color: tab === t ? "var(--sec-bg)" : "var(--sec-muted)",
                cursor: "pointer",
              }}
            >
              {t === "disk" ? "Disk image" : t === "memory" ? "Memory strings" : "Event logs"}
            </button>
          ))}
        </div>

        <div className="forensics-evidence-grid">
          <div style={{ minHeight: 280, border: "1px solid var(--sec-rule)", borderRadius: 8, overflow: "hidden" }}>
            {tab === "disk" && (
              <div style={{ maxHeight: 360, overflowY: "auto" }} key={caseId}>
                <FileTreeRow
                  node={activeCase.fileTree}
                  depth={0}
                  expanded={expanded}
                  toggle={toggleExpand}
                  selectedId={selectedFileId}
                  onSelect={onSelectFile}
                />
              </div>
            )}
            {tab === "memory" && (
              <div style={{ maxHeight: 360, overflowY: "auto" }}>
                {activeCase.memoryHits.map((h, i) => (
                  <button
                    key={h.offset}
                    type="button"
                    onClick={() => selectMem(i)}
                    style={{
                      display: "block",
                      width: "100%",
                      textAlign: "left",
                      padding: "10px 14px",
                      border: "none",
                      borderBottom: "1px solid var(--sec-rule)",
                      background: selectedMemIdx === i ? "var(--accent-pale)" : "transparent",
                      color: "var(--sec-ink)",
                      fontFamily: "var(--font-mono)",
                      fontSize: 11,
                      cursor: "pointer",
                    }}
                  >
                    <span style={{ color: "var(--accent)" }}>{h.offset}</span>{" "}
                    <span style={{ fontSize: 9, color: "var(--sec-muted)" }}>{h.ts}</span>
                    {h.artifactIds?.length ? (
                      <span style={{ float: "right", fontSize: 9, color: "var(--warn)" }}>IOC</span>
                    ) : null}
                    <div style={{ marginTop: 6, opacity: 0.85 }}>{h.preview}</div>
                  </button>
                ))}
              </div>
            )}
            {tab === "logs" && (
              <div style={{ maxHeight: 360, overflowY: "auto" }}>
                {activeCase.logLines.map((l, i) => (
                  <button
                    key={i}
                    type="button"
                    onClick={() => selectLog(i)}
                    style={{
                      display: "block",
                      width: "100%",
                      textAlign: "left",
                      padding: "10px 14px",
                      border: "none",
                      borderBottom: "1px solid var(--sec-rule)",
                      background: selectedLogIdx === i ? "var(--accent-pale)" : "transparent",
                      color: "var(--sec-ink)",
                      fontFamily: "var(--font-mono)",
                      fontSize: 10,
                      cursor: "pointer",
                    }}
                  >
                    <span style={{ color: "var(--accent)" }}>
                      {l.ts} · {l.source} · {l.eventId}
                    </span>
                    {l.artifactIds?.length ? (
                      <span style={{ float: "right", fontSize: 9, color: "var(--warn)" }}>IOC</span>
                    ) : null}
                    <div style={{ marginTop: 6, lineHeight: 1.5 }}>{l.message}</div>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div style={{ minHeight: 280, padding: 16, background: "#020602", borderRadius: 8, border: "1px solid var(--sec-rule)" }}>
            <p
              style={{
                margin: "0 0 12px",
                fontSize: 10,
                textTransform: "uppercase",
                letterSpacing: "0.15em",
                color: "var(--sec-muted)",
              }}
            >
              Preview & IOCs
            </p>
            {tab === "disk" && selectedFile?.type === "file" && (
              <pre
                style={{
                  margin: 0,
                  fontSize: 11,
                  lineHeight: 1.55,
                  color: "var(--sec-ink)",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                }}
              >
                {selectedFile.content ?? "(empty)"}
              </pre>
            )}
            {tab === "disk" && (!selectedFile || selectedFile.type === "dir") && (
              <span style={{ color: "var(--sec-muted)", fontSize: 12 }}>Select a file in the tree.</span>
            )}
            {tab === "memory" && selectedMem && (
              <pre style={{ margin: 0, fontSize: 11, lineHeight: 1.55, color: "var(--sec-ink)", whiteSpace: "pre-wrap" }}>
                {selectedMem.preview}
              </pre>
            )}
            {tab === "memory" && !selectedMem && (
              <span style={{ color: "var(--sec-muted)", fontSize: 12 }}>Select a memory hit.</span>
            )}
            {tab === "logs" && selectedLog && (
              <pre style={{ margin: 0, fontSize: 11, lineHeight: 1.55, color: "var(--sec-ink)", whiteSpace: "pre-wrap" }}>
                {selectedLog.message}
              </pre>
            )}
            {tab === "logs" && !selectedLog && (
              <span style={{ color: "var(--sec-muted)", fontSize: 12 }}>Select a log line.</span>
            )}

            {currentArtifactIds.size > 0 && (
              <div style={{ marginTop: 20, paddingTop: 16, borderTop: "1px solid var(--sec-rule)" }}>
                <p style={{ fontSize: 10, color: "var(--warn)", margin: "0 0 10px", fontWeight: 700 }}>Linked findings</p>
                {[...currentArtifactIds].map((id) => {
                  const a = artifactById(activeCase.artifacts, id);
                  if (!a) return null;
                  return (
                    <div key={id} style={{ marginBottom: 12 }}>
                      <div style={{ fontSize: 12, fontWeight: 700, color: "var(--sec-ink)" }}>{a.title}</div>
                      <div style={{ fontSize: 10, color: "var(--sec-muted)", marginTop: 4 }}>{kindLabel(a.kind)}</div>
                      <button
                        type="button"
                        disabled={tagged.has(id)}
                        onClick={() => tagArtifact(id)}
                        style={{
                          marginTop: 8,
                          fontSize: 10,
                          fontWeight: 700,
                          textTransform: "uppercase",
                          letterSpacing: "0.08em",
                          padding: "6px 12px",
                          borderRadius: 4,
                          border: "1px solid var(--accent)",
                          background: tagged.has(id) ? "var(--accent-pale)" : "transparent",
                          color: "var(--accent)",
                          cursor: tagged.has(id) ? "default" : "pointer",
                        }}
                      >
                        {tagged.has(id) ? "Tagged" : "Tag finding"}
                      </button>
                    </div>
                  );
                })}
              </div>
            )}

            <details style={{ marginTop: 20 }} className="no-print">
              <summary style={{ cursor: "pointer", color: "var(--accent)", fontSize: 11, fontWeight: 700 }}>
                Volatility cheat sheet (this scenario)
              </summary>
              <ul style={{ margin: "12px 0 0", paddingLeft: 18, fontSize: 10, color: "var(--sec-muted)", lineHeight: 1.7 }}>
                {activeCase.volatilityHints.map((v) => (
                  <li key={v.plugin} style={{ marginBottom: 10 }}>
                    <strong style={{ color: "var(--sec-ink)" }}>{v.plugin}</strong>
                    <div style={{ fontFamily: "var(--font-mono)", marginTop: 4 }}>{v.commandExample}</div>
                    <div>{v.teachHint}</div>
                  </li>
                ))}
              </ul>
            </details>
          </div>
        </div>
      </LabCard>

      <LabCard num="05" title="YARA-style rules lab" className="no-print">
        <p className="no-print" style={{ fontSize: 11, color: "var(--sec-muted)", margin: "0 0 12px" }}>
          Literal or /regex/ patterns against simulated file bodies and memory strings (client-only).
        </p>
        <button
          type="button"
          onClick={() => setYaraRan(true)}
          style={{
            fontFamily: "var(--font-mono)",
            fontSize: 11,
            fontWeight: 700,
            textTransform: "uppercase",
            letterSpacing: "0.08em",
            padding: "8px 16px",
            borderRadius: 6,
            border: "none",
            background: "var(--accent)",
            color: "var(--sec-bg)",
            cursor: "pointer",
            marginBottom: 12,
          }}
        >
          Run bundled rules
        </button>
        {yaraRan && (
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: 11, fontFamily: "var(--font-mono)", color: "var(--sec-ink)" }}>
            {yaraMatches.length === 0 ? (
              <li style={{ color: "var(--sec-muted)" }}>No matches (try another case).</li>
            ) : (
              yaraMatches.map((m, i) => (
                <li key={i} style={{ marginBottom: 8 }}>
                  <span style={{ color: "var(--accent)" }}>{m.ruleName}</span> · {m.sourceLabel} ·{" "}
                  <code>{m.matchedText}</code>
                </li>
              ))
            )}
          </ul>
        )}
      </LabCard>

      <LabCard num="06" title="IOC workspace" className="no-print">
        <div className="no-print" style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
          <button
            type="button"
            onClick={addIocsFromFindings}
            style={{
              fontSize: 10,
              fontWeight: 700,
              textTransform: "uppercase",
              padding: "6px 12px",
              borderRadius: 6,
              border: "1px solid var(--sec-rule)",
              background: "var(--sec-bg)",
              color: "var(--accent)",
              cursor: "pointer",
            }}
          >
            Merge IOCs from tagged findings
          </button>
          <input
            value={manualIoc}
            onChange={(e) => setManualIoc(e.target.value)}
            placeholder="Manual IOC"
            style={{
              padding: "6px 10px",
              borderRadius: 6,
              border: "1px solid var(--sec-rule)",
              background: "var(--sec-bg)",
              color: "var(--sec-ink)",
              fontSize: 11,
              minWidth: 180,
            }}
          />
          <button
            type="button"
            onClick={() => {
              if (!manualIoc.trim()) return;
              setPinnedIocs((p) => new Set(p).add(manualIoc.trim()));
              setManualIoc("");
            }}
            style={{
              fontSize: 10,
              fontWeight: 700,
              textTransform: "uppercase",
              padding: "6px 12px",
              borderRadius: 6,
              border: "1px solid var(--accent)",
              background: "transparent",
              color: "var(--accent)",
              cursor: "pointer",
            }}
          >
            Pin
          </button>
          <button
            type="button"
            onClick={copyStix}
            style={{
              fontSize: 10,
              fontWeight: 700,
              textTransform: "uppercase",
              padding: "6px 12px",
              borderRadius: 6,
              border: "1px solid var(--sec-rule)",
              background: "transparent",
              color: "var(--sec-ink)",
              cursor: "pointer",
            }}
          >
            Copy STIX JSON
          </button>
          <button
            type="button"
            onClick={copyShare}
            style={{
              fontSize: 10,
              fontWeight: 700,
              textTransform: "uppercase",
              padding: "6px 12px",
              borderRadius: 6,
              border: "1px solid var(--sec-rule)",
              background: "transparent",
              color: "var(--sec-ink)",
              cursor: "pointer",
            }}
          >
            Copy shareable summary (base64)
          </button>
        </div>
        <div style={{ fontSize: 11, fontFamily: "var(--font-mono)", color: "var(--sec-muted)" }}>
          Pinned ({pinnedIocs.size}):{" "}
          {[...pinnedIocs].length ? [...pinnedIocs].join(" · ") : "— add from findings or manually —"}
        </div>
      </LabCard>

      {taggedFindings.length > 0 && (
        <LabCard num="07" title="Pinned findings" className="no-print">
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {taggedFindings.map((f) => (
              <div
                key={f.id}
                style={{
                  padding: "14px 18px",
                  borderRadius: 8,
                  border: "1px solid var(--sec-rule)",
                  background: "rgba(34,211,238,0.03)",
                }}
              >
                <div style={{ fontSize: 12, fontWeight: 800, color: "var(--sec-ink)" }}>{f.title}</div>
                <div style={{ fontSize: 10, color: "var(--accent)", marginTop: 4 }}>{kindLabel(f.kind)}</div>
                <p style={{ fontSize: 12, color: "var(--sec-muted)", lineHeight: 1.6, margin: "10px 0 0" }}>{f.summary}</p>
              </div>
            ))}
          </div>
        </LabCard>
      )}

      <LabCard num="08" title="Reports" id="report">
        {!reportReady && (
          <p className="no-print" style={{ fontSize: 12, color: "var(--sec-muted)", margin: 0 }}>
            Complete verification, session log, and tag {activeCase.minTaggedForReport}+ findings to unlock narrative export.
          </p>
        )}
        <div className="no-print" style={{ display: "flex", flexWrap: "wrap", gap: 10, marginBottom: 16 }}>
          {reportReady && (
            <>
              <button type="button" onClick={copyReport} style={btnPrimary}>
                Copy narrative
              </button>
              <button type="button" onClick={printAll} style={btnGhost}>
                Print / Save as PDF
              </button>
            </>
          )}
          {hashVerified && custodyLogged && !reportReady && (
            <button type="button" onClick={printAll} style={btnGhost}>
              Print custody form (PDF)
            </button>
          )}
        </div>
        {reportReady && (
          <pre
            style={{
              margin: "0 0 24px",
              padding: 16,
              background: "#020602",
              borderRadius: 8,
              border: "1px solid var(--sec-rule)",
              fontSize: 11,
              lineHeight: 1.55,
              color: "var(--sec-ink)",
              whiteSpace: "pre-wrap",
              wordBreak: "break-word",
            }}
          >
            {reportBody}
          </pre>
        )}

        <div id="custody-print">
          <h3
            style={{
              fontSize: 11,
              fontWeight: 800,
              letterSpacing: "0.12em",
              textTransform: "uppercase",
              margin: "0 0 12px",
              color: "var(--sec-muted)",
            }}
            className="no-print"
          >
            Chain-of-custody form (printable)
          </h3>
          <pre
            style={{
              margin: 0,
              padding: 16,
              background: "#020602",
              borderRadius: 8,
              border: "1px solid var(--sec-rule)",
              fontSize: 11,
              lineHeight: 1.55,
              color: "var(--sec-ink)",
              whiteSpace: "pre-wrap",
            }}
          >
            {custodyFormBody}
          </pre>
        </div>
      </LabCard>

      <style>{`
        .forensics-hero-row {
          display: flex;
          flex-direction: column;
          align-items: stretch;
          gap: 28px;
          width: 100%;
          max-width: 100%;
        }
        .forensics-hero-copy {
          min-width: 0;
          width: 100%;
          overflow-wrap: anywhere;
          word-wrap: break-word;
        }
        .forensics-hero-aside {
          width: 100%;
          min-width: 0;
          flex-shrink: 0;
        }
          .forensics-hero-title {
            white-space: normal;
            flex-shrink: 1;
            word-break: break-word;
          }
        @media (min-width: 960px) {
          .forensics-hero-row {
            flex-direction: row;
            flex-wrap: nowrap;
            align-items: flex-start;
            gap: 24px;
          }
          .forensics-hero-copy {
            flex: 1 1 70%;
            min-width: 0;
          }
          .forensics-hero-aside {
            flex: 0 1 400px;
            min-width: 280px;
            max-width: 600px;
          }
          .forensics-hero-title {
            white-space: nowrap;
            flex-shrink: 1;
          }
        }
        .forensics-evidence-grid {
          display: grid;
          grid-template-columns: 1fr;
          gap: 16px;
        }
        @media (min-width: 768px) {
          .forensics-evidence-grid {
            grid-template-columns: 1fr 1fr;
          }
        }
        @media print {
          .no-print { display: none !important; }
          .print-only { display: block !important; }
          
          body { 
            background: #ffffff !important; 
            color: #000000 !important; 
            padding: 0 !important;
            margin: 0 !important;
          }

          .dexforensics-card {
            border: none !important;
            padding: 0 !important;
            margin-bottom: 40px !important;
            background: transparent !important;
          }

          pre { 
            border: 1px solid #eeeeee !important; 
            background: #ffffff !important; 
            color: #000000 !important; 
            padding: 0 !important;
            font-size: 10pt !important;
            line-height: 1.5 !important;
            white-space: pre-wrap !important;
            word-wrap: break-word !important;
          }

          h3 {
            color: #000000 !important;
            margin-top: 30px !important;
            page-break-before: always;
          }

          /* Hide bridge button and other potential bleed-throughs */
          .no-print, nav, footer, button {
            display: none !important;
          }
        }
      `}</style>
    </>
  );
}

const btnPrimary: CSSProperties = {
  fontFamily: "var(--font-mono)",
  fontSize: 11,
  fontWeight: 700,
  textTransform: "uppercase",
  letterSpacing: "0.08em",
  padding: "8px 16px",
  borderRadius: 6,
  border: "none",
  background: "var(--accent)",
  color: "var(--sec-bg)",
  cursor: "pointer",
};

const btnGhost: CSSProperties = {
  fontFamily: "var(--font-mono)",
  fontSize: 11,
  fontWeight: 700,
  textTransform: "uppercase",
  letterSpacing: "0.08em",
  padding: "8px 16px",
  borderRadius: 6,
  border: "1px solid var(--sec-rule)",
  background: "transparent",
  color: "var(--sec-ink)",
  cursor: "pointer",
};
