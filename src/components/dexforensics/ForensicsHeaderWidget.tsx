"use client";

import { useCallback, useEffect, useState, useRef } from "react";

type QuestStep = {
  stage: string;
  headline: string;
  plain: string;
  tip?: string;
  term?: { label: string; explain: string };
};

const QUEST: QuestStep[] = [
  {
    stage: "Mission start",
    headline: "Pick your story",
    plain:
      "Each card is a fake investigation (like a level). Choose one — you’ll get a pretend hard drive listing, fake memory snippets, and log lines to read. No real company data.",
    tip: "New to this? Start with “Ransomware prep” — it has the most clues.",
  },
  {
    stage: "Seal the evidence",
    headline: "Prove the copy is intact",
    plain:
      "In real life, analysts check that a disk image wasn’t tampered with. Here you tap “Verify SHA-256” — it’s a fingerprint for the whole fake image. Then “Log session” writes that you opened it.",
    term: {
      label: "Chain of custody",
      explain:
        "A paper trail of who touched evidence and when — so a report holds up in court. We simulate the first steps.",
    },
  },
  {
    stage: "Hunt clues",
    headline: "Follow the timeline & lab tabs",
    plain:
      "The timeline lines up file times, log times, and memory hits so you see what happened first. In Evidence lab, switch Disk / Memory / Logs like flipping folders. Anything marked IOC is a highlighted clue.",
    term: {
      label: "IOC",
      explain: "Indicator of Compromise — a clue that something bad happened (a path, IP, or tool name).",
    },
  },
  {
    stage: "Tag & collect",
    headline: "Lock in what you found",
    plain:
      "When a clue links to a finding, hit Tag finding. You can also pin IOCs and run the simple YARA-style scan — it’s pattern-matching on the fake text, like a mini game of hide-and-seek.",
    term: {
      label: "YARA (simplified)",
      explain: "In the real world, YARA rules hunt for text patterns in files. Ours is a tiny version on simulated text only.",
    },
  },
  {
    stage: "Brief HQ",
    headline: "Finish the report",
    plain:
      "After you’ve tagged enough findings, use Get Report up top to copy or print your summary and custody form — your mission debrief.",
  },
];

export default function ForensicsHeaderWidget() {
  const [step, setStep] = useState(0);
  const [tick, setTick] = useState(0);
  const [showTerm, setShowTerm] = useState(false);

  // Mobile detection
  const [isMobile, setIsMobile] = useState(false);

  useEffect(() => {
    const checkMobile = () => setIsMobile(window.innerWidth < 768);
    checkMobile();
    window.addEventListener("resize", checkMobile);
    return () => window.removeEventListener("resize", checkMobile);
  }, []);

  // Resize state
  const [dims, setDims] = useState({ width: 320, height: 300 }); // "keep the original compact size as the starting point"
  const [isResizing, setIsResizing] = useState(false);
  const startPos = useRef({ x: 0, y: 0, w: 0, h: 0 });

  // Load persistence
  useEffect(() => {
    const saved = localStorage.getItem("forensics-widget-dims");
    if (saved) {
      try {
        const parsed = JSON.parse(saved);
        if (parsed.width && parsed.height) {
          setDims(parsed);
        }
      } catch (e) { console.error("Failed to load widget dims", e); }
    }
  }, []);

  // Save persistence
  useEffect(() => {
    if (!isResizing) {
      localStorage.setItem("forensics-widget-dims", JSON.stringify(dims));
    }
  }, [dims, isResizing]);

  const startResize = (e: React.PointerEvent) => {
    e.preventDefault();
    setIsResizing(true);
    startPos.current = {
      x: e.clientX,
      y: e.clientY,
      w: dims.width,
      h: dims.height,
    };
  };

  useEffect(() => {
    if (!isResizing) return;

    const onMove = (e: PointerEvent) => {
      const deltaX = e.clientX - startPos.current.x;
      const deltaY = e.clientY - startPos.current.y;
      setDims({
        width: Math.max(280, Math.min(600, startPos.current.w + deltaX)),
        height: Math.max(200, Math.min(800, startPos.current.h + deltaY)),
      });
    };

    const onUp = () => setIsResizing(false);

    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    return () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
  }, [isResizing]);

  const total = QUEST.length;
  const current = QUEST[step]!;

  useEffect(() => {
    setShowTerm(false);
    setTick((t) => t + 1);
  }, [step]);

  const goNext = useCallback(() => setStep((s) => Math.min(s + 1, total - 1)), [total]);
  const goPrev = useCallback(() => setStep((s) => Math.max(s - 1, 0)), []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "ArrowRight") goNext();
      if (e.key === "ArrowLeft") goPrev();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [goNext, goPrev]);

  const pct = ((step + 1) / total) * 100;

  return (
    <div
      className="forensics-instructions-widget no-print"
      style={{
        borderRadius: 16,
        overflow: "hidden",
        border: "1px solid var(--sec-rule)",
        boxShadow: "0 0 40px rgba(34,211,238,0.08), 0 4px 32px rgba(0,0,0,0.5)",
        background: "var(--sec-surface)",
        width: isMobile ? "100%" : dims.width,
        height: isMobile ? 320 : dims.height,
        position: "relative",
        marginLeft: isMobile ? 0 : "auto",
        marginRight: 0,
        display: "flex",
        flexDirection: "column",
        transition: isResizing || isMobile ? "none" : "width 0.1s ease, height 0.1s ease",
        boxSizing: "border-box",
      }}
    >
      <div
        style={{
          background: "linear-gradient(180deg, #061208 0%, #020602 100%)",
          borderBottom: "1px solid var(--sec-rule)",
          padding: "18px 18px 16px",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10, gap: 8 }}>
          <span
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 9,
              fontWeight: 800,
              textTransform: "uppercase",
              letterSpacing: "0.2em",
              color: "var(--accent)",
            }}
          >
            Training quest
          </span>
          <span style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "var(--sec-muted)" }}>
            Stage {step + 1}/{total}
          </span>
        </div>
        <div
          style={{
            height: 6,
            borderRadius: 999,
            background: "rgba(34,211,238,0.12)",
            overflow: "hidden",
            marginBottom: 4,
          }}
        >
          <div
            className="forensics-quest-progress-fill"
            style={{
              height: "100%",
              width: `${pct}%`,
              borderRadius: 999,
              background: "linear-gradient(90deg, var(--accent), #67e8f9)",
              transition: "width 0.45s cubic-bezier(0.22, 1, 0.36, 1)",
              boxShadow: "0 0 12px rgba(34,211,238,0.5)",
            }}
          />
        </div>
        <div style={{ display: "flex", gap: 6, justifyContent: "center", marginTop: 8 }}>
          {QUEST.map((_, i) => (
            <button
              key={i}
              type="button"
              aria-label={`Go to stage ${i + 1}`}
              onClick={() => setStep(i)}
              style={{
                width: i === step ? 22 : 8,
                height: 8,
                borderRadius: 999,
                border: "none",
                padding: 0,
                cursor: "pointer",
                background: i <= step ? "var(--accent)" : "rgba(34,211,238,0.2)",
                opacity: i === step ? 1 : 0.7,
                transition: "all 0.25s ease",
              }}
            />
          ))}
        </div>
      </div>

      <div
        className="forensics-widget-scroll-area"
        style={{
          padding: "20px 18px 18px",
          background: "#020602",
          flex: 1,
          overflowY: "auto",
          scrollbarWidth: "none",
          msOverflowStyle: "none",
        }}
      >
        <div
          key={tick}
          className="forensics-quest-step-body"
          style={{
            animation: "forensicsQuestIn 0.45s ease-out both",
          }}
        >
          <p
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 10,
              fontWeight: 700,
              textTransform: "uppercase",
              letterSpacing: "0.12em",
              color: "var(--warn)",
              margin: "0 0 8px",
            }}
          >
            {current.stage}
          </p>
          <h3
            style={{
              fontFamily: "var(--font-inter), sans-serif",
              fontSize: "clamp(1.15rem, 2.5vw, 1.35rem)",
              fontWeight: 900,
              letterSpacing: "-0.03em",
              color: "#fff",
              margin: "0 0 12px",
              lineHeight: 1.2,
            }}
          >
            {current.headline}
          </h3>
          <p
            style={{
              fontFamily: "var(--font-mono)",
              fontSize: 12,
              color: "var(--sec-muted)",
              lineHeight: 1.7,
              margin: 0,
            }}
          >
            {current.plain}
          </p>
          {current.tip && (
            <p
              style={{
                marginTop: 12,
                padding: "10px 12px",
                borderRadius: 8,
                border: "1px dashed var(--sec-rule)",
                background: "rgba(34,211,238,0.04)",
                fontFamily: "var(--font-mono)",
                fontSize: 11,
                color: "var(--accent)",
                lineHeight: 1.55,
              }}
            >
              <span style={{ opacity: 0.85 }}>💡 </span>
              {current.tip}
            </p>
          )}
          {current.term && (
            <div style={{ marginTop: 14 }}>
              <button
                type="button"
                onClick={() => setShowTerm((v) => !v)}
                style={{
                  fontFamily: "var(--font-mono)",
                  fontSize: 10,
                  fontWeight: 700,
                  textTransform: "uppercase",
                  letterSpacing: "0.1em",
                  color: "var(--accent)",
                  background: "none",
                  border: "1px solid var(--sec-rule)",
                  borderRadius: 6,
                  padding: "6px 12px",
                  cursor: "pointer",
                }}
              >
                {showTerm ? "▲ Hide" : "▼ What’s"} “{current.term.label}”?
              </button>
              {showTerm && (
                <p
                  style={{
                    margin: "10px 0 0",
                    padding: 12,
                    borderRadius: 8,
                    background: "rgba(34,211,238,0.06)",
                    border: "1px solid var(--sec-rule)",
                    fontFamily: "var(--font-mono)",
                    fontSize: 11,
                    color: "var(--sec-ink)",
                    lineHeight: 1.65,
                  }}
                >
                  {current.term.explain}
                </p>
              )}
            </div>
          )}
        </div>
      </div>

      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          padding: "16px 18px 16px",
          background: "#020602",
          borderTop: "1px solid var(--sec-rule)",
          gap: 10,
          flexWrap: "wrap",
        }}
      >
        <button
          type="button"
          onClick={goPrev}
          disabled={step === 0}
          style={{
            fontFamily: "var(--font-mono)",
            fontSize: 11,
            fontWeight: 700,
            textTransform: "uppercase",
            letterSpacing: "0.08em",
            padding: "8px 16px",
            borderRadius: 999,
            border: "1px solid var(--sec-rule)",
            background: step === 0 ? "transparent" : "rgba(34,211,238,0.06)",
            color: step === 0 ? "var(--sec-muted)" : "var(--sec-ink)",
            cursor: step === 0 ? "not-allowed" : "pointer",
            opacity: step === 0 ? 0.45 : 1,
          }}
        >
          ← Back
        </button>
        <span style={{ fontFamily: "var(--font-mono)", fontSize: 9, color: "var(--sec-muted)" }}>← → keys</span>
        <button
          type="button"
          onClick={goNext}
          disabled={step >= total - 1}
          style={{
            fontFamily: "var(--font-mono)",
            fontSize: 11,
            fontWeight: 800,
            textTransform: "uppercase",
            letterSpacing: "0.08em",
            padding: "8px 20px",
            borderRadius: 999,
            border: "none",
            background: step >= total - 1 ? "var(--sec-rule)" : "var(--accent)",
            color: step >= total - 1 ? "var(--sec-muted)" : "var(--sec-bg)",
            cursor: step >= total - 1 ? "default" : "pointer",
            boxShadow: step >= total - 1 ? "none" : "0 0 24px rgba(34,211,238,0.35)",
          }}
        >
          {step >= total - 1 ? "✓ Done" : "Next →"}
        </button>
      </div>

      <div style={{ padding: "12px 18px 14px", background: "var(--sec-surface)", borderTop: "1px solid var(--sec-rule)", position: "relative" }}>
        <p style={{ fontFamily: "var(--font-mono)", fontSize: 10, color: "var(--sec-muted)", margin: 0, lineHeight: 1.5 }}>
          Simulated training only — nothing uploaded; runs in your browser.
        </p>

        {/* Resize Handle (Hidden on mobile) */}
        {!isMobile && (
          <div
            onPointerDown={startResize}
            style={{
              position: "absolute",
              right: 0,
              bottom: 0,
              width: 24,
              height: 24,
              cursor: "nwse-resize",
              display: "flex",
              alignItems: "flex-end",
              justifyContent: "flex-end",
              padding: 4,
              zIndex: 50,
            }}
          >
            <div
              style={{
                width: 8,
                height: 8,
                borderRight: "2px solid var(--sec-rule)",
                borderBottom: "2px solid var(--sec-rule)",
                opacity: isResizing ? 1 : 0.4,
              }}
            />
          </div>
        )}
      </div>

      <style>{`
        @keyframes forensicsQuestIn {
          from { opacity: 0; transform: translateY(8px); }
          to { opacity: 1; transform: translateY(0); }
        }
        .forensics-widget-scroll-area::-webkit-scrollbar {
          display: none;
        }
      `}</style>
    </div>
  );
}
