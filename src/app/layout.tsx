import type { Metadata } from "next";
import { IBM_Plex_Mono, Inter } from "next/font/google";
import { DEXFORENSICS_LAB_VERSION } from "@/lib/dexforensics/version";
import { getProjectVersion } from "@/lib/version";
import "../styles/globals.css";

const mono = IBM_Plex_Mono({ subsets: ["latin"], weight: ["400", "600", "700"], variable: "--font-mono" });
const inter = Inter({ subsets: ["latin"], weight: ["300", "400", "500", "700", "900"], variable: "--font-inter" });

export const metadata: Metadata = {
  metadataBase: new URL("https://dexforensics.iamdex.codes"),
  title: "DexForensics — Digital Forensics Lab",
  description:
    "Browser-based blue-team forensics lab: simulated disk, memory, and log analysis with chain of custody and incident reporting.",
  robots: { index: true, follow: true },
  icons: {
    icon: "/dexforensics-favicon.png",
    shortcut: "/dexforensics-favicon.png",
    apple: "/dexforensics-favicon.png",
  },
  openGraph: {
    title: "DexForensics — Digital Forensics Lab",
    description:
      "Practice DFIR workflows: artifact hunting, persistence & lateral movement, and structured incident reports — all simulated in the browser.",
    url: "https://dexforensics.iamdex.codes",
    siteName: "DexForensics",
    type: "website",
  },
  twitter: {
    card: "summary_large_image",
    title: "DexForensics — Digital Forensics Lab",
    description: "Simulated digital forensics investigation and reporting in your browser.",
    creator: "@SekharDibyanshu",
  },
};

/** Mirrors DexSec header suite strip; cyan accent via layout CSS variables. */
function SuiteNav() {
  const linkStyle: React.CSSProperties = {
    fontSize: 10,
    fontWeight: 600,
    textTransform: "uppercase",
    letterSpacing: "0.1em",
    color: "var(--sec-muted)",
    textDecoration: "none",
    transition: "color 0.2s",
  };
  return (
    <div className="suite-nav" style={{ display: "flex", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
      <span style={{ fontSize: 9, letterSpacing: "0.2em", color: "var(--sec-muted)", fontWeight: 700 }}>SUITE</span>
      <a href="https://dexsec.iamdex.codes" style={linkStyle}>
        DexSec
      </a>
      <span
        style={{
          fontSize: 10,
          fontWeight: 600,
          textTransform: "uppercase",
          letterSpacing: "0.1em",
          color: "var(--accent)",
        }}
      >
        DexForensics
      </span>
    </div>
  );
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const version = getProjectVersion();
  return (
    <html lang="en" className={`${mono.variable} ${inter.variable}`} suppressHydrationWarning>
      <body
        className="dexforensics-root"
        style={{
          ["--accent" as string]: "#22d3ee",
          ["--accent-glow" as string]: "rgba(34,211,238,0.15)",
          ["--accent-pale" as string]: "rgba(34,211,238,0.08)",
          ["--danger" as string]: "#ef4444",
          ["--warn" as string]: "#f59e0b",
          ["--safe" as string]: "#22c55e",
          ["--sec-bg" as string]: "#060a06",
          ["--sec-surface" as string]: "#0d150d",
          ["--sec-rule" as string]: "rgba(34,211,238,0.12)",
          ["--sec-muted" as string]: "#6b7a6b",
          ["--sec-ink" as string]: "#e8f5e8",
          minHeight: "100vh",
          background: "var(--sec-bg)",
          color: "var(--sec-ink)",
          fontFamily: "var(--font-mono), ui-monospace, monospace",
          overflowX: "hidden",
          margin: 0,
          padding: 0,
        }}
      >
        <div
          aria-hidden
          style={{
            position: "fixed",
            inset: 0,
            pointerEvents: "none",
            zIndex: 999,
            backgroundImage:
              "repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(34,211,238,0.015) 2px, rgba(34,211,238,0.015) 4px)",
          }}
        />

        <header
          style={{
            position: "sticky",
            top: 0,
            zIndex: 100,
            background: "rgba(6,10,6,0.92)",
            backdropFilter: "blur(12px)",
            borderBottom: "1px solid var(--sec-rule)",
          }}
        >
          <nav
            className="lab-nav"
            style={{
              maxWidth: 960,
              margin: "0 auto",
              padding: "12px 24px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 16,
              flexWrap: "wrap",
            }}
          >
            <a
              href="/"
              className="lab-brand"
              style={{ textDecoration: "none", display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}
            >
              <img src="/dexforensics-favicon.png" alt="" width={22} height={22} />
              <span
                style={{
                  fontFamily: "var(--font-inter), sans-serif",
                  fontSize: 16,
                  fontWeight: 900,
                  letterSpacing: "-0.04em",
                  color: "#ffffff",
                  lineHeight: 1,
                }}
              >
                Dex<span style={{ color: "var(--accent)" }}>Forensics.</span>
              </span>
            </a>
            <SuiteNav />
            <div className="lab-aside" style={{ display: "flex", alignItems: "center", gap: 20, marginLeft: "auto" }}>
              <a
                href="#report"
                className="lab-btn-report"
                style={{
                  fontSize: 10,
                  fontWeight: 700,
                  textTransform: "uppercase",
                  letterSpacing: "0.12em",
                  color: "var(--sec-bg)",
                  background: "var(--accent)",
                  padding: "5px 14px",
                  borderRadius: 999,
                  textDecoration: "none",
                  transition: "opacity 0.2s",
                }}
              >
                Get Report
              </a>
            </div>
          </nav>
        </header>

        <main style={{ maxWidth: 960, margin: "0 auto", padding: "0 24px 80px" }}>{children}</main>

        <footer
          style={{
            borderTop: "1px solid var(--sec-rule)",
            padding: "24px",
            textAlign: "center",
            fontSize: 10,
            fontFamily: "var(--font-mono)",
            textTransform: "uppercase",
            letterSpacing: "0.15em",
            color: "var(--sec-muted)",
          }}
        >
          DexForensics lab v{DEXFORENSICS_LAB_VERSION} · build v{version} — Dex Security Suite ·{" "}
          <span style={{ color: "var(--accent)" }}>Dibyanshu Sekhar</span> · Simulated evidence only. No
          uploads; runs locally in your browser.
        </footer>

        <style>{`
          @media (max-width: 600px) {
            .lab-nav {
              padding: 10px 14px !important;
              gap: 8px !important;
              flex-wrap: nowrap !important;
            }
            .lab-brand {
              gap: 6px !important;
            }
            .lab-aside {
              gap: 10px !important;
            }
            .lab-btn-report {
              font-size: 8px !important;
              padding: 4px 10px !important;
              letter-spacing: 0.05em !important;
            }
          }
        `}</style>
      </body>
    </html>
  );
}
