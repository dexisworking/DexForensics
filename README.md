# DexForensics — Digital Forensics Laboratory

**DexForensics** is a browser-based digital-forensics training simulator for practicing blue-team investigation workflows, including artifact hunting, memory and log analysis, timeline reconstruction, and incident reporting.

Part of the **Dex Security Suite**.

## Key Features

- **Interactive Forensics Lab:** Simulated disk, memory, and log analysis.
- **Artifact Investigation:** Explore MFT-style file-system trees, EVTX-style logs, and memory hits.
- **Training Quests:** In-browser instructions with interactive feedback.
- **Reporting:** Chain-of-custody logging and printable forensic reports.
- **STIX 2.1 Export:** Export investigation findings as STIX bundles.
- **YARA-Inspired Scanning:** Simulated signature-based malware detection against the training evidence set.
- **Client-Side Processing:** The training analysis is performed in the browser.

## Technology Stack

- **Framework:** Next.js 15+ (App Router)
- **Language:** TypeScript
- **Styling:** Tailwind CSS
- **Icons:** React Icons
- **Data Export:** XLSX and JSON (STIX 2.1)

## Getting Started

### Prerequisites

- Node.js 18+
- npm, pnpm, or yarn

### Installation

1. Clone this repository:

   ```bash
   git clone https://github.com/dexisworking/DexForensics.git
   cd DexForensics
   ```

2. Install dependencies:

   ```bash
   npm install
   ```

3. Start the development server:

   ```bash
   npm run dev
   ```

4. Open [http://localhost:3000](http://localhost:3000).

5. To create a production build:

   ```bash
   npm run build
   ```

## Branding & Origin

Developed by [Dibyanshu Sekhar](https://iamdex.codes) as part of the Dex Security Suite. This standalone repository is a decoupled version of the original DexForensics laboratory.

## License

All rights reserved. For educational and promotional use only.
