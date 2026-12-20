<div align="center">

<img src="./public/assets/snakecat-banner.jpg" alt="SnakeCat — Iron-Scaled Cyber Threat Intelligence Platform" width="100%" />

<br />

# 🐍🐱 SNAKECAT

### **Dataset-Driven Cyber Threat Intelligence & Infrastructure Correlation Platform for Malaysian Financial Phishing**

<p>
  <img src="https://img.shields.io/badge/Next.js-16-000000?style=for-the-badge&logo=nextdotjs&logoColor=white" alt="Next.js 16" />
  <img src="https://img.shields.io/badge/React-19-087EA4?style=for-the-badge&logo=react&logoColor=white" alt="React 19" />
  <img src="https://img.shields.io/badge/TypeScript-5.0-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript" />
  <img src="https://img.shields.io/badge/SQLite-Local_Cache-0F766E?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite" />
  <img src="https://img.shields.io/badge/OASIS-STIX_2.1-10B981?style=for-the-badge&logo=json&logoColor=white" alt="STIX 2.1" />
  <img src="https://img.shields.io/badge/MISP-Ready-6366F1?style=for-the-badge&logo=databricks&logoColor=white" alt="MISP Ready" />
  <img src="https://img.shields.io/badge/Dataset-520_Financial_IOCs-F59E0B?style=for-the-badge" alt="520 Financial IOCs" />
</p>

<p>
  <a href="#-overview"><strong>🛡️ Overview</strong></a> •
  <a href="#-system-workflow--flowchart"><strong>🔄 System Flowchart</strong></a> •
  <a href="#-four-stage-cti-pipeline"><strong>⚙️ CTI Pipeline</strong></a> •
  <a href="#-core-capabilities"><strong>🧩 Capabilities</strong></a> •
  <a href="#-520-record-malaysian-financial-dataset"><strong>🏦 Financial Dataset</strong></a> •
  <a href="#-api-reference"><strong>🔌 API Reference</strong></a> •
  <a href="#-quick-start"><strong>🚀 Quick Start</strong></a>
</p>

</div>

---

## 🛡️ Overview

Phishing syndicates targeting Malaysian online banking portals, digital e-wallets, and national payment gateways (**Maybank2u, CIMB Clicks, Public Bank, RHB, Bank Islam, Touch 'n Go eWallet, PayNet FPX, and DuitNow QR**) rotate disposable domain names within hours to slip past static URL blacklists. Yet behind the scenes, attackers repeatedly reuse the same underlying technical infrastructure: **hosting IP addresses, Autonomous System Numbers (ASNs), TLS certificates, and cloned bank favicons**.

Inspecting suspicious links one by one misses the broader scam cluster—while launching aggressive live crawlers across the open internet creates legal and operational risks against legitimate banking servers.

**SnakeCat** solves both challenges in one unified analyst console:
- 🎯 **Focused Financial Scope:** Purpose-built lexical, Punycode homoglyph, and 32-bit `MurmurHash3` favicon signatures tuned strictly for **45+ Malaysian financial entities**.
- 🧪 **Safe Dataset-Driven Hunting:** Includes a curated, offline-ready corpus of **520 sanitized Malaysian financial records** (`400` phishing indicators across `4` syndicate clusters + `120` official portals) compiled from passive Certificate Transparency (CT) logs, passive DNS telemetry, and public OSINT feeds.
- 🕸️ **Interactive Infrastructure Correlation:** Links co-hosted phishing domains visually across shared IPs, BGP ASNs, TLS certificate serials, and bank favicons—then exports **OASIS STIX 2.1**, **MISP JSON**, and **Suricata IDS** rules in one click.

> [!IMPORTANT]
> **Defensive & Ethical Safety Boundary:** SnakeCat operates strictly as a defensive threat intelligence platform. It performs **zero active vulnerability probing** against live production banking infrastructure, executes **zero compiled malware binaries**, and stores **zero sensitive user credentials**.

---

## 🔄 System Workflow & Flowchart

The flowchart below shows how **SnakeCat** processes every indicator—from raw financial URLs and QR payment images to interactive campaign graphs and machine-readable SOC feeds:

```mermaid
flowchart TD
    A(["🟢 Analyst Input<br/>URL • DuitNow QR Image • Scam SMS • File Hash • 520 Dataset"]) --> B{"📱 Visual QR Matrix?"}
    B -- "Yes" --> C["🔍 Offline Client-Side jsQR Decode<br/>(Zero Network Execution)"]
    B -- "No" --> D{"⚡ In SQLite Cache or<br/>520 Financial Dataset?"}
    C --> D

    D -- "Cache / Dataset Hit" --> G["🕸️ Build Entity-Relationship Graph<br/>(Domain ↔ IP ↔ ASN ↔ TLS ↔ Favicon mmh3)"]
    D -- "Uncached Indicator" --> E["📡 Passive Artifact Extraction<br/>Redirect Chain • Passive DNS • ASN • TLS Serial • Favicon mmh3"]
    E --> F["🏦 Malaysian Financial Brand Engine<br/>Levenshtein Typosquatting & IDN Punycode Homoglyph Check"]
    F --> G

    G --> H["🔗 Cluster Co-Hosted Multi-Bank<br/>Phishing Syndicate Infrastructure"]
    H --> I["🎯 Compute Weighted Financial<br/>Threat Risk Score (0 – 100)"]
    I --> J["💾 Persist Result in Local SQLite<br/>(snakecat_cache.db)"]
    J --> K["🖥️ Render Unified Analyst Console<br/>Risk Gauge + Interactive SVG Correlation Graph"]
    K --> L(["📦 1-Click SOC Export<br/>OASIS STIX 2.1 • MISP Event JSON • Suricata Rules • PDF Dossier"])
```

---

## ⚙️ Four-Stage CTI Pipeline

| Stage | Pipeline Module | Core Processing Workflow | Output Delivered |
| :---: | :--- | :--- | :--- |
| **01** | **📥 Controlled Ingestion** | Loads indicators from the **520-record Malaysian financial dataset**, analyst URL/SMS submissions, local file `SHA-256` hashing, or offline `jsQR` image decoding. | Sanitized domain, defanged URL (`hxxps://`), or cryptographic hash |
| **02** | **🔬 Artifact Extraction** | Evaluates lexical similarity & IDN Punycode homoglyphs against **45+ Malaysian financial brands**, and collects passive DNS, BGP ASN, TLS certificate serials, and `MurmurHash3` favicon hashes. | Enriched technical fingerprint JSON |
| **03** | **🕸️ Graph Correlation** | Connects target domains to co-hosted sibling phishing domains that share the same IP address, ASN provider, TLS certificate serial, or spoofed bank icon, and calculates a `0–100` risk score. | Interactive SVG relational cluster & weighted risk verdict |
| **04** | **🛡️ SOC Action & Feeds** | Translates correlated clusters into standardized threat intelligence bundles and perimeter firewall rules ready for immediate Security Operations Center ingestion. | **STIX 2.1 JSON**, **MISP Event JSON**, **Suricata IDS rules**, & PDF report |

---

## 🧩 Core Capabilities

<div align="center">
  <img src="./public/assets/console-preview.png" alt="SnakeCat Unified Financial CTI Console & Correlation Graph" width="96%" />
  <br />
  <sub><em>Unified Financial Hunting Console: Top Multi-Vector Input Dock + Circular Risk Gauge + Interactive SVG Correlation Graph</em></sub>
</div>

<br />

| Capability | Technical Mechanism | Operational Benefit |
| :--- | :--- | :--- |
| **🔍 Malaysian Banking Lexical & Homoglyph Guard** | Levenshtein distance + IDN Punycode decoding (`xn--`) across 45+ domestic banks, e-wallets, and payment gateways | Spots lookalike domains (e.g., `maybank2u-fpx-login.xyz`) with minimal false alarms |
| **📱 Offline QR Payment Decoder (`Quishing`)** | Browser-side HTML5 Canvas + `jsQR` matrix extraction before any URL is visited | Unmasks hidden fake DuitNow & e-wallet payment links safely without triggering browser scripts |
| **💬 Scam SMS & Mule Lure Radar** | Heuristic pattern analyzer for Malaysian banking TAC/OTP urgency traps & hidden shortlinks | Flags deceptive SMS phishing messages claiming account suspension or unclaimed DuitNow rewards |
| **🕸️ Interactive SVG Infrastructure Graph** | Multi-attribute node clustering across `Domain`, `IP`, `ASN`, `TLS Serial`, and `Favicon mmh3` | Lets analysts click any co-hosted sibling domain to pivot across an entire phishing syndicate |
| **🧪 Built-In 520 Financial Dataset Lab** | Instant benchmark runner via `/api/dataset` measuring `TP`, `TN`, `FP`, `FN`, Precision, and FPR | Proves detection accuracy and cluster correlation offline even after real phishing servers go down |
| **🔒 Hover-Safe Sandbox Preview** | Isolated server-side snapshot & HTTP header inspector with a safety confirmation lock | Prevents accidental credential exposure or drive-by script execution in the analyst's browser |
| **📦 Standardized CTI Exporters** | Native **OASIS STIX 2.1** (`indicator`, `infrastructure`, `relationship`) & **MISP Event** builders | Eliminates manual copy-paste fatigue for banking CSIRTs and SIEM/SOAR pipelines |

---

## 🏦 520-Record Malaysian Financial Dataset

<div align="center">
  <img src="./public/assets/dataset-lab-preview.png" alt="SnakeCat 520 Malaysian Financial Dataset Benchmark Lab" width="96%" />
  <br />
  <sub><em>Built-In 520 Malaysian Financial Dataset Lab (/api/dataset) — Live Precision, False-Positive Rate & Syndicate Cluster Explorer</em></sub>
</div>

<br />

### 1️⃣ Protected Malaysian Financial Ecosystem

| Financial Subsector | Covered Malaysian Brands & Platforms |
| :--- | :--- |
| **🏛️ Commercial, Islamic & Digital Banks** | Maybank2u, MAE, CIMB Clicks, CIMB OCTO, Public Bank (PBe), RHB Clicks, Bank Islam (BIMB), Hong Leong Connect, AmOnline, Bank Rakyat, myBSN, AffinAlways, Alliance Bank, GXBank |
| **📲 Digital E-Wallets** | Touch 'n Go eWallet, GrabPay, Boost, BigPay, Setel |
| **💳 National Payment Gateways & Regulators** | PayNet Financial Process Exchange (**FPX**), **DuitNow QR**, Bank Negara Malaysia (**BNM**), Securities Commission |

### 2️⃣ Curated Dataset Cluster Breakdown (`dataset/malaysian_financial_phishing_dataset.json`)

| Cluster / Group ID | Targeted Financial Brands | Shared Infrastructure Fingerprint | Records |
| :--- | :--- | :--- | :---: |
| `FIN-CLUSTER-01-FPX-KIT` | Maybank2u, CIMB Clicks, PayNet FPX | Shared `AS14061` hosting IPs & automated Let's Encrypt `R3` TLS serials | **100** |
| `FIN-CLUSTER-02-DUITNOW-QR` | DuitNow QR, Touch 'n Go, GrabPay, Boost | QR quishing payment links routed behind shared reverse proxies & GTS certs | **100** |
| `FIN-CLUSTER-03-HOMOGLYPH` | Public Bank (PBe), RHB, HLB, AmBank | IDN Punycode homoglyphs & typosquatted domains on `AS24940` hosting | **100** |
| `FIN-CLUSTER-04-ISLAMIC` | Bank Islam, Bank Rakyat, BSN, Affin | Shared `AS16276` infrastructure & cloned banking `MurmurHash3` favicons | **100** |
| `OFFICIAL-MY-FINANCIAL` | 30 Verified Official Malaysian Portals | Authentic `.com.my` / `.my` MYNIC domains & OV/EV bank TLS certificates | **120** |
| **TOTAL BENCHMARK CORPUS** | **45+ Protected Malaysian Entities** | **400 Phishing Indicators + 120 Official Financial Portals** | **520** |

---

## 📊 Financial Threat Risk Scoring Matrix

Every investigated indicator receives a transparent **0 – 100 Financial Threat Risk Score** combining lexical, visual, and infrastructure evidence:

| Score Range | Verdict Badge | Signal Criteria | Recommended SOC Action |
| :---: | :---: | :--- | :--- |
| **`0 – 29`** | 🟢 **Verified / Clean** | Matches verified official `.com.my` / `.my` financial whitelist or zero lexical/infrastructure risk signals | Allow normal traffic; no block required |
| **`30 – 69`** | 🟡 **Suspicious** | Newly issued DV certificate, uncommon TLD, URL shortener redirect, or partial brand keyword overlap | Inspect inside Hover-Safe Sandbox & monitor passive DNS |
| **`70 – 100`** | 🔴 **Malicious Phishing** | High Malaysian bank lexical/homoglyph match (`≥80%`), spoofed bank `MurmurHash3` favicon, or co-hosted on known syndicate IP/TLS cluster | Export **STIX 2.1 / MISP JSON** & deploy **Suricata IDS** drop rules |

---

## 🔌 API Reference

| Method | Endpoint | Purpose | Primary Response Payload |
| :---: | :--- | :--- | :--- |
| `POST` | `/api/scan` | Scans a URL, domain, SMS lure, or local `SHA-256` file hash | Risk score (`0–100`), lexical match, passive DNS records, vendor verdict |
| `POST` | `/api/investigate` | Runs deep infrastructure correlation & defensive feed generation | Shared IP/ASN/TLS/favicon graph nodes, **STIX 2.1**, **MISP**, & **Suricata** rules |
| `GET` | `/api/dataset` | Evaluates & filters the **520-record Malaysian financial dataset** | Live `Precision`, `Recall`, `FPR`, cluster summaries, & filtered records |
| `POST` | `/api/sandbox` | Captures isolated server-side headers, HTML source, & preview | Defanged HTTP headers, sanitized DOM preview, & redirect hops |

<details>
<summary><strong>📄 View Example API Request (<code>GET /api/dataset?cluster=FIN-CLUSTER-01-FPX-KIT&limit=3</code>)</strong></summary>

```bash
curl "http://localhost:3000/api/dataset?cluster=FIN-CLUSTER-01-FPX-KIT&limit=3"
```

```json
{
  "platform": "SnakeCat Financial CTI Dataset Replay & Correlation Engine",
  "metadata": {
    "total_records": 520,
    "phishing_indicators": 400,
    "benign_financial_indicators": 120,
    "adversary_clusters": 4
  },
  "benchmarkMetrics": {
    "lexicalPrecisionPercent": 100,
    "falsePositiveRatePercent": 0
  }
}
```

</details>

---

## 📂 Repository Structure

```text
SnakeCat/
├── 📁 dataset/
│   └── 📄 malaysian_financial_phishing_dataset.json   # 520 sanitized MY financial CTI records
├── 📁 public/
│   └── 📁 assets/                                     # Hero mascot banner & UI preview screenshots
├── 📁 src/
│   ├── 📁 app/
│   │   ├── 📁 api/
│   │   │   ├── 📁 dataset/                            # 520-record benchmark & cluster replay API
│   │   │   ├── 📁 defense/                            # OASIS STIX 2.1, MISP JSON & Suricata builders
│   │   │   ├── 📁 investigate/                        # Deep infrastructure correlation endpoint
│   │   │   ├── 📁 osint/                              # CT logs (crt.sh), favicon mmh3 & graph engine
│   │   │   ├── 📁 sandbox/                            # Isolated header & DOM snapshot inspector
│   │   │   ├── 📁 scan/                               # Primary URL, QR URL, SMS & SHA-256 scanner
│   │   │   └── 📄 typosquatting.ts                    # 45+ Malaysian financial brand similarity engine
│   │   ├── 📄 globals.css                             # Cyber-financial glassmorphism theme tokens
│   │   └── 📄 page.tsx                                # Unified hunting dock & intelligence workspace
│   └── 📁 components/
│       ├── 📄 dataset-explorer-panel.tsx              # Interactive 520 Financial Dataset Lab UI
│       ├── 📄 financial-correlation-graph.tsx         # Interactive SVG infrastructure pivot graph
│       └── 📄 tactical-takedown-hub.tsx               # STIX 2.1, MISP, Suricata & abuse report hub
├── 📄 .env.example                                    # Optional VirusTotal / Upstash Redis template
├── 📄 package.json                                    # Next.js 16, React 19, TypeScript & SQLite deps
└── 📄 start-snakecat.bat                              # 1-click Windows launcher (opens localhost:3000)
```

---

## 🚀 Quick Start

### Prerequisites
- **Node.js** `v18.18+` or `v20+`
- **npm** (bundled with Node.js)

### 1. Clone the Repository
```bash
git clone https://github.com/Tr00jan99/SnakeCat.git
cd SnakeCat
```

### 2. Install Dependencies
```bash
npm install
```

> [!TIP]
> **Works Out of the Box (Zero API Keys Required):** SnakeCat's Malaysian financial lexical engine, offline QR decoder, 520-record Dataset Lab, interactive correlation graph, and STIX 2.1 / MISP exporters work **100% locally** without external API keys. To add optional multi-vendor reputation lookups, copy `.env.example` to `.env.local` and set `VIRUSTOTAL_API_KEY`.

### 3. Launch SnakeCat
- **Option A — Cross-Platform CLI:**
  ```bash
  npm run dev
  ```
- **Option B — Windows 1-Click Launcher:**
  Double-click **`start-snakecat.bat`** to verify dependencies and open `http://localhost:3000` automatically.

---

## 📜 License

Distributed under the **GNU General Public License v3.0** (`GPL-3.0`). See [`LICENSE`](./LICENSE) for full license text.

<div align="center">
  <br />
  <sub><strong>🐍🐱 SnakeCat</strong> — Built for Defensive Malaysian Financial Cyber Threat Intelligence</sub>
</div>
