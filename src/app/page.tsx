"use client";

import { useState, useEffect, useRef } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Shield,
  Link as LinkIcon,
  AlertTriangle,
  CheckCircle,
  Search,
  QrCode,
  Moon,
  Sun,
  Activity,
  HelpCircle,
  File as FileIcon,
  SearchCheck,
  UploadCloud,
  FileText,
  Clock,
  Database,
  Hash,
  Download,
  ChevronDown,
  Eye,
  Network,
  FileCode,
  Copy,
  Check,
  Sparkles,
  Layers,
  Server,
  Lock,
  Fingerprint,
  ExternalLink,
} from "lucide-react";
import { Html5QrcodeScanner, Html5QrcodeScanType } from "html5-qrcode";
import { useTheme } from "next-themes";
import { FinancialCorrelationGraph } from "../components/financial-correlation-graph";
import { DatasetExplorerPanel } from "../components/dataset-explorer-panel";

const formatMalaysianTime = (date: Date) => {
  return (
    date.toLocaleString("en-MY", {
      timeZone: "Asia/Kuala_Lumpur",
      dateStyle: "medium",
      timeStyle: "medium",
    }) + " (MYT)"
  );
};

function injectBaseTag(html: string, baseUrl: string): string {
  if (!html) return "";
  const headIndex = html.toLowerCase().indexOf("<head>");
  if (headIndex !== -1) {
    return (
      html.substring(0, headIndex + 6) +
      `<base href="${baseUrl}">` +
      html.substring(headIndex + 6)
    );
  }
  return `<base href="${baseUrl}">` + html;
}

const DEMO_SAMPLES = [
  {
    label: "FPX Multi-Bank Phish",
    domain: "maybank2u-fpx-login.xyz",
    badge: "Cluster 01",
    malicious: true,
  },
  {
    label: "DuitNow QR Quishing",
    domain: "duitnow-claim-login.my.id",
    badge: "Cluster 02",
    malicious: true,
  },
  {
    label: "Public Bank Lookalike",
    domain: "auth.pbebank-login.net",
    badge: "Cluster 03",
    malicious: true,
  },
  {
    label: "Official Maybank2u",
    domain: "maybank2u.com.my",
    badge: "Benign",
    malicious: false,
  },
];

export default function Home() {
  const [url, setUrl] = useState("");
  const [scamText, setScamText] = useState("");
  const [extractedIocs, setExtractedIocs] = useState<
    { type: string; value: string }[]
  >([]);
  const [isScanning, setIsScanning] = useState(false);
  const [tacticalData, setTacticalData] = useState<any | null>(null);
  const [tacticalLoading, setTacticalLoading] = useState(false);
  const [showRedirectModal, setShowRedirectModal] = useState(false);
  const [showUploadConfirmModal, setShowUploadConfirmModal] = useState(false);
  const [pendingUploadFile, setPendingUploadFile] = useState<File | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [result, setResult] = useState<null | {
    status: "safe" | "malicious" | "queued";
    message: string;
    error?: string;
    analysisId?: string;
    targetId?: string;
    riskScore?: number;
    clusterId?: string;
    datasetRecordId?: string;
    sourceMode?: string;
    stats?: { malicious: number; total: number; suspicious?: number; harmless?: number };
    vendors?: Record<string, { category: string; result: string | null }>;
    details?: any;
  }>(null);

  const [activeTab, setActiveTab] = useState<
    "url" | "qr" | "scam" | "file" | "dataset"
  >("url");
  const [outputView, setOutputView] = useState<
    "graph" | "fingerprints" | "cti_feeds" | "engines"
  >("graph");
  const [ctiFeedFormat, setCtiFeedFormat] = useState<
    "stix" | "misp" | "suricata"
  >("stix");
  const [file, setFile] = useState<File | null>(null);

  const [showSandboxModal, setShowSandboxModal] = useState(false);
  const [sandboxLoading, setSandboxLoading] = useState(false);
  const [sandboxData, setSandboxData] = useState<null | {
    online: boolean;
    screenshotUrl: string;
    targetUrl: string;
    html: string;
    domText: string;
    headers: Record<string, string>;
    ssl: null | {
      subject: string;
      issuer: string;
      validFrom: string;
      validTo: string;
      serialNumber: string;
    };
  }>(null);
  const [sandboxActiveTab, setSandboxActiveTab] = useState<
    "screenshot" | "dom" | "headers" | "ssl"
  >("screenshot");
  const [sandboxLeftTab, setSandboxLeftTab] = useState<"screenshot" | "iframe">(
    "screenshot"
  );
  const [sandboxImgStatus, setSandboxImgStatus] = useState<
    "loading" | "loaded" | "error"
  >("loading");
  const [screenshotSrc, setScreenshotSrc] = useState<string>("");

  const scannerRef = useRef<Html5QrcodeScanner | null>(null);
  const outputRef = useRef<HTMLDivElement | null>(null);
  const { theme, setTheme } = useTheme();
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const copyText = (txt: string, id: string) => {
    navigator.clipboard.writeText(txt);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const downloadJsonFile = (obj: any, filename: string) => {
    const blob = new Blob([JSON.stringify(obj, null, 2)], {
      type: "application/json",
    });
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(blobUrl);
  };

  const fetchTacticalData = async (targetToInvestigate: string) => {
    if (!targetToInvestigate || /^[a-fA-F0-9]{32,64}$/.test(targetToInvestigate))
      return;
    setTacticalLoading(true);
    try {
      const res = await fetch("/api/investigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: targetToInvestigate }),
      });
      if (res.ok) {
        const invData = await res.json();
        setTacticalData(invData);
      }
    } catch (err) {
      console.error("Failed to fetch tactical CTI data:", err);
    } finally {
      setTacticalLoading(false);
    }
  };

  const resetApp = () => {
    setUrl("");
    setScamText("");
    setExtractedIocs([]);
    setResult(null);
    setTacticalData(null);
    setTacticalLoading(false);
    setIsScanning(false);
    setActiveTab("url");
    setOutputView("graph");
  };

  useEffect(() => {
    let timeoutId: NodeJS.Timeout;

    const pollStatus = async () => {
      if (result?.status === "queued" && result.analysisId) {
        try {
          const res = await fetch("/api/scan/status", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              analysisId: result.analysisId,
              targetId: result.targetId,
              resolvedUrl: (result as any).resolvedUrl,
              redirectChain: (result as any).redirectChain,
            }),
          });
          const data = await res.json();

          if (data.status === "queued") {
            timeoutId = setTimeout(pollStatus, 3000);
          } else {
            setResult(data);
            setIsScanning(false);
            if (data.resolvedUrl || result?.targetId) {
              fetchTacticalData(data.resolvedUrl || result.targetId!);
            }
          }
        } catch {
          setResult({
            status: "malicious",
            message: "Error polling analysis status.",
          });
          setIsScanning(false);
        }
      }
    };

    if (result?.status === "queued") {
      timeoutId = setTimeout(pollStatus, 3000);
    }

    return () => {
      if (timeoutId) clearTimeout(timeoutId);
    };
  }, [result]);

  const scanTarget = async (
    payload: string,
    type: "url" | "qr" | "hash" = "url"
  ) => {
    const cleanPayload = payload.trim();
    if (!cleanPayload) return;

    setUrl(cleanPayload);
    setIsScanning(true);
    setResult(null);
    setTacticalData(null);

    let effectiveType = type;
    if (type === "url" && /^[a-fA-F0-9]{32,64}$/.test(cleanPayload)) {
      effectiveType = "hash";
      setOutputView("engines");
    } else {
      setOutputView("graph");
    }

    try {
      // Run primary scan & deep CTI graph correlation in parallel for instant merged output!
      const scanPromise = fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: effectiveType, payload: cleanPayload }),
      }).then((r) => r.json());

      if (effectiveType === "url" || effectiveType === "qr") {
        fetchTacticalData(cleanPayload);
      }

      const data = await scanPromise;
      setResult(data);
      if (data.status !== "queued") {
        setIsScanning(false);
      }
    } catch {
      setResult({
        status: "malicious",
        message: "Error scanning target. Please try again.",
      });
      setIsScanning(false);
    }
  };

  const calculateFileHash = async (selectedFile: File): Promise<string> => {
    const arrayBuffer = await selectedFile.arrayBuffer();
    const hashBuffer = await crypto.subtle.digest("SHA-256", arrayBuffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
  };

  const scanFile = async (selectedFile: File, skipHashCheck = false) => {
    setIsScanning(true);
    setResult(null);
    setTacticalData(null);
    setOutputView("engines");

    try {
      if (!skipHashCheck) {
        const hash = await calculateFileHash(selectedFile);
        const hashCheckRes = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: "hash", payload: hash }),
        });

        if (hashCheckRes.ok) {
          const hashData = await hashCheckRes.json();
          setResult(hashData);
          setIsScanning(false);
          return;
        }

        setPendingUploadFile(selectedFile);
        setShowUploadConfirmModal(true);
        setIsScanning(false);
        return;
      }

      const formData = new FormData();
      formData.append("file", selectedFile);

      const response = await fetch("/api/upload", {
        method: "POST",
        body: formData,
      });
      const data = await response.json();
      setResult(data);
      if (data.status !== "queued") setIsScanning(false);
    } catch {
      setResult({
        status: "malicious",
        message: "Error checking file hash. Please try again.",
      });
      setIsScanning(false);
    }
  };

  const handleQrFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const qrFile = e.target.files?.[0];
    if (!qrFile) return;

    setResult(null);
    const jsQR = (await import("jsqr")).default;
    const reader = new FileReader();

    reader.onload = (event) => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement("canvas");
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext("2d");
        if (!ctx) return;
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);

        const code = jsQR(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: "attemptBoth",
        });

        if (code) {
          setUrl(code.data);
          scanTarget(code.data, "qr");
        } else {
          setResult({
            status: "malicious",
            message: "QR Decode Failed",
            error:
              "Could not decode a valid QR code from this image. Ensure the QR matrix is clear and visible.",
          });
        }
      };
      img.src = event.target?.result as string;
    };
    reader.readAsDataURL(qrFile);
  };

  useEffect(() => {
    if (activeTab === "qr") {
      const timer = setTimeout(() => {
        if (!scannerRef.current && document.getElementById("qr-reader")) {
          const scanner = new Html5QrcodeScanner(
            "qr-reader",
            {
              fps: 10,
              qrbox: { width: 230, height: 230 },
              supportedScanTypes: [Html5QrcodeScanType.SCAN_TYPE_CAMERA],
            },
            false
          );
          scanner.render(
            (decodedText) => {
              scanner.clear().catch(console.error);
              scannerRef.current = null;
              setUrl(decodedText);
              scanTarget(decodedText, "qr");
            },
            () => {}
          );
          scannerRef.current = scanner;
        }
      }, 150);
      return () => clearTimeout(timer);
    }
    return () => {
      if (scannerRef.current) {
        scannerRef.current.clear().catch(console.error);
        scannerRef.current = null;
      }
    };
  }, [activeTab]);

  const parseScamText = (text: string) => {
    setScamText(text);
    const urls = Array.from(
      text.matchAll(
        /https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)/gi
      )
    ).map((m) => m[0]);
    const ips = Array.from(
      text.matchAll(/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g)
    ).map((m) => m[0]);
    const hashes = Array.from(
      text.matchAll(/\b[a-fA-F0-9]{32,64}\b/g)
    ).map((m) => m[0]);

    const allIocs = [
      ...urls.map((u) => ({ type: "url", value: u })),
      ...ips.map((i) => ({ type: "url", value: i })),
      ...hashes.map((h) => ({ type: "hash", value: h })),
    ];
    const uniqueIocs = Array.from(
      new Map(allIocs.map((item) => [item.value, item])).values()
    );
    setExtractedIocs(uniqueIocs);
  };

  const loadSandboxData = async (targetUrl: string) => {
    setSandboxLoading(true);
    setShowSandboxModal(true);
    setSandboxData(null);
    setSandboxActiveTab("screenshot");
    setSandboxLeftTab("screenshot");
    setSandboxImgStatus("loading");
    try {
      const res = await fetch(
        `/api/sandbox?url=${encodeURIComponent(targetUrl)}`
      );
      const data = await res.json();
      if (data.error) {
        alert(data.error);
        setShowSandboxModal(false);
      } else {
        setSandboxData(data);
        setScreenshotSrc(data.screenshotUrl);
      }
    } catch {
      alert("Failed to connect to the sandbox API endpoint.");
      setShowSandboxModal(false);
    } finally {
      setSandboxLoading(false);
    }
  };

  const downloadPdf = async () => {
    try {
      if (!result) return;
      const [jsPDFModule, autoTableModule] = await Promise.all([
        import("jspdf"),
        import("jspdf-autotable"),
      ]);
      const jsPDF = jsPDFModule.jsPDF;
      const autoTable =
        autoTableModule.default || (autoTableModule as any).autoTable;
      const doc = new jsPDF();

      const isTyposquat =
        (result as any)?.typosquatting?.detected ||
        tacticalData?.typosquatting?.detected;
      const isMalicious =
        result.status === "malicious" || tacticalData?.status === "malicious";
      const shouldDefang = isMalicious || isTyposquat;

      const defangUrl = (urlStr: string) => {
        if (!urlStr || !shouldDefang) return urlStr;
        return urlStr
          .replace(/^http:/i, "hxxp:")
          .replace(/^https:/i, "hxxps:")
          .replace(/\./g, "[.]");
      };

      doc.setFont("Helvetica", "bold");
      doc.setFontSize(20);
      doc.setTextColor("#0f172a");
      doc.text("SnakeCat Financial CTI Report", 14, 20);

      doc.setFont("Helvetica", "normal");
      doc.setFontSize(9);
      doc.setTextColor("#64748b");
      doc.text(`Generated: ${formatMalaysianTime(new Date())}`, 14, 26);
      doc.line(14, 29, 196, 29);

      let y = 38;
      doc.setFont("Helvetica", "bold");
      doc.setFontSize(10);
      doc.setTextColor("#1e293b");
      doc.text("Target Indicator:", 14, y);
      doc.setFont("Helvetica", "normal");
      doc.text(
        defangUrl(result.details?.meaningful_name || url || "Unknown Target"),
        48,
        y
      );

      y += 6;
      doc.setFont("Helvetica", "bold");
      doc.text("Verdict & Risk Score:", 14, y);
      doc.setTextColor(isMalicious ? "#dc2626" : "#059669");
      const scoreVal =
        tacticalData?.riskScore ??
        result?.riskScore ??
        (isMalicious ? 92 : 5);
      doc.text(
        `${isMalicious ? "MALICIOUS FINANCIAL PHISHING" : "VERIFIED CLEAN"} (${scoreVal}/100)`,
        55,
        y
      );

      y += 6;
      doc.setTextColor("#1e293b");
      doc.text("Correlated IP / ASN:", 14, y);
      doc.setFont("Helvetica", "normal");
      const ipStr = tacticalData?.lookup?.ip || (result as any)?.lookup?.ip || "N/A";
      const asnStr = tacticalData?.lookup?.asn || (result as any)?.lookup?.asn || "";
      doc.text(`${ipStr} ${asnStr}`, 55, y);

      if (result.vendors) {
        const tableBody = Object.entries(result.vendors).map(([vName, v]) => [
          vName,
          v.result || v.category,
          v.category.toUpperCase(),
        ]);
        autoTable(doc, {
          startY: y + 10,
          head: [["CTI / Security Engine", "Detection Result", "Verdict"]],
          body: tableBody,
          theme: "striped",
          headStyles: {
            fillColor: "#0f172a",
            textColor: "#ffffff",
            fontStyle: "bold",
          },
          styles: { fontSize: 8, cellPadding: 2.2 },
          margin: { left: 14, right: 14 },
        });
      }

      const blob = doc.output("blob");
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = `SnakeCat_CTI_${(url || "report").replace(/[^a-z0-9]/gi, "_")}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(blobUrl);
    } catch (err: any) {
      alert(`PDF Generation Error: ${err.message}`);
    }
  };

  // Compute Unified Threat Metrics
  const hasOutput = !!(result || tacticalData);
  const isTyposquat =
    (result as any)?.typosquatting?.detected ||
    tacticalData?.typosquatting?.detected;
  const isMalicious =
    result?.status === "malicious" ||
    tacticalData?.status === "malicious" ||
    isTyposquat;
  const isQueued = result?.status === "queued";

  const unifiedRiskScore: number =
    tacticalData?.riskScore ??
    result?.riskScore ??
    (isQueued ? 40 : isMalicious ? 92 : 6);

  const unifiedBrand =
    tacticalData?.typosquatting?.brandName ||
    (result as any)?.typosquatting?.brandName ||
    tacticalData?.favicon?.matchedBrand;

  const unifiedCluster =
    tacticalData?.clusterId ||
    result?.clusterId ||
    (tacticalData?.sourceMode === "LIVE_PASSIVE_OSINT"
      ? "LIVE-PASSIVE-OSINT"
      : undefined);

  const unifiedLookup = tacticalData?.lookup || (result as any)?.lookup;
  const unifiedRedirects: string[] =
    (result as any)?.redirectChain || tacticalData?.redirectChain || [];

  // Circular SVG Gauge calculations
  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const dashOffset =
    circumference - (Math.min(100, Math.max(0, unifiedRiskScore)) / 100) * circumference;

  return (
    <div className="min-h-screen flex flex-col relative snakecat-backdrop text-foreground">
      {/* ================================================================= */}
      {/* TOP NAVIGATION HEADER                                             */}
      {/* ================================================================= */}
      <header className="w-full border-b border-[var(--card-border)] bg-[var(--card-bg)] backdrop-blur-xl sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div
            onClick={resetApp}
            className="flex items-center gap-3 cursor-pointer group select-none"
            title="Reset SnakeCat Console"
          >
            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-emerald-500 to-cyan-600 flex items-center justify-center shadow-lg shadow-emerald-500/20 group-hover:scale-105 transition-transform">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-extrabold tracking-tight leading-none">
                  SNAKE<span className="text-emerald-500">CAT</span>
                </h1>
                <span className="hidden sm:inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-500 border border-emerald-500/25">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse" />
                  FINANCIAL CTI
                </span>
              </div>
              <p className="text-[10px] text-[var(--text-muted)] hidden sm:block mt-0.5">
                Malaysian Banking, E-Wallet & FPX/DuitNow Infrastructure Correlation
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={() =>
                setActiveTab(activeTab === "dataset" ? "url" : "dataset")
              }
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold border transition-all cursor-pointer ${
                activeTab === "dataset"
                  ? "bg-emerald-600 text-white border-emerald-500 shadow-md shadow-emerald-500/20"
                  : "bg-[var(--input-bg)] border-[var(--card-border)] text-foreground hover:border-emerald-500/50"
              }`}
            >
              <Database className="w-3.5 h-3.5 text-emerald-400" />
              <span>520 Financial Dataset</span>
            </button>

            {mounted && (
              <button
                onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
                className="p-2 rounded-xl bg-[var(--input-bg)] border border-[var(--card-border)] hover:border-emerald-500/40 transition-colors cursor-pointer"
                aria-label="Toggle theme"
              >
                {theme === "dark" ? (
                  <Sun className="w-4 h-4 text-amber-400" />
                ) : (
                  <Moon className="w-4 h-4 text-slate-700" />
                )}
              </button>
            )}
          </div>
        </div>
      </header>

      {/* ================================================================= */}
      {/* MAIN UNIFIED WORKBENCH (INPUT MERGED SEAMLESSLY WITH OUTPUT)      */}
      {/* ================================================================= */}
      <main className="flex-1 w-full max-w-7xl mx-auto px-4 sm:px-6 py-6 md:py-10 flex flex-col gap-6">
        {/* Compact Hero Banner */}
        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          className="text-center max-w-3xl mx-auto space-y-2"
        >
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/25 text-emerald-500 text-xs font-bold">
            <Sparkles className="w-3.5 h-3.5" />
            Dataset-Driven Malaysian Financial Threat Intelligence
          </div>
          <h2 className="text-2xl sm:text-3xl md:text-4xl font-extrabold tracking-tight">
            Malaysian Financial Phishing &{" "}
            <span className="bg-gradient-to-r from-emerald-500 to-cyan-500 bg-clip-text text-transparent">
              Infrastructure Correlation
            </span>
          </h2>
          <p className="text-xs sm:text-sm text-[var(--text-muted)]">
            Hunt banking typosquatting, decode DuitNow/e-wallet QR payloads, link shared syndicate ASNs & TLS certificates, and export STIX 2.1 / MISP feeds in one unified console.
          </p>
        </motion.div>

        {/* =============================================================== */}
        {/* MASTER UNIFIED CONSOLE (INPUT DOCK + MERGED OUTPUT STAGE)       */}
        {/* =============================================================== */}
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.35 }}
          className="snakecat-console rounded-2xl overflow-hidden"
        >
          {/* 1. TOP INPUT MODE TABS */}
          <div className="px-4 sm:px-6 pt-4 pb-3 border-b border-[var(--card-border)] bg-[var(--input-bg)]/50 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                { id: "url", label: "Financial URL / Domain", icon: Search },
                { id: "qr", label: "QR Payment Decoder", icon: QrCode },
                { id: "scam", label: "Scam SMS Radar", icon: SearchCheck },
                { id: "file", label: "File SHA-256", icon: FileIcon },
                { id: "dataset", label: "520 Financial Dataset Lab", icon: Layers },
              ].map((t) => {
                const Icon = t.icon;
                const isActive = activeTab === t.id;
                return (
                  <button
                    key={t.id}
                    onClick={() => setActiveTab(t.id as any)}
                    className={`flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-bold transition-all cursor-pointer ${
                      isActive
                        ? "bg-gradient-to-r from-emerald-600 to-teal-600 text-white shadow-md shadow-emerald-600/20"
                        : "text-[var(--text-muted)] hover:text-foreground hover:bg-[var(--card-border)]/40"
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    <span>{t.label}</span>
                  </button>
                );
              })}
            </div>

            {hasOutput && (
              <button
                onClick={resetApp}
                className="text-xs font-semibold text-[var(--text-muted)] hover:text-emerald-500 transition-colors cursor-pointer"
              >
                Clear Console
              </button>
            )}
          </div>

          {/* 2. INPUT CONTROL DOCK */}
          <div className="p-4 sm:p-6 bg-gradient-to-b from-transparent to-[var(--input-bg)]/30">
            {activeTab === "url" && (
              <div className="space-y-3">
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    scanTarget(url, "url");
                  }}
                  className="flex flex-col sm:flex-row gap-2.5"
                >
                  <div className="relative flex-1">
                    <Search className="w-4 h-4 text-emerald-500 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      placeholder="Enter banking URL, domain, IP, or SHA-256 (e.g., maybank2u-fpx-login.xyz)..."
                      value={url}
                      onChange={(e) => setUrl(e.target.value)}
                      className="w-full bg-[var(--input-bg)] border border-[var(--card-border)] rounded-xl py-3 pl-11 pr-4 text-sm text-foreground placeholder:text-[var(--text-muted)] focus:outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 transition-all font-mono"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={isScanning || tacticalLoading || !url.trim()}
                    className="bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white font-bold px-6 py-3 rounded-xl transition-all disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-2 shadow-lg shadow-emerald-600/20 cursor-pointer shrink-0 text-sm"
                  >
                    {isScanning || tacticalLoading ? (
                      <>
                        <Activity className="w-4 h-4 animate-spin" />
                        Correlating...
                      </>
                    ) : (
                      <>
                        <Network className="w-4 h-4" />
                        Hunt & Correlate
                      </>
                    )}
                  </button>
                </form>

                {/* 1-Click Malaysian Financial Dataset Presets */}
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <span className="text-[11px] font-semibold text-[var(--text-muted)]">
                    Quick Financial Dataset Samples:
                  </span>
                  {DEMO_SAMPLES.map((s) => (
                    <button
                      key={s.domain}
                      type="button"
                      onClick={() => scanTarget(s.domain, "url")}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-mono font-semibold border transition-all cursor-pointer ${
                        s.malicious
                          ? "bg-rose-500/5 border-rose-500/25 hover:border-rose-500 text-foreground"
                          : "bg-emerald-500/5 border-emerald-500/25 hover:border-emerald-500 text-foreground"
                      }`}
                    >
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          s.malicious ? "bg-rose-500" : "bg-emerald-500"
                        }`}
                      />
                      <span>{s.label}</span>
                      <span className="text-[10px] text-[var(--text-muted)]">
                        ({s.domain})
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {activeTab === "qr" && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-4">
                  <h3 className="font-bold text-xs uppercase tracking-wider mb-3 flex items-center gap-2 text-emerald-500">
                    <QrCode className="w-4 h-4" /> Live Camera QR Payment Scanner
                  </h3>
                  <div className="w-full overflow-hidden rounded-lg border border-[var(--card-border)] bg-black/10">
                    <div id="qr-reader" className="w-full" />
                  </div>
                </div>

                <div className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-4 flex flex-col justify-between">
                  <h3 className="font-bold text-xs uppercase tracking-wider mb-3 flex items-center gap-2 text-emerald-500">
                    <UploadCloud className="w-4 h-4" /> Safe Offline DuitNow / E-Wallet QR Upload
                  </h3>
                  <div className="relative flex-1 border-2 border-dashed border-emerald-500/35 rounded-xl p-6 flex flex-col items-center justify-center text-center hover:border-emerald-500 hover:bg-emerald-500/5 transition-all cursor-pointer">
                    <QrCode className="w-10 h-10 text-emerald-500 mb-2" />
                    <p className="text-sm font-bold">
                      Drop spoofed DuitNow / TNG QR image here
                    </p>
                    <p className="text-xs text-[var(--text-muted)] mt-1">
                      Decoded safely in-browser via jsQR without executing hidden scripts
                    </p>
                    <input
                      type="file"
                      accept="image/*"
                      onChange={handleQrFileUpload}
                      className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
                    />
                  </div>
                </div>
              </div>
            )}

            {activeTab === "scam" && (
              <div className="space-y-3">
                <textarea
                  value={scamText}
                  onChange={(e) => parseScamText(e.target.value)}
                  placeholder="Paste suspicious Malaysian banking SMS / WhatsApp alert (e.g., 'RM0 Maybank2u: Akaun anda disekat. Sahkan TAC di https://maybank2u-fpx-login.xyz/auth')..."
                  className="w-full h-24 bg-[var(--input-bg)] border border-[var(--card-border)] rounded-xl p-3.5 text-xs sm:text-sm text-foreground focus:outline-none focus:border-emerald-500 resize-none font-mono"
                />
                {extractedIocs.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-bold text-emerald-500">
                      Extracted Financial IOCs ({extractedIocs.length}):
                    </span>
                    {extractedIocs.map((ioc, idx) => (
                      <button
                        key={idx}
                        onClick={() =>
                          scanTarget(ioc.value, ioc.type as "url" | "hash")
                        }
                        className="inline-flex items-center gap-2 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 px-3 py-1.5 rounded-lg text-xs font-mono font-semibold cursor-pointer transition-all"
                      >
                        <span className="truncate max-w-[260px]">{ioc.value}</span>
                        <span className="text-emerald-500 font-bold">
                          Correlate →
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}

            {activeTab === "file" && (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (file) scanFile(file);
                }}
                className="flex flex-col sm:flex-row gap-3 items-stretch"
              >
                <div className="flex-1 border-2 border-dashed border-[var(--card-border)] hover:border-emerald-500/50 rounded-xl p-4 flex items-center justify-center gap-3 bg-[var(--input-bg)] relative cursor-pointer">
                  <UploadCloud className="w-6 h-6 text-emerald-500 shrink-0" />
                  <div className="text-left">
                    <p className="text-xs sm:text-sm font-bold">
                      {file
                        ? file.name
                        : "Select suspicious APK / statement attachment for local SHA-256 hashing"}
                    </p>
                    <p className="text-[11px] text-[var(--text-muted)]">
                      Zero binary upload by default — computed locally via Web Crypto API
                    </p>
                  </div>
                  <input
                    type="file"
                    onChange={(e) => setFile(e.target.files?.[0] || null)}
                    className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
                  />
                </div>
                <button
                  type="submit"
                  disabled={isScanning || !file}
                  className="bg-emerald-600 hover:bg-emerald-500 text-white font-bold px-6 py-3 rounded-xl text-sm disabled:opacity-50 cursor-pointer shrink-0"
                >
                  Verify SHA-256
                </button>
              </form>
            )}

            {activeTab === "dataset" && (
              <DatasetExplorerPanel
                onSelectRecord={(selectedDomain, vector) => {
                  setUrl(selectedDomain);
                  scanTarget(
                    selectedDomain,
                    vector === "QR_QUISHING" ? "qr" : "url"
                  );
                  setTimeout(() => {
                    outputRef.current?.scrollIntoView({
                      behavior: "smooth",
                      block: "nearest",
                    });
                  }, 120);
                }}
              />
            )}
          </div>

          {/* 3. ANIMATED LASER SCAN DIVIDER (MERGES INPUT DIRECTLY INTO OUTPUT!) */}
          <div
            ref={outputRef}
            className={`h-1 w-full transition-colors ${
              isScanning || tacticalLoading
                ? "bg-emerald-500/20 scan-laser-bar"
                : hasOutput
                ? isMalicious
                  ? "bg-gradient-to-r from-rose-600 via-amber-500 to-rose-600"
                  : "bg-gradient-to-r from-emerald-500 via-cyan-500 to-emerald-500"
                : "bg-[var(--card-border)]"
            }`}
          />

          {/* 4. MERGED UNIFIED INTELLIGENCE OUTPUT STAGE */}
          <div className="p-4 sm:p-6">
            <AnimatePresence mode="wait">
              {!hasOutput && !isScanning && !tacticalLoading ? (
                <motion.div
                  key="idle-telemetry"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  className="py-6 px-4 rounded-xl border border-dashed border-[var(--card-border)] bg-[var(--input-bg)]/40 flex flex-col md:flex-row items-center justify-between gap-4"
                >
                  <div className="flex items-center gap-3.5">
                    <div className="w-11 h-11 rounded-xl bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center text-emerald-500 shrink-0">
                      <Network className="w-5 h-5" />
                    </div>
                    <div>
                      <h3 className="text-sm font-bold">
                        Unified CTI Output Console Ready
                      </h3>
                      <p className="text-xs text-[var(--text-muted)]">
                        Select any Quick Financial Sample above, scan a QR payment image, or explore the 520 Financial Dataset Lab to render live infrastructure correlation & STIX 2.1 / MISP outputs here.
                      </p>
                    </div>
                  </div>
                  <button
                    onClick={() =>
                      scanTarget("maybank2u-fpx-login.xyz", "url")
                    }
                    className="shrink-0 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold transition-all cursor-pointer shadow-sm"
                  >
                    Run Live FPX Cluster Demo →
                  </button>
                </motion.div>
              ) : result?.error ? (
                <motion.div
                  key="error-state"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  className="p-6 rounded-xl border border-rose-500/30 bg-rose-500/5 text-center space-y-2"
                >
                  <AlertTriangle className="w-8 h-8 text-rose-500 mx-auto" />
                  <p className="text-sm font-bold text-rose-500">
                    {result.message || "Analysis Error"}
                  </p>
                  <p className="text-xs text-[var(--text-muted)]">
                    {result.error}
                  </p>
                </motion.div>
              ) : (
                <motion.div
                  key="unified-output"
                  initial={{ opacity: 0, y: 10 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.3 }}
                  className="space-y-6"
                >
                  {/* ========================================================= */}
                  {/* A. MERGED EXECUTIVE VERDICT & RISK SCORE GAUGE BANNER     */}
                  {/* ========================================================= */}
                  <div
                    className={`rounded-2xl p-4 sm:p-5 border flex flex-col lg:flex-row items-start lg:items-center justify-between gap-5 ${
                      isMalicious
                        ? "border-rose-500/35 bg-gradient-to-r from-rose-500/10 via-amber-500/5 to-transparent"
                        : "border-emerald-500/35 bg-gradient-to-r from-emerald-500/10 via-cyan-500/5 to-transparent"
                    }`}
                  >
                    <div className="flex items-center gap-4 min-w-0">
                      {/* Animated SVG Circular Risk Score Ring */}
                      <div className="relative w-20 h-20 shrink-0 flex items-center justify-center">
                        <svg className="w-20 h-20 -rotate-90" viewBox="0 0 80 80">
                          <circle
                            cx="40"
                            cy="40"
                            r={radius}
                            fill="transparent"
                            stroke="currentColor"
                            className="text-slate-500/20"
                            strokeWidth="6"
                          />
                          <circle
                            cx="40"
                            cy="40"
                            r={radius}
                            fill="transparent"
                            stroke={isMalicious ? "#ef4444" : "#10b981"}
                            strokeWidth="6"
                            strokeLinecap="round"
                            strokeDasharray={circumference}
                            strokeDashoffset={dashOffset}
                            style={{
                              transition: "stroke-dashoffset 0.8s ease-out",
                            }}
                          />
                        </svg>
                        <div className="absolute inset-0 flex flex-col items-center justify-center">
                          <span
                            className={`text-lg font-extrabold leading-none ${
                              isMalicious ? "text-rose-500" : "text-emerald-500"
                            }`}
                          >
                            {unifiedRiskScore}
                          </span>
                          <span className="text-[9px] uppercase font-bold text-[var(--text-muted)]">
                            RISK
                          </span>
                        </div>
                      </div>

                      {/* Target & Attribution Pills */}
                      <div className="min-w-0 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-extrabold uppercase tracking-wider ${
                              isQueued
                                ? "bg-amber-500/20 text-amber-500"
                                : isMalicious
                                ? "bg-rose-500 text-white malicious-pulse"
                                : "bg-emerald-500 text-white"
                            }`}
                          >
                            {isMalicious ? (
                              <AlertTriangle className="w-3.5 h-3.5" />
                            ) : (
                              <CheckCircle className="w-3.5 h-3.5" />
                            )}
                            {isQueued
                              ? "Analyzing Target..."
                              : isMalicious
                              ? "Malicious Financial Phishing"
                              : "Verified Clean Financial Host"}
                          </span>

                          {unifiedBrand && (
                            <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-amber-500/15 text-amber-500 border border-amber-500/30">
                              Target: {unifiedBrand}
                            </span>
                          )}

                          {unifiedCluster && (
                            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono font-bold bg-sky-500/15 text-sky-400 border border-sky-500/30">
                              {unifiedCluster}
                            </span>
                          )}
                        </div>

                        <div className="font-mono text-sm sm:text-base font-bold break-all">
                          {tacticalData?.domain ||
                            result?.details?.meaningful_name ||
                            url}
                        </div>

                        <p className="text-xs text-[var(--text-muted)]">
                          {result?.message ||
                            (tacticalLoading
                              ? "Correlating TLS serials, BGP ASNs, and banking favicon signatures..."
                              : "Correlated across SnakeCat Malaysian Financial Threat Intelligence Engine.")}
                        </p>
                      </div>
                    </div>

                    {/* Merged Quick Export & Sandbox Actions */}
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      {unifiedLookup && (
                        <button
                          onClick={() =>
                            loadSandboxData(
                              tacticalData?.resolvedUrl ||
                                (result as any)?.resolvedUrl ||
                                url
                            )
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold bg-[var(--card-solid)] border border-[var(--card-border)] hover:border-emerald-500/50 transition-all cursor-pointer"
                        >
                          <Eye className="w-3.5 h-3.5 text-emerald-500" />
                          Sandbox
                        </button>
                      )}

                      {tacticalData?.defense?.stix && (
                        <button
                          onClick={() =>
                            downloadJsonFile(
                              tacticalData.defense.stix,
                              `SnakeCat_STIX21_${tacticalData.domain || "feed"}.json`
                            )
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold bg-indigo-500/10 text-indigo-400 border border-indigo-500/30 hover:bg-indigo-500/20 transition-all cursor-pointer"
                        >
                          <FileCode className="w-3.5 h-3.5" />
                          STIX 2.1
                        </button>
                      )}

                      {tacticalData?.defense?.misp && (
                        <button
                          onClick={() =>
                            downloadJsonFile(
                              tacticalData.defense.misp,
                              `SnakeCat_MISP_${tacticalData.domain || "event"}.json`
                            )
                          }
                          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold bg-emerald-500/10 text-emerald-500 border border-emerald-500/30 hover:bg-emerald-500/20 transition-all cursor-pointer"
                        >
                          <Download className="w-3.5 h-3.5" />
                          MISP JSON
                        </button>
                      )}

                      {result && (
                        <button
                          onClick={downloadPdf}
                          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold bg-[var(--card-solid)] border border-[var(--card-border)] hover:border-emerald-500/50 transition-all cursor-pointer"
                        >
                          <FileText className="w-3.5 h-3.5 text-sky-500" />
                          PDF Report
                        </button>
                      )}
                    </div>
                  </div>

                  {/* ========================================================= */}
                  {/* B. UNIFIED OUTPUT VIEW SWITCHER (ALL OUTPUTS MERGED!)     */}
                  {/* ========================================================= */}
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--card-border)] pb-3">
                    <div className="flex flex-wrap gap-1.5">
                      {[
                        {
                          id: "graph",
                          label: "1. Infrastructure Correlation Graph",
                          icon: Network,
                        },
                        {
                          id: "fingerprints",
                          label: "2. Technical Fingerprints & DNS",
                          icon: Fingerprint,
                        },
                        {
                          id: "cti_feeds",
                          label: "3. STIX 2.1, MISP & SOC Rules",
                          icon: FileCode,
                        },
                        {
                          id: "engines",
                          label: `4. Engine Verdicts${
                            result?.stats
                              ? ` (${result.stats.malicious}/${result.stats.total})`
                              : ""
                          }`,
                          icon: Shield,
                        },
                      ].map((tab) => {
                        const Icon = tab.icon;
                        const active = outputView === tab.id;
                        return (
                          <button
                            key={tab.id}
                            onClick={() => setOutputView(tab.id as any)}
                            className={`flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-bold transition-all cursor-pointer ${
                              active
                                ? "bg-foreground text-background shadow-sm"
                                : "bg-[var(--input-bg)] text-[var(--text-muted)] hover:text-foreground border border-[var(--card-border)]"
                            }`}
                          >
                            <Icon className="w-3.5 h-3.5" />
                            <span>{tab.label}</span>
                          </button>
                        );
                      })}
                    </div>

                    {((url.startsWith("http") || url.includes(".")) &&
                      !url.includes(" ")) && (
                      <button
                        onClick={() => setShowRedirectModal(true)}
                        className="text-xs font-semibold text-[var(--text-muted)] hover:text-rose-500 flex items-center gap-1 cursor-pointer"
                      >
                        Open Raw URL <ExternalLink className="w-3 h-3" />
                      </button>
                    )}
                  </div>

                  {/* ========================================================= */}
                  {/* C. MERGED TAB PANELS                                      */}
                  {/* ========================================================= */}

                  {/* VIEW 1: INTERACTIVE SVG CORRELATION GRAPH */}
                  {outputView === "graph" && (
                    <motion.div
                      initial={{ opacity: 0, y: 6 }}
                      animate={{ opacity: 1, y: 0 }}
                    >
                      {tacticalLoading && !tacticalData ? (
                        <div className="py-16 text-center space-y-3">
                          <Activity className="w-8 h-8 text-emerald-500 animate-spin mx-auto" />
                          <p className="text-sm font-bold">
                            Building Financial Infrastructure Graph...
                          </p>
                          <p className="text-xs text-[var(--text-muted)]">
                            Mapping DNS A/ASN routes, TLS certificate serials, and Favicon MurmurHash3 signatures
                          </p>
                        </div>
                      ) : (
                        <FinancialCorrelationGraph
                          tacticalData={tacticalData}
                          resultData={result}
                          onPivotDomain={(pivotedDomain) =>
                            scanTarget(pivotedDomain, "url")
                          }
                        />
                      )}
                    </motion.div>
                  )}

                  {/* VIEW 2: MERGED TECHNICAL FINGERPRINTS, TLS, DNS & REDIRECTS */}
                  {outputView === "fingerprints" && (
                    <motion.div
                      initial={{ opacity: 0, y: 6 }}
                      animate={{ opacity: 1, y: 0 }}
                      className="space-y-4"
                    >
                      {/* Redirect Chain if multi-hop */}
                      {unifiedRedirects.length > 1 && (
                        <div className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-4">
                          <h4 className="text-xs font-bold uppercase tracking-wider text-emerald-500 mb-3 flex items-center gap-2">
                            <LinkIcon className="w-3.5 h-3.5" />
                            Multi-Hop Redirect Trace ({unifiedRedirects.length}{" "}
                            Hops)
                          </h4>
                          <div className="space-y-2 pl-3 border-l-2 border-emerald-500/40">
                            {unifiedRedirects.map((hop, idx) => (
                              <div
                                key={idx}
                                className="text-xs font-mono break-all flex items-center gap-2"
                              >
                                <span className="px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-500 text-[10px] font-bold">
                                  Hop {idx + 1}
                                </span>
                                <span>{hop}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                        {/* Card 1: Hosting & BGP Network */}
                        <div className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-4 space-y-2.5">
                          <div className="text-xs font-bold uppercase tracking-wider text-sky-500 flex items-center gap-1.5">
                            <Server className="w-3.5 h-3.5" />
                            Hosting & BGP ASN
                          </div>
                          <div className="text-xs space-y-2">
                            <div className="flex justify-between border-b border-[var(--card-border)] pb-1.5">
                              <span className="text-[var(--text-muted)]">
                                Resolved IPv4
                              </span>
                              <span className="font-mono font-bold">
                                {unifiedLookup?.ip || "Unresolved"}
                              </span>
                            </div>
                            <div className="flex justify-between border-b border-[var(--card-border)] pb-1.5 gap-2">
                              <span className="text-[var(--text-muted)] shrink-0">
                                BGP ASN
                              </span>
                              <span className="font-mono font-semibold text-right truncate">
                                {unifiedLookup?.asn || "N/A"}
                              </span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-[var(--text-muted)]">
                                Country / Registrar
                              </span>
                              <span className="font-semibold text-right">
                                {unifiedLookup?.country || "N/A"}
                              </span>
                            </div>
                          </div>
                        </div>

                        {/* Card 2: TLS Certificate & Crypto */}
                        <div className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-4 space-y-2.5">
                          <div className="text-xs font-bold uppercase tracking-wider text-indigo-400 flex items-center gap-1.5">
                            <Lock className="w-3.5 h-3.5" />
                            TLS Certificate & DOM
                          </div>
                          <div className="text-xs space-y-2">
                            <div className="flex justify-between border-b border-[var(--card-border)] pb-1.5 gap-2">
                              <span className="text-[var(--text-muted)] shrink-0">
                                TLS Issuer
                              </span>
                              <span className="font-semibold text-right truncate">
                                {tacticalData?.recon?.tlsInfo?.issuer || "N/A"}
                              </span>
                            </div>
                            <div className="flex justify-between border-b border-[var(--card-border)] pb-1.5 gap-2">
                              <span className="text-[var(--text-muted)] shrink-0">
                                TLS Serial
                              </span>
                              <span className="font-mono text-[11px] font-bold text-right truncate">
                                {tacticalData?.recon?.tlsInfo?.serialNumber ||
                                  "N/A"}
                              </span>
                            </div>
                            <div className="flex justify-between gap-2">
                              <span className="text-[var(--text-muted)] shrink-0">
                                DOM SHA-256
                              </span>
                              <span className="font-mono text-[11px] text-right truncate max-w-[160px]">
                                {tacticalData?.recon?.domSha256 || "Passive Mode"}
                              </span>
                            </div>
                          </div>
                        </div>

                        {/* Card 3: Financial Lexical & Favicon mmh3 */}
                        <div className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-4 space-y-2.5">
                          <div className="text-xs font-bold uppercase tracking-wider text-emerald-500 flex items-center gap-1.5">
                            <Fingerprint className="w-3.5 h-3.5" />
                            Brand & Favicon mmh3
                          </div>
                          <div className="text-xs space-y-2">
                            <div className="flex justify-between border-b border-[var(--card-border)] pb-1.5">
                              <span className="text-[var(--text-muted)]">
                                Matched Brand
                              </span>
                              <span className="font-bold">
                                {unifiedBrand || "None Triggered"}
                              </span>
                            </div>
                            <div className="flex justify-between border-b border-[var(--card-border)] pb-1.5">
                              <span className="text-[var(--text-muted)]">
                                Favicon mmh3
                              </span>
                              <span className="font-mono font-bold">
                                {tacticalData?.favicon?.murmurHash ?? "N/A"}
                              </span>
                            </div>
                            <div className="flex justify-between">
                              <span className="text-[var(--text-muted)]">
                                Telemetry Mode
                              </span>
                              <span className="font-mono text-[11px] text-emerald-500 font-bold">
                                {tacticalData?.sourceMode ||
                                  result?.sourceMode ||
                                  "PASSIVE_CTI"}
                              </span>
                            </div>
                          </div>
                        </div>
                      </div>

                      {/* Passive DNS Records Table */}
                      {unifiedLookup?.dnsRecords &&
                        unifiedLookup.dnsRecords.length > 0 && (
                          <div className="rounded-xl border border-[var(--card-border)] bg-slate-950 p-4 font-mono text-xs text-slate-200">
                            <div className="text-[11px] font-bold uppercase tracking-wider text-emerald-400 mb-2.5">
                              Passive DNS & Nameserver Records
                            </div>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                              {unifiedLookup.dnsRecords.map(
                                (
                                  rec: { type: string; value: string },
                                  idx: number
                                ) => (
                                  <div
                                    key={idx}
                                    className="flex items-center gap-2.5 bg-slate-900/90 border border-slate-800 px-3 py-1.5 rounded-lg"
                                  >
                                    <span className="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-400 text-[10px] font-bold">
                                      {rec.type}
                                    </span>
                                    <span className="truncate">{rec.value}</span>
                                  </div>
                                )
                              )}
                            </div>
                          </div>
                        )}
                    </motion.div>
                  )}

                  {/* VIEW 3: STIX 2.1, MISP & SURICATA SOC FEEDS */}
                  {outputView === "cti_feeds" && (
                    <motion.div
                      initial={{ opacity: 0, y: 6 }}
                      animate={{ opacity: 1, y: 0 }}
                      className="space-y-4"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5">
                          {[
                            { id: "stix", label: "OASIS STIX 2.1 Bundle" },
                            { id: "misp", label: "MISP Financial Event JSON" },
                            { id: "suricata", label: "Suricata / Snort IDS Rules" },
                          ].map((fmt) => (
                            <button
                              key={fmt.id}
                              onClick={() => setCtiFeedFormat(fmt.id as any)}
                              className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all cursor-pointer ${
                                ctiFeedFormat === fmt.id
                                  ? "bg-emerald-600 text-white"
                                  : "bg-[var(--input-bg)] border border-[var(--card-border)] text-[var(--text-muted)]"
                              }`}
                            >
                              {fmt.label}
                            </button>
                          ))}
                        </div>

                        {tacticalData?.defense && (
                          <div className="flex items-center gap-2">
                            <button
                              onClick={() => {
                                const content =
                                  ctiFeedFormat === "stix"
                                    ? JSON.stringify(
                                        tacticalData.defense.stix,
                                        null,
                                        2
                                      )
                                    : ctiFeedFormat === "misp"
                                    ? JSON.stringify(
                                        tacticalData.defense.misp,
                                        null,
                                        2
                                      )
                                    : tacticalData.defense.suricata?.rawRuleset ||
                                      "";
                                copyText(content, "feed_copy");
                              }}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--input-bg)] border border-[var(--card-border)] text-xs font-bold cursor-pointer hover:border-emerald-500"
                            >
                              {copiedId === "feed_copy" ? (
                                <Check className="w-3.5 h-3.5 text-emerald-500" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                              {copiedId === "feed_copy" ? "Copied!" : "Copy Feed"}
                            </button>
                          </div>
                        )}
                      </div>

                      <pre className="rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-emerald-300 overflow-x-auto max-h-80 overflow-y-auto leading-relaxed">
                        {!tacticalData?.defense
                          ? "// Run a domain or dataset correlation scan to auto-serialize STIX 2.1 and MISP feeds."
                          : ctiFeedFormat === "stix"
                          ? JSON.stringify(tacticalData.defense.stix, null, 2)
                          : ctiFeedFormat === "misp"
                          ? JSON.stringify(tacticalData.defense.misp, null, 2)
                          : tacticalData.defense.suricata?.rawRuleset}
                      </pre>
                    </motion.div>
                  )}

                  {/* VIEW 4: ENGINE & VENDOR DETECTION MATRIX */}
                  {outputView === "engines" && (
                    <motion.div
                      initial={{ opacity: 0, y: 6 }}
                      animate={{ opacity: 1, y: 0 }}
                      className="space-y-5"
                    >
                      {result?.vendors ? (
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                          {Object.entries(result.vendors).map(
                            ([vendorName, details], idx) => {
                              const vMal = details.category === "malicious";
                              const vSus = details.category === "suspicious";
                              return (
                                <div
                                  key={idx}
                                  className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-3 flex items-center justify-between gap-2"
                                >
                                  <span className="text-xs font-bold truncate">
                                    {vendorName}
                                  </span>
                                  <span
                                    className={`text-[11px] font-bold px-2 py-0.5 rounded-full shrink-0 ${
                                      vMal
                                        ? "bg-rose-500/15 text-rose-500"
                                        : vSus
                                        ? "bg-amber-500/15 text-amber-500"
                                        : "bg-emerald-500/15 text-emerald-500"
                                    }`}
                                  >
                                    {details.result || details.category}
                                  </span>
                                </div>
                              );
                            }
                          )}
                        </div>
                      ) : (
                        <p className="text-xs text-[var(--text-muted)]">
                          No vendor matrix entries available for this query.
                        </p>
                      )}

                      {/* Cryptographic File Properties (when SHA-256 / File scanned) */}
                      {result?.details?.sha256 && (
                        <div className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-4 space-y-2 text-xs">
                          <div className="font-bold uppercase tracking-wider text-emerald-500 flex items-center gap-1.5 mb-2">
                            <Hash className="w-3.5 h-3.5" /> File Cryptographic Metadata
                          </div>
                          <div>
                            <span className="text-[var(--text-muted)] mr-2">
                              SHA-256:
                            </span>
                            <span className="font-mono break-all">
                              {result.details.sha256}
                            </span>
                          </div>
                          {result.details.type_description && (
                            <div>
                              <span className="text-[var(--text-muted)] mr-2">
                                File Type:
                              </span>
                              <span>{result.details.type_description}</span>
                            </div>
                          )}
                        </div>
                      )}
                    </motion.div>
                  )}
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </motion.div>
      </main>

      {/* ================================================================= */}
      {/* MODALS: SAFETY REDIRECT WARNING, FILE UPLOAD, & SANDBOX PREVIEW   */}
      {/* ================================================================= */}
      {showRedirectModal && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
          <div className="bg-[var(--card-solid)] border border-rose-500/40 rounded-2xl shadow-2xl max-w-md w-full overflow-hidden">
            <div className="bg-rose-600 text-white py-4 px-6 text-center">
              <AlertTriangle className="w-10 h-10 mx-auto mb-1.5" />
              <h2 className="text-lg font-extrabold">
                FINANCIAL PHISHING SAFETY LOCK
              </h2>
            </div>
            <div className="p-5 space-y-4">
              <p className="text-xs text-[var(--text-muted)] leading-relaxed">
                Opening live phishing infrastructure directly in your browser risks credential harvesting or drive-by scripts. SnakeCat recommends inspecting via the Hover-Safe Sandbox instead.
              </p>
              <div className="bg-black/20 p-3 rounded-xl border border-[var(--card-border)] font-mono text-xs text-rose-400 break-all">
                {url}
              </div>
              <div className="flex flex-col gap-2">
                <button
                  onClick={() => setShowRedirectModal(false)}
                  className="w-full bg-emerald-600 hover:bg-emerald-500 text-white font-bold py-2.5 rounded-xl text-xs cursor-pointer"
                >
                  Stay Safe in SnakeCat Console
                </button>
                <button
                  onClick={() => {
                    const finalUrl = url.startsWith("http")
                      ? url
                      : `http://${url}`;
                    window.open(finalUrl, "_blank");
                    setShowRedirectModal(false);
                  }}
                  className="w-full text-rose-500 hover:underline py-1 text-xs font-semibold cursor-pointer"
                >
                  Proceed to external URL anyway
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {showUploadConfirmModal && pendingUploadFile && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
          <div className="bg-[var(--card-solid)] border border-amber-500/40 rounded-2xl shadow-2xl max-w-md w-full overflow-hidden">
            <div className="bg-amber-500 text-slate-950 py-4 px-6 text-center">
              <UploadCloud className="w-10 h-10 mx-auto mb-1" />
              <h2 className="text-lg font-extrabold">UNINDEXED FILE HASH</h2>
            </div>
            <div className="p-5 space-y-4 text-xs">
              <p className="text-[var(--text-muted)]">
                Local SHA-256 hash was not found in the threat database. Upload binary to external scanner? (Do not upload confidential banking statements).
              </p>
              <div className="flex gap-2">
                <button
                  onClick={() => {
                    scanFile(pendingUploadFile, true);
                    setShowUploadConfirmModal(false);
                    setPendingUploadFile(null);
                  }}
                  className="flex-1 bg-amber-500 text-slate-950 font-bold py-2.5 rounded-xl cursor-pointer"
                >
                  Confirm Upload
                </button>
                <button
                  onClick={() => {
                    setShowUploadConfirmModal(false);
                    setPendingUploadFile(null);
                  }}
                  className="flex-1 bg-[var(--input-bg)] border border-[var(--card-border)] font-bold py-2.5 rounded-xl cursor-pointer"
                >
                  Cancel
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {showSandboxModal && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/85 backdrop-blur-sm p-4">
          <div className="bg-[var(--card-solid)] border border-[var(--card-border)] rounded-2xl shadow-2xl max-w-4xl w-full h-[80vh] flex flex-col overflow-hidden">
            <div className="bg-[var(--input-bg)] border-b border-[var(--card-border)] py-3.5 px-6 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Shield className="w-4 h-4 text-emerald-500" />
                <h2 className="text-sm font-extrabold uppercase tracking-wider">
                  SnakeCat Isolated Sandbox Preview
                </h2>
              </div>
              <button
                onClick={() => setShowSandboxModal(false)}
                className="text-xs font-bold text-[var(--text-muted)] hover:text-foreground cursor-pointer"
              >
                [ Close ]
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-5">
              {sandboxLoading ? (
                <div className="h-full flex flex-col items-center justify-center text-center">
                  <Activity className="w-10 h-10 text-emerald-500 animate-spin mb-3" />
                  <p className="text-sm font-bold">
                    Isolating Financial Target DOM & TLS Handshake...
                  </p>
                </div>
              ) : sandboxData ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-5 h-full">
                  <div className="flex flex-col gap-2">
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] uppercase font-bold text-emerald-500">
                        Isolated Render
                      </span>
                      <div className="flex gap-1 text-[10px]">
                        <button
                          onClick={() => setSandboxLeftTab("screenshot")}
                          className={`px-2 py-0.5 rounded cursor-pointer ${
                            sandboxLeftTab === "screenshot"
                              ? "bg-emerald-600 text-white font-bold"
                              : "bg-[var(--input-bg)]"
                          }`}
                        >
                          Snapshot
                        </button>
                        <button
                          onClick={() => setSandboxLeftTab("iframe")}
                          className={`px-2 py-0.5 rounded cursor-pointer ${
                            sandboxLeftTab === "iframe"
                              ? "bg-emerald-600 text-white font-bold"
                              : "bg-[var(--input-bg)]"
                          }`}
                        >
                          Sanitized DOM
                        </button>
                      </div>
                    </div>
                    <div className="relative aspect-video w-full rounded-xl overflow-hidden border border-[var(--card-border)] bg-slate-950">
                      {sandboxLeftTab === "iframe" ? (
                        <iframe
                          srcDoc={injectBaseTag(
                            sandboxData.html,
                            sandboxData.targetUrl
                          )}
                          sandbox=""
                          className="w-full h-full bg-white border-none"
                          title="Sandboxed DOM"
                        />
                      ) : (
                        /* eslint-disable-next-line @next/next/no-img-element */
                        <img
                          src={screenshotSrc}
                          referrerPolicy="no-referrer"
                          alt="Sandbox Snapshot"
                          className="w-full h-full object-cover"
                          onLoad={() => setSandboxImgStatus("loaded")}
                          onError={() => {
                            setSandboxImgStatus("error");
                            setSandboxLeftTab("iframe");
                          }}
                        />
                      )}
                    </div>
                  </div>

                  <div className="flex flex-col rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] overflow-hidden">
                    <div className="flex border-b border-[var(--card-border)] text-xs font-bold">
                      {(["screenshot", "ssl", "headers"] as const).map((st) => (
                        <button
                          key={st}
                          onClick={() => setSandboxActiveTab(st)}
                          className={`flex-1 py-2.5 cursor-pointer ${
                            sandboxActiveTab === st
                              ? "bg-[var(--card-solid)] text-emerald-500"
                              : "text-[var(--text-muted)]"
                          }`}
                        >
                          {st === "screenshot"
                            ? "DOM Text"
                            : st === "ssl"
                            ? "TLS Cert"
                            : "HTTP Headers"}
                        </button>
                      ))}
                    </div>
                    <div className="p-3.5 overflow-y-auto flex-1 font-mono text-[11px]">
                      {sandboxActiveTab === "screenshot" && (
                        <pre className="whitespace-pre-wrap text-emerald-400 bg-slate-950 p-3 rounded-lg">
                          {sandboxData.domText || "No plain text extracted."}
                        </pre>
                      )}
                      {sandboxActiveTab === "ssl" && (
                        <div className="space-y-1.5">
                          {sandboxData.ssl ? (
                            <>
                              <div>Subject: {sandboxData.ssl.subject}</div>
                              <div>Issuer: {sandboxData.ssl.issuer}</div>
                              <div>Serial: {sandboxData.ssl.serialNumber}</div>
                              <div>Valid To: {sandboxData.ssl.validTo}</div>
                            </>
                          ) : (
                            <div className="text-[var(--text-muted)]">
                              No live TLS socket handshake (offline/archived indicator).
                            </div>
                          )}
                        </div>
                      )}
                      {sandboxActiveTab === "headers" && (
                        <div className="space-y-1">
                          {Object.entries(sandboxData.headers).map(([k, v]) => (
                            <div key={k} className="break-all">
                              <span className="text-emerald-500 font-bold">
                                {k}:
                              </span>{" "}
                              {v}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              ) : null}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
