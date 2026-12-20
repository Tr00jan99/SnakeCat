"use client";

import React, { useState } from "react";
import { motion } from "framer-motion";
import {
  Globe,
  Server,
  Lock,
  AlertOctagon,
  Network,
  Sparkles,
  ArrowUpRight,
  Fingerprint,
} from "lucide-react";

interface CorrelationGraphProps {
  tacticalData: any;
  resultData: any;
  onPivotDomain?: (domain: string) => void;
}

export function FinancialCorrelationGraph({
  tacticalData,
  resultData,
  onPivotDomain,
}: CorrelationGraphProps) {
  const [selectedNode, setSelectedNode] = useState<string>("target");

  const domain =
    tacticalData?.domain ||
    resultData?.resolvedUrl?.replace(/^https?:\/\//, "").split("/")[0] ||
    "target.domain";

  const isMalicious =
    tacticalData?.status === "malicious" ||
    resultData?.status === "malicious" ||
    resultData?.typosquatting?.detected;

  const brandName =
    tacticalData?.typosquatting?.brandName ||
    resultData?.typosquatting?.brandName ||
    tacticalData?.favicon?.matchedBrand ||
    "Unattributed Brand";

  const ipAddr =
    tacticalData?.lookup?.ip || resultData?.lookup?.ip || "Unresolved IP";
  const asnInfo =
    tacticalData?.lookup?.asn || resultData?.lookup?.asn || "ASN Unresolved";

  const tlsSerial =
    tacticalData?.recon?.tlsInfo?.serialNumber || "No TLS Serial";
  const tlsIssuer =
    tacticalData?.recon?.tlsInfo?.issuer || "Certificate Authority";

  const faviconHash = tacticalData?.favicon?.murmurHash;
  const clusterId =
    tacticalData?.clusterId ||
    resultData?.clusterId ||
    (isMalicious ? "DYNAMIC-FIN-CLUSTER" : "VERIFIED-OFFICIAL-INFRA");

  const siblings: string[] = (
    tacticalData?.certificateTransparency?.subdomains || []
  ).slice(0, 4);

  // SVG Canvas Coordinates (ViewBox 920 x 430)
  const center = { x: 170, y: 215 };
  const midNodes = [
    {
      id: "brand",
      x: 475,
      y: 78,
      edgeLabel: "Brand / Favicon mmh3",
      title: brandName,
      sub: faviconHash ? `mmh3: ${faviconHash}` : "Lexical / Homoglyph Match",
      color: isMalicious ? "#f59e0b" : "#10b981",
      bg: isMalicious ? "rgba(245, 158, 11, 0.14)" : "rgba(16, 185, 129, 0.14)",
    },
    {
      id: "ip_asn",
      x: 475,
      y: 215,
      edgeLabel: "DNS A & BGP ASN",
      title: ipAddr,
      sub: asnInfo.length > 30 ? asnInfo.slice(0, 30) + "..." : asnInfo,
      color: "#0ea5e9",
      bg: "rgba(14, 165, 233, 0.14)",
    },
    {
      id: "tls",
      x: 475,
      y: 352,
      edgeLabel: "TLS Handshake Cert",
      title:
        tlsSerial !== "No TLS Serial"
          ? `TLS: ${tlsSerial.slice(0, 17)}...`
          : "TLS Unindexed",
      sub: tlsIssuer.length > 30 ? tlsIssuer.slice(0, 30) + "..." : tlsIssuer,
      color: "#818cf8",
      bg: "rgba(129, 140, 248, 0.14)",
    },
  ];

  const siblingCoords = siblings.map((sib, idx) => {
    const total = siblings.length;
    const spacing = 82;
    const startY = 215 - ((total - 1) * spacing) / 2;
    return {
      domain: sib,
      x: 775,
      y: startY + idx * spacing,
    };
  });

  const makeCurve = (x1: number, y1: number, x2: number, y2: number) => {
    const midX = (x1 + x2) / 2;
    return `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
  };

  return (
    <div className="space-y-5">
      {/* Top Graph Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-emerald-500" />
            <h4 className="text-sm font-bold tracking-wide uppercase">
              Adversary Infrastructure Correlation Graph
            </h4>
            <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-500 border border-emerald-500/30">
              {clusterId}
            </span>
          </div>
          <p className="text-xs text-[var(--text-muted)] mt-0.5">
            Maps shared hosting IPs, BGP ASNs, TLS certificates, and banking favicon hashes across connected domains.
            {siblings.length > 0 && " Click any co-hosted sibling node on the right to pivot instantly."}
          </p>
        </div>

        <div className="flex items-center gap-3 text-[11px] font-medium">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-500 inline-block" />
            Phishing Target
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-sky-500 inline-block" />
            Shared Network / TLS
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-500 inline-block" />
            Co-Hosted Sibling
          </span>
        </div>
      </div>

      {/* Interactive SVG Node-Link Canvas */}
      <div className="relative w-full rounded-2xl border border-slate-800/80 bg-gradient-to-br from-slate-950 via-[#09111f] to-slate-950 overflow-x-auto shadow-inner">
        <div className="min-w-[780px]">
          <svg
            viewBox="0 0 920 430"
            className="w-full h-auto max-h-[430px] select-none"
          >
            <defs>
              <radialGradient id="nodeGlowMalicious" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#ef4444" stopOpacity="0.35" />
                <stop offset="100%" stopColor="#ef4444" stopOpacity="0" />
              </radialGradient>
              <radialGradient id="nodeGlowSafe" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#10b981" stopOpacity="0.35" />
                <stop offset="100%" stopColor="#10b981" stopOpacity="0" />
              </radialGradient>
            </defs>

            {/* Subtle background grid lines */}
            {[80, 160, 240, 320, 400].map((gy) => (
              <line
                key={`gy-${gy}`}
                x1="0"
                y1={gy}
                x2="920"
                y2={gy}
                stroke="rgba(148,163,184,0.05)"
                strokeWidth="1"
              />
            ))}
            {[170, 475, 775].map((gx) => (
              <line
                key={`gx-${gx}`}
                x1={gx}
                y1="20"
                x2={gx}
                y2="410"
                stroke="rgba(148,163,184,0.06)"
                strokeDasharray="4 4"
                strokeWidth="1"
              />
            ))}

            {/* Stage Column Labels */}
            <text x="170" y="26" textAnchor="middle" fill="#64748b" fontSize="10" fontWeight="700" letterSpacing="1">
              1. INVESTIGATED HOST
            </text>
            <text x="475" y="26" textAnchor="middle" fill="#64748b" fontSize="10" fontWeight="700" letterSpacing="1">
              2. SHARED INFRASTRUCTURE FINGERPRINTS
            </text>
            <text x="775" y="26" textAnchor="middle" fill="#64748b" fontSize="10" fontWeight="700" letterSpacing="1">
              3. CORRELATED CAMPAIGN CLUSTER
            </text>

            {/* Animated Bezier Edges: Target -> Mid Fingerprints */}
            {midNodes.map((m) => (
              <g key={`edge-${m.id}`}>
                <path
                  d={makeCurve(center.x + 115, center.y, m.x - 115, m.y)}
                  fill="none"
                  stroke={m.color}
                  strokeOpacity="0.22"
                  strokeWidth="3"
                />
                <path
                  d={makeCurve(center.x + 115, center.y, m.x - 115, m.y)}
                  fill="none"
                  stroke={m.color}
                  strokeOpacity="0.85"
                  strokeWidth="1.8"
                  className="graph-edge-animated"
                />
                <text
                  x={(center.x + m.x) / 2}
                  y={(center.y + m.y) / 2 - 8}
                  textAnchor="middle"
                  fill="#94a3b8"
                  fontSize="9.5"
                  fontFamily="monospace"
                >
                  {m.edgeLabel}
                </text>
              </g>
            ))}

            {/* Animated Bezier Edges: IP & TLS -> Co-Hosted Sibling Domains */}
            {siblingCoords.map((sib, idx) => (
              <g key={`sib-edge-${idx}`}>
                <path
                  d={makeCurve(475 + 115, 215, sib.x - 110, sib.y)}
                  fill="none"
                  stroke="#f59e0b"
                  strokeOpacity="0.20"
                  strokeWidth="2.2"
                />
                <path
                  d={makeCurve(475 + 115, 215, sib.x - 110, sib.y)}
                  fill="none"
                  stroke="#f59e0b"
                  strokeOpacity="0.75"
                  strokeWidth="1.5"
                  className="graph-edge-animated"
                />
                <path
                  d={makeCurve(475 + 115, 352, sib.x - 110, sib.y)}
                  fill="none"
                  stroke="#818cf8"
                  strokeOpacity="0.35"
                  strokeDasharray="4 4"
                  strokeWidth="1.2"
                />
              </g>
            ))}

            {/* Target Halo */}
            <circle
              cx={center.x}
              cy={center.y}
              r="88"
              fill={isMalicious ? "url(#nodeGlowMalicious)" : "url(#nodeGlowSafe)"}
            />

            {/* LEFT NODE: Target Domain */}
            <g
              onClick={() => setSelectedNode("target")}
              className="cursor-pointer"
            >
              <rect
                x={center.x - 115}
                y={center.y - 42}
                width="230"
                height="84"
                rx="14"
                fill={isMalicious ? "rgba(69, 10, 10, 0.78)" : "rgba(6, 78, 59, 0.75)"}
                stroke={isMalicious ? "#ef4444" : "#10b981"}
                strokeWidth={selectedNode === "target" ? "2.4" : "1.5"}
              />
              <circle
                cx={center.x - 92}
                cy={center.y - 16}
                r="5"
                fill={isMalicious ? "#ef4444" : "#10b981"}
              />
              <text
                x={center.x - 80}
                y={center.y - 12}
                fill={isMalicious ? "#fca5a5" : "#6ee7b7"}
                fontSize="10"
                fontWeight="700"
              >
                {isMalicious ? "PHISHING INDICATOR" : "OFFICIAL PORTAL"}
              </text>
              <text
                x={center.x - 96}
                y={center.y + 10}
                fill="#ffffff"
                fontSize="12"
                fontWeight="700"
                fontFamily="monospace"
              >
                {domain.length > 25 ? domain.slice(0, 24) + "…" : domain}
              </text>
              <text
                x={center.x - 96}
                y={center.y + 28}
                fill="#94a3b8"
                fontSize="9.5"
              >
                Target: {brandName.slice(0, 26)}
              </text>
            </g>

            {/* MIDDLE NODES: Shared Fingerprints */}
            {midNodes.map((m) => (
              <g
                key={m.id}
                onClick={() => setSelectedNode(m.id)}
                className="cursor-pointer"
              >
                <rect
                  x={m.x - 115}
                  y={m.y - 35}
                  width="230"
                  height="70"
                  rx="12"
                  fill="#0f172a"
                  stroke={m.color}
                  strokeOpacity={selectedNode === m.id ? "1" : "0.55"}
                  strokeWidth={selectedNode === m.id ? "2.2" : "1.3"}
                />
                <rect
                  x={m.x - 115}
                  y={m.y - 35}
                  width="6"
                  height="70"
                  rx="3"
                  fill={m.color}
                />
                <text
                  x={m.x - 98}
                  y={m.y - 10}
                  fill="#f8fafc"
                  fontSize="11.5"
                  fontWeight="700"
                  fontFamily="monospace"
                >
                  {m.title.length > 26 ? m.title.slice(0, 25) + "…" : m.title}
                </text>
                <text
                  x={m.x - 98}
                  y={m.y + 12}
                  fill="#94a3b8"
                  fontSize="10"
                >
                  {m.sub}
                </text>
              </g>
            ))}

            {/* RIGHT NODES: Co-Hosted Campaign Siblings */}
            {siblingCoords.length > 0 ? (
              siblingCoords.map((sib, idx) => (
                <g
                  key={`sib-node-${idx}`}
                  onClick={() => onPivotDomain && onPivotDomain(sib.domain)}
                  className="cursor-pointer"
                >
                  <rect
                    x={sib.x - 110}
                    y={sib.y - 26}
                    width="220"
                    height="52"
                    rx="10"
                    fill="rgba(120, 53, 15, 0.28)"
                    stroke="#f59e0b"
                    strokeOpacity="0.65"
                    strokeWidth="1.3"
                  />
                  <text
                    x={sib.x - 96}
                    y={sib.y - 4}
                    fill="#fde68a"
                    fontSize="10.8"
                    fontWeight="700"
                    fontFamily="monospace"
                  >
                    {sib.domain.length > 25
                      ? sib.domain.slice(0, 24) + "…"
                      : sib.domain}
                  </text>
                  <text
                    x={sib.x - 96}
                    y={sib.y + 14}
                    fill="#fbbf24"
                    fontSize="9"
                  >
                    Shared IP/TLS Sibling • Click to Pivot →
                  </text>
                </g>
              ))
            ) : (
              <g>
                <rect
                  x={665}
                  y={180}
                  width="220"
                  height="70"
                  rx="12"
                  fill="rgba(15, 23, 42, 0.8)"
                  stroke="rgba(148, 163, 184, 0.25)"
                  strokeDasharray="4 4"
                  strokeWidth="1.2"
                />
                <text
                  x={775}
                  y={212}
                  textAnchor="middle"
                  fill="#94a3b8"
                  fontSize="10.5"
                  fontWeight="600"
                >
                  No Co-Hosted Scam Cluster
                </text>
                <text
                  x={775}
                  y={230}
                  textAnchor="middle"
                  fill="#64748b"
                  fontSize="9.5"
                >
                  Isolated or Legitimate Financial Host
                </text>
              </g>
            )}
          </svg>
        </div>
      </div>

      {/* Bottom Correlated Attribute Cards (Merged cleanly beneath Graph) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <motion.div
          whileHover={{ y: -2 }}
          className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-3.5"
        >
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)] mb-1">
            <span className="font-semibold flex items-center gap-1.5">
              <AlertOctagon className="w-3.5 h-3.5 text-amber-500" />
              Target Financial Brand
            </span>
          </div>
          <div className="text-sm font-bold truncate">{brandName}</div>
          <div className="text-[11px] text-[var(--text-muted)] mt-0.5 font-mono">
            {tacticalData?.typosquatting?.detected
              ? `Lexical Similarity: ${tacticalData.typosquatting.similarity}%`
              : "Official Whitelist Verified"}
          </div>
        </motion.div>

        <motion.div
          whileHover={{ y: -2 }}
          className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-3.5"
        >
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)] mb-1">
            <span className="font-semibold flex items-center gap-1.5">
              <Server className="w-3.5 h-3.5 text-sky-500" />
              Hosting IP & BGP ASN
            </span>
          </div>
          <div className="text-sm font-bold font-mono truncate">{ipAddr}</div>
          <div className="text-[11px] text-[var(--text-muted)] mt-0.5 truncate" title={asnInfo}>
            {asnInfo}
          </div>
        </motion.div>

        <motion.div
          whileHover={{ y: -2 }}
          className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-3.5"
        >
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)] mb-1">
            <span className="font-semibold flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-indigo-400" />
              TLS Certificate Serial
            </span>
          </div>
          <div className="text-xs font-bold font-mono truncate" title={tlsSerial}>
            {tlsSerial}
          </div>
          <div className="text-[11px] text-[var(--text-muted)] mt-0.5 truncate">
            {tlsIssuer}
          </div>
        </motion.div>

        <motion.div
          whileHover={{ y: -2 }}
          className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] p-3.5"
        >
          <div className="flex items-center justify-between text-xs text-[var(--text-muted)] mb-1">
            <span className="font-semibold flex items-center gap-1.5">
              <Fingerprint className="w-3.5 h-3.5 text-emerald-500" />
              Favicon MurmurHash3
            </span>
          </div>
          <div className="text-sm font-bold font-mono">
            {faviconHash !== undefined ? faviconHash : "No Favicon Hash"}
          </div>
          <div className="text-[11px] text-emerald-500 mt-0.5 font-mono truncate">
            {siblings.length > 0
              ? `${siblings.length} Co-Hosted Siblings Linked`
              : "Standalone Host"}
          </div>
        </motion.div>
      </div>

      {/* Clickable Sibling Pills for Mobile / Fast Pivoting */}
      {siblings.length > 0 && (
        <div className="rounded-xl border border-amber-500/25 bg-amber-500/5 p-3.5 flex flex-wrap items-center gap-2">
          <span className="text-xs font-bold text-amber-500 flex items-center gap-1.5 mr-1">
            <Sparkles className="w-3.5 h-3.5" />
            Pivot Across Shared Syndicate Domains:
          </span>
          {siblings.map((sib, i) => (
            <button
              key={i}
              onClick={() => onPivotDomain && onPivotDomain(sib)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[var(--card-solid)] border border-amber-500/30 hover:border-amber-500 text-xs font-mono font-semibold text-foreground transition-all cursor-pointer"
            >
              {sib}
              <ArrowUpRight className="w-3 h-3 text-amber-500" />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
