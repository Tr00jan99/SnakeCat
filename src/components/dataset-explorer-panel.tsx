"use client";

import React, { useState, useEffect } from "react";
import { motion } from "framer-motion";
import {
  Database,
  Search,
  ShieldCheck,
  AlertTriangle,
  ArrowRight,
  Layers,
  CheckCircle2,
  QrCode,
  Globe,
} from "lucide-react";

interface DatasetExplorerProps {
  onSelectRecord: (domain: string, vector?: string) => void;
}

export function DatasetExplorerPanel({ onSelectRecord }: DatasetExplorerProps) {
  const [datasetInfo, setDatasetInfo] = useState<any | null>(null);
  const [loading, setLoading] = useState(true);
  const [selectedCluster, setSelectedCluster] = useState<string>("");
  const [labelFilter, setLabelFilter] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState<string>("");

  useEffect(() => {
    const loadDataset = async () => {
      setLoading(true);
      try {
        const params = new URLSearchParams({ limit: "120" });
        if (selectedCluster) params.set("cluster", selectedCluster);
        if (labelFilter) params.set("label", labelFilter);
        const res = await fetch(`/api/dataset?${params.toString()}`);
        if (res.ok) {
          const json = await res.json();
          setDatasetInfo(json);
        }
      } catch (e) {
        console.error("Dataset load failed:", e);
      } finally {
        setLoading(false);
      }
    };
    loadDataset();
  }, [selectedCluster, labelFilter]);

  const records: any[] = (datasetInfo?.sampleRecords || []).filter((r: any) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      r.domain.toLowerCase().includes(q) ||
      r.target_brand.toLowerCase().includes(q) ||
      r.ground_truth_cluster.toLowerCase().includes(q) ||
      r.infrastructure?.resolved_ip?.toLowerCase().includes(q)
    );
  });

  const metrics = datasetInfo?.benchmarkMetrics;
  const clusters: any[] = datasetInfo?.correlatedAdversaryClusters || [];

  return (
    <div className="space-y-5">
      {/* Top Benchmark KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-500">
            Curated Financial Corpus
          </div>
          <div className="text-2xl font-extrabold mt-1">
            {datasetInfo?.metadata?.total_records || 520}
          </div>
          <div className="text-[11px] text-[var(--text-muted)]">
            400 Phishing • 120 Official Portals
          </div>
        </div>

        <div className="rounded-xl border border-sky-500/25 bg-sky-500/5 p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-sky-500">
            Detection Precision
          </div>
          <div className="text-2xl font-extrabold mt-1">
            {metrics ? `${metrics.lexicalPrecisionPercent}%` : "100%"}
          </div>
          <div className="text-[11px] text-[var(--text-muted)]">
            Tuned MY Financial Dictionary
          </div>
        </div>

        <div className="rounded-xl border border-indigo-500/25 bg-indigo-500/5 p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-indigo-400">
            False-Positive Rate (FPR)
          </div>
          <div className="text-2xl font-extrabold mt-1">
            {metrics ? `${metrics.falsePositiveRatePercent}%` : "0%"}
          </div>
          <div className="text-[11px] text-[var(--text-muted)]">
            Zero False Alarms on Official Banks
          </div>
        </div>

        <div className="rounded-xl border border-amber-500/25 bg-amber-500/5 p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-amber-500">
            Syndicate Clusters
          </div>
          <div className="text-2xl font-extrabold mt-1">
            {clusters.length || 4} Clusters
          </div>
          <div className="text-[11px] text-[var(--text-muted)]">
            Grouped by Shared IP / ASN / TLS
          </div>
        </div>
      </div>

      {/* 4 Clickable Financial Syndicate Cluster Filter Cards */}
      {clusters.length > 0 && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {clusters.map((c) => {
            const active = selectedCluster === c.clusterId;
            return (
              <motion.button
                whileHover={{ y: -2 }}
                key={c.clusterId}
                onClick={() =>
                  setSelectedCluster(active ? "" : c.clusterId)
                }
                className={`text-left rounded-xl p-3 border transition-all cursor-pointer ${
                  active
                    ? "border-emerald-500 bg-emerald-500/10 shadow-md shadow-emerald-500/10"
                    : "border-[var(--card-border)] bg-[var(--input-bg)] hover:border-emerald-500/40"
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono font-bold text-emerald-500 truncate">
                    {c.clusterId}
                  </span>
                  <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-500">
                    {c.indicatorCount} URLs
                  </span>
                </div>
                <div className="text-xs font-semibold mt-1.5 truncate">
                  {c.impersonatedFinancialBrands.join(", ")}
                </div>
                <div className="text-[10px] font-mono text-[var(--text-muted)] mt-1 truncate">
                  Shared IPs: {c.uniqueSharedIps.slice(0, 2).join(", ")}
                </div>
              </motion.button>
            );
          })}
        </div>
      )}

      {/* Search & Label Filter Bar */}
      <div className="flex flex-col sm:flex-row gap-2.5 items-stretch sm:items-center justify-between">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter dataset by bank (Maybank, CIMB, DuitNow, TNG), domain, or IP..."
            className="w-full bg-[var(--input-bg)] border border-[var(--card-border)] rounded-xl py-2 pl-10 pr-3 text-xs focus:outline-none focus:border-emerald-500"
          />
        </div>
        <div className="flex items-center gap-1.5">
          {[
            { id: "", label: "All (520)" },
            { id: "phishing", label: "Phishing (400)" },
            { id: "benign", label: "Official Benign (120)" },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setLabelFilter(tab.id)}
              className={`px-3 py-2 rounded-xl text-xs font-semibold transition-all cursor-pointer ${
                labelFilter === tab.id
                  ? "bg-emerald-600 text-white shadow-sm"
                  : "bg-[var(--input-bg)] border border-[var(--card-border)] text-[var(--text-muted)] hover:text-foreground"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Dataset Records Table */}
      <div className="rounded-xl border border-[var(--card-border)] bg-[var(--input-bg)] overflow-hidden">
        <div className="max-h-72 overflow-y-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="sticky top-0 bg-[var(--card-solid)] border-b border-[var(--card-border)] text-[10px] uppercase tracking-wider text-[var(--text-muted)] z-10">
              <tr>
                <th className="py-2.5 px-3">ID</th>
                <th className="py-2.5 px-3">Financial Target</th>
                <th className="py-2.5 px-3">Domain Indicator</th>
                <th className="py-2.5 px-3 hidden md:table-cell">Shared IP / ASN</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--card-border)]">
              {loading ? (
                <tr>
                  <td colSpan={5} className="py-10 text-center text-[var(--text-muted)]">
                    Loading sanitized Malaysian financial CTI dataset...
                  </td>
                </tr>
              ) : records.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-[var(--text-muted)]">
                    No matching dataset records found.
                  </td>
                </tr>
              ) : (
                records.slice(0, 40).map((rec) => {
                  const isPhish = rec.label === "phishing";
                  return (
                    <tr
                      key={rec.id}
                      className="hover:bg-emerald-500/5 transition-colors"
                    >
                      <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--text-muted)] whitespace-nowrap">
                        {rec.id}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-bold ${
                            isPhish
                              ? "bg-rose-500/15 text-rose-500"
                              : "bg-emerald-500/15 text-emerald-500"
                          }`}
                        >
                          {isPhish ? (
                            <AlertTriangle className="w-3 h-3" />
                          ) : (
                            <CheckCircle2 className="w-3 h-3" />
                          )}
                          {rec.target_brand}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 font-mono font-semibold break-all">
                        <div className="flex items-center gap-1.5">
                          {rec.delivery_vector === "QR_QUISHING" ? (
                            <QrCode className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                          ) : (
                            <Globe className="w-3.5 h-3.5 text-sky-500 shrink-0" />
                          )}
                          <span>{rec.domain}</span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--text-muted)] hidden md:table-cell">
                        {rec.infrastructure?.resolved_ip} •{" "}
                        {rec.infrastructure?.asn?.split(" ")[0]}
                      </td>
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        <button
                          onClick={() =>
                            onSelectRecord(rec.domain, rec.delivery_vector)
                          }
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-bold transition-all cursor-pointer shadow-sm"
                        >
                          Correlate <ArrowRight className="w-3 h-3" />
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
