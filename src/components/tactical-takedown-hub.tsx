"use client";

import React, { useState } from 'react';
import { 
  ShieldAlert, ShieldCheck, Zap, Ban, Network, FileCode, Copy, Check, 
  ExternalLink, Mail, AlertOctagon, Server, Lock, Globe, Terminal, RefreshCw
} from 'lucide-react';

interface ThreatNode {
  id: string;
  label: string;
  subLabel?: string;
  type: string;
  riskLevel: 'clean' | 'suspicious' | 'malicious' | 'neutral';
}

interface ThreatEdge {
  id: string;
  source: string;
  target: string;
  label: string;
}

interface TacticalData {
  target: string;
  domain: string;
  resolvedUrl: string;
  status: string;
  typosquatting?: {
    detected: boolean;
    brandName?: string;
    similarity?: number;
  };
  lookup?: {
    ip?: string;
    asn?: string;
    isp?: string;
    country?: string;
    registrar?: string;
  };
  recon?: {
    isOnline: boolean;
    domSha256?: string;
    hasPhishingForm: boolean;
    formActions: string[];
    harvestedInputs: string[];
    cloudflareDetected: boolean;
    leakedOriginIp?: string;
    leakVector?: string;
    tlsInfo?: {
      issuer: string;
      serialNumber: string;
      validTo: string;
    };
  };
  certificateTransparency?: {
    totalDiscovered: number;
    subdomains: string[];
  };
  favicon?: {
    hasFavicon: boolean;
    murmurHash?: number;
    shodanQuery?: string;
    matchedBrand?: string;
    isSpoofed: boolean;
  };
  threatGraph?: {
    nodes: ThreatNode[];
    edges: ThreatEdge[];
  };
  takedown?: {
    dossier: {
      caseReferenceId: string;
      generatedAtUtc: string;
      digitalSignature: string;
      rawEvidenceSummary: string;
    };
    planA: {
      googleSafeBrowsing: { submissionUrl: string; details: string };
      urlhaus: { apiEndpoint: string; details: string };
      summary: string;
    };
    planB: {
      registrarAbuseEmail: string;
      registrarName: string;
      emailSubject: string;
      emailBodyRfc5322: string;
      mailtoUrl: string;
    };
  };
  defense?: {
    suricata: {
      httpDropRule: string;
      tlsSniDropRule: string;
      dnsDropRule: string;
      rawRuleset: string;
    };
    stix: Record<string, any>;
  };
}

export function TacticalTakedownHub({ data }: { data: TacticalData }) {
  const [activeTab, setActiveTab] = useState<'graph' | 'takedown' | 'recon' | 'defense'>('graph');
  const [takedownSubTab, setTakedownSubTab] = useState<'plan_a' | 'plan_b' | 'dossier'>('plan_a');
  const [copiedItem, setCopiedItem] = useState<string | null>(null);

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedItem(id);
    setTimeout(() => setCopiedItem(null), 2000);
  };

  const threatNodes = data.threatGraph?.nodes || [];
  const threatEdges = data.threatGraph?.edges || [];

  return (
    <div className="mt-8 rounded-2xl border border-slate-700/80 bg-slate-900/90 shadow-2xl backdrop-blur-xl overflow-hidden text-slate-100 font-sans">
      {/* Top Banner Header */}
      <div className="flex flex-wrap items-center justify-between border-b border-slate-800 bg-gradient-to-r from-slate-950 via-slate-900 to-indigo-950/40 px-6 py-4">
        <div className="flex items-center space-x-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-400">
            <ShieldAlert className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <h2 className="text-lg font-bold tracking-tight text-white">Tactical CTI & Automated Takedown Suite</h2>
              <span className="rounded-full bg-rose-500/20 border border-rose-500/40 px-2.5 py-0.5 text-xs font-semibold text-rose-300">
                ACTIVE WEAPON v2
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Live OSINT Reconnaissance • Unmasked Cloudflare Origin • Plan A & Plan B Takedown
            </p>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="flex space-x-1 rounded-xl bg-slate-950/80 p-1 border border-slate-800 mt-2 sm:mt-0">
          <button
            onClick={() => setActiveTab('graph')}
            className={`flex items-center space-x-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-all ${
              activeTab === 'graph' ? 'bg-sky-500 text-white shadow-lg shadow-sky-500/25' : 'text-slate-400 hover:text-white'
            }`}
          >
            <Network className="h-3.5 w-3.5" />
            <span>Threat Graph</span>
          </button>
          <button
            onClick={() => setActiveTab('takedown')}
            className={`flex items-center space-x-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-all ${
              activeTab === 'takedown' ? 'bg-rose-500 text-white shadow-lg shadow-rose-500/25' : 'text-slate-400 hover:text-white'
            }`}
          >
            <Ban className="h-3.5 w-3.5" />
            <span>Takedown Hub</span>
          </button>
          <button
            onClick={() => setActiveTab('recon')}
            className={`flex items-center space-x-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-all ${
              activeTab === 'recon' ? 'bg-indigo-500 text-white shadow-lg shadow-indigo-500/25' : 'text-slate-400 hover:text-white'
            }`}
          >
            <Server className="h-3.5 w-3.5" />
            <span>Origin Recon</span>
          </button>
          <button
            onClick={() => setActiveTab('defense')}
            className={`flex items-center space-x-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-all ${
              activeTab === 'defense' ? 'bg-emerald-500 text-white shadow-lg shadow-emerald-500/25' : 'text-slate-400 hover:text-white'
            }`}
          >
            <FileCode className="h-3.5 w-3.5" />
            <span>SOC Defense</span>
          </button>
        </div>
      </div>

      <div className="p-6">
        {/* ============================================================== */}
        {/* TAB 1: INTERACTIVE THREAT RELATIONSHIP GRAPH */}
        {/* ============================================================== */}
        {activeTab === 'graph' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between">
              <div>
                <h3 className="text-sm font-bold uppercase tracking-wider text-sky-400">
                  Multimodal Infrastructure Correlation Graph
                </h3>
                <p className="text-xs text-slate-400">
                  Visual mapping connecting target domain to shared SSL certificates, co-hosted scam sites, and origin leaks.
                </p>
              </div>
              <div className="flex items-center space-x-2 text-xs">
                <span className="flex items-center space-x-1 text-rose-400">
                  <span className="h-2 w-2 rounded-full bg-rose-500"></span>
                  <span>Malicious</span>
                </span>
                <span className="flex items-center space-x-1 text-amber-400">
                  <span className="h-2 w-2 rounded-full bg-amber-500"></span>
                  <span>Suspicious / Sibling</span>
                </span>
                <span className="flex items-center space-x-1 text-sky-400">
                  <span className="h-2 w-2 rounded-full bg-sky-500"></span>
                  <span>Infrastructure</span>
                </span>
              </div>
            </div>

            {/* Visual Threat Graph Canvas / Diagram */}
            <div className="relative min-h-[380px] w-full rounded-xl border border-slate-800 bg-slate-950/70 p-6 flex flex-col justify-between overflow-x-auto">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                {/* Column 1: Target & Brand */}
                <div className="space-y-4">
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">1. Investigated Entity</div>
                  
                  {/* Target Node */}
                  <div className="rounded-xl border border-rose-500/50 bg-rose-950/30 p-4 shadow-lg shadow-rose-950/50">
                    <div className="flex items-center space-x-2">
                      <Globe className="h-4 w-4 text-rose-400" />
                      <span className="text-xs font-bold text-rose-300">Target Hostname</span>
                    </div>
                    <div className="mt-1 text-sm font-bold text-white break-all">{data.domain}</div>
                    <div className="mt-1 text-xs text-slate-400 break-all">{data.resolvedUrl}</div>
                  </div>

                  {/* Brand Spoofing Node if detected */}
                  {data.typosquatting?.detected && (
                    <div className="rounded-xl border border-amber-500/50 bg-amber-950/30 p-4">
                      <div className="flex items-center space-x-2">
                        <AlertOctagon className="h-4 w-4 text-amber-400" />
                        <span className="text-xs font-bold text-amber-300">Brand Impersonation Target</span>
                      </div>
                      <div className="mt-1 text-sm font-bold text-white">{data.typosquatting.brandName}</div>
                      <div className="mt-1 text-xs text-amber-400/90 font-medium">
                        Similarity Score: {data.typosquatting.similarity}% (Punycode Lookalike)
                      </div>
                    </div>
                  )}

                  {/* Favicon MurmurHash3 Node if detected */}
                  {data.favicon?.hasFavicon && (
                    <div className={`rounded-xl border p-4 ${data.favicon.isSpoofed ? 'border-rose-500/50 bg-rose-950/30' : 'border-slate-800 bg-slate-900/50'}`}>
                      <div className="flex items-center space-x-2">
                        <span className="text-xs font-bold text-slate-300">Favicon MurmurHash3</span>
                      </div>
                      <div className="mt-1 font-mono text-xs font-bold text-white">{data.favicon.murmurHash}</div>
                      {data.favicon.matchedBrand && (
                        <div className="mt-1 text-xs text-rose-400 font-bold">
                          Matched Asset: {data.favicon.matchedBrand}
                        </div>
                      )}
                      <div className="mt-2 text-[10px] font-mono text-sky-400 break-all">
                        {data.favicon.shodanQuery}
                      </div>
                    </div>
                  )}
                </div>

                {/* Column 2: Server & TLS Identity */}
                <div className="space-y-4">
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">2. Network & Crypto Identity</div>
                  
                  {/* IP Node */}
                  <div className="rounded-xl border border-sky-500/40 bg-sky-950/20 p-4">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold text-sky-300">Resolved IPv4 & BGP</span>
                      <span className="text-[10px] rounded bg-sky-500/20 px-1.5 py-0.5 text-sky-300 font-mono">DNS A</span>
                    </div>
                    <div className="mt-1 font-mono text-sm font-bold text-white">{data.lookup?.ip || 'NXDOMAIN'}</div>
                    <div className="mt-1 text-xs text-slate-400">
                      {data.lookup?.asn || 'Unknown ASN'} • {data.lookup?.country || 'Unknown Location'}
                    </div>
                  </div>

                  {/* SSL Certificate Node */}
                  <div className="rounded-xl border border-indigo-500/40 bg-indigo-950/20 p-4">
                    <div className="flex items-center space-x-2">
                      <Lock className="h-4 w-4 text-indigo-400" />
                      <span className="text-xs font-bold text-indigo-300">TLS Peer Certificate</span>
                    </div>
                    <div className="mt-1 font-mono text-xs text-slate-300 break-all">
                      Serial: {data.recon?.tlsInfo?.serialNumber || 'N/A'}
                    </div>
                    <div className="mt-1 text-xs text-slate-400">
                      Issuer: {data.recon?.tlsInfo?.issuer || 'Unknown CA'}
                    </div>
                  </div>

                  {/* Cloudflare Unmasked Origin IP Node if leaked */}
                  {data.recon?.leakedOriginIp && (
                    <div className="rounded-xl border border-emerald-500/60 bg-emerald-950/30 p-4 shadow-lg shadow-emerald-950/50">
                      <div className="flex items-center space-x-2">
                        <Zap className="h-4 w-4 text-emerald-400" />
                        <span className="text-xs font-bold text-emerald-300">UNMASKED ORIGIN SERVER</span>
                      </div>
                      <div className="mt-1 font-mono text-sm font-bold text-emerald-200">
                        {data.recon.leakedOriginIp}
                      </div>
                      <div className="mt-1 text-xs text-emerald-400/90">
                        Vector: {data.recon.leakVector}
                      </div>
                    </div>
                  )}
                </div>

                {/* Column 3: Sibling Infrastructure & Harvest Targets */}
                <div className="space-y-4">
                  <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">3. Co-Hosted Attack Cluster (crt.sh)</div>
                  
                  {/* Sibling Subdomains from CT Logs */}
                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold text-amber-300">Co-Issued Sibling Domains</span>
                      <span className="text-[10px] rounded bg-amber-500/20 px-1.5 py-0.5 text-amber-300 font-mono">
                        {data.certificateTransparency?.totalDiscovered || 0} Found
                      </span>
                    </div>
                    <div className="mt-2 space-y-1.5 max-h-40 overflow-y-auto pr-1">
                      {data.certificateTransparency?.subdomains && data.certificateTransparency.subdomains.length > 0 ? (
                        data.certificateTransparency.subdomains.slice(0, 6).map((sub, i) => (
                          <div key={i} className="rounded bg-slate-950/80 px-2 py-1 font-mono text-[11px] text-slate-300 border border-slate-800/80 break-all">
                            {sub}
                          </div>
                        ))
                      ) : (
                        <div className="text-xs text-slate-500 italic">No wildcard sibling hostnames logged.</div>
                      )}
                    </div>
                  </div>

                  {/* Phishing Form Action Node */}
                  {data.recon?.hasPhishingForm && (
                    <div className="rounded-xl border border-rose-500/40 bg-rose-950/20 p-4">
                      <div className="flex items-center space-x-2">
                        <Terminal className="h-4 w-4 text-rose-400" />
                        <span className="text-xs font-bold text-rose-300">Credential POST Action</span>
                      </div>
                      <div className="mt-2 space-y-1 max-h-24 overflow-y-auto">
                        {data.recon.formActions.map((act, i) => (
                          <div key={i} className="font-mono text-[11px] text-rose-300 break-all bg-rose-950/40 px-2 py-0.5 rounded border border-rose-800/40">
                            POST {act}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* Threat Graph Footer Summary */}
              <div className="mt-6 pt-4 border-t border-slate-800/80 flex flex-wrap items-center justify-between text-xs text-slate-400">
                <div>
                  <span className="font-bold text-white">Graph Attribution Summary:</span> 1 query unmasked{' '}
                  <span className="text-sky-400 font-semibold">{data.threatGraph?.nodes.length || 0} correlated entity nodes</span> across{' '}
                  <span className="text-indigo-400 font-semibold">{data.threatGraph?.edges.length || 0} relational vectors</span>.
                </div>
                <div className="font-mono text-slate-500 text-[11px]">
                  Engine: SnakeCat Financial Infrastructure Correlation Engine
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ============================================================== */}
        {/* TAB 2: TAKEDOWN COMMAND HUB (PLAN A & PLAN B) */}
        {/* ============================================================== */}
        {activeTab === 'takedown' && (
          <div className="space-y-6">
            {/* Plan A & Plan B Sub Tabs */}
            <div className="flex space-x-2 border-b border-slate-800 pb-3">
              <button
                onClick={() => setTakedownSubTab('plan_a')}
                className={`flex items-center space-x-2 rounded-lg px-4 py-2 text-xs font-bold transition-all ${
                  takedownSubTab === 'plan_a' ? 'bg-rose-500 text-white' : 'bg-slate-800/60 text-slate-400 hover:text-white'
                }`}
              >
                <Zap className="h-4 w-4" />
                <span>PLAN A: The Fast Kill (Browser Screen Blocker in 15-30m)</span>
              </button>
              <button
                onClick={() => setTakedownSubTab('plan_b')}
                className={`flex items-center space-x-2 rounded-lg px-4 py-2 text-xs font-bold transition-all ${
                  takedownSubTab === 'plan_b' ? 'bg-emerald-500 text-white' : 'bg-slate-800/60 text-slate-400 hover:text-white'
                }`}
              >
                <Ban className="h-4 w-4" />
                <span>PLAN B: The Permanent Death (Registrar DNS Suspension)</span>
              </button>
              <button
                onClick={() => setTakedownSubTab('dossier')}
                className={`flex items-center space-x-2 rounded-lg px-4 py-2 text-xs font-bold transition-all ${
                  takedownSubTab === 'dossier' ? 'bg-indigo-500 text-white' : 'bg-slate-800/60 text-slate-400 hover:text-white'
                }`}
              >
                <FileCode className="h-4 w-4" />
                <span>Forensic Evidence Vault</span>
              </button>
            </div>

            {/* SubTab: PLAN A */}
            {takedownSubTab === 'plan_a' && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {/* Google Safe Browsing */}
                <div className="rounded-xl border border-rose-500/40 bg-gradient-to-b from-rose-950/20 to-slate-950 p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <div className="h-2.5 w-2.5 rounded-full bg-rose-500 animate-pulse"></div>
                      <h4 className="font-bold text-white text-sm">Google Safe Browsing Dispatcher</h4>
                    </div>
                    <span className="rounded bg-rose-500/20 px-2 py-0.5 text-[10px] font-bold text-rose-300">FAST CONFINEMENT</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Submits target link to Google’s anti-phishing telemetry pool. Triggers the universal red security blocker screen across Chrome, Safari, and Firefox protecting 3 billion global devices.
                  </p>
                  <div className="rounded-lg bg-slate-950 p-3 border border-slate-800">
                    <div className="text-[10px] text-slate-500 uppercase font-mono">Payload Target</div>
                    <div className="font-mono text-xs text-rose-400 break-all mt-1">{data.resolvedUrl}</div>
                  </div>
                  <a
                    href={data.takedown?.planA.googleSafeBrowsing.submissionUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex w-full items-center justify-center space-x-2 rounded-lg bg-rose-600 px-4 py-2.5 text-xs font-bold text-white hover:bg-rose-500 transition-colors shadow-lg shadow-rose-600/30"
                  >
                    <span>Execute Google Safe Browsing Dispatch</span>
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                </div>

                {/* URLhaus / Abuse.ch */}
                <div className="rounded-xl border border-amber-500/40 bg-gradient-to-b from-amber-950/20 to-slate-950 p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <div className="h-2.5 w-2.5 rounded-full bg-amber-500"></div>
                      <h4 className="font-bold text-white text-sm">URLhaus Abuse.ch Feed Integration</h4>
                    </div>
                    <span className="rounded bg-amber-500/20 px-2 py-0.5 text-[10px] font-bold text-amber-300">THREAT POOL</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    Broadcasts verified malicious IoC to security analysts, CERTs, and security vendors globally via the public Abuse.ch malware and scam feed.
                  </p>
                  <div className="rounded-lg bg-slate-950 p-3 border border-slate-800 space-y-1">
                    <div className="text-[10px] text-slate-500 uppercase font-mono">Endpoint</div>
                    <div className="font-mono text-xs text-slate-300 break-all">{data.takedown?.planA.urlhaus.apiEndpoint}</div>
                  </div>
                  <button
                    onClick={() => copyToClipboard(JSON.stringify(data.takedown?.planA.urlhaus, null, 2), 'urlhaus_json')}
                    className="flex w-full items-center justify-center space-x-2 rounded-lg bg-slate-800 px-4 py-2.5 text-xs font-bold text-white hover:bg-slate-700 transition-colors border border-slate-700"
                  >
                    {copiedItem === 'urlhaus_json' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    <span>{copiedItem === 'urlhaus_json' ? 'Payload Copied!' : 'Copy URLhaus Submission Payload'}</span>
                  </button>
                </div>
              </div>
            )}

            {/* SubTab: PLAN B */}
            {takedownSubTab === 'plan_b' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between bg-slate-950 p-4 rounded-xl border border-slate-800">
                  <div>
                    <div className="text-xs text-slate-400">Target Registrar Abuse Contact:</div>
                    <div className="text-sm font-bold text-emerald-400 font-mono mt-0.5">
                      {data.takedown?.planB.registrarAbuseEmail} ({data.takedown?.planB.registrarName})
                    </div>
                  </div>
                  <div className="flex space-x-2 mt-2 sm:mt-0">
                    <a
                      href={data.takedown?.planB.mailtoUrl}
                      className="inline-flex items-center space-x-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-bold text-white hover:bg-emerald-500 transition-colors shadow-lg shadow-emerald-600/30"
                    >
                      <Mail className="h-3.5 w-3.5" />
                      <span>Open in Mail Client</span>
                    </a>
                    <button
                      onClick={() => copyToClipboard(data.takedown?.planB.emailBodyRfc5322 || '', 'email_body')}
                      className="inline-flex items-center space-x-1.5 rounded-lg bg-slate-800 px-3.5 py-2 text-xs font-bold text-white hover:bg-slate-700 transition-colors border border-slate-700"
                    >
                      {copiedItem === 'email_body' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                      <span>{copiedItem === 'email_body' ? 'Copied Notice!' : 'Copy RFC Notice'}</span>
                    </button>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-slate-300 max-h-96 overflow-y-auto whitespace-pre-wrap leading-relaxed">
                  {data.takedown?.planB.emailBodyRfc5322}
                </div>
              </div>
            )}

            {/* SubTab: FORENSIC EVIDENCE VAULT */}
            {takedownSubTab === 'dossier' && (
              <div className="space-y-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <span className="text-xs text-slate-400">Chain of Custody Reference:</span>
                    <span className="font-mono text-xs font-bold text-indigo-400 bg-indigo-950/60 px-2 py-0.5 rounded border border-indigo-800/60">
                      {data.takedown?.dossier.caseReferenceId}
                    </span>
                  </div>
                  <button
                    onClick={() => copyToClipboard(data.takedown?.dossier.rawEvidenceSummary || '', 'raw_dossier')}
                    className="inline-flex items-center space-x-1.5 rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-700 transition-colors border border-slate-700"
                  >
                    {copiedItem === 'raw_dossier' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    <span>{copiedItem === 'raw_dossier' ? 'Copied Dossier' : 'Copy Full Dossier'}</span>
                  </button>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-slate-300 max-h-96 overflow-y-auto whitespace-pre-wrap leading-relaxed border-l-4 border-l-indigo-500">
                  {data.takedown?.dossier.rawEvidenceSummary}
                </div>
              </div>
            )}
          </div>
        )}

        {/* ============================================================== */}
        {/* TAB 3: ADVANCED ORIGIN RECON */}
        {/* ============================================================== */}
        {activeTab === 'recon' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {/* Cloudflare Unmasking Analysis */}
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-5 space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
                  <span className="text-sm font-bold text-white">Reverse Proxy & Origin Unmasking</span>
                  <span className={`px-2 py-0.5 text-xs font-bold rounded ${data.recon?.cloudflareDetected ? 'bg-amber-500/20 text-amber-300' : 'bg-slate-800 text-slate-400'}`}>
                    {data.recon?.cloudflareDetected ? 'Cloudflare Proxy Active' : 'Direct IP / No Cloudflare'}
                  </span>
                </div>

                <div className="space-y-3 text-xs">
                  <div>
                    <span className="text-slate-400">Primary Public IP:</span>
                    <span className="ml-2 font-mono text-white font-bold">{data.lookup?.ip || 'Unresolved'}</span>
                  </div>

                  <div>
                    <span className="text-slate-400">Leaked Origin Server IP:</span>
                    {data.recon?.leakedOriginIp ? (
                      <span className="ml-2 font-mono text-emerald-400 font-bold bg-emerald-950/60 px-2 py-0.5 rounded border border-emerald-800">
                        {data.recon.leakedOriginIp}
                      </span>
                    ) : (
                      <span className="ml-2 text-slate-500 italic">No direct MX/SPF IP leakage detected.</span>
                    )}
                  </div>

                  {data.recon?.leakVector && (
                    <div className="text-[11px] text-emerald-400 font-medium">
                      Leak Discovery Vector: {data.recon.leakVector}
                    </div>
                  )}
                </div>
              </div>

              {/* Data Integrity & Phishing Form Analysis */}
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-5 space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
                  <span className="text-sm font-bold text-white">DOM Cryptography & Harvesting</span>
                  <span className={`px-2 py-0.5 text-xs font-bold rounded ${data.recon?.hasPhishingForm ? 'bg-rose-500/20 text-rose-300' : 'bg-slate-800 text-slate-400'}`}>
                    {data.recon?.hasPhishingForm ? 'Phishing Form Active' : 'No Credential Form'}
                  </span>
                </div>

                <div className="space-y-3 text-xs">
                  <div>
                    <span className="text-slate-400">DOM HTML SHA-256 Checksum:</span>
                    <div className="mt-1 font-mono text-[11px] text-slate-300 bg-slate-900 p-2 rounded border border-slate-800 break-all">
                      {data.recon?.domSha256 || 'N/A'}
                    </div>
                  </div>

                  {data.recon?.harvestedInputs && data.recon.harvestedInputs.length > 0 && (
                    <div>
                      <span className="text-slate-400">Harvested Credential Fields:</span>
                      <div className="mt-1 flex flex-wrap gap-1">
                        {data.recon.harvestedInputs.map((inp, idx) => (
                          <span key={idx} className="rounded bg-rose-950/60 border border-rose-800/60 px-2 py-0.5 text-[10px] font-mono text-rose-300">
                            {inp}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ============================================================== */}
        {/* TAB 4: SOC PERIMETER DEFENSE (SURICATA & STIX) */}
        {/* ============================================================== */}
        {activeTab === 'defense' && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between">
              <div>
                <h3 className="text-sm font-bold uppercase tracking-wider text-emerald-400">
                  Automated SOC Intrusion Prevention Rules (IDS/IPS)
                </h3>
                <p className="text-xs text-slate-400">
                  Ready-to-deploy Suricata and Snort drop rules for immediate firewall containment.
                </p>
              </div>
              <button
                onClick={() => copyToClipboard(data.defense?.suricata.rawRuleset || '', 'suricata_rules')}
                className="inline-flex items-center space-x-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-bold text-white hover:bg-emerald-500 transition-colors shadow-lg shadow-emerald-600/30"
              >
                {copiedItem === 'suricata_rules' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedItem === 'suricata_rules' ? 'Copied Rules!' : 'Copy Suricata Rules'}</span>
              </button>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-emerald-300 whitespace-pre-wrap leading-relaxed max-h-60 overflow-y-auto">
              {data.defense?.suricata.rawRuleset}
            </div>

            <div className="border-t border-slate-800 pt-4">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-bold text-indigo-400 uppercase tracking-wider">
                  STIX 2.1 JSON Threat Object Bundle (MISP / OpenCTI Ingestion)
                </span>
                <button
                  onClick={() => copyToClipboard(JSON.stringify(data.defense?.stix, null, 2), 'stix_json')}
                  className="inline-flex items-center space-x-1.5 rounded-lg bg-slate-800 px-3 py-1 text-xs font-semibold text-white hover:bg-slate-700 border border-slate-700"
                >
                  {copiedItem === 'stix_json' ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                  <span>{copiedItem === 'stix_json' ? 'Copied STIX' : 'Copy STIX 2.1'}</span>
                </button>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs text-slate-300 max-h-60 overflow-y-auto whitespace-pre-wrap">
                {JSON.stringify(data.defense?.stix, null, 2)}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
