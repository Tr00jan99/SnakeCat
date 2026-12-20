export interface ThreatNode {
  id: string;
  label: string;
  subLabel?: string;
  type: 'target' | 'ip' | 'asn' | 'ssl' | 'sibling' | 'favicon' | 'origin_leak' | 'form_post';
  riskLevel: 'clean' | 'suspicious' | 'malicious' | 'neutral';
  details?: Record<string, any>;
}

export interface ThreatEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  type: 'resolves_to' | 'bgp_route' | 'cert_issued' | 'shared_ssl' | 'asset_clone' | 'unmasked_origin' | 'data_exfiltration';
}

export interface ThreatGraphData {
  nodes: ThreatNode[];
  edges: ThreatEdge[];
  summary: {
    totalNodes: number;
    totalEdges: number;
    threatClusterSize: number;
  };
}

export function buildThreatGraph(params: {
  targetDomain: string;
  primaryIp?: string;
  asn?: string;
  isp?: string;
  country?: string;
  sslSerial?: string;
  sslIssuer?: string;
  subdomains?: string[];
  faviconHash?: number;
  matchedBrand?: string;
  isFaviconSpoofed?: boolean;
  leakedOriginIp?: string;
  formActions?: string[];
  isMaliciousOrSuspicious: boolean;
}): ThreatGraphData {
  const nodes: ThreatNode[] = [];
  const edges: ThreatEdge[] = [];
  const addedNodeIds = new Set<string>();

  function addNode(node: ThreatNode) {
    if (!addedNodeIds.has(node.id)) {
      addedNodeIds.add(node.id);
      nodes.push(node);
    }
  }

  function addEdge(edge: ThreatEdge) {
    edges.push(edge);
  }

  const targetId = `target-${params.targetDomain}`;
  addNode({
    id: targetId,
    label: params.targetDomain,
    subLabel: 'Investigated Target',
    type: 'target',
    riskLevel: params.isMaliciousOrSuspicious ? 'malicious' : 'clean'
  });

  // 1. Add IP Node
  if (params.primaryIp && params.primaryIp !== 'NXDOMAIN / Unresolved') {
    const ipId = `ip-${params.primaryIp}`;
    addNode({
      id: ipId,
      label: params.primaryIp,
      subLabel: params.isp || 'Host Server',
      type: 'ip',
      riskLevel: 'neutral',
      details: { country: params.country, isp: params.isp }
    });
    addEdge({
      id: `e-${targetId}-${ipId}`,
      source: targetId,
      target: ipId,
      label: 'DNS A Record',
      type: 'resolves_to'
    });

    // 2. Add ASN / Hosting Node
    if (params.asn) {
      const asnId = `asn-${params.asn}`;
      addNode({
        id: asnId,
        label: params.asn,
        subLabel: params.country ? `Location: ${params.country}` : 'Autonomous System',
        type: 'asn',
        riskLevel: 'neutral'
      });
      addEdge({
        id: `e-${ipId}-${asnId}`,
        source: ipId,
        target: asnId,
        label: 'BGP Routing Route',
        type: 'bgp_route'
      });
    }
  }

  // 3. Add SSL Certificate Node
  if (params.sslSerial && params.sslSerial !== 'N/A') {
    const sslId = `ssl-${params.sslSerial.substring(0, 16)}`;
    addNode({
      id: sslId,
      label: `SSL: ${params.sslSerial.substring(0, 12)}...`,
      subLabel: params.sslIssuer || 'Certificate Authority',
      type: 'ssl',
      riskLevel: 'neutral'
    });
    addEdge({
      id: `e-${targetId}-${sslId}`,
      source: targetId,
      target: sslId,
      label: 'TLS Handshake Cert',
      type: 'cert_issued'
    });

    // Connect Sibling Domains to SSL Certificate
    if (params.subdomains && params.subdomains.length > 0) {
      params.subdomains.slice(0, 5).forEach((sibling, idx) => {
        if (sibling !== params.targetDomain) {
          const sibId = `sibling-${sibling}`;
          addNode({
            id: sibId,
            label: sibling,
            subLabel: 'Sibling Infrastructure (crt.sh)',
            type: 'sibling',
            riskLevel: 'suspicious'
          });
          addEdge({
            id: `e-${sslId}-${sibId}`,
            source: sslId,
            target: sibId,
            label: 'Co-Issued SSL SubjectAltName',
            type: 'shared_ssl'
          });
        }
      });
    }
  }

  // 4. Add Favicon Impersonation Node
  if (params.matchedBrand && params.isFaviconSpoofed) {
    const favId = `fav-${params.faviconHash}`;
    addNode({
      id: favId,
      label: `Spoofed: ${params.matchedBrand}`,
      subLabel: `MurmurHash3: ${params.faviconHash}`,
      type: 'favicon',
      riskLevel: 'malicious'
    });
    addEdge({
      id: `e-${targetId}-${favId}`,
      source: targetId,
      target: favId,
      label: 'Cloned Visual Asset Match',
      type: 'asset_clone'
    });
  }

  // 5. Add Cloudflare Origin Leak Node (if unmasked)
  if (params.leakedOriginIp) {
    const leakId = `origin-${params.leakedOriginIp}`;
    addNode({
      id: leakId,
      label: `Origin IP: ${params.leakedOriginIp}`,
      subLabel: 'Unmasked Behind Cloudflare',
      type: 'origin_leak',
      riskLevel: 'malicious'
    });
    addEdge({
      id: `e-${targetId}-${leakId}`,
      source: targetId,
      target: leakId,
      label: 'DNS MX / SPF Origin Leak',
      type: 'unmasked_origin'
    });
  }

  // 6. Add Phishing Form Exfiltration Node
  if (params.formActions && params.formActions.length > 0) {
    params.formActions.slice(0, 2).forEach((act, idx) => {
      const actId = `form-${idx}-${act.substring(0, 20)}`;
      addNode({
        id: actId,
        label: `POST: ${act}`,
        subLabel: 'Credential Harvesting Endpoint',
        type: 'form_post',
        riskLevel: 'malicious'
      });
      addEdge({
        id: `e-${targetId}-${actId}`,
        source: targetId,
        target: actId,
        label: 'Harvested Credential POST',
        type: 'data_exfiltration'
      });
    });
  }

  return {
    nodes,
    edges,
    summary: {
      totalNodes: nodes.length,
      totalEdges: edges.length,
      threatClusterSize: nodes.filter(n => n.riskLevel === 'malicious' || n.riskLevel === 'suspicious').length
    }
  };
}
