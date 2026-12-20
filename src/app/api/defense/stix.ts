import crypto from 'crypto';

export interface StixBundle {
  type: 'bundle';
  id: string;
  objects: any[];
}

export function generateStix21Bundle(params: {
  targetDomain: string;
  targetUrl: string;
  ip?: string;
  asn?: string;
  tlsSerial?: string;
  faviconHash?: number;
  clusterId?: string;
  riskScore?: number;
  brandImpersonated?: string;
  domSha256?: string;
}): StixBundle {
  const now = new Date().toISOString();
  const bundleId = `bundle--${crypto.randomUUID()}`;
  const identityId = `identity--${crypto.randomUUID()}`;
  const indicatorId = `indicator--${crypto.randomUUID()}`;
  const infrastructureId = `infrastructure--${crypto.randomUUID()}`;
  const relationshipId = `relationship--${crypto.randomUUID()}`;

  const objects: any[] = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: identityId,
      created: now,
      modified: now,
      name: 'SnakeCat Malaysian Financial CTI Platform',
      identity_class: 'system',
      sectors: ['financial-services']
    },
    {
      type: 'indicator',
      spec_version: '2.1',
      id: indicatorId,
      created_by_ref: identityId,
      created: now,
      modified: now,
      name: `Financial Phishing Domain: ${params.targetDomain}`,
      description: `Malaysian financial sector phishing indicator${params.brandImpersonated ? ` impersonating ${params.brandImpersonated}` : ''}${params.clusterId ? ` [Cluster: ${params.clusterId}]` : ''}.`,
      indicator_types: ['malicious-activity', 'attribution'],
      pattern: `[domain-name:value = '${params.targetDomain}']`,
      pattern_type: 'stix',
      valid_from: now,
      confidence: params.riskScore ?? 92,
      labels: ['financial-phishing', 'malaysia-cti', ...(params.brandImpersonated ? [params.brandImpersonated.toLowerCase()] : [])]
    },
    {
      type: 'infrastructure',
      spec_version: '2.1',
      id: infrastructureId,
      created_by_ref: identityId,
      created: now,
      modified: now,
      name: `Adversary Hosting Cluster: ${params.ip || params.targetDomain}`,
      description: `Correlated hosting asset. IP: ${params.ip || 'Unresolved'} | ASN: ${params.asn || 'N/A'} | TLS Serial: ${params.tlsSerial || 'N/A'} | Favicon mmh3: ${params.faviconHash ?? 'N/A'}.`,
      infrastructure_types: ['phishing', 'hosting-target-lists']
    },
    {
      type: 'relationship',
      spec_version: '2.1',
      id: relationshipId,
      created: now,
      modified: now,
      relationship_type: 'indicates',
      source_ref: indicatorId,
      target_ref: infrastructureId
    }
  ];

  return {
    type: 'bundle',
    id: bundleId,
    objects
  };
}

export function generateMispEvent(params: {
  targetDomain: string;
  targetUrl: string;
  ip?: string;
  asn?: string;
  tlsSerial?: string;
  faviconHash?: number;
  clusterId?: string;
  riskScore?: number;
  brandImpersonated?: string;
  siblings?: string[];
}) {
  const today = new Date().toISOString().slice(0, 10);
  const attributes: any[] = [
    {
      type: 'domain',
      category: 'Network activity',
      to_ids: true,
      value: params.targetDomain,
      comment: `Investigated Malaysian financial lookalike domain${params.brandImpersonated ? ` targeting ${params.brandImpersonated}` : ''}`
    },
    {
      type: 'url',
      category: 'Network activity',
      to_ids: true,
      value: params.targetUrl,
      comment: 'Full phishing landing URL'
    }
  ];

  if (params.ip && !params.ip.includes('NXDOMAIN')) {
    attributes.push({
      type: 'ip-dst',
      category: 'Network activity',
      to_ids: true,
      value: params.ip,
      comment: `Shared hosting IP (${params.asn || 'ASN N/A'})`
    });
  }

  if (params.tlsSerial && params.tlsSerial !== 'N/A') {
    attributes.push({
      type: 'x509-fingerprint-sha1',
      category: 'Network activity',
      to_ids: false,
      value: params.tlsSerial,
      comment: 'TLS certificate serial fingerprint'
    });
  }

  if (params.faviconHash !== undefined) {
    attributes.push({
      type: 'other',
      category: 'External analysis',
      to_ids: false,
      value: `http.favicon.hash:${params.faviconHash}`,
      comment: 'Favicon MurmurHash3 brand signature'
    });
  }

  if (params.siblings && params.siblings.length > 0) {
    params.siblings.slice(0, 5).forEach((sib) => {
      attributes.push({
        type: 'domain',
        category: 'Network activity',
        to_ids: true,
        value: sib,
        comment: `Correlated co-hosted campaign sibling (${params.clusterId || 'Shared Infrastructure'})`
      });
    });
  }

  return {
    Event: {
      uuid: crypto.randomUUID(),
      info: `SnakeCat Financial CTI: ${params.brandImpersonated || 'Malaysian Financial'} Phishing Cluster (${params.targetDomain})`,
      date: today,
      threat_level_id: (params.riskScore ?? 90) >= 75 ? '1' : '2',
      analysis: '2',
      distribution: '1',
      Orgc: {
        name: 'SnakeCat Financial Threat Intelligence',
        uuid: 'a8f4c912-3b7e-4d20-9c15-7e2f9104b8c1'
      },
      Tag: [
        { name: 'tlp:amber' },
        { name: 'sector:financial' },
        { name: 'country:MY' },
        ...(params.clusterId ? [{ name: `snakecat:cluster="${params.clusterId}"` }] : [])
      ],
      Attribute: attributes
    }
  };
}
