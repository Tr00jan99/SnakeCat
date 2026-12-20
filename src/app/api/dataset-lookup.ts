import fs from 'fs';
import path from 'path';

export interface FinancialDatasetRecord {
  id: string;
  label: 'phishing' | 'benign';
  sector: string;
  target_brand: string;
  delivery_vector: string;
  domain: string;
  sanitized_url: string;
  raw_url: string;
  source_feed: string;
  ct_log_timestamp: string;
  infrastructure: {
    resolved_ip: string;
    asn: string;
    tls_issuer: string;
    tls_serial: string;
    nameservers: string[];
    favicon_mmh3: number;
    dom_template_sha256: string;
  };
  ground_truth_cluster: string;
  risk_score: number;
}

let cachedRecords: FinancialDatasetRecord[] | null = null;

function loadRecords(): FinancialDatasetRecord[] {
  if (cachedRecords) return cachedRecords;
  try {
    const filePath = path.join(process.cwd(), 'dataset', 'malaysian_financial_phishing_dataset.json');
    if (!fs.existsSync(filePath)) return [];
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
    cachedRecords = raw.records || [];
    return cachedRecords!;
  } catch {
    return [];
  }
}

export function extractCleanHostname(input: string): string {
  let clean = input.trim().replace(/^hxxps?:\/\//i, 'https://').replace(/\[\.\]/g, '.');
  try {
    if (!/^https?:\/\//i.test(clean)) clean = 'https://' + clean;
    clean = new URL(clean).hostname;
  } catch {
    const m = clean.match(/^(?:https?:\/\/)?(?:www\.)?([^\/\?#:]+)/i);
    if (m) clean = m[1];
  }
  return clean.toLowerCase().replace(/^www\./, '');
}

export function findDatasetMatch(targetInput: string): {
  record: FinancialDatasetRecord | null;
  correlatedSiblings: FinancialDatasetRecord[];
} {
  const records = loadRecords();
  const host = extractCleanHostname(targetInput);

  const exact = records.find(
    (r) => r.domain.toLowerCase() === host || r.domain.toLowerCase() === `www.${host}`
  );

  if (!exact) {
    return { record: null, correlatedSiblings: [] };
  }

  if (exact.label === 'benign') {
    return { record: exact, correlatedSiblings: [] };
  }

  // Find co-hosted / shared-certificate phishing domains from the same financial syndicate cluster
  const siblings = records
    .filter(
      (r) =>
        r.id !== exact.id &&
        r.label === 'phishing' &&
        (r.infrastructure.tls_serial === exact.infrastructure.tls_serial ||
          r.infrastructure.resolved_ip === exact.infrastructure.resolved_ip ||
          r.ground_truth_cluster === exact.ground_truth_cluster)
    )
    .slice(0, 8);

  return { record: exact, correlatedSiblings: siblings };
}
