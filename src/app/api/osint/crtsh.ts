import { sanitizeOutboundUrl } from '../utils';

export interface CrtShEntry {
  subdomain: string;
  loggedAt: string;
  issuerName: string;
}

export interface CrtShResult {
  totalDiscovered: number;
  subdomains: string[];
  entries: CrtShEntry[];
  error?: string;
}

export async function fetchCertificateTransparency(domain: string): Promise<CrtShResult> {
  const cleanDomain = domain.toLowerCase().replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0].split(':')[0];
  const result: CrtShResult = {
    totalDiscovered: 0,
    subdomains: [],
    entries: []
  };

  if (!cleanDomain || cleanDomain.includes('localhost') || cleanDomain.endsWith('.local')) {
    return result;
  }

  try {
    const crtUrl = `https://crt.sh/?q=%.${encodeURIComponent(cleanDomain)}&output=json`;
    const res = await fetch(sanitizeOutboundUrl(crtUrl), {
      method: 'GET',
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)',
        'Accept': 'application/json'
      },
      signal: AbortSignal.timeout(5000)
    });

    if (!res.ok) {
      result.error = `crt.sh returned status ${res.status}`;
      return result;
    }

    const json = await res.json();
    if (Array.isArray(json)) {
      const uniqueSubs = new Set<string>();

      for (const item of json) {
        const nameValue = item.name_value;
        if (!nameValue) continue;

        // name_value can contain multiple hostnames separated by newlines
        const names = nameValue.split('\n');
        for (let name of names) {
          name = name.trim().toLowerCase();
          if (name.startsWith('*.')) {
            name = name.substring(2);
          }
          if (name && !uniqueSubs.has(name)) {
            uniqueSubs.add(name);
            result.entries.push({
              subdomain: name,
              loggedAt: item.entry_timestamp || '',
              issuerName: item.issuer_name || 'Unknown CA'
            });
          }
        }
      }

      result.subdomains = Array.from(uniqueSubs).slice(0, 50); // Keep top 50 unique subdomains
      result.totalDiscovered = uniqueSubs.size;
    }
  } catch (err: any) {
    result.error = err.message || 'Failed to query Certificate Transparency logs';
  }

  return result;
}
