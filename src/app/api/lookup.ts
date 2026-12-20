import dns from 'dns';
import { resolveHostIp, isPrivateIp, sanitizeOutboundUrl } from './utils';

export interface LookupData {
  status?: 'online' | 'offline';
  ip?: string;
  country?: string;
  countryCode?: string;
  city?: string;
  isp?: string;
  asn?: string;
  registrar?: string;
  creationDate?: number; // Unix timestamp
  expirationDate?: number; // Unix timestamp
  whois?: string; // Raw WHOIS record text
  dnsRecords?: { type: string; value: string }[]; // DNS records resolved on the fly
}

export async function performTargetLookup(urlStr: string, apiKey?: string): Promise<LookupData | null> {
  try {
    // 1. Extract hostname
    let hostname = urlStr;
    try {
      if (!/^https?:\/\//i.test(hostname)) {
        hostname = 'http://' + hostname;
      }
      const parsed = new URL(hostname);
      hostname = parsed.hostname;
    } catch {
      // If parsing fails, clean it using regex fallback
      const match = hostname.match(/^(?:https?:\/\/)?(?:www\.)?([^\/\?#:]+)/i);
      if (match) {
        hostname = match[1];
      }
    }

    hostname = hostname.toLowerCase();
    if (hostname.startsWith('www.')) {
      hostname = hostname.substring(4);
    }

    // Basic sanity checks to avoid querying localhost or internal names
    if (!hostname || hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.test')) {
      return null;
    }

    const data: LookupData = {
      status: 'offline',
      ip: 'NXDOMAIN / Unresolved'
    };

    // 2. Resolve Host IP
    const resolvedIp = await resolveHostIp(hostname);
    if (resolvedIp && !isPrivateIp(resolvedIp)) {
      data.ip = resolvedIp;
      data.status = 'online';
      
      // 3. Query Geo-IP info via ip-api.com
      try {
        const geoRes = await fetch(sanitizeOutboundUrl(`http://ip-api.com/json/${resolvedIp}`), {
          signal: AbortSignal.timeout(3000)
        });
        const geoJson = await geoRes.json();
        if (geoJson && geoJson.status === 'success') {
          data.country = geoJson.country;
          data.countryCode = geoJson.countryCode;
          data.city = geoJson.city;
          data.isp = geoJson.isp;
          data.asn = geoJson.as;
        }
      } catch (e) {
        console.error("Geo-IP lookup failed:", e);
      }

      // 3b. Resolve Detailed DNS Records (nslookup)
      const dnsRecords: { type: string; value: string }[] = [];
      dnsRecords.push({ type: 'A', value: resolvedIp });
      
      try {
        const mxRecords = await dns.promises.resolveMx(hostname);
        if (mxRecords && mxRecords.length > 0) {
          mxRecords.forEach(mx => {
            dnsRecords.push({ type: 'MX', value: `${mx.exchange} (Priority: ${mx.priority})` });
          });
        }
      } catch {}

      try {
        const nsRecords = await dns.promises.resolveNs(hostname);
        if (nsRecords && nsRecords.length > 0) {
          nsRecords.forEach(ns => {
            dnsRecords.push({ type: 'NS', value: ns });
          });
        }
      } catch {}

      try {
        const txtRecords = await dns.promises.resolveTxt(hostname);
        if (txtRecords && txtRecords.length > 0) {
          txtRecords.forEach(txtArray => {
            dnsRecords.push({ type: 'TXT', value: txtArray.join(' ') });
          });
        }
      } catch {}

      if (dnsRecords.length > 0) {
        data.dnsRecords = dnsRecords;
      }
    }

    // 4. Query Whois details via VirusTotal domains API (always run even if DNS fails)
    if (apiKey) {
      try {
        const vtDomainUrl = `https://www.virustotal.com/api/v3/domains/${hostname}`;
        const vtRes = await fetch(sanitizeOutboundUrl(vtDomainUrl), {
          method: 'GET',
          headers: {
            accept: 'application/json',
            'x-apikey': apiKey
          },
          signal: AbortSignal.timeout(4000)
        });
        const vtJson = await vtRes.json();
        
        if (vtJson && vtJson.data && vtJson.data.attributes) {
          const attr = vtJson.data.attributes;
          if (attr.registrar) {
            data.registrar = attr.registrar;
          }
          if (attr.creation_date) {
            data.creationDate = attr.creation_date;
          }
          if (attr.expiration_date) {
            data.expirationDate = attr.expiration_date;
          }
          if (attr.whois) {
            data.whois = attr.whois;
          }
        }
      } catch (e) {
        console.error("VT Domain WHOIS lookup failed:", e);
      }
    }

    return data;
  } catch (error) {
    console.error("Target lookup routine error:", error);
    return null;
  }
}
