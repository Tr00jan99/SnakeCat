import dns from 'dns';
import tls from 'tls';
import crypto from 'crypto';
import { sanitizeOutboundUrl, resolveHostIp, isPrivateIp } from '../utils';

export interface ReconResult {
  isOnline: boolean;
  statusCode?: number;
  finalUrl?: string;
  domSha256?: string;
  hasPhishingForm: boolean;
  formActions: string[];
  harvestedInputs: string[];
  tlsInfo?: {
    issuer: string;
    subject: string;
    serialNumber: string;
    validFrom: string;
    validTo: string;
    san: string[];
  };
  cloudflareDetected: boolean;
  leakedOriginIp?: string;
  leakVector?: string;
  dnsMxRecords: { exchange: string; priority: number; resolvedIp?: string }[];
  dnsSpfIp4s: string[];
  responseHeaders: Record<string, string>;
}

// Well-known Cloudflare IP ranges
function isCloudflareIp(ip: string): boolean {
  if (!ip) return false;
  const cfPrefixes = [
    '173.245.', '103.21.', '103.22.', '103.31.', '141.101.',
    '108.162.', '190.93.', '188.114.', '197.234.', '198.41.',
    '104.16.', '104.17.', '104.18.', '104.19.', '104.20.', '104.21.',
    '104.22.', '104.23.', '104.24.', '104.25.', '104.26.', '104.27.',
    '172.64.', '172.65.', '172.66.', '172.67.', '172.68.', '172.69.', '172.70.', '172.71.'
  ];
  return cfPrefixes.some(prefix => ip.startsWith(prefix));
}

export async function performAdvancedRecon(targetUrl: string): Promise<ReconResult> {
  const result: ReconResult = {
    isOnline: false,
    hasPhishingForm: false,
    formActions: [],
    harvestedInputs: [],
    cloudflareDetected: false,
    dnsMxRecords: [],
    dnsSpfIp4s: [],
    responseHeaders: {}
  };

  let hostname = targetUrl;
  try {
    if (!/^https?:\/\//i.test(hostname)) {
      hostname = 'http://' + hostname;
    }
    const parsed = new URL(hostname);
    hostname = parsed.hostname;
  } catch {
    const match = hostname.match(/^(?:https?:\/\/)?(?:www\.)?([^\/\?#:]+)/i);
    if (match) hostname = match[1];
  }
  hostname = hostname.toLowerCase().replace(/^www\./, '');

  if (!hostname || hostname === 'localhost' || hostname.endsWith('.local')) {
    return result;
  }

  // 1. Resolve Primary Host IP and check for Cloudflare proxying
  const primaryIp = await resolveHostIp(hostname);
  if (primaryIp && isCloudflareIp(primaryIp)) {
    result.cloudflareDetected = true;
  }

  // 2. Unmasking Cloudflare Origin IP via DNS MX and SPF leaks
  try {
    const mxList = await dns.promises.resolveMx(hostname);
    if (mxList && mxList.length > 0) {
      for (const mx of mxList) {
        let mxIp: string | undefined = undefined;
        try {
          const resolved = await dns.promises.resolve4(mx.exchange);
          if (resolved && resolved.length > 0) {
            mxIp = resolved[0];
          }
        } catch {}

        result.dnsMxRecords.push({
          exchange: mx.exchange,
          priority: mx.priority,
          resolvedIp: mxIp
        });

        // If host is masked by Cloudflare but MX points to a direct host, we found the Origin IP!
        if (result.cloudflareDetected && mxIp && !isCloudflareIp(mxIp) && !isPrivateIp(mxIp)) {
          if (!result.leakedOriginIp) {
            result.leakedOriginIp = mxIp;
            result.leakVector = `DNS MX Leak via Mail Exchange (${mx.exchange})`;
          }
        }
      }
    }
  } catch {}

  // 3. Scan SPF TXT records for origin server IP declarations
  try {
    const txtRecords = await dns.promises.resolveTxt(hostname);
    for (const txtGroup of txtRecords) {
      const txt = txtGroup.join(' ');
      if (txt.includes('v=spf1')) {
        const ipMatches = txt.match(/ip4:([0-9\.\/]+)/g);
        if (ipMatches) {
          for (const m of ipMatches) {
            const rawIp = m.replace('ip4:', '').split('/')[0];
            if (!isPrivateIp(rawIp)) {
              result.dnsSpfIp4s.push(rawIp);
              if (result.cloudflareDetected && !isCloudflareIp(rawIp) && !result.leakedOriginIp) {
                result.leakedOriginIp = rawIp;
                result.leakVector = `DNS SPF Record Leak (v=spf1 ip4:${rawIp})`;
              }
            }
          }
        }
      }
    }
  } catch {}

  // 4. Anti-Bot Cloaking Fetcher (Simulating Malaysian Mobile User)
  const fullTarget = /^https?:\/\//i.test(targetUrl) ? targetUrl : `https://${targetUrl}`;
  try {
    const fetchHeaders = {
      'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1',
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
      'Accept-Language': 'ms-MY,ms;q=0.9,en-US;q=0.8,en;q=0.7',
      'Sec-Ch-Ua-Mobile': '?1',
      'Sec-Ch-Ua-Platform': '"iOS"',
      'Upgrade-Insecure-Requests': '1',
      'Cache-Control': 'no-cache'
    };

    const res = await fetch(sanitizeOutboundUrl(fullTarget), {
      method: 'GET',
      headers: fetchHeaders,
      redirect: 'follow',
      signal: AbortSignal.timeout(4500)
    });

    result.isOnline = true;
    result.statusCode = res.status;
    result.finalUrl = res.url;

    res.headers.forEach((val, key) => {
      result.responseHeaders[key.toLowerCase()] = val;
    });

    const html = await res.text();

    // Compute Cryptographic SHA-256 of HTML DOM for legal evidence
    result.domSha256 = crypto.createHash('sha256').update(html).digest('hex');

    // Parse Phishing Form Action & Credential Harvesting Inputs
    const formRegex = /<form[^>]+action=["']?([^"'>\s]+)[^>]*>/gi;
    let formMatch;
    while ((formMatch = formRegex.exec(html)) !== null) {
      result.hasPhishingForm = true;
      const act = formMatch[1];
      if (act && !result.formActions.includes(act)) {
        result.formActions.push(act);
      }
    }

    const inputRegex = /<input[^>]+name=["']?([^"'>\s]+)[^>]*>/gi;
    let inputMatch;
    const sensitiveKeywords = ['pass', 'pwd', 'user', 'login', 'tac', 'otp', 'ic', 'nric', 'card', 'cvv', 'phone'];
    while ((inputMatch = inputRegex.exec(html)) !== null) {
      const fieldName = inputMatch[1].toLowerCase();
      if (sensitiveKeywords.some(k => fieldName.includes(k))) {
        result.hasPhishingForm = true;
        if (!result.harvestedInputs.includes(inputMatch[1])) {
          result.harvestedInputs.push(inputMatch[1]);
        }
      }
    }
  } catch (err) {
    // If https failed, try http fallback
    if (fullTarget.startsWith('https://')) {
      try {
        const httpTarget = fullTarget.replace('https://', 'http://');
        const res = await fetch(sanitizeOutboundUrl(httpTarget), {
          method: 'GET',
          headers: {
            'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1',
            'Accept-Language': 'ms-MY,ms;q=0.9,en;q=0.8'
          },
          signal: AbortSignal.timeout(4000)
        });
        result.isOnline = true;
        result.statusCode = res.status;
        result.finalUrl = res.url;
      } catch {}
    }
  }

  // 5. Connect raw TLS Socket to inspect certificate & SNI
  try {
    const tlsPromise = new Promise<{
      issuer: string;
      subject: string;
      serialNumber: string;
      validFrom: string;
      validTo: string;
      san: string[];
    }>((resolve, reject) => {
      const socket = tls.connect(
        {
          host: hostname,
          port: 443,
          servername: hostname,
          rejectUnauthorized: false
        },
        () => {
          const cert = socket.getPeerCertificate(true);
          socket.destroy();
          if (cert && cert.subject) {
            const sanArray: string[] = [];
            if (cert.subjectaltname) {
              cert.subjectaltname.split(',').forEach(item => {
                const clean = item.replace(/^DNS:/i, '').trim();
                if (clean) sanArray.push(clean);
              });
            }
            const rawIssuer = cert.issuer?.O || cert.issuer?.CN || 'Unknown CA';
            const issuerStr = Array.isArray(rawIssuer) ? rawIssuer.join(', ') : String(rawIssuer);

            const rawSubject = cert.subject?.CN || hostname;
            const subjectStr = Array.isArray(rawSubject) ? rawSubject.join(', ') : String(rawSubject);

            resolve({
              issuer: issuerStr,
              subject: subjectStr,
              serialNumber: cert.serialNumber || 'N/A',
              validFrom: cert.valid_from || '',
              validTo: cert.valid_to || '',
              san: sanArray
            });
          } else {
            reject(new Error('No peer certificate found'));
          }
        }
      );
      socket.setTimeout(3500, () => {
        socket.destroy();
        reject(new Error('TLS Handshake Timeout'));
      });
      socket.on('error', err => {
        reject(err);
      });
    });

    const certData = await tlsPromise;
    result.tlsInfo = certData;
  } catch {}

  return result;
}
