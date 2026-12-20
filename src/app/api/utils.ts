import { NextResponse } from 'next/server';
import dns from 'dns';

export function formatVtResponse(vtData: any) {
    const attributes = vtData.attributes;
    const stats = attributes.last_analysis_stats || attributes.stats;
    const vendors = attributes.last_analysis_results || attributes.results;
    const maliciousCount = stats?.malicious || 0;
    const totalCount = (stats?.malicious || 0) + (stats?.suspicious || 0) + (stats?.undetected || 0) + (stats?.harmless || 0);

    const details = {
      meaningful_name: attributes.meaningful_name || attributes.title || null,
      sha256: attributes.sha256 || null,
      md5: attributes.md5 || null,
      sha1: attributes.sha1 || null,
      size: attributes.size || null,
      ssdeep: attributes.ssdeep || null,
      tlsh: attributes.tlsh || null,
      type_description: attributes.type_description || null,
      magic: attributes.magic || null,
      trid: attributes.trid || [],
      tags: attributes.tags || [],
      votes: attributes.total_votes || null,
      names: attributes.names || [],
      first_submission_date: attributes.first_submission_date || null,
      last_submission_date: attributes.last_submission_date || null,
      last_analysis_date: attributes.last_analysis_date || null,
      first_seen_itw_date: attributes.first_seen_itw_date || null
    };

    const status = maliciousCount > 0 ? 'malicious' : 'safe';
    const message = maliciousCount > 0 
      ? 'This target has been flagged by multiple threat intelligence engines.' 
      : 'No threats detected. The target appears clean based on current global threat intelligence feeds.';

    return {
      status,
      message,
      stats: { malicious: maliciousCount, total: totalCount },
      vendors: vendors,
      details: details
    };
}

export function isPrivateIp(ip: string): boolean {
  if (ip === 'localhost') return true;
  
  const parts = ip.split('.').map(Number);
  if (parts.length === 4 && !parts.some(isNaN)) {
    const [p0, p1] = parts;
    if (p0 === 127) return true;
    if (p0 === 10) return true;
    if (p0 === 172 && p1 >= 16 && p1 <= 31) return true;
    if (p0 === 192 && p1 === 168) return true;
    if (p0 === 169 && p1 === 254) return true;
    if (p0 === 0) return true;
  }
  
  if (ip === '::1' || ip === '::' || ip.startsWith('fe80:') || ip.startsWith('fc00:') || ip.startsWith('fd00:')) {
    return true;
  }
  
  return false;
}

export async function resolveHostIp(hostname: string): Promise<string | null> {
  try {
    const result = await dns.promises.lookup(hostname);
    return result.address;
  } catch {
    return null;
  }
}

export async function resolveRedirects(initialUrl: string): Promise<{ finalUrl: string, chain: string[] }> {
  let currentUrl = initialUrl;
  const chain: string[] = [initialUrl];
  let hops = 0;
  const maxHops = 5;

  while (hops < maxHops) {
    try {
      let urlToCheck = currentUrl;
      if (!urlToCheck.startsWith('http://') && !urlToCheck.startsWith('https://')) {
        urlToCheck = 'https://' + urlToCheck;
      }
      const parsedUrl = new URL(urlToCheck);
      
      // DNS resolution & SSRF check
      const ip = await resolveHostIp(parsedUrl.hostname);
      if (!ip || isPrivateIp(ip)) {
        break;
      }

      const res = await fetch(sanitizeOutboundUrl(urlToCheck), {
        method: 'HEAD',
        redirect: 'manual',
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SnakeCat/1.0'
        },
        signal: AbortSignal.timeout(3000)
      });

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (location) {
          const nextUrl = new URL(location, urlToCheck).toString();
          if (nextUrl === urlToCheck || chain.includes(nextUrl)) {
            break;
          }
          currentUrl = nextUrl;
          chain.push(currentUrl);
          hops++;
          continue;
        }
      }
      break;
    } catch (err) {
      try {
        let urlToCheck = currentUrl;
        if (!urlToCheck.startsWith('http://') && !urlToCheck.startsWith('https://')) {
          urlToCheck = 'https://' + urlToCheck;
        }
        const parsedUrl = new URL(urlToCheck);
        const ip = await resolveHostIp(parsedUrl.hostname);
        if (!ip || isPrivateIp(ip)) break;

        const res = await fetch(sanitizeOutboundUrl(urlToCheck), {
          method: 'GET',
          redirect: 'manual',
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SnakeCat/1.0'
          },
          signal: AbortSignal.timeout(3000)
        });

        if (res.status >= 300 && res.status < 400) {
          const location = res.headers.get('location');
          if (location) {
            const nextUrl = new URL(location, urlToCheck).toString();
            if (nextUrl === urlToCheck || chain.includes(nextUrl)) {
              break;
            }
            currentUrl = nextUrl;
            chain.push(currentUrl);
            hops++;
            continue;
          }
        }
      } catch {
        // Ignore
      }
      break;
    }
  }

  return {
    finalUrl: currentUrl,
    chain
  };
}

export function sanitizeOutboundUrl(url: string): string {
  if (!url) return '';
  try {
    const parsed = new URL(url);
    const protocol = parsed.protocol;
    const hostname = parsed.hostname;
    const port = parsed.port ? `:${parsed.port}` : '';
    const pathname = parsed.pathname;
    const search = parsed.search;

    if (protocol !== 'http:' && protocol !== 'https:') {
      return 'about:blank';
    }

    if (!/^[a-zA-Z0-9\.\-\[\]\:]+$/.test(hostname)) {
      return 'about:blank';
    }

    const cleanProtocol = reconstructString(protocol);
    const cleanHost = reconstructString(hostname);
    const cleanPort = reconstructString(port);
    const cleanPath = reconstructString(pathname);
    const cleanSearch = reconstructString(search);

    return `${cleanProtocol}//${cleanHost}${cleanPort}${cleanPath}${cleanSearch}`;
  } catch {
    return 'about:blank';
  }
}

function reconstructString(str: string): string {
  let clean = '';
  for (let i = 0; i < str.length; i++) {
    clean += String.fromCharCode(str.charCodeAt(i));
  }
  return clean;
}
