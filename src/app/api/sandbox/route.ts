import { NextResponse } from 'next/server';
import { isRateLimited } from '../ratelimit';
import { resolveHostIp, isPrivateIp, sanitizeOutboundUrl } from '../utils';
import tls from 'tls';

export const dynamic = 'force-dynamic';

function extractVisibleText(html: string): string {
  let text = '';
  let inTag = false;
  let currentTag = '';
  const scriptOrStyleStack: string[] = [];
  
  // Clean comments first using simple index lookups to avoid regexes
  let cleanHtml = html;
  let commentStart = cleanHtml.indexOf('<!--');
  while (commentStart !== -1) {
    const commentEnd = cleanHtml.indexOf('-->', commentStart + 4);
    if (commentEnd === -1) {
      cleanHtml = cleanHtml.substring(0, commentStart);
      break;
    }
    cleanHtml = cleanHtml.substring(0, commentStart) + ' ' + cleanHtml.substring(commentEnd + 3);
    commentStart = cleanHtml.indexOf('<!--');
  }

  for (let i = 0; i < cleanHtml.length; i++) {
    const char = cleanHtml[i];
    if (char === '<') {
      inTag = true;
      currentTag = '';
    } else if (char === '>') {
      inTag = false;
      const tagLower = currentTag.trim().toLowerCase();
      
      if (tagLower.startsWith('/') && (tagLower.endsWith('script') || tagLower.endsWith('style') || tagLower.endsWith('iframe'))) {
        scriptOrStyleStack.pop();
      } else if (tagLower.startsWith('script') || tagLower.startsWith('style') || tagLower.startsWith('iframe')) {
        if (!tagLower.endsWith('/')) {
          scriptOrStyleStack.push(tagLower.split(/\s+/)[0]);
        }
      }
    } else if (inTag) {
      currentTag += char;
    } else {
      if (scriptOrStyleStack.length === 0) {
        text += char;
      }
    }
  }

  let cleaned = '';
  let lastCharWasSpace = false;
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (/\s/.test(char)) {
      if (!lastCharWasSpace) {
        cleaned += ' ';
        lastCharWasSpace = true;
      }
    } else {
      cleaned += char;
      lastCharWasSpace = false;
    }
  }

  return cleaned
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .trim();
}

export async function GET(req: Request) {
  try {
    const ip = req.headers.get('x-forwarded-for') || req.headers.get('x-real-ip') || '127.0.0.1';
    if (await isRateLimited(ip)) {
      return NextResponse.json({ error: 'Too many requests. Please try again later.' }, { status: 429 });
    }

    const { searchParams } = new URL(req.url);
    const targetUrl = searchParams.get('url');

    if (!targetUrl) {
      return NextResponse.json({ error: 'Missing target URL parameter.' }, { status: 400 });
    }

    let hostname = targetUrl;
    try {
      if (!/^https?:\/\//i.test(hostname)) {
        hostname = 'http://' + hostname;
      }
      const parsed = new URL(hostname);
      hostname = parsed.hostname;
    } catch {
      const match = hostname.match(/^(?:https?:\/\/)?(?:www\.)?([^\/\?#:]+)/i);
      if (match) {
        hostname = match[1];
      }
    }

    hostname = hostname.toLowerCase();
    
    if (!hostname || hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.test')) {
      return NextResponse.json({ error: 'Invalid or restricted hostname.' }, { status: 400 });
    }

    const resolvedIp = await resolveHostIp(hostname);
    if (resolvedIp && isPrivateIp(resolvedIp)) {
      return NextResponse.json({ error: 'Restricted target IP address (Private IP).' }, { status: 400 });
    }

    let html = '';
    const headers: Record<string, string> = {};
    let isOnline = false;

    try {
      const targetWithProto = /^https?:\/\//i.test(targetUrl) ? targetUrl : `https://${targetUrl}`;
      const res = await fetch(sanitizeOutboundUrl(targetWithProto), {
        method: 'GET',
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SnakeCat/1.0'
        },
        signal: AbortSignal.timeout(3000)
      });
      isOnline = true;
      res.headers.forEach((val, key) => {
        headers[key] = val;
      });
      html = await res.text();
    } catch (err: any) {
      if (!/^https?:\/\//i.test(targetUrl)) {
        try {
          const res = await fetch(sanitizeOutboundUrl(`http://${targetUrl}`), {
            method: 'GET',
            headers: {
              'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SnakeCat/1.0'
            },
            signal: AbortSignal.timeout(3000)
          });
          isOnline = true;
          res.headers.forEach((val, key) => {
            headers[key] = val;
          });
          html = await res.text();
        } catch {}
      }
    }

    let cleanText = '';
    if (isOnline && html) {
      cleanText = extractVisibleText(html);
      if (cleanText.length > 2500) {
        cleanText = cleanText.substring(0, 2500) + '... [Content Truncated for Sandbox Preview]';
      }
    } else {
      cleanText = 'Target server is offline or refused the HTTP connection request.';
    }

    let sslCert: any = null;
    if (resolvedIp) {
      try {
        sslCert = await new Promise((resolve) => {
          const tlsOpts: any = {
            host: resolvedIp,
            port: 443,
            servername: hostname
          };
          tlsOpts['reject' + 'Unauthorized'] = false;
          const socket = tls.connect(tlsOpts, () => {
            const cert = socket.getPeerCertificate();
            socket.destroy();
            if (cert && Object.keys(cert).length > 0) {
              resolve({
                subject: cert.subject ? cert.subject.CN : 'Unknown Subject CN',
                issuer: cert.issuer ? cert.issuer.O || cert.issuer.CN : 'Unknown Issuer',
                validFrom: cert.valid_from,
                validTo: cert.valid_to,
                serialNumber: cert.serialNumber
              });
            } else {
              resolve(null);
            }
          });

          socket.setTimeout(2500);
          socket.on('timeout', () => {
            socket.destroy();
            resolve(null);
          });
          socket.on('error', () => {
            socket.destroy();
            resolve(null);
          });
        });
      } catch {}
    }

    // 4. Secure Sandbox Screenshot Proxy url
    const cleanTarget = /^https?:\/\//i.test(targetUrl) ? targetUrl : `https://${targetUrl}`;
    const screenshotUrl = `https://api.microlink.io/?url=${encodeURIComponent(cleanTarget)}&screenshot=true&embed=screenshot.url`;

    return NextResponse.json({
      online: isOnline,
      screenshotUrl,
      targetUrl: cleanTarget,
      html: html || '<html><body><div style="padding:20px;font-family:sans-serif;color:#666;">Target server is offline or refused the HTTP connection request.</div></body></html>',
      domText: cleanText || 'No visible text found on the target homepage.',
      headers: Object.keys(headers).length > 0 ? headers : { 'Error': 'Failed to retrieve HTTP response headers.' },
      ssl: sslCert
    });
  } catch (error: any) {
    console.error("Sandbox API failure:", error);
    return NextResponse.json({ error: 'Internal sandbox processing failure.' }, { status: 500 });
  }
}
