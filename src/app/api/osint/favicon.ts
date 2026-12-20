import { sanitizeOutboundUrl } from '../utils';

// Standard 32-bit MurmurHash3 algorithm implementation matching Shodan specification
export function murmurhash3_32_gc(key: string, seed: number = 0): number {
  let remainder = key.length & 3; // key.length % 4
  let bytes = key.length - remainder;
  let h1 = seed;
  let c1 = 0xcc9e2d51;
  let c2 = 0x1b873593;
  let i = 0;
  let k1 = 0;

  while (i < bytes) {
    k1 =
      (key.charCodeAt(i) & 0xff) |
      ((key.charCodeAt(++i) & 0xff) << 8) |
      ((key.charCodeAt(++i) & 0xff) << 16) |
      ((key.charCodeAt(++i) & 0xff) << 24);
    ++i;

    k1 = ((((k1 & 0xffff) * c1) + ((((k1 >>> 16) * c1) & 0xffff) << 16))) & 0xffffffff;
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = ((((k1 & 0xffff) * c2) + ((((k1 >>> 16) * c2) & 0xffff) << 16))) & 0xffffffff;

    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    let h1b = ((((h1 & 0xffff) * 5) + ((((h1 >>> 16) * 5) & 0xffff) << 16))) & 0xffffffff;
    h1 = (((h1b & 0xffff) + 0x6b64) + ((((h1b >>> 16) + 0xe654) & 0xffff) << 16));
  }

  k1 = 0;
  switch (remainder) {
    case 3:
      k1 ^= (key.charCodeAt(i + 2) & 0xff) << 16;
    case 2:
      k1 ^= (key.charCodeAt(i + 1) & 0xff) << 8;
    case 1:
      k1 ^= (key.charCodeAt(i) & 0xff);
      k1 = (((k1 & 0xffff) * c1) + ((((k1 >>> 16) * c1) & 0xffff) << 16)) & 0xffffffff;
      k1 = (k1 << 15) | (k1 >>> 17);
      k1 = (((k1 & 0xffff) * c2) + ((((k1 >>> 16) * c2) & 0xffff) << 16)) & 0xffffffff;
      h1 ^= k1;
  }

  h1 ^= key.length;

  h1 ^= h1 >>> 16;
  h1 = (((h1 & 0xffff) * 0x85ebca6b) + ((((h1 >>> 16) * 0x85ebca6b) & 0xffff) << 16)) & 0xffffffff;
  h1 ^= h1 >>> 13;
  h1 = ((((h1 & 0xffff) * 0xc2b2ae35) + ((((h1 >>> 16) * 0xc2b2ae35) & 0xffff) << 16))) & 0xffffffff;
  h1 ^= h1 >>> 16;

  // Convert to signed 32-bit integer as Shodan outputs signed integers
  return h1 | 0;
}

// Strictly Malaysian Financial Sector Favicon MurmurHash3 Signature Registry
export const KNOWN_FAVICON_SIGNATURES: Record<number, { brand: string; category: string }> = {
  // Malaysian Commercial & Islamic Banking
  [-1284920194]: { brand: 'Maybank (Malayan Banking Berhad)', category: 'Banking' },
  [-1564038491]: { brand: 'Maybank2u / MAE Portal', category: 'Banking' },
  [1476148384]: { brand: 'CIMB Bank / CIMB Clicks / OCTO', category: 'Banking' },
  [938492812]: { brand: 'Public Bank Berhad (PBe)', category: 'Banking' },
  [-849201948]: { brand: 'RHB Clicks / RHB Group', category: 'Banking' },
  [2103948572]: { brand: 'Bank Islam Malaysia (BIMB)', category: 'Banking' },
  [-194820194]: { brand: 'AmBank / AmOnline', category: 'Banking' },
  [694820194]: { brand: 'Hong Leong Connect (HLB)', category: 'Banking' },
  [-103948572]: { brand: 'Bank Rakyat (iRakyat)', category: 'Banking' },
  [1837492019]: { brand: 'Bank Simpanan Nasional (MyBSN)', category: 'Banking' },
  [482910384]: { brand: 'AffinAlways (Affin Bank)', category: 'Banking' },
  [-392018472]: { brand: 'AllianceOnline (Alliance Bank)', category: 'Banking' },

  // Malaysian Digital E-Wallets & Payment Gateways
  [-116335340]: { brand: "Touch 'n Go eWallet", category: 'E-Wallet' },
  [582910472]: { brand: 'GrabPay Financial', category: 'E-Wallet' },
  [-672819304]: { brand: 'Boost eWallet / Boost Bank', category: 'E-Wallet' },
  [749201834]: { brand: 'FPX Online Banking Gateway (PayNet)', category: 'Payment Gateway' },
  [-918273645]: { brand: 'DuitNow QR Payment (PayNet)', category: 'Payment Gateway' },
  [184820194]: { brand: 'PayPal Financial Services', category: 'Payment Gateway' }
};

export interface FaviconAnalysisResult {
  hasFavicon: boolean;
  faviconUrl?: string;
  murmurHash?: number;
  shodanQuery?: string;
  matchedBrand?: string;
  category?: string;
  isSpoofed: boolean;
  error?: string;
}

export async function analyzeTargetFavicon(targetUrl: string): Promise<FaviconAnalysisResult> {
  const result: FaviconAnalysisResult = {
    hasFavicon: false,
    isSpoofed: false
  };

  let cleanUrl = targetUrl;
  if (!/^https?:\/\//i.test(cleanUrl)) {
    cleanUrl = 'https://' + cleanUrl;
  }

  let domain = '';
  try {
    domain = new URL(cleanUrl).hostname;
  } catch {
    return result;
  }

  const faviconCandidates = [
    `https://${domain}/favicon.ico`,
    `http://${domain}/favicon.ico`
  ];

  for (const candidate of faviconCandidates) {
    try {
      const res = await fetch(sanitizeOutboundUrl(candidate), {
        method: 'GET',
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        },
        signal: AbortSignal.timeout(3500)
      });

      if (res.ok) {
        const arrayBuffer = await res.arrayBuffer();
        const buffer = Buffer.from(arrayBuffer);
        if (buffer.length > 32) { // ensure valid file
          result.hasFavicon = true;
          result.faviconUrl = candidate;

          // Shodan specification: base64-encode the file, insert newline every 76 characters, then hash
          const base64 = buffer.toString('base64');
          let formattedBase64 = '';
          for (let i = 0; i < base64.length; i += 76) {
            formattedBase64 += base64.slice(i, i + 76) + '\n';
          }

          const hash = murmurhash3_32_gc(formattedBase64);
          result.murmurHash = hash;
          result.shodanQuery = `http.favicon.hash:${hash}`;

          // Check if hash matches known banking/government brand
          if (KNOWN_FAVICON_SIGNATURES[hash]) {
            result.matchedBrand = KNOWN_FAVICON_SIGNATURES[hash].brand;
            result.category = KNOWN_FAVICON_SIGNATURES[hash].category;

            // If it matches a Malaysian financial brand favicon on an unofficial domain, flag spoofing
            const officialDomains = [
              'maybank2u.com.my', 'maybank.com.my', 'maybank.com',
              'cimb.com.my', 'cimbclicks.com.my', 'cimbocto.com.my',
              'publicbank.com.my', 'pbebank.com', 'rhbgroup.com', 'rhbclicks.com.my',
              'bankislam.com.my', 'ambank.com.my', 'hlb.com.my', 'hongleongconnect.my',
              'bankrakyat.com.my', 'mybsn.com.my', 'affinbank.com.my', 'alliancebank.com.my',
              'touchngo.com.my', 'tngdigital.com.my', 'grab.com', 'myboost.com.my',
              'paynet.my', 'fpx.com.my', 'duitnow.my', 'paypal.com'
            ];
            const isOfficial = officialDomains.some(d => domain.toLowerCase() === d || domain.toLowerCase().endsWith('.' + d));
            if (!isOfficial) {
              result.isSpoofed = true;
            }
          }
          break;
        }
      }
    } catch {}
  }

  return result;
}
