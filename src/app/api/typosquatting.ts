export interface TyposquattingResult {
  detected: boolean;
  brandName?: string;
  matchedPart?: string;
  similarity?: number;
}

interface Brand {
  name: string;
  displayName: string;
  whitelist: string[];
}

// Strictly Malaysian Financial Sector Protected Brands (Commercial/Islamic Banks, E-Wallets, Payment Gateways)
const PROTECTED_BRANDS: Brand[] = [
  // --- 1. Malaysian Commercial & Islamic Banks ---
  { name: 'maybank', displayName: 'Maybank', whitelist: ['maybank.com.my', 'maybank2u.com.my', 'maybank.com', 'maybank2u.com'] },
  { name: 'maybank2u', displayName: 'Maybank2u', whitelist: ['maybank2u.com.my', 'maybank2u.com'] },
  { name: 'mae', displayName: 'MAE by Maybank2u', whitelist: ['maybank2u.com.my', 'maybank.com.my'] },
  { name: 'cimb', displayName: 'CIMB Bank', whitelist: ['cimb.com.my', 'cimbclicks.com.my', 'cimb.com', 'cimbclicks.com', 'cimbocto.com.my'] },
  { name: 'cimbclicks', displayName: 'CIMB Clicks', whitelist: ['cimbclicks.com.my', 'cimbclicks.com'] },
  { name: 'cimbocto', displayName: 'CIMB OCTO', whitelist: ['cimb.com.my', 'cimbclicks.com.my', 'cimbocto.com.my'] },
  { name: 'publicbank', displayName: 'Public Bank', whitelist: ['publicbank.com.my', 'publicbank.com', 'pbebank.com'] },
  { name: 'pbebank', displayName: 'PBe (Public Bank)', whitelist: ['pbebank.com', 'publicbank.com.my'] },
  { name: 'rhb', displayName: 'RHB Bank', whitelist: ['rhbgroup.com', 'rhbclicks.com.my', 'rhbclicks.com', 'rhb.com.my'] },
  { name: 'rhbclicks', displayName: 'RHB Clicks', whitelist: ['rhbclicks.com.my', 'rhbclicks.com', 'rhbgroup.com'] },
  { name: 'ambank', displayName: 'AmBank', whitelist: ['ambank.com.my', 'ambankgroup.com', 'ambank.com', 'amebank.com.my', 'ambankonline.com.my'] },
  { name: 'ambankonline', displayName: 'AmOnline (AmBank)', whitelist: ['ambank.com.my', 'ambankonline.com.my'] },
  { name: 'hlb', displayName: 'Hong Leong Bank', whitelist: ['hlb.com.my', 'hongleongconnect.my', 'hlb.com', 'hlebroking.com'] },
  { name: 'hongleong', displayName: 'Hong Leong Connect', whitelist: ['hlb.com.my', 'hongleongconnect.my', 'hlb.com'] },
  { name: 'bankislam', displayName: 'Bank Islam (BIMB)', whitelist: ['bankislam.com.my', 'bankislam.com', 'bankislam.biz'] },
  { name: 'bimb', displayName: 'Bank Islam (BIMB)', whitelist: ['bankislam.com.my', 'bimb.com'] },
  { name: 'affin', displayName: 'Affin Bank', whitelist: ['affinbank.com.my', 'affinalways.com', 'affinbank.com', 'affingroup.com'] },
  { name: 'alliancebank', displayName: 'Alliance Bank', whitelist: ['alliancebank.com.my', 'alliancebank.com', 'allianceonline.com.my'] },
  { name: 'standardchartered', displayName: 'Standard Chartered Malaysia', whitelist: ['sc.com', 'standardchartered.com', 'standardchartered.com.my'] },
  { name: 'hsbc', displayName: 'HSBC Bank Malaysia', whitelist: ['hsbc.com.my', 'hsbc.com'] },
  { name: 'ocbc', displayName: 'OCBC Bank Malaysia', whitelist: ['ocbc.com.my', 'ocbc.com'] },
  { name: 'uob', displayName: 'UOB Bank Malaysia', whitelist: ['uob.com.my', 'uob.com'] },
  { name: 'bankrakyat', displayName: 'Bank Rakyat (iRakyat)', whitelist: ['bankrakyat.com.my', 'bankrakyat.com', 'irakyat.com.my'] },
  { name: 'irakyat', displayName: 'iRakyat (Bank Rakyat)', whitelist: ['irakyat.com.my', 'bankrakyat.com.my'] },
  { name: 'mybsn', displayName: 'BSN (MyBSN)', whitelist: ['mybsn.com.my', 'bsn.com.my'] },
  { name: 'bsn', displayName: 'Bank Simpanan Nasional (BSN)', whitelist: ['mybsn.com.my', 'bsn.com.my'] },
  { name: 'agrobank', displayName: 'Agrobank (AGRONet)', whitelist: ['agrobank.com.my', 'agronet.com.my'] },
  { name: 'mbsbbank', displayName: 'MBSB Bank', whitelist: ['mbsbbank.com', 'mbsb.com.my'] },
  { name: 'muamalat', displayName: 'Bank Muamalat', whitelist: ['muamalat.com.my', 'i-muamalat.com.my'] },
  { name: 'gxbank', displayName: 'GXBank (Digital Bank)', whitelist: ['gxbank.my'] },
  { name: 'aeonbank', displayName: 'AEON Bank', whitelist: ['aeonbank.com.my'] },
  { name: 'boostbank', displayName: 'Boost Bank', whitelist: ['myboostbank.co', 'myboost.co'] },

  // --- 2. Malaysian Digital E-Wallets & FinTech ---
  { name: 'touchngo', displayName: "Touch 'n Go eWallet", whitelist: ['touchngo.com.my', 'tngdigital.com.my'] },
  { name: 'tng', displayName: "Touch 'n Go (TNG)", whitelist: ['touchngo.com.my', 'tngdigital.com.my'] },
  { name: 'tngdigital', displayName: 'TNG Digital', whitelist: ['tngdigital.com.my', 'touchngo.com.my'] },
  { name: 'grabpay', displayName: 'GrabPay Malaysia', whitelist: ['grab.com', 'grab.com.my'] },
  { name: 'boost', displayName: 'Boost eWallet', whitelist: ['myboost.com.my', 'myboost.co'] },
  { name: 'bigpay', displayName: 'BigPay FinTech', whitelist: ['bigpayme.com', 'bigpay.com'] },
  { name: 'setel', displayName: 'Setel Payment', whitelist: ['setel.com', 'setel.my'] },
  { name: 'shopeepay', displayName: 'ShopeePay Malaysia', whitelist: ['shopeepay.com.my', 'shopee.com.my'] },
  { name: 'maeapp', displayName: 'MAE Wallet', whitelist: ['maybank2u.com.my'] },

  // --- 3. National Payment Gateways & Financial Regulators ---
  { name: 'paynet', displayName: 'PayNet Malaysia', whitelist: ['paynet.my', 'fpx.com.my', 'duitnow.my'] },
  { name: 'fpx', displayName: 'FPX Online Banking Gateway', whitelist: ['fpx.com.my', 'paynet.my', 'mepsfpx.com.my'] },
  { name: 'duitnow', displayName: 'DuitNow QR / Transfer', whitelist: ['duitnow.my', 'paynet.my'] },
  { name: 'bnm', displayName: 'Bank Negara Malaysia (BNM)', whitelist: ['bnm.gov.my'] },
];

function getLevenshteinDistance(a: string, b: string): number {
  const tmp: number[][] = [];
  for (let i = 0; i <= a.length; i++) {
    tmp[i] = [i];
  }
  for (let j = 0; j <= b.length; j++) {
    tmp[0][j] = j;
  }
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      tmp[i][j] = Math.min(
        tmp[i - 1][j] + 1,
        tmp[i][j - 1] + 1,
        tmp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)
      );
    }
  }
  return tmp[a.length][b.length];
}

function decodePunycodePart(part: string): string {
  if (!part.startsWith('xn--')) return part;
  try {
    // Punycode algorithm decoder for IDN domains
    const input = part.slice(4);
    const output: number[] = [];
    const base = 36;
    const tmin = 1;
    const tmax = 26;
    const skew = 38;
    const damp = 700;
    const initialBias = 72;
    const initialN = 128;

    let n = initialN;
    let i = 0;
    let bias = initialBias;

    const basicIdx = input.lastIndexOf('-');
    let pos = 0;

    if (basicIdx > 0) {
      for (let j = 0; j < basicIdx; j++) {
        output.push(input.charCodeAt(j));
      }
      pos = basicIdx + 1;
    }

    while (pos < input.length) {
      const oldI = i;
      let w = 1;
      let k = base;

      while (true) {
        if (pos >= input.length) break;
        const c = input.charCodeAt(pos++);
        let digit: number;
        if (c >= 48 && c <= 57) digit = c - 22; // 0-9
        else if (c >= 65 && c <= 90) digit = c - 65; // A-Z
        else if (c >= 97 && c <= 122) digit = c - 97; // a-z
        else break;

        i += digit * w;
        const t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
        if (digit < t) break;
        w *= base - t;
        k += base;
      }

      const outLen = output.length + 1;
      let delta = oldI === 0 ? Math.floor(i / damp) : Math.floor((i - oldI) / 2);
      delta += Math.floor(delta / outLen);
      let kAdj = 0;
      while (delta > Math.floor(((base - tmin) * tmax) / 2)) {
        delta = Math.floor(delta / (base - tmin));
        kAdj += base;
      }
      bias = Math.floor(kAdj + (((base - tmin + 1) * delta) / (delta + skew)));

      n += Math.floor(i / outLen);
      i %= outLen;
      output.splice(i, 0, n);
      i++;
    }

    return String.fromCodePoint(...output);
  } catch {
    return part;
  }
}

function normalizeText(text: string): string {
  // First decode Punycode if present
  let normalized = decodePunycodePart(text.toLowerCase());
  
  // Comprehensive Cyrillic, Greek, and Leet Homoglyph Translation Matrix
  const homoglyphMap: Record<string, string> = {
    // Cyrillic Lookalikes
    'а': 'a', 'б': 'b', 'в': 'b', 'г': 'r', 'е': 'e', 'ё': 'e', 'ж': 'k', 'з': '3',
    'и': 'u', 'й': 'u', 'к': 'k', 'л': 'l', 'м': 'm', 'н': 'h', 'о': 'o', 'п': 'n',
    'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'ф': 'o', 'х': 'x', 'ц': 'u', 'ч': '4',
    'ш': 'w', 'щ': 'w', 'ы': 'bl', 'ь': 'b', 'э': 'e', 'ю': 'io', 'я': 'r',
    'і': 'i', 'ї': 'i', 'ј': 'j', 'ѕ': 's',
    // Greek Lookalikes
    'α': 'a', 'β': 'b', 'γ': 'y', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'ν': 'v',
    'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
    // Latin Accented Lookalikes
    'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a', 'ā': 'a',
    'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e', 'ē': 'e',
    'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i', 'ī': 'i',
    'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ō': 'o',
    'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ū': 'u',
    'ý': 'y', 'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
    // Common Leet Speak
    '@': 'a', '4': 'a', '3': 'e', '1': 'l', '!': 'l', '0': 'o', '9': 'g',
    '$': 's', '5': 's', '8': 'b', 'v': 'u', 'w': 'uu', 'z': 's'
  };

  for (const [char, replacement] of Object.entries(homoglyphMap)) {
    normalized = normalized.replaceAll(char, replacement);
  }

  return normalized.replace(/[^a-z0-9]/g, '');
}

function getDomainParts(urlStr: string): { hostname: string; parts: string[] } {
  let hostname = urlStr;
  try {
    let parseUrl = urlStr;
    if (parseUrl.includes('@')) {
      parseUrl = parseUrl.replace(/@/g, 'a');
    }
    if (!/^https?:\/\//i.test(parseUrl)) {
      parseUrl = 'http://' + parseUrl;
    }
    const parsed = new URL(parseUrl);
    hostname = parsed.hostname;
  } catch (e) {
    let fallbackUrl = urlStr;
    if (fallbackUrl.includes('@')) {
      fallbackUrl = fallbackUrl.replace(/@/g, 'a');
    }
    const match = fallbackUrl.match(/^(?:https?:\/\/)?(?:www\.)?([^\/\?#:]+)/i);
    if (match) {
      hostname = match[1];
    }
  }

  hostname = hostname.toLowerCase();
  if (hostname.startsWith('www.')) {
    hostname = hostname.substring(4);
  }

  const parts = hostname.split('.');
  return { hostname, parts };
}

export function detectTyposquatting(urlStr: string): TyposquattingResult {
  const { hostname, parts } = getDomainParts(urlStr);
  if (!hostname) return { detected: false };

  for (const brand of PROTECTED_BRANDS) {
    const isWhitelisted = brand.whitelist.some(domain => {
      return hostname === domain || hostname.endsWith('.' + domain);
    });

    if (isWhitelisted) {
      continue;
    }

    for (const part of parts) {
      if (['com', 'my', 'net', 'org', 'gov', 'edu', 'biz', 'info', 'xyz', 'app', 'online', 'me', 'sg', 'cc', 'us', 'uk'].includes(part)) {
        continue;
      }

      const normalizedPart = normalizeText(part);
      const normalizedBrand = normalizeText(brand.name);

      const hasSubstring = normalizedPart.includes(normalizedBrand) || normalizedBrand.includes(normalizedPart);
      
      let similarity = 0;
      if (hasSubstring) {
        similarity = 1.0;
      } else {
        const distance = getLevenshteinDistance(normalizedPart, normalizedBrand);
        const maxLength = Math.max(normalizedPart.length, normalizedBrand.length);
        similarity = maxLength > 0 ? 1 - distance / maxLength : 0;
      }

      // Check if similarity meets our 80% threshold
      // We also enforce that the matched part should be at least 3 characters to avoid false positives on short labels
      if (similarity >= 0.8 && normalizedPart.length >= 3) {
        return {
          detected: true,
          brandName: brand.displayName,
          matchedPart: part,
          similarity: Math.round(similarity * 100)
        };
      }
    }
  }

  return { detected: false };
}
