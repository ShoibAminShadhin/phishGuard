import { URLFeatures } from '../types/phishing';

// High-risk TLDs commonly abused in automated phishing kits
const HIGH_RISK_TLDS = new Set([
  'top', 'xyz', 'buzz', 'fit', 'work', 'icu', 'gq', 'tk', 'ml', 'cf',
  'rest', 'country', 'click', 'link', 'stream', 'download', 'racing',
  'accountant', 'date', 'faith', 'party', 'trade', 'bid', 'surf', 'tokyo'
]);

const MEDIUM_RISK_TLDS = new Set([
  'online', 'site', 'website', 'live', 'space', 'club', 'pro', 'vip', 'host', 'store'
]);

// High-value brand targets frequently impersonated in phishing attacks
export const HIGH_VALUE_BRANDS: Array<{ name: string; brand: string; officialDomains: string[] }> = [
  { name: 'paypal', brand: 'PayPal', officialDomains: ['paypal.com', 'paypal.me'] },
  { name: 'microsoft', brand: 'Microsoft / 365', officialDomains: ['microsoft.com', 'office.com', 'live.com', 'microsoftonline.com', 'outlook.com', 'sharepoint.com', 'bing.com', 'msn.com', 'xbox.com', 'azure.com'] },
  { name: 'google', brand: 'Google / Workspace', officialDomains: ['google.com', 'accounts.google.com', 'drive.google.com', 'gmail.com', 'youtube.com', 'youtu.be', 'google.co.uk', 'google.ca', 'google.de', 'google.co.in'] },
  { name: 'apple', brand: 'Apple / iCloud', officialDomains: ['apple.com', 'icloud.com', 'appleid.apple.com'] },
  { name: 'netflix', brand: 'Netflix', officialDomains: ['netflix.com'] },
  { name: 'amazon', brand: 'Amazon', officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.ca', 'amazon.in', 'aws.amazon.com'] },
  { name: 'chase', brand: 'JPMorgan Chase', officialDomains: ['chase.com', 'jpmorganchase.com', 'jpmorgan.com'] },
  { name: 'bankofamerica', brand: 'Bank of America', officialDomains: ['bankofamerica.com', 'bofa.com'] },
  { name: 'wellsfargo', brand: 'Wells Fargo', officialDomains: ['wellsfargo.com'] },
  { name: 'binance', brand: 'Binance', officialDomains: ['binance.com', 'binance.us'] },
  { name: 'coinbase', brand: 'Coinbase', officialDomains: ['coinbase.com'] },
  { name: 'facebook', brand: 'Meta / Facebook', officialDomains: ['facebook.com', 'meta.com', 'fb.com', 'whatsapp.com'] },
  { name: 'instagram', brand: 'Instagram', officialDomains: ['instagram.com'] },
  { name: 'steam', brand: 'Valve / Steam', officialDomains: ['steampowered.com', 'steamcommunity.com', 'valvesoftware.com'] },
  { name: 'stripe', brand: 'Stripe', officialDomains: ['stripe.com'] },
  { name: 'dhl', brand: 'DHL Express', officialDomains: ['dhl.com'] },
  { name: 'fedex', brand: 'FedEx', officialDomains: ['fedex.com'] },
  { name: 'usps', brand: 'USPS Postal', officialDomains: ['usps.com'] },
  { name: 'adobe', brand: 'Adobe Creative', officialDomains: ['adobe.com'] },
  { name: 'dropbox', brand: 'Dropbox', officialDomains: ['dropbox.com'] },
];

// Well-known genuine domains verified as authentic web properties
export const TRUSTED_GENUINE_DOMAINS: Array<{ domain: string; label: string }> = [
  { domain: 'github.com', label: 'GitHub' },
  { domain: 'gitlab.com', label: 'GitLab' },
  { domain: 'wikipedia.org', label: 'Wikipedia' },
  { domain: 'wikimedia.org', label: 'Wikimedia' },
  { domain: 'stackoverflow.com', label: 'Stack Overflow' },
  { domain: 'stackexchange.com', label: 'Stack Exchange' },
  { domain: 'linkedin.com', label: 'LinkedIn' },
  { domain: 'reddit.com', label: 'Reddit' },
  { domain: 'x.com', label: 'X (Twitter)' },
  { domain: 'twitter.com', label: 'Twitter' },
  { domain: 'openai.com', label: 'OpenAI' },
  { domain: 'anthropic.com', label: 'Anthropic' },
  { domain: 'cloudflare.com', label: 'Cloudflare' },
  { domain: 'mozilla.org', label: 'Mozilla' },
  { domain: 'w3.org', label: 'W3C' },
  { domain: 'npmjs.com', label: 'npm' },
  { domain: 'python.org', label: 'Python.org' },
  { domain: 'bbc.com', label: 'BBC' },
  { domain: 'bbc.co.uk', label: 'BBC UK' },
  { domain: 'cnn.com', label: 'CNN' },
  { domain: 'nytimes.com', label: 'The New York Times' },
  { domain: 'reuters.com', label: 'Reuters' },
  { domain: 'yahoo.com', label: 'Yahoo' },
  { domain: 'duckduckgo.com', label: 'DuckDuckGo' },
  { domain: 'spotify.com', label: 'Spotify' },
  { domain: 'zoom.us', label: 'Zoom' },
  { domain: 'slack.com', label: 'Slack' },
  { domain: 'discord.com', label: 'Discord' },
  { domain: 'notion.so', label: 'Notion' },
  { domain: 'figma.com', label: 'Figma' },
  { domain: 'atlassian.com', label: 'Atlassian' },
  { domain: 'shopify.com', label: 'Shopify' },
  { domain: 'wordpress.org', label: 'WordPress.org' },
  { domain: 'docker.com', label: 'Docker' },
  { domain: 'kubernetes.io', label: 'Kubernetes' },
  { domain: 'mongodb.com', label: 'MongoDB' },
  { domain: 'postgresql.org', label: 'PostgreSQL' },
  { domain: 'vercel.com', label: 'Vercel' },
  { domain: 'dell.com', label: 'Dell' },
  { domain: 'ibm.com', label: 'IBM' },
  { domain: 'intel.com', label: 'Intel' },
  { domain: 'nvidia.com', label: 'NVIDIA' },
  { domain: 'amd.com', label: 'AMD' },
  { domain: 'samsung.com', label: 'Samsung' },
  { domain: 'ups.com', label: 'UPS' },
  { domain: 'walmart.com', label: 'Walmart' },
  { domain: 'target.com', label: 'Target' },
  { domain: 'ebay.com', label: 'eBay' },
  { domain: 'etsy.com', label: 'Etsy' },
  { domain: 'airbnb.com', label: 'Airbnb' },
  { domain: 'booking.com', label: 'Booking.com' },
  { domain: 'proton.me', label: 'Proton' },
  { domain: 'protonmail.com', label: 'Proton Mail' },
  { domain: 'coursera.org', label: 'Coursera' },
  { domain: 'khanacademy.org', label: 'Khan Academy' },
  { domain: 'archive.org', label: 'Internet Archive' },
  { domain: 'example.com', label: 'Example Domain (IANA)' },
  { domain: 'example.org', label: 'Example Domain (IANA)' },
];

// Sensitive keywords associated with credential harvesting and urgent lures
const SENSITIVE_KEYWORDS = [
  'login', 'signin', 'sign-in', 'logon', 'verify', 'verification', 'secure',
  'security', 'account', 'banking', 'update', 'wallet', 'token', 'password',
  'credential', 'auth', 'authenticate', 'recover', 'recovery', 'support',
  'billing', 'invoice', 'confirm', 'session', 'webscr', 'alert', 're-verify',
  'validate', 'unlock', 'suspended', 'appeal', 'portal'
];

// Open redirect parameter keywords
const REDIRECT_PARAMS = [
  'redirect', 'redirect_uri', 'redirect_url', 'return', 'return_url',
  'returnuri', 'url', 'next', 'target', 'dest', 'destination', 'goto', 'link', 'out', 'r'
];

// Potentially hazardous payload extensions
const EXECUTABLE_EXTENSIONS = [
  '.exe', '.scr', '.bat', '.cmd', '.vbs', '.iso', '.dmg', '.apk', '.msi', '.ps1', '.jar', '.hta'
];

// Defang a URL for safe display and SOC reporting (prevents accidental click)
export function defangUrl(url: string): string {
  if (!url) return '';
  return url
    .replace(/^https:\/\//i, 'hxxps[://]')
    .replace(/^http:\/\//i, 'hxxp[://]')
    .replace(/\./g, '[.]');
}

// Refang a defanged URL back to standard format
export function refangUrl(url: string): string {
  if (!url) return '';
  return url
    .replace(/^hxxps\[:\/\/\]/i, 'https://')
    .replace(/^hxxp\[:\/\/\]/i, 'http://')
    .replace(/\[\.\]/g, '.');
}

// Shannon Entropy calculation for measuring randomness / DGA domains
export function calculateShannonEntropy(str: string): number {
  if (!str || str.length === 0) return 0;
  const frequencies = new Map<string, number>();
  for (const char of str) {
    frequencies.set(char, (frequencies.get(char) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of frequencies.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

// Levenshtein edit distance between two strings
export function levenshteinDistance(a: string, b: string): number {
  const matrix: number[][] = [];
  const aLen = a.length;
  const bLen = b.length;

  for (let i = 0; i <= bLen; i++) {
    matrix[i] = [i];
  }
  for (let j = 0; j <= aLen; j++) {
    matrix[0][j] = j;
  }

  for (let i = 1; i <= bLen; i++) {
    for (let j = 1; j <= aLen; j++) {
      if (b.charAt(i - 1) === a.charAt(j - 1)) {
        matrix[i][j] = matrix[i - 1][j - 1];
      } else {
        matrix[i][j] = Math.min(
          matrix[i - 1][j - 1] + 1, // substitution
          Math.min(
            matrix[i][j - 1] + 1,     // insertion
            matrix[i - 1][j] + 1      // deletion
          )
        );
      }
    }
  }
  return matrix[bLen][aLen];
}

// Validate IPv4 octets strictly (each 0-255)
function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const num = parseInt(part, 10);
    return num >= 0 && num <= 255;
  });
}

// Validate IPv6
function isValidIpv6(host: string): boolean {
  const stripped = host.replace(/^\[|\]$/g, '');
  return stripped.includes(':') && /^[0-9a-fA-F:]+$/.test(stripped);
}

// Validate URL syntax and hostname integrity before feature extraction
function validateAndParseUrl(rawInput: string): {
  isValid: boolean;
  error?: string;
  parsed?: URL;
} {
  const cleaned = rawInput.trim();
  if (!cleaned) {
    return { isValid: false, error: 'URL input is empty.' };
  }

  const refanged = refangUrl(cleaned);

  // Check for whitespace inside the input (invalid URL syntax unless encoded)
  if (/\s/.test(refanged)) {
    return {
      isValid: false,
      error: 'URL contains unencoded whitespace characters.',
    };
  }

  // Detect email address pasted instead of URL (no protocol and no path, matches user@domain.tld)
  if (!/^https?:\/\//i.test(refanged) && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(refanged) && !refanged.includes('/')) {
    return {
      isValid: false,
      error: 'Input appears to be an email address rather than a web URL.',
    };
  }

  // Detect malformed or unsupported protocol schemes
  if (refanged.includes('://')) {
    if (!/^https?:\/\//i.test(refanged)) {
      const badScheme = refanged.split('://')[0] || '(empty)';
      return {
        isValid: false,
        error: `Unsupported or malformed protocol scheme "${badScheme}://". Expected http:// or https://.`,
      };
    }
  } else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(refanged)) {
    // Handles cases like "http:/google.com", "javascript:alert(1)", "mailto:a@b.com", "ftp:..."
    // Distinguish from host:port like "example.com:8080" by checking if there's a dot before ':'
    const colonIdx = refanged.indexOf(':');
    const beforeColon = refanged.slice(0, colonIdx);
    const afterColon = refanged.slice(colonIdx + 1);
    const looksLikeHostPort = beforeColon.includes('.') && /^\d+(?:\/|$)/.test(afterColon);
    if (!looksLikeHostPort) {
      return {
        isValid: false,
        error: `Malformed URL syntax near "${beforeColon}:". Use standard http:// or https:// format.`,
      };
    }
  }

  let normalized = refanged;
  if (!/^https?:\/\//i.test(normalized)) {
    if (normalized.startsWith('//')) {
      return {
        isValid: false,
        error: 'Incomplete protocol-relative URL missing http:// or https://.',
      };
    }
    normalized = 'https://' + normalized;
  }

  // Reject empty authority like "https://" or "https:///path"
  const afterProtocol = normalized.replace(/^https?:\/\//i, '');
  if (!afterProtocol || afterProtocol.startsWith('/')) {
    return {
      isValid: false,
      error: 'URL is missing a valid domain name or IP address.',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    return {
      isValid: false,
      error: 'Unable to parse URL structure. Please verify domain, port, and character syntax.',
    };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    return { isValid: false, error: 'URL hostname is missing.' };
  }

  // Validate port if present
  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return { isValid: false, error: `Invalid network port "${parsed.port}".` };
    }
  }

  // Check if hostname is purely digits/dots (broken IPv4 attempt like 999.999.999.999 or 192.168.1)
  if (/^[0-9.]+$/.test(hostname)) {
    if (!isValidIpv4(hostname)) {
      return {
        isValid: false,
        error: `Invalid IPv4 address "${hostname}". Each octet must be between 0 and 255.`,
      };
    }
    return { isValid: true, parsed };
  }

  // IPv6 check
  if (hostname.includes(':') || hostname.startsWith('[')) {
    if (!isValidIpv6(hostname)) {
      return { isValid: false, error: `Invalid IPv6 host "${hostname}".` };
    }
    return { isValid: true, parsed };
  }

  // Reject consecutive dots, leading dots, trailing dots
  if (hostname.includes('..') || hostname.startsWith('.') || hostname.endsWith('.')) {
    return {
      isValid: false,
      error: `Invalid domain formatting in "${hostname}" (leading, trailing, or consecutive dots).`,
    };
  }

  // Standard domain must have at least one dot (domain + TLD)
  const labels = hostname.split('.');
  if (labels.length < 2) {
    return {
      isValid: false,
      error: `"${hostname}" is missing a valid top-level domain (e.g., .com, .org, .net).`,
    };
  }

  // Validate each domain label (RFC 1123 + IDN Unicode letters)
  const labelRegex = /^(?:[a-z0-9\u00a1-\uffff](?:[a-z0-9-\u00a1-\uffff]{0,61}[a-z0-9\u00a1-\uffff])?)$/i;
  for (const label of labels) {
    if (!label || label.length > 63 || !labelRegex.test(label)) {
      return {
        isValid: false,
        error: `Invalid hostname label "${label}" in "${hostname}".`,
      };
    }
  }

  // Validate TLD (must be >= 2 chars and alphabetic or xn-- punycode, not numeric)
  const tld = labels[labels.length - 1];
  const isValidAlphaTld = /^[a-z\u00a1-\uffff]{2,24}$/i.test(tld);
  const isValidPunycodeTld = /^xn--[a-z0-9]{2,59}$/i.test(tld);
  if (!isValidAlphaTld && !isValidPunycodeTld) {
    return {
      isValid: false,
      error: `Invalid top-level domain ".${tld}".`,
    };
  }

  // Flag .xyz domains (e.g. www.facebook.xyz) as invalid websites
  if (tld.toLowerCase() === 'xyz') {
    return {
      isValid: false,
      error: `The website "${hostname}" is not valid (".xyz" extension is not a valid website domain).`,
    };
  }

  return { isValid: true, parsed };
}

// Check for IDN Homoglyph attack (Punycode xn-- or mixed Cyrillic/Latin chars)
function checkIdnHomoglyph(hostname: string): { isHomoglyph: boolean; details?: string } {
  if (hostname.includes('xn--')) {
    return {
      isHomoglyph: true,
      details: 'Punycode encoded international domain name (potential homograph attack)',
    };
  }

  const cyrillicRegex = /[\u0400-\u04FF]/;
  const latinRegex = /[a-zA-Z]/;
  if (cyrillicRegex.test(hostname)) {
    if (latinRegex.test(hostname)) {
      return {
        isHomoglyph: true,
        details: 'Mixed script detected: Cyrillic characters mixed with Latin characters (IDN Homograph attack)',
      };
    }
    return {
      isHomoglyph: true,
      details: 'Non-standard Unicode script in domain (Cyrillic)',
    };
  }

  return { isHomoglyph: false };
}

// Check whether domain is an official genuine website
function checkOfficialTrustedDomain(hostname: string): { isTrusted: boolean; brandName?: string } {
  const hostLower = hostname.toLowerCase();

  for (const item of HIGH_VALUE_BRANDS) {
    if (item.officialDomains.some(official => hostLower === official || hostLower.endsWith('.' + official))) {
      return { isTrusted: true, brandName: item.brand };
    }
  }

  for (const item of TRUSTED_GENUINE_DOMAINS) {
    if (hostLower === item.domain || hostLower.endsWith('.' + item.domain)) {
      return { isTrusted: true, brandName: item.label };
    }
  }

  // Official government & accredited educational domains (when no spoofing)
  const parts = hostLower.split('.');
  const tld = parts[parts.length - 1];
  if ((tld === 'gov' || tld === 'edu' || tld === 'mil') && parts.length <= 3) {
    return { isTrusted: true, brandName: `.${tld.toUpperCase()} Institutional Domain` };
  }

  return { isTrusted: false };
}

// Check for brand impersonation and typosquatting
function detectBrandSpoofing(hostname: string, fullUrl: string): {
  impersonationDetected: boolean;
  targetedBrand?: string;
  minDistance?: number;
} {
  const hostLower = hostname.toLowerCase();
  const urlLower = fullUrl.toLowerCase();

  // If it's a verified trusted domain (e.g. dell.com, ups.com, google.com), it is never spoofing
  const trustedCheck = checkOfficialTrustedDomain(hostLower);
  if (trustedCheck.isTrusted) {
    return { impersonationDetected: false };
  }

  const parts = hostLower.split('.');
  const secondLevel = parts.length >= 2 ? parts[parts.length - 2] : hostLower;

  for (const item of HIGH_VALUE_BRANDS) {
    const isOfficial = item.officialDomains.some(official => hostLower === official || hostLower.endsWith('.' + official));
    if (isOfficial) {
      continue;
    }

    // 1. Direct keyword impersonation in hostname while root domain is different
    if (urlLower.includes(item.name) && hostLower.includes(item.name)) {
      return {
        impersonationDetected: true,
        targetedBrand: item.brand,
        minDistance: 0,
      };
    }

    // 2. Typosquatting on the second-level domain name
    // Guard against short-brand false positives (e.g., 3-letter 'dhl' vs 'dell' or 'aol')
    const dist = levenshteinDistance(secondLevel, item.name);
    const maxAllowedDistance = item.name.length <= 5 ? 1 : 2;
    if (
      dist > 0 &&
      dist <= maxAllowedDistance &&
      Math.abs(secondLevel.length - item.name.length) <= maxAllowedDistance
    ) {
      return {
        impersonationDetected: true,
        targetedBrand: `${item.brand} (Typosquatted: "${secondLevel}" vs "${item.name}", edit distance: ${dist})`,
        minDistance: dist,
      };
    }

    // 3. Typosquatting inside hyphenated domain tokens (e.g., paypa1-account-resolution.com)
    if (secondLevel.includes('-') && item.name.length >= 5) {
      const domainTokens = secondLevel.split('-').filter((t) => t.length >= 4);
      for (const tok of domainTokens) {
        const tokDist = levenshteinDistance(tok, item.name);
        if (tokDist === 1 && Math.abs(tok.length - item.name.length) <= 1) {
          return {
            impersonationDetected: true,
            targetedBrand: `${item.brand} (Typosquatted token: "${tok}" vs "${item.name}", edit distance: 1)`,
            minDistance: 1,
          };
        }
      }
    }
  }

  return { impersonationDetected: false };
}

// Check whether query redirect parameters actually point to an untrusted external domain
function checkRedirectParams(search: string, currentHostname: string): {
  hasExternalRedirect: boolean;
  matchedParams: string[];
} {
  if (!search) return { hasExternalRedirect: false, matchedParams: [] };
  const params = new URLSearchParams(search);
  const matchedParams: string[] = [];

  for (const param of REDIRECT_PARAMS) {
    // Check case-insensitive keys
    for (const [key, val] of params.entries()) {
      if (key.toLowerCase() === param) {
        const decodedVal = decodeURIComponent(val || '').trim();
        // Check if redirect points to an external URL with a different domain
        if (/^https?:\/\//i.test(decodedVal)) {
          try {
            const targetHost = new URL(decodedVal).hostname.toLowerCase();
            const baseHost = currentHostname.replace(/^www\./, '');
            const baseTarget = targetHost.replace(/^www\./, '');
            if (baseTarget !== baseHost && !baseTarget.endsWith('.' + baseHost)) {
              matchedParams.push(param);
            }
          } catch {
            matchedParams.push(param);
          }
        } else if (decodedVal.startsWith('//')) {
          matchedParams.push(param);
        }
      }
    }
  }

  return {
    hasExternalRedirect: matchedParams.length > 0,
    matchedParams: Array.from(new Set(matchedParams)),
  };
}

// Core Machine Learning Feature Extractor
export function extractUrlFeatures(rawInput: string): URLFeatures {
  const cleanedInput = rawInput.trim();
  const validation = validateAndParseUrl(cleanedInput);

  if (!validation.isValid || !validation.parsed) {
    return {
      url: cleanedInput,
      rawUrl: cleanedInput,
      defangedUrl: defangUrl(cleanedInput) || cleanedInput,
      isValidUrl: false,
      validationError: validation.error || 'Invalid URL syntax.',
      protocol: '',
      hostname: '',
      path: '',
      search: '',
      tld: '',
      urlLength: cleanedInput.length,
      domainLength: 0,
      pathLength: 0,
      numDots: 0,
      numHyphens: 0,
      numUnderscores: 0,
      numAtSymbols: 0,
      numDoubleSlashPath: 0,
      numPercentSymbols: 0,
      numSubdomains: 0,
      subdomainDepth: 0,
      hasPort: false,
      domainEntropy: 0,
      pathEntropy: 0,
      digitRatioDomain: 0,
      digitRatioPath: 0,
      vowelConsonantRatio: 0,
      longestTokenLength: 0,
      isIpAddress: false,
      hasSuspiciousTld: false,
      tldRiskLevel: 'LOW',
      sensitiveKeywordCount: 0,
      matchedKeywords: [],
      isIdnHomoglyph: false,
      brandImpersonationDetected: false,
      isOfficialTrustedDomain: false,
      hasRedirectParams: false,
      matchedRedirectParams: [],
      hasExecutableExt: false,
      isHttps: false,
    };
  }

  const parsed = validation.parsed;
  const hostname = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname || '/';
  const search = parsed.search || '';
  const fullHref = parsed.href;

  // TLD extraction
  const hostParts = hostname.split('.');
  const tld = hostParts.length > 1 ? hostParts[hostParts.length - 1] : '';

  // IP address detection
  const isIpAddress = isValidIpv4(hostname) || isValidIpv6(hostname);

  // TLD Risk level
  let tldRiskLevel: 'LOW' | 'MEDIUM' | 'HIGH' = 'LOW';
  let hasSuspiciousTld = false;
  if (!isIpAddress) {
    if (HIGH_RISK_TLDS.has(tld)) {
      tldRiskLevel = 'HIGH';
      hasSuspiciousTld = true;
    } else if (MEDIUM_RISK_TLDS.has(tld)) {
      tldRiskLevel = 'MEDIUM';
      hasSuspiciousTld = true;
    }
  }

  // Numerical & punctuation counts (focus dot & hyphen metrics on hostname to avoid blog-slug false positives)
  const urlLength = fullHref.length;
  const domainLength = hostname.length;
  const pathLength = pathname.length;
  const numDots = (hostname.match(/\./g) || []).length;
  const numHyphens = (hostname.match(/-/g) || []).length;
  const numUnderscores = (fullHref.match(/_/g) || []).length;
  const numAtSymbols = parsed.username || parsed.password || fullHref.split('?')[0].includes('@') ? 1 : 0;
  const numDoubleSlashPath = (pathname.match(/\/\//g) || []).length;
  const numPercentSymbols = (fullHref.match(/%/g) || []).length;

  // Subdomain analysis (ignore 'www' when calculating suspicious subdomain stacking)
  const effectiveParts = hostParts[0] === 'www' ? hostParts.slice(1) : hostParts;
  const numSubdomains = isIpAddress ? 0 : Math.max(0, effectiveParts.length - 2);
  const subdomainDepth = isIpAddress ? 0 : effectiveParts.length;

  // Non-standard port check
  const hasPort = parsed.port !== '' && parsed.port !== '80' && parsed.port !== '443';
  const portNumber = parsed.port ? parseInt(parsed.port, 10) : undefined;

  // Lexical & Statistical features
  const domainEntropy = calculateShannonEntropy(hostname.replace(/^www\./, ''));
  const pathEntropy = calculateShannonEntropy(pathname);

  // Digit ratios
  const domainDigits = (hostname.match(/\d/g) || []).length;
  const digitRatioDomain = domainLength > 0 ? Number((domainDigits / domainLength).toFixed(3)) : 0;

  const pathDigits = (pathname.match(/\d/g) || []).length;
  const digitRatioPath = pathLength > 0 ? Number((pathDigits / pathLength).toFixed(3)) : 0;

  // Vowel to consonant ratio in domain
  const domainLetters = hostname.replace(/[^a-z]/g, '');
  const vowels = (domainLetters.match(/[aeiou]/g) || []).length;
  const consonants = domainLetters.length - vowels;
  const vowelConsonantRatio = consonants > 0 ? Number((vowels / consonants).toFixed(3)) : vowels > 0 ? 3 : 0;

  // Longest alphanumeric token length
  const tokens = fullHref.split(/[^a-zA-Z0-9]/).filter(Boolean);
  const longestTokenLength = tokens.reduce((max, t) => Math.max(max, t.length), 0);

  // Official Trusted Domain Check
  const officialCheck = checkOfficialTrustedDomain(hostname);

  // Sensitive keywords presence (check hostname + path; if official trusted domain, ignore login/signin path keywords)
  const matchedKeywords: string[] = [];
  const targetForKeywords = officialCheck.isTrusted ? '' : (hostname + pathname).toLowerCase();
  for (const kw of SENSITIVE_KEYWORDS) {
    if (targetForKeywords.includes(kw)) {
      matchedKeywords.push(kw);
    }
  }

  // IDN Homoglyph detection
  const homoglyphCheck = checkIdnHomoglyph(hostname);

  // Brand spoofing detection
  const brandSpoof = detectBrandSpoofing(hostname, fullHref);

  // Redirection parameters (only flag external redirects)
  const redirectCheck = checkRedirectParams(search, hostname);

  // Executable extension
  let hasExecutableExt = false;
  let matchedExtension: string | undefined;
  for (const ext of EXECUTABLE_EXTENSIONS) {
    if (pathname.toLowerCase().endsWith(ext) || pathname.toLowerCase().includes(ext + '?')) {
      hasExecutableExt = true;
      matchedExtension = ext;
      break;
    }
  }

  const isHttps = parsed.protocol === 'https:';

  return {
    url: fullHref,
    rawUrl: cleanedInput,
    defangedUrl: defangUrl(fullHref),
    isValidUrl: true,
    protocol: parsed.protocol,
    hostname,
    path: pathname,
    search,
    tld,
    urlLength,
    domainLength,
    pathLength,
    numDots,
    numHyphens,
    numUnderscores,
    numAtSymbols,
    numDoubleSlashPath,
    numPercentSymbols,
    numSubdomains,
    subdomainDepth,
    hasPort,
    portNumber,
    domainEntropy,
    pathEntropy,
    digitRatioDomain,
    digitRatioPath,
    vowelConsonantRatio,
    longestTokenLength,
    isIpAddress,
    hasSuspiciousTld,
    tldRiskLevel,
    sensitiveKeywordCount: matchedKeywords.length,
    matchedKeywords,
    isIdnHomoglyph: homoglyphCheck.isHomoglyph,
    homoglyphDetails: homoglyphCheck.details,
    brandImpersonationDetected: brandSpoof.impersonationDetected,
    targetedBrand: brandSpoof.targetedBrand,
    typosquattingDistance: brandSpoof.minDistance,
    isOfficialTrustedDomain: officialCheck.isTrusted,
    trustedBrandName: officialCheck.brandName,
    hasRedirectParams: redirectCheck.hasExternalRedirect,
    matchedRedirectParams: redirectCheck.matchedParams,
    hasExecutableExt,
    matchedExtension,
    isHttps,
  };
}
