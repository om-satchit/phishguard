// ---------------------------------------------------------------
// PhishGuard URL analysis engine (Phase 2)
// Heuristic checks -> weighted findings -> 0-100 risk score.
// ---------------------------------------------------------------

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'zip', 'mov', 'click',
  'country', 'work', 'link', 'fit', 'rest', 'surf', 'cam', 'quest',
  'race', 'review', 'loan', 'bar', 'buzz', 'monster',
]);

const BRANDS = [
  { name: 'PayPal', domain: 'paypal.com' },
  { name: 'Google', domain: 'google.com' },
  { name: 'Facebook', domain: 'facebook.com' },
  { name: 'Instagram', domain: 'instagram.com' },
  { name: 'WhatsApp', domain: 'whatsapp.com' },
  { name: 'Amazon', domain: 'amazon.com' },
  { name: 'Apple', domain: 'apple.com' },
  { name: 'Microsoft', domain: 'microsoft.com' },
  { name: 'Netflix', domain: 'netflix.com' },
  { name: 'LinkedIn', domain: 'linkedin.com' },
  { name: 'Outlook', domain: 'outlook.com' },
  { name: 'Chase Bank', domain: 'chase.com' },
  { name: 'Wells Fargo', domain: 'wellsfargo.com' },
  { name: 'Bank of America', domain: 'bankofamerica.com' },
  { name: 'ICICI Bank', domain: 'icicibank.com' },
  { name: 'HDFC Bank', domain: 'hdfcbank.com' },
];

const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly',
  'rb.gy', 'ow.ly', 'rebrand.ly', 'tiny.cc', 'shorturl.at',
]);

const PHISH_KEYWORDS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'secure',
  'security', 'account', 'update', 'confirm', 'password', 'banking',
  'wallet', 'invoice', 'payment', 'refund', 'bonus', 'free', 'prize',
  'winner', 'gift', 'urgent', 'limited', 'unlock', 'suspend', 'recovery',
];

const RECOMMENDATIONS = {
  ip_host: 'Do not enter credentials on a site served directly from an IP address.',
  bad_tld: 'Treat links on this domain with suspicion; cheap/free TLDs are heavily abused by phishers.',
  brand_impersonation: 'Navigate to the brand by typing its official address yourself instead of using this link.',
  punycode: 'The domain may be mimicking a real brand with look-alike Unicode characters.',
  hyphens: 'Hyphen-heavy domains are common in phishing kits; verify the domain carefully.',
  long_host: 'The unusually long hostname may be hiding the real destination domain.',
  many_subdomains: 'Check which company actually owns the registered domain, not just the subdomains.',
  at_symbol: 'Everything before the @ symbol is ignored by browsers; the real host comes after it.',
  no_https: 'The connection is not encrypted; never submit sensitive data over plain HTTP.',
  nonstandard_port: 'The site runs on a non-standard port, which is unusual for legitimate services.',
  shortener: 'Expand the short link first to see where it actually leads.',
  phish_keywords: 'The URL leans on urgency/login bait words, a classic phishing pattern.',
  double_extension: 'The file may be disguised; executable downloads from links are risky.',
  encoded_chars: 'Encoded characters can conceal the true destination of the link.',
  redirect_param: 'The link may redirect you to a different site than it shows.',
  no_scheme: 'The URL has no scheme, so it could not be fully validated.',
  digits_in_domain: 'Digits inside a domain often replace letters to fake a known brand.',
};

function registeredDomain(host) {
  const multi = new Set(['co.uk', 'com.au', 'co.in', 'com.br', 'co.jp', 'org.uk', 'net.in', 'gov.in', 'ac.uk', 'firm.in']);
  const parts = host.split('.').filter(Boolean);
  if (parts.length < 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  if (multi.has(lastTwo) && parts.length >= 3) return parts.slice(-3).join('.');
  return lastTwo;
}

export function analyzeUrl(raw) {
  const input = String(raw ?? '').trim();
  if (!input) {
    return { error: 'Please enter a URL to analyze.' };
  }
  if (input.length > 2048) {
    return { error: 'URL is too long (maximum 2048 characters).' };
  }
  if (/[\s]/.test(input)) {
    return { error: 'URL must not contain spaces or line breaks.' };
  }

  const findings = [];
  const add = (id, label, weight, detail = '') => findings.push({ id, label, weight, detail });

  let hadScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(input);
  let working = hadScheme ? input : 'https://' + input;

  let parsed;
  try {
    parsed = new URL(working);
  } catch {
    return { error: 'That does not look like a valid URL. Example: https://example.com/login' };
  }
  if (!hadScheme) {
    add('no_scheme', 'No protocol specified', 2, 'No http:// or https:// prefix was provided.');
  }
  if (!/^https?:$/.test(parsed.protocol)) {
    return { error: 'Only http and https URLs are supported.' };
  }

  const host = parsed.hostname.toLowerCase();
  let path = (parsed.pathname + parsed.search).toLowerCase();
  try {
    path = decodeURIComponent(parsed.pathname + parsed.search).toLowerCase();
  } catch {
    // Keep raw path/search when percent-encoding is malformed.
  }
  const labels = host.split('.').filter(Boolean);
  const regDomain = registeredDomain(host);

  // 1. Raw IP address as host
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith('[')) {
    add('ip_host', 'IP address used instead of a domain name', 20, 'Host: ' + host);
  }

  // 2. Suspicious TLD
  const tld = labels[labels.length - 1] || '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    add('bad_tld', 'Suspicious top-level domain (.' + tld + ')', 12);
  }

  // 3. Brand impersonation
  for (const brand of BRANDS) {
    const core = brand.domain.split('.')[0];
    if (host.includes(core) && regDomain !== brand.domain) {
      add('brand_impersonation', 'Possible ' + brand.name + ' impersonation', 22,
        'Host mentions "' + brand.name.toLowerCase() + '" but is not ' + brand.domain);
      break;
    }
  }

  // 4. Punycode (homoglyph) domains
  if (host.includes('xn--')) {
    add('punycode', 'Punycode / homoglyph domain', 15, 'Host contains "xn--" encoding.');
  }

  // 5. Hyphen-heavy domain
  const hyphens = (regDomain.match(/-/g) || []).length;
  if (hyphens >= 2) {
    add('hyphens', 'Multiple hyphens in domain', Math.min(4 + hyphens * 3, 12), hyphens + ' hyphens in ' + regDomain);
  }

  // 6. Unusually long host
  if (host.length > 40) {
    add('long_host', 'Unusually long hostname', 8, 'Host is ' + host.length + ' characters long.');
  }

  // 7. Too many subdomains
  if (labels.length >= 5) {
    add('many_subdomains', 'Deeply nested subdomains', 8, labels.length + ' domain labels.');
  }

  // 8. @ symbol in URL
  if (input.includes('@')) {
    add('at_symbol', '@ symbol in URL', 20, 'The text before @ is ignored by browsers.');
  }

  // 9. Plain HTTP
  if (parsed.protocol === 'http:') {
    add('no_https', 'Not encrypted (plain HTTP)', 15);
  }

  // 10. Non-standard port
  if (parsed.port && !['80', '443'].includes(parsed.port)) {
    add('nonstandard_port', 'Non-standard port', 10, 'Port ' + parsed.port);
  }

  // 11. URL shortener
  if (SHORTENERS.has(regDomain)) {
    add('shortener', 'Link shortener', 10, regDomain + ' hides the real destination.');
  }

  // 12. Phishing keywords
  const haystack = (host + path).toLowerCase();
  const hits = PHISH_KEYWORDS.filter((k) => haystack.includes(k));
  if (hits.length > 0) {
    const weight = Math.min(5 * hits.length, 15);
    add('phish_keywords', 'Phishing keywords in URL', weight, 'Found: ' + hits.slice(0, 5).join(', '));
  }

  // 13. Double / executable extension
  if (/\.(exe|scr|bat|cmd|msi|apk|zip|rar|7z)(\?|$|#)/.test(path) && /\.(pdf|jpg|png|docx?|xlsx?)\./.test(path)) {
    add('double_extension', 'Disguised executable file', 14);
  } else if (/\.(exe|scr|bat|cmd|msi|apk)(\?|$|#)/.test(path)) {
    add('double_extension', 'Direct download of an executable', 12);
  }

  // 14. Encoded characters
  const encodings = (input.match(/%[0-9a-fA-F]{2}/g) || []).length;
  if (encodings >= 3) {
    add('encoded_chars', 'Heavy URL encoding', 6, encodings + ' encoded sequences.');
  }

  // 15. Open-redirect style parameters
  if (/(^|[?&])(url|redirect|next|goto|dest|continue)=/.test(path)) {
    add('redirect_param', 'Possible open redirect', 8, 'URL contains a redirect-style parameter.');
  }

  // 16. Digits replacing letters in the domain
  if (regDomain.split('.')[0].replace(/[^a-z]/g, '') !== '' && /\d/.test(regDomain.split('.')[0])) {
    add('digits_in_domain', 'Digits inside the domain name', 6, regDomain);
  }

  findings.sort((a, b) => b.weight - a.weight);
  const riskScore = Math.min(100, findings.reduce((sum, f) => sum + f.weight, 0));
  const riskLevel = riskScore < 30 ? 'Low' : riskScore < 60 ? 'Medium' : riskScore < 85 ? 'High' : 'Critical';

  const seen = new Set(findings.map((f) => f.id));
  const recommendations = Object.keys(RECOMMENDATIONS).filter((id) => seen.has(id)).map((id) => RECOMMENDATIONS[id]);
  if (recommendations.length === 0) {
    recommendations.push('No obvious red flags found, but always verify the domain before entering credentials.');
  } else {
    recommendations.push('Never enter passwords or payment details unless you are certain the domain is legitimate.');
  }

  const summary = {
    Low: 'This URL shows few or no phishing indicators.',
    Medium: 'This URL shows some suspicious characteristics. Proceed with caution.',
    High: 'This URL shows multiple phishing indicators. Avoid visiting it or entering any data.',
    Critical: 'This URL matches several strong phishing patterns. Do not open it.',
  }[riskLevel];

  return {
    url: parsed.href,
    host,
    riskScore,
    riskLevel,
    summary,
    findings,
    recommendations,
  };
}
