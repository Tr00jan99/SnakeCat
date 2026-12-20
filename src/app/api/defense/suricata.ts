export interface SuricataRulesResult {
  httpDropRule: string;
  tlsSniDropRule: string;
  dnsDropRule: string;
  rawRuleset: string;
}

export function generateSuricataRules(domain: string, ip?: string, brand?: string): SuricataRulesResult {
  const cleanDomain = domain.toLowerCase().replace(/^(https?:\/\/)?(www\.)?/, '').split('/')[0].split(':')[0];
  const sidBase = 9000000 + Math.floor(Math.random() * 900000);
  const msgTag = brand ? `SNAKECAT Financial Phishing Intercept [${brand}]` : 'SNAKECAT Financial Phishing Host Detected';

  const httpDropRule = `drop http $HOME_NET any -> $EXTERNAL_NET any (msg:"${msgTag} HTTP"; flow:established,to_server; http.host; content:"${cleanDomain}"; nocase; classtype:trojan-activity; sid:${sidBase}; rev:1;)`;
  const tlsSniDropRule = `drop tls $HOME_NET any -> $EXTERNAL_NET any (msg:"${msgTag} TLS SNI"; flow:established,to_server; tls.sni; content:"${cleanDomain}"; nocase; classtype:trojan-activity; sid:${sidBase + 1}; rev:1;)`;
  const dnsDropRule = `drop dns $HOME_NET any -> any any (msg:"${msgTag} DNS Query"; dns.query; content:"${cleanDomain}"; nocase; classtype:trojan-activity; sid:${sidBase + 2}; rev:1;)`;

  const rawRuleset = [
    `# ==============================================================================`,
    `# SNAKECAT AUTOMATED SURICATA / SNORT INTRUSION DETECTION RULES`,
    `# Generated for Perimeter Defense & SOC Firewall Import`,
    `# Target: ${cleanDomain} | Host IP: ${ip || 'Any'}`,
    `# ==============================================================================`,
    httpDropRule,
    tlsSniDropRule,
    dnsDropRule
  ].join('\n');

  return {
    httpDropRule,
    tlsSniDropRule,
    dnsDropRule,
    rawRuleset
  };
}
