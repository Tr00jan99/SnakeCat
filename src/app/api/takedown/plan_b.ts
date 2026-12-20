import { ForensicDossier } from './dossier';

export interface PlanBResult {
  registrarAbuseEmail: string;
  registrarName: string;
  emailSubject: string;
  emailBodyRfc5322: string;
  mailtoUrl: string;
  takedownStatus: 'ready_for_dispatch' | 'dispatched';
}

// Common Registrar Abuse Contacts
const REGISTRAR_ABUSE_DIRECTORY: Record<string, string> = {
  'namecheap': 'abuse@namecheap.com',
  'godaddy': 'abuse@godaddy.com',
  'cloudflare': 'abuse@cloudflare.com',
  'hostinger': 'abuse@hostinger.com',
  'tucows': 'abuse@tucows.com',
  'dynadot': 'abuse@dynadot.com',
  'porkbun': 'abuse@porkbun.com',
  'namesilo': 'abuse@namesilo.com',
  'aliyun': 'abuse@alibaba-inc.com',
  'ovh': 'abuse@ovh.net',
  'hetzner': 'abuse@hetzner.com',
  'digitalocean': 'abuse@digitalocean.com',
  'shinjiru': 'abuse@shinjiru.com.my',
  'exabytes': 'abuse@exabytes.my'
};

export function executePlanBPermanentDeath(params: {
  dossier: ForensicDossier;
  registrarRaw?: string;
  ispRaw?: string;
}): PlanBResult {
  let registrarName = params.registrarRaw || 'Domain Registrar';
  let abuseEmail = 'abuse@registrar.com';

  const regLower = registrarName.toLowerCase();
  for (const [key, email] of Object.entries(REGISTRAR_ABUSE_DIRECTORY)) {
    if (regLower.includes(key)) {
      abuseEmail = email;
      break;
    }
  }

  // Also check ISP for hosting abuse
  if (abuseEmail === 'abuse@registrar.com' && params.ispRaw) {
    const ispLower = params.ispRaw.toLowerCase();
    for (const [key, email] of Object.entries(REGISTRAR_ABUSE_DIRECTORY)) {
      if (ispLower.includes(key)) {
        abuseEmail = email;
        registrarName = params.ispRaw;
        break;
      }
    }
  }

  const subject = `[URGENT TAKEDOWN DEMAND] Active Credential-Harvesting Phishing Attack - ${params.dossier.targetDomain} (Ref: ${params.dossier.caseReferenceId})`;

  const emailBody = `
To: ${abuseEmail}
Subject: ${subject}
Date: ${params.dossier.generatedAtUtc}
Content-Type: text/plain; charset=UTF-8

Dear Abuse Mitigation & Legal Compliance Team (${registrarName}),

This is an urgent formal notice submitted under ICANN Registrar Accreditation Agreement (RAA) Section 3.7.7 and your corporate Acceptable Use Policy (AUP) regarding a confirmed, active cybercrime incident operating via your services.

1. INCIDENT OVERVIEW
--------------------------------------------------------------------------------
Malicious Hostname: ${params.dossier.targetDomain}
Full URL Target: ${params.dossier.targetUrl}
Resolved IP: ${params.dossier.resolvedIp || 'N/A'} (ASN: ${params.dossier.asn || 'N/A'})
Victim Brand: ${params.dossier.brandImpersonated || 'Financial / Corporate Institution'}
Incident Timestamp: ${params.dossier.generatedAtUtc}
Case Tracking ID: ${params.dossier.caseReferenceId}

2. FORENSIC EVIDENCE & ATTACK VERIFICATION
--------------------------------------------------------------------------------
The target hostname is actively operating as a fraudulent landing page configured to harvest customer credentials, passwords, and banking authentication data.

Evidence Details:
- SHA-256 DOM Checksum: ${params.dossier.domSha256 || 'N/A'}
- Form Exfiltration Endpoint: ${params.dossier.formActions?.join(', ') || 'Direct Input Capture'}
- Targeted Fields: ${params.dossier.harvestedFields?.join(', ') || 'Credentials / Financial data'}
- TLS Serial Number: ${params.dossier.sslCertificate?.serial || 'N/A'}
- Cryptographic Proof: ${params.dossier.digitalSignature}

${params.dossier.cloudflareStatus.isProxied ? `NOTE: Target is using a reverse proxy. Unmasked origin server identified at: ${params.dossier.cloudflareStatus.unmaskedOriginIp || 'Cloudflare Network'}` : ''}

3. REQUESTED ACTION
--------------------------------------------------------------------------------
In accordance with standard cyber fraud mitigation protocols, we formally request:
1. Immediate suspension (clientHold / serverHold) of domain: ${params.dossier.targetDomain}
2. Preservation of server connection logs for law enforcement referral.

Please confirm receipt of this notice and provide your internal ticket tracking reference.

Sincerely,
SnakeCat Financial Threat Intelligence Platform
CSIRT Threat Intelligence Team
Ref Signature: ${params.dossier.digitalSignature.substring(0, 16)}
`.trim();

  const mailtoUrl = `mailto:${abuseEmail}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(emailBody)}`;

  return {
    registrarAbuseEmail: abuseEmail,
    registrarName,
    emailSubject: subject,
    emailBodyRfc5322: emailBody,
    mailtoUrl,
    takedownStatus: 'ready_for_dispatch'
  };
}
