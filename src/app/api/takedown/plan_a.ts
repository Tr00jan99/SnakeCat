import { sanitizeOutboundUrl } from '../utils';

export interface PlanAResult {
  googleSafeBrowsing: {
    status: 'prepared' | 'submitted' | 'error';
    submissionUrl: string;
    details: string;
  };
  urlhaus: {
    status: 'prepared' | 'submitted' | 'error';
    apiEndpoint: string;
    payload: Record<string, any>;
    details: string;
  };
  phishTank: {
    status: 'prepared' | 'submitted';
    submissionUrl: string;
    details: string;
  };
  summary: string;
}

export async function executePlanAFastKill(params: {
  targetUrl: string;
  targetDomain: string;
  threatType: string;
  brandImpersonated?: string;
  urlhausApiKey?: string;
}): Promise<PlanAResult> {
  const result: PlanAResult = {
    googleSafeBrowsing: {
      status: 'prepared',
      submissionUrl: `https://safebrowsing.google.com/safebrowsing/report_phish/?url=${encodeURIComponent(params.targetUrl)}`,
      details: 'Direct Google Safe Browsing submission link generated. Triggers red security warning screen across Chrome, Safari, and Firefox in 15-30 mins.'
    },
    urlhaus: {
      status: 'prepared',
      apiEndpoint: 'https://urlhaus-api.abuse.ch/v1/insert/',
      payload: {
        token: params.urlhausApiKey || 'OPTIONAL_ABUSE_CH_API_TOKEN',
        url: params.targetUrl,
        threat: params.threatType.toLowerCase().includes('malware') ? 'malware_download' : 'online_scam',
        tags: ['phishing', 'zero-day', params.brandImpersonated ? params.brandImpersonated.toLowerCase().replace(/\s+/g, '_') : 'credential_harvesting']
      },
      details: 'Standard URLhaus Abuse.ch API insertion payload constructed for community threat feed propagation.'
    },
    phishTank: {
      status: 'prepared',
      submissionUrl: `https://phishtank.org/`,
      details: 'Crowdsourced phishing pool verification trigger ready.'
    },
    summary: 'Plan A Fast Kill package successfully compiled. Ready to distribute to global browser blocklists.'
  };

  // If URLhaus API key is provided, attempt live automated submission!
  if (params.urlhausApiKey && params.urlhausApiKey !== 'OPTIONAL_ABUSE_CH_API_TOKEN') {
    try {
      const form = new URLSearchParams();
      form.append('token', params.urlhausApiKey);
      form.append('url', params.targetUrl);
      form.append('threat', result.urlhaus.payload.threat);
      form.append('tags', result.urlhaus.payload.tags.join(','));

      const res = await fetch(sanitizeOutboundUrl(result.urlhaus.apiEndpoint), {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
        signal: AbortSignal.timeout(4000)
      });
      const json = await res.json();
      if (json && json.query_status === 'ok') {
        result.urlhaus.status = 'submitted';
        result.urlhaus.details = `Live submission successful! URLhaus ID: ${json.urlhaus_id || 'Active'}`;
      }
    } catch (e: any) {
      result.urlhaus.status = 'error';
      result.urlhaus.details = `Live submission attempt error: ${e.message}`;
    }
  }

  return result;
}
