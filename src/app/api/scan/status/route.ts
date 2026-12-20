import { NextResponse } from 'next/server';
import { formatVtResponse } from '../../utils';
import { setCachedResult } from '../../cache';
import { isRateLimited } from '../../ratelimit';
import { detectTyposquatting } from '../../typosquatting';
import { performTargetLookup } from '../../lookup';

export async function POST(req: Request) {
  try {
    // Rate Limiting Check
    const ip = req.headers.get('x-forwarded-for') || req.headers.get('x-real-ip') || '127.0.0.1';
    if (await isRateLimited(ip)) {
      return NextResponse.json({ error: 'Too many requests. Please try again later.' }, { status: 429 });
    }

    const { analysisId, targetId, resolvedUrl, redirectChain } = await req.json();

    if (!analysisId) {
      return NextResponse.json({ error: 'Missing analysis ID' }, { status: 400 });
    }

    // SSRF Prevention: Validate that analysisId only contains safe characters (alphanumeric, -, _, =, :)
    // This prevents path traversal or URL manipulation attacks flagged by CodeQL.
    if (!/^[A-Za-z0-9\-\_\=\:]+$/.test(analysisId)) {
      return NextResponse.json({ error: 'Invalid analysis ID format' }, { status: 400 });
    }

    const apiKey = process.env.VIRUSTOTAL_API_KEY;
    if (!apiKey) {
      return NextResponse.json({ error: 'VirusTotal API key is not configured' }, { status: 500 });
    }

    const getOptions = {
        method: 'GET',
        headers: { accept: 'application/json', 'x-apikey': apiKey }
    };

    // 1. Check Analysis Status
    const analysisRes = await fetch(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, getOptions);
    const analysisData = await analysisRes.json();
    
    if (analysisData.error) {
        return NextResponse.json({ error: analysisData.error.message }, { status: 400 });
    }

    const status = analysisData.data.attributes.status;

    if (status === 'queued' || status === 'in_progress') {
        return NextResponse.json({ 
            status: 'queued', 
            message: 'Analysis in progress...',
            analysisId: analysisId
        });
    }

    // 2. Analysis is completed! Fetch the full object (File or URL) to get rich details.
    // VT provides the link to the full object in `links.item`
    const itemUrl = analysisData.data.links?.item;
    let formattedResponse: any;
    
    if (!itemUrl) {
        // Fallback to analysis data if no item link is provided (common for URL scans)
        formattedResponse = formatVtResponse(analysisData.data);
    } else {
        // SSRF Prevention: Ensure the URL provided by the API actually points to VirusTotal
        if (!itemUrl.startsWith('https://www.virustotal.com/api/v3/')) {
            return NextResponse.json({ error: 'Invalid item URL from upstream' }, { status: 502 });
        }

        const itemRes = await fetch(itemUrl, getOptions);
        const itemData = await itemRes.json();

        if (itemData.error) {
           return NextResponse.json({ error: itemData.error.message }, { status: 400 });
        }

        formattedResponse = formatVtResponse(itemData.data);
    }

    // Run Typosquatting Check and Target Lookup (Geo-IP & Whois/RDAP) for URL targets on the resolved destination URL
    const isHash = /^[a-fA-F0-9]{32,64}$/.test(targetId || '');
    if (targetId && !isHash) {
      const checkUrl = resolvedUrl || targetId;
      const typosquatResult = detectTyposquatting(checkUrl);
      if (typosquatResult.detected) {
        formattedResponse.typosquatting = typosquatResult;
      }
      
      const lookupResult = await performTargetLookup(checkUrl, apiKey);
      if (lookupResult) {
        formattedResponse.lookup = lookupResult;
      }
    }
    
    if (resolvedUrl) {
      formattedResponse.resolvedUrl = resolvedUrl;
    }
    if (redirectChain) {
      formattedResponse.redirectChain = redirectChain;
    }
    
    // Save to Cache if targetId was passed!
    if (targetId) {
        await setCachedResult(targetId, formattedResponse);
    }
    
    return NextResponse.json(formattedResponse);

  } catch (error) {
    console.error(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
