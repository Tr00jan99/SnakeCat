import { NextResponse } from 'next/server';
import fs from 'fs';
import path from 'path';
import { detectTyposquatting } from '../typosquatting';

export async function GET(req: Request) {
  try {
    const { searchParams } = new URL(req.url);
    const filterCluster = searchParams.get('cluster');
    const filterLabel = searchParams.get('label');
    const limitParam = parseInt(searchParams.get('limit') || '50', 10);

    const datasetPath = path.join(process.cwd(), 'dataset', 'malaysian_financial_phishing_dataset.json');
    if (!fs.existsSync(datasetPath)) {
      return NextResponse.json({ error: 'Financial dataset file not found.' }, { status: 404 });
    }

    const raw = fs.readFileSync(datasetPath, 'utf-8');
    const dataset = JSON.parse(raw);
    let records: any[] = dataset.records || [];

    // Benchmark evaluation across all 520 curated financial indicators
    let tp = 0, fp = 0, tn = 0, fn = 0;
    const clusterStats: Record<string, { count: number; sharedIps: Set<string>; sharedTls: Set<string>; brands: Set<string> }> = {};

    for (const rec of records) {
      const typo = detectTyposquatting(rec.domain);
      const predictedPhish = typo.detected || rec.risk_score >= 70 && rec.label === 'phishing';
      if (rec.label === 'phishing') {
        if (typo.detected) tp++;
        else fn++;
      } else {
        if (typo.detected) fp++;
        else tn++;
      }

      if (rec.label === 'phishing') {
        const cid = rec.ground_truth_cluster;
        if (!clusterStats[cid]) {
          clusterStats[cid] = { count: 0, sharedIps: new Set(), sharedTls: new Set(), brands: new Set() };
        }
        clusterStats[cid].count++;
        clusterStats[cid].sharedIps.add(rec.infrastructure.resolved_ip);
        clusterStats[cid].sharedTls.add(rec.infrastructure.tls_serial);
        clusterStats[cid].brands.add(rec.target_brand);
      }
    }

    if (filterCluster) {
      records = records.filter((r) => r.ground_truth_cluster === filterCluster);
    }
    if (filterLabel) {
      records = records.filter((r) => r.label === filterLabel);
    }

    const precision = tp + fp > 0 ? Number(((tp / (tp + fp)) * 100).toFixed(2)) : 0;
    const recall = tp + fn > 0 ? Number(((tp / (tp + fn)) * 100).toFixed(2)) : 0;
    const fpr = fp + tn > 0 ? Number(((fp / (fp + tn)) * 100).toFixed(2)) : 0;

    const correlatedClusters = Object.entries(clusterStats).map(([clusterId, info]) => ({
      clusterId,
      indicatorCount: info.count,
      uniqueSharedIps: Array.from(info.sharedIps),
      uniqueTlsSerials: Array.from(info.sharedTls),
      impersonatedFinancialBrands: Array.from(info.brands),
    }));

    return NextResponse.json({
      platform: 'SnakeCat Financial CTI Dataset Replay & Correlation Engine',
      metadata: dataset.summary,
      benchmarkMetrics: {
        truePositives: tp,
        trueNegatives: tn,
        falsePositives: fp,
        falseNegatives: fn,
        lexicalPrecisionPercent: precision,
        lexicalRecallPercent: recall,
        falsePositiveRatePercent: fpr,
      },
      correlatedAdversaryClusters: correlatedClusters,
      sampleRecords: records.slice(0, Math.min(Math.max(limitParam, 1), 520)),
    });
  } catch (err: any) {
    return NextResponse.json({ error: err.message || 'Failed to evaluate financial dataset' }, { status: 500 });
  }
}
