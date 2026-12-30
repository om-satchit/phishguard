import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import { anonClient, adminClient } from './supabase.js';
import { requireAuth } from './auth.js';
import { analyzeUrl } from './analyzer.js';

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 4000;
const ORIGIN = process.env.CORS_ORIGIN || 'http://localhost:5173';

app.use(cors({ origin: ORIGIN }));
app.use(express.json({ limit: '16kb' }));
app.use('/api', rateLimit({ windowMs: 60_000, max: 60, standardHeaders: true, legacyHeaders: false }));

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, supabase: Boolean(anonClient && adminClient) });
});

// ---- Phase 2: URL analysis API (protected) ----
app.post('/api/analyze', requireAuth, async (req, res) => {
  try {
    const result = analyzeUrl(req.body?.url);
    if (result.error) {
      return res.status(400).json({ error: result.error });
    }

    // Phase 3: persist the scan for this user
    let record = null;
    if (adminClient) {
      const { data, error } = await adminClient
        .from('url_analysis')
        .insert({
          user_id: req.user.id,
          url: result.url,
          risk_score: result.riskScore,
          risk_level: result.riskLevel,
          findings: result.findings,
          recommendations: result.recommendations,
        })
        .select()
        .single();
      if (error) {
        console.error('[phishguard] Failed to save analysis:', error.message);
      } else {
        record = data;
      }
    }

    res.json({ ...result, record });
  } catch (err) {
    console.error('[phishguard] Analyze failed:', err);
    res.status(500).json({ error: 'Analysis failed. Please try again.' });
  }
});

// ---- Phase 3: retrieve previous scans (per authenticated user) ----
app.get('/api/history', requireAuth, async (req, res) => {
  if (!adminClient) return res.status(500).json({ error: 'Database is not configured' });
  const { data, error } = await adminClient
    .from('url_analysis')
    .select('id, url, risk_score, risk_level, findings, recommendations, created_at')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false })
    .limit(50);
  if (error) {
    console.error('[phishguard] Failed to load history:', error.message);
    return res.status(500).json({ error: 'Could not load history' });
  }
  res.json({ items: data });
});

app.delete('/api/history/:id', requireAuth, async (req, res) => {
  if (!adminClient) return res.status(500).json({ error: 'Database is not configured' });
  const { error } = await adminClient
    .from('url_analysis')
    .delete()
    .eq('id', req.params.id)
    .eq('user_id', req.user.id);
  if (error) {
    console.error('[phishguard] Failed to delete record:', error.message);
    return res.status(500).json({ error: 'Could not delete record' });
  }
  res.json({ ok: true });
});

if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log('[phishguard] API listening on http://localhost:' + PORT);
    console.log('[phishguard] Supabase configured: ' + Boolean(anonClient && adminClient));
  });
}

export default app;
