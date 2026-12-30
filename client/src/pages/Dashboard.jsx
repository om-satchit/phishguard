import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { supabase } from '../lib/supabaseClient';
import { analyzeUrl, fetchHistory, deleteHistoryItem } from '../lib/api';
import RiskResult from '../components/RiskResult.jsx';
import HistoryList from '../components/HistoryList.jsx';

const LEVEL_CLASS = { Low: 'level-low', Medium: 'level-medium', High: 'level-high', Critical: 'level-critical' };

export default function Dashboard({ session }) {
  const navigate = useNavigate();
  const email = session?.user?.email || 'user';
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState('');

  async function loadHistory() {
    setHistoryLoading(true);
    setHistoryError('');
    try {
      const data = await fetchHistory();
      setHistory(data.items || []);
    } catch (err) {
      setHistory([]);
      setHistoryError(err.message || 'Could not load analysis history.');
    } finally {
      setHistoryLoading(false);
    }
  }

  useEffect(() => {
    loadHistory();
  }, []);

  async function handleAnalyze(e) {
    e.preventDefault();
    setError('');
    setResult(null);
    setLoading(true);
    try {
      const data = await analyzeUrl(url);
      setResult(data);
      await loadHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  function handleSelectHistory(item) {
    setResult({
      url: item.url,
      riskScore: item.risk_score,
      riskLevel: item.risk_level,
      summary: 'Result from your scan history.',
      findings: item.findings || [],
      recommendations: item.recommendations || [],
      fromHistory: true,
    });
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  async function handleDeleteHistory(id) {
    setError('');
    try {
      await deleteHistoryItem(id);
      setHistory((prev) => prev.filter((h) => h.id !== id));
    } catch (err) {
      setError(err.message || 'Could not delete history item.');
    }
  }

  async function handleLogout() {
    await supabase.auth.signOut();
    navigate('/login');
  }

  return (
    <div className="container">
      <header className="topbar">
        <div className="brand-inline">
          <span aria-hidden="true">🛡️</span>
          <strong>PhishGuard</strong>
        </div>
        <div className="topbar-right">
          <span className="muted">{email}</span>
          <button className="btn btn-ghost" onClick={handleLogout}>Log out</button>
        </div>
      </header>

      <section className="hero">
        <h1>Analyze a URL for phishing risks</h1>
        <p className="muted">
          Paste any link below. PhishGuard checks it for suspicious patterns and gives it a risk score from 0 (safe) to 100 (dangerous).
        </p>
        <form className="analyze-form" onSubmit={handleAnalyze}>
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com/login"
            aria-label="URL to analyze"
            required
          />
          <button className="btn btn-primary" type="submit" disabled={loading || !url.trim()}>
            {loading ? 'Analyzing…' : 'Analyze'}
          </button>
        </form>
        {error && <p className="error" role="alert">{error}</p>}
      </section>

      {result && <RiskResult result={result} levelClass={LEVEL_CLASS} />}

      <section className="history-section">
        <h2>Analysis history</h2>
        {historyError && <p className="error" role="alert">{historyError}</p>}
        <HistoryList
          items={history}
          loading={historyLoading}
          levelClass={LEVEL_CLASS}
          onSelect={handleSelectHistory}
          onDelete={handleDeleteHistory}
        />
      </section>

      <footer className="muted center small">
        PhishGuard &mdash; PS 01 &middot; Heuristic analysis for educational purposes; always double-check links yourself.
      </footer>
    </div>
  );
}
