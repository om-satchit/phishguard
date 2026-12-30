export default function RiskResult({ result, levelClass }) {
  const { riskScore, riskLevel, summary, findings, recommendations, fromHistory } = result;
  const level = levelClass[riskLevel] || 'level-low';

  return (
    <section className={'card result-card ' + level} aria-live="polite">
      <div className="result-head">
        <div>
          <p className="muted small">{fromHistory ? 'Saved result' : 'Analysis result'}</p>
          <p className="result-url" title={result.url}>{result.url}</p>
        </div>
        <div className="score-box">
          <span className="score">{riskScore}</span>
          <span className={'badge ' + level}>{riskLevel} risk</span>
        </div>
      </div>

      <div className="scorebar" role="img" aria-label={'Risk score ' + riskScore + ' out of 100'}>
        <div className="scorebar-fill" style={{ width: riskScore + '%' }} />
      </div>

      <p className="summary">{summary}</p>

      {findings.length > 0 && (
        <>
          <h3>Findings</h3>
          <ul className="findings">
            {findings.map((f) => (
              <li key={f.id + f.label}>
                <span className="finding-weight">+{f.weight}</span>
                <span>
                  <strong>{f.label}</strong>
                  {f.detail && <span className="muted"> &mdash; {f.detail}</span>}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}

      <h3>Recommendations</h3>
      <ul className="recommendations">
        {recommendations.map((r, i) => (
          <li key={i}>{r}</li>
        ))}
      </ul>
    </section>
  );
}
