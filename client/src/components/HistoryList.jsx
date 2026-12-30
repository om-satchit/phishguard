function formatDate(iso) {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export default function HistoryList({ items, loading, levelClass, onSelect, onDelete }) {
  if (loading) return <p className="muted">Loading history&hellip;</p>;
  if (items.length === 0) return <p className="muted">No scans yet. Analyze your first URL above.</p>;

  return (
    <ul className="history-list">
      {items.map((item) => (
        <li key={item.id} className="history-item">
          <button className="history-main" onClick={() => onSelect(item)} title="View this result">
            <span className="history-url">{item.url}</span>
            <span className="muted small">{formatDate(item.created_at)}</span>
          </button>
          <div className="history-meta">
            <span className={'badge ' + (levelClass[item.risk_level] || 'level-low')}>
              {item.risk_level} &middot; {item.risk_score}
            </span>
            <button
              className="btn btn-ghost btn-small"
              onClick={() => onDelete(item.id)}
              aria-label={'Delete scan for ' + item.url}
            >
              Delete
            </button>
          </div>
        </li>
      ))}
    </ul>
  );
}
