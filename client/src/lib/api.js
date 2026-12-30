import { supabase } from './supabaseClient';

const API_URL = import.meta.env.VITE_API_URL ?? (import.meta.env.DEV ? 'http://localhost:4000' : '');

async function authedFetch(path, options = {}) {
  const { data } = await supabase.auth.getSession();
  const token = data?.session?.access_token;

  const res = await fetch(API_URL + path, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: 'Bearer ' + token } : {}),
      ...options.headers,
    },
  });

  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401) {
      await supabase.auth.signOut();
    }
    throw new Error(body.error || 'Request failed (' + res.status + ')');
  }
  return body;
}

export const analyzeUrl = (url) =>
  authedFetch('/api/analyze', { method: 'POST', body: JSON.stringify({ url }) });

export const fetchHistory = () => authedFetch('/api/history');

export const deleteHistoryItem = (id) => authedFetch('/api/history/' + id, { method: 'DELETE' });
