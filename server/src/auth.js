import { anonClient } from './supabase.js';

/**
 * Express middleware that verifies a Supabase access token
 * (Authorization: Bearer <token>) and attaches req.user.
 */
export function requireAuth(req, res, next) {
  const match = (req.headers.authorization || '').match(/^Bearer\s+(.+)$/i);
  const token = match ? match[1].trim() : '';
  if (!token) {
    return res.status(401).json({ error: 'Missing access token' });
  }
  if (!anonClient) {
    return res.status(500).json({ error: 'Server is not configured for authentication' });
  }

  anonClient.auth
    .getUser(token)
    .then(({ data, error }) => {
      if (error || !data?.user) {
        return res.status(401).json({ error: 'Invalid or expired session' });
      }
      req.user = data.user;
      next();
    })
    .catch(() => res.status(401).json({ error: 'Invalid or expired session' }));
}
