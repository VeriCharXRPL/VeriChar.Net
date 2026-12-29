/* Shared short-lived marker for a Xaman request that must survive a phone browser reload or a new tab.
   Stores only what the return needs. Never puts a secret in the URL. */
(function (root) {
  var KEY = 'verichar.pendingXaman.v1';
  var MAX_MS = 15 * 60 * 1000;
  var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  function read() {
    var p = null;
    try { p = JSON.parse(localStorage.getItem(KEY) || 'null'); } catch (e) { p = null; }
    var until = p ? Math.min(Date.parse(p.expiresAt), Number(p.savedAt) + MAX_MS) : NaN;
    var id = p && (p.requestId || p.challengeId);
    if (p && p.kind && p.kind !== 'proof' && p.kind !== 'decision' && p.kind !== 'key') return null;
    if (!p || typeof p.kind !== 'string' || !UUID.test(String(id || '')) || !(until > Date.now())) {
      try { localStorage.removeItem(KEY); } catch (e) { /* storage unavailable */ }
      return null;
    }
    if (!p.requestId) p.requestId = String(id).toLowerCase();
    return p;
  }
  function remember(p) {
    if (!p || typeof p.kind !== 'string' || !UUID.test(String(p.requestId || ''))) return;
    try {
      localStorage.setItem(KEY, JSON.stringify({
        kind: p.kind,
        requestId: String(p.requestId).toLowerCase(),
        requestSecret: typeof p.requestSecret === 'string' && /^[0-9a-f]{64}$/.test(p.requestSecret) ? p.requestSecret : null,
        needId: p.needId || null,
        expiresAt: p.expiresAt,
        savedAt: Date.now(),
        signUrl: typeof p.signUrl === 'string' && /^https:\/\/(xumm\.app|xaman\.app)\//.test(p.signUrl) ? p.signUrl : null,
        qrUrl: typeof p.qrUrl === 'string' && /^https:\/\/(xumm\.app|xaman\.app)\//.test(p.qrUrl) ? p.qrUrl : null,
        statement: typeof p.statement === 'string' ? p.statement : null,
        signer: typeof p.signer === 'string' ? p.signer : null
      }));
    } catch (e) { /* storage unavailable */ }
  }
  function forget(kind) {
    try {
      if (!kind) { localStorage.removeItem(KEY); return; }
      var p = JSON.parse(localStorage.getItem(KEY) || 'null');
      if (!p || p.kind === kind) localStorage.removeItem(KEY);
    } catch (e) { /* storage unavailable */ }
  }
  root.VeriCharPendingXaman = { key: KEY, read: read, remember: remember, forget: forget };
})(typeof window !== 'undefined' ? window : globalThis);
