/*
 * VeriChar: checks for links and images whose addresses come from the API.
 */
(function () {
  'use strict';
  function safeHttpsUrl(u) {
    if (typeof u !== 'string' || !u) return '';
    try {
      const parsed = new URL(u);
      if (parsed.protocol !== 'https:' || parsed.username || parsed.password) return '';
      return parsed.href;
    } catch (e) { return ''; }
  }
  function safeXamanUrl(u) {
    if (typeof u !== 'string') return null;
    try {
      const parsed = new URL(u);
      if (parsed.protocol !== 'https:' || (parsed.hostname !== 'xumm.app' && parsed.hostname !== 'xaman.app') || parsed.username || parsed.password || parsed.port) return null;
      return parsed.href;
    } catch (e) { return null; }
  }
  window.VeriCharSafeUrl = { safeHttpsUrl: safeHttpsUrl, safeXamanUrl: safeXamanUrl };
}());
