/*
 * VeriChar: watch a Xaman signing request. Reconnects the Xaman WebSocket a bounded number of
 * times and polls the VeriChar server every 4 seconds for up to 5 minutes.
 * The WebSocket only triggers a server check; the server decides the result.
 */
(function () {
  'use strict';
  function watch(url, opts) {
    var closed = false;
    var socket = null;
    var retryTimer = null;
    var pollTimer = null;
    var polling = false;
    var attempts = 0;
    var stopAt = Date.now() + 300000;
    var handle = { close: close };

    function close() {
      if (closed) return;
      closed = true;
      if (retryTimer !== null && typeof clearTimeout === 'function') clearTimeout(retryTimer);
      if (pollTimer !== null && typeof clearInterval === 'function') clearInterval(pollTimer);
      retryTimer = null;
      pollTimer = null;
      if (socket) {
        var s = socket;
        socket = null;
        try { s.close(); } catch (e) { /* closed */ }
      }
    }
    function active() {
      if (closed) return false;
      if (Date.now() > stopAt || (opts.active && !opts.active())) { close(); return false; }
      return true;
    }
    function retry() {
      if (!active() || attempts >= 5) return;
      var delay = Math.min(10000, 1500 * Math.pow(2, attempts));
      attempts += 1;
      if (typeof setTimeout === 'function') retryTimer = setTimeout(connect, delay);
    }
    function connect() {
      retryTimer = null;
      if (!active()) return;
      try {
        var ws = new WebSocket(url);
        socket = ws;
        ws.onopen = function () { if (!closed && socket === ws) attempts = 0; };
        ws.onmessage = function (ev) {
          if (socket !== ws || !active()) return;
          var m = null;
          try { m = JSON.parse(ev.data); } catch (e) { return; }
          if (!m || typeof m !== 'object') return;
          opts.message(m, handle);
        };
        ws.onerror = function () { try { ws.close(); } catch (e) { /* closing */ } };
        ws.onclose = function () {
          if (socket !== ws) return;
          socket = null;
          retry();
        };
      } catch (e) {
        socket = null;
        retry(); // polling fallback + manual continue button still work
      }
    }

    pollTimer = setInterval(function () {
      if (!active() || polling) return;
      if (typeof document !== 'undefined' && (document.visibilityState === 'hidden' || document.hidden)) return;
      polling = true;
      Promise.resolve().then(function () {
        if (active()) return opts.poll(handle);
        return undefined;
      }).then(function (result) {
        polling = false;
        if (result === false) close();
      }, function () { polling = false; });
    }, 4000);

    if (url && /^wss:\/\/xumm\.app\//.test(url) && typeof WebSocket !== 'undefined') connect();
    return handle;
  }
  if (typeof module === 'object' && module.exports) module.exports = watch;
  else window.VeriCharXamanWatch = watch;
}());
