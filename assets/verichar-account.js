/*
 * VeriChar Account & Privacy Settings (/account). Runs only from this file (no inline script),
 * so the page's Content-Security-Policy allows script-src 'self' and nothing else.
 *
 * Each role (donor, charity, vendor, enterprise) signs in with its own XRPL wallet, sets a
 * passcode, turns on 2-step verification (authenticator app, email or SMS code, plus one-time
 * recovery codes), and keeps its release keys in a ZERO-KNOWLEDGE vault: encrypted on this
 * device (verichar-key-vault.js) before upload. VeriChar receives only ciphertext, a
 * passcode-derived verifier (stored as a scrypt hash), and public keys. Never the passcode,
 * a private key, the vault key, the passkey PRF output, or any biometric data.
 */
(function () {
  'use strict';
  const Vault = window.VeriCharKeyVault;
  // One passkey for apex and www: pin the WebAuthn RP ID to verichar.net on every verichar.net
  // host; use the page's own host in development (localhost).
  const h = location.hostname;
  const RP_ID = (h === 'verichar.net' || h.endsWith('.verichar.net')) ? 'verichar.net' : h;
  const metaApi = document.querySelector('meta[name="verichar-api-base-url"]');
  let API = (metaApi && metaApi.content) || 'https://api.verichar.net';
  if (['localhost', '127.0.0.1'].includes(location.hostname)) {
    const override = new URLSearchParams(location.search).get('api');
    if (override && /^http:\/\/(localhost|127\.0\.0\.1):\d{2,5}$/.test(override)) API = override;
  }
  const SESSION_KEY = 'verichar.accountSession.v1';
  const CLASSIC_RE = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
  const $ = (s) => document.querySelector(s);
  const ERRORS = {
    forbidden_field: 'Blocked: this page tried to send a secret field. Nothing was sent.',
    signin_statement_invalid: 'That signature does not match the wallet address. Sign the exact message shown with the same wallet.',
    challenge_expired: 'The sign-in request expired. Start again.',
    invalid_request: 'That signing request is not valid here. Please start again.',
    passcode_incorrect: 'That passcode is not right.',
    passcode_locked: 'Too many wrong passcodes. Try again in 15 minutes.',
    passcode_too_short: 'Use at least 12 characters.',
    passcode_too_simple: 'Choose a passcode that is not a simple run or a repeated character.',
    invalid_code: 'That code is not right.',
    code_expired: 'That code expired. Send a new one.',
    replayed_code: 'That code was already used. Wait for the next one.',
    too_many_codes: 'Too many codes sent. Wait 10 minutes.',
    too_many_attempts: 'Too many tries for that code. Send a new one.',
    sms_unavailable: 'SMS codes are not available here. Use an authenticator app or email.',
    email_unavailable: 'Email codes are not available here. Use an authenticator app.',
    second_factor_required: 'Finish 2-step verification first.',
    passcode_verification_required: 'Unlock with your passcode first.',
    account_session_required: 'Your session ended. Sign in again.',
    vault_rewrap_required: 'Your passcode and your key vault must change together. Reload this page and try again.',
    vault_version_conflict: 'Your vault changed on another device. Reload and try again.',
    vault_kdf_mismatch: 'Set your passcode before saving a vault.',
    rate_limited: 'Too many tries. Wait a minute.',
    prf_not_supported: 'This passkey or browser cannot unlock a vault (no WebAuthn PRF). Use a supported phone or browser, or your Vault Recovery Kit.',
    passkey_not_supported: 'This browser does not support passkeys.',
    vault_unlock_failed: 'Could not unlock the vault. Use your fingerprint or passkey, or your Vault Recovery Kit.',
    second_factor_must_differ: 'Use an authenticator app, or a different email or phone than the one you sign in with.',
    invalid_email: 'Enter a valid email address.',
    invalid_phone: 'Enter your mobile number with the country code, like +1 555 123 4567.',
    email_send_failed: 'We could not send that email. Try again in a moment.',
    sms_send_failed: 'We could not send that text. Try again in a moment, or use email.',
    wallet_link_required: 'Link your signing account first.',
    step_up_required: 'For your safety, confirm your passcode again, then try again.',
    already_linked: 'This account already has a signing account linked.',
    address_unavailable: 'That wallet address cannot be used for this account. Try a different one.',
    invalid_address: 'Enter your XRPL wallet address (starts with r).',
    recovery_code_required: 'Enter one of your recovery codes to reset this account.',
    use_wallet_reset: 'This account has a signing account linked. Reset it with your wallet on the sign-in screen.',
    confirmation_required: 'Tick the box to confirm the reset erases your vault.',
    signature_declined: 'The request was declined in Xaman. Start again when you are ready.',
    xaman_unavailable: 'Xaman is not reachable right now. Try again in a moment.',
    contact_already_attached: 'This account already has an email or phone sign-in.',
    contact_unavailable: 'This email or phone cannot be added to this account. Use a different one.',
    passcode_confirmation_required: 'Enter your passcode to confirm.',
    active_escrow_pending: 'You can delete your account once your open jobs are paid out or refunded.',
    csrf_check_failed: 'Security check failed. Reload this page and try again.',
    invalid_recovery_key: 'That Recovery Key is not valid. Check for typos and try again.',
    no_recovery_slot: 'No Recovery Kit has been set up for this vault.',
    recovery_kit_exists: 'This vault already has a Vault Recovery Kit. The saved kit was kept.',
  };
  const CONTACT_ERRORS = {
    sms_unavailable: 'Text-message codes are not available right now. Use your email instead.',
    email_unavailable: 'Email codes are not available right now. Try again later or use your wallet.',
    code_expired: 'That code expired. Send a new one.',
    invalid_code: 'That code is not right. Check it and try again.',
  };
  const errText = (body, status) => (body && ERRORS[body.error]) || (body && body.error ? 'Request failed (' + body.error + ').' : status ? 'Request failed (' + status + ').' : 'Could not reach the VeriChar API.');

  // Session token lives in an HttpOnly, Secure, SameSite=Lax cookie on the API origin (never in
  // browser web storage). sessionStorage holds ONLY non-secret { expiresAt } metadata.
  let session = null; // { expiresAt } — UI metadata only (no secret token)
  let status = null;
  const vaultSession = Vault.createMemoryVaultSession({
    idleMs: Vault.DEFAULT_IDLE_LOCK_MS,
    onLock: (reason) => {
      if (reason === 'idle' || reason === 'hidden') say('#vaultMsg', 'warn', 'Vault locked automatically after inactivity.');
      render();
    },
  });
  vaultSession.attachWindowListeners(window, document);
  try {
    const s = JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null');
    if (s && Date.parse(s.expiresAt) > Date.now()) {
      session = { expiresAt: s.expiresAt };
      if (s.token !== undefined) sessionStorage.setItem(SESSION_KEY, JSON.stringify(session)); // strip any legacy token
    } else {
      sessionStorage.removeItem(SESSION_KEY);
    }
  } catch (e) { session = null; }
  const saveSession = (s) => {
    session = s && s.expiresAt ? { expiresAt: s.expiresAt } : null;
    if (session) sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
    else sessionStorage.removeItem(SESSION_KEY);
  };

  async function api(path, { method = 'GET', body, retried = false } = {}) {
    const headers = { accept: 'application/json' };
    if (method !== 'GET' && method !== 'HEAD') headers['x-verichar-csrf'] = '1';
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      if (path.indexOf('/v1/account/security/webauthn/') === 0) Vault.assertWebAuthnSafe(body); // response fields only at credential.response.*
      else Vault.assertServerSafe(body); // defense in depth: the server rejects these too
    }
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 20000);
    try {
      const res = await fetch(API + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ctl.signal, credentials: 'include' });
      let data = null;
      try { data = await res.json(); } catch (e) { data = null; }
      if (res.status === 401) { saveSession(null); vaultSession.lock('session_ended'); status = null; render(); }
      clearTimeout(timer);
      if (!retried && method !== 'GET' && res.status === 403 && data && data.error === 'passkey_step_up_required'
          && status && !status.accountSettingsLocked && Vault.passkeySupported()
          && path.indexOf('/v1/account/security/webauthn/step-up/') !== 0
          && path.indexOf('/v1/account/security/webauthn/signin/') !== 0) {
        // The server refused before changing anything. Confirm with the passkey once, then repeat the same request.
        const confirmed = await confirmAccountPasskey();
        if (confirmed) return await api(path, { method, body, retried: true });
      }
      return { ok: res.ok, status: res.status, body: data };
    } catch (e) { return { ok: false, status: 0, body: null }; } finally { clearTimeout(timer); }
  }

  let accountPasskeyConfirming = null;
  function confirmAccountPasskey() {
    if (accountPasskeyConfirming) return accountPasskeyConfirming;
    accountPasskeyConfirming = (async () => {
      try {
        const o = await api('/v1/account/security/webauthn/step-up/options', { method: 'POST', body: {} });
        if (!o.ok || !o.body || !o.body.publicKey) return false;
        const pk = o.body.publicKey;
        const got = await navigator.credentials.get({ publicKey: {
          challenge: b64uBytes(pk.challenge),
          rpId: pk.rpId,
          timeout: pk.timeout || 120000,
          userVerification: 'required',
          allowCredentials: (pk.allowCredentials || []).map((c) => ({ type: 'public-key', id: b64uBytes(c.id), transports: c.transports })),
        } });
        if (!got) return false;
        const v = await api('/v1/account/security/webauthn/step-up/verify', { method: 'POST', body: { challengeId: o.challengeId, credential: Vault.assertionJSON(got) } });
        return Boolean(v.ok && v.body && v.body.steppedUp === true);
      } catch { return false; }
    })().finally(() => { accountPasskeyConfirming = null; });
    return accountPasskeyConfirming;
  }
  function say(id, kind, text) {
    const el = $(id); if (!el) return;
    el.textContent = '';
    if (!text) return;
    const d = document.createElement('div'); d.className = 'msg ' + kind; d.textContent = text; el.appendChild(d);
  }
  function show(id, on) { const el = $(id); if (el) el.hidden = !on; }
  const twoEnrollNoteDefault = $('#twoEnrollNote') ? $('#twoEnrollNote').textContent : '';

  async function refresh() {
    const r = await api('/v1/account/security');
    let noPasskeyInfo = null;
    if (r.ok && r.body) {
      status = r.body;
      if (r.body.session && r.body.session.expiresAt) saveSession({ expiresAt: r.body.session.expiresAt });
    } else if (r.status === 403 && r.body && r.body.error === 'passkey_step_up_required') {
      // Signed in, but account settings stay closed until this session's passkey step-up is fresh.
      status = { accountSettingsLocked: true, account: { role: '', address: null }, session: {}, passcode: {}, secondFactor: {}, vault: {}, webauthn: { credentials: [{}] } };
      accountPasskeyOk = false;
      const locked = status;
      const info = await gateRead('/v1/account/session');
      if (status !== locked) return undefined;
      if (info.ok && info.body && info.body.passkeyRegistered === false) {
        status.noPasskey = true;
        noPasskeyInfo = info;
      } else if (info.status === 401) {
        status = null;
        render();
        return gateFailure(info);
      } else if (!info.ok || !info.body) {
        status.sessionLookupFailed = true;
      }
    } else {
      status = null;
    }
    render();
    if (noPasskeyInfo) return handleMissingPasskey(noPasskeyInfo);
    if (status && status.sessionLookupFailed) {
      openAccountFallback(false);
      scheduleGateLookupRecovery(status);
    }
    return undefined;
  }
  let accountPasskeyOk = false;
  function passkeyCount() {
    if (!status) return 0;
    return status.webauthn && Array.isArray(status.webauthn.credentials) ? status.webauthn.credentials.length : 0;
  }
  function b64uBytes(s) {
    const pad = s.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(pad + '==='.slice((pad.length + 3) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }
  let gateSetup = null; // existing passcode setup form, moved into the gate while it is needed
  let gateSetupInfo = null;
  function restoreGateSetup() {
    if (!gateSetup) return;
    const saved = gateSetup;
    gateSetup = null;
    for (const item of saved.slice().reverse()) {
      if (item.next && item.next.parentNode === item.parent) item.parent.insertBefore(item.el, item.next);
      else item.parent.appendChild(item.el);
    }
    show('#accountFallback', true);
  }
  function render() {
    show('#signinCard', !status);
    const needsPasskey = Boolean(status) && passkeyCount() > 0 && !accountPasskeyOk;
    if (!needsPasskey) restoreGateSetup();
    show('#accountPasskeyGate', needsPasskey);
    const noPasskey = needsPasskey && status && (status.noPasskey === true || status.sessionLookupFailed === true);
    show('#accountPasskeyNote', !noPasskey);
    const passkeyButton = $('#accountPasskeyUnlock');
    if (passkeyButton && passkeyButton.parentNode) passkeyButton.parentNode.hidden = Boolean(noPasskey);
    show('#accountFallbackSummary', !noPasskey);
    show('#securityCards', Boolean(status) && !needsPasskey);
    if (!status) return;
    const s = status;
    const contact = s.account.signInContact && s.account.signInContact.sentTo;
    $('#who').textContent = s.account.role + ' · ' + (s.account.address || contact || 'email or phone sign-in');
    $('#stLink').textContent = s.account.walletLinked ? 'Linked' : 'Not linked yet (needed before money moves)';
    $('#stPass').textContent = s.passcode.set ? (s.session.passcodeOk ? 'Set · unlocked' : 'Set · locked') : 'Not set';
    $('#stTwo').textContent = s.secondFactor.enabled ? (s.session.secondFactorOk ? 'On · verified' : 'On · verify to continue') : (s.secondFactor.required ? 'Not set (required for ' + s.account.role + ' accounts)' : 'Not set (optional for donors)');
    $('#stVault').textContent = s.vault.present ? ('v' + s.vault.vaultVersion + ' · key ' + s.vault.keyVersion + ' · ' + s.vault.passkeys + ' passkey(s)') : 'None yet';
    const oneTap = s.webauthn && s.webauthn.available ? s.webauthn.credentials.length : 0;
    if ($('#passkeyOneTap')) $('#passkeyOneTap').textContent = oneTap ? ('One-tap confirmations are on for ' + oneTap + ' passkey(s): Face ID / fingerprint alone confirms releases and proofs.') : 'Passkeys you add here also turn on one-tap Face ID / fingerprint confirmations (passcode or 2-step stays as the fallback).';
    show('#passSet', !s.passcode.set);
    show('#passUnlock', s.passcode.set && !s.session.passcodeOk);
    show('#twoEnroll', s.session.passcodeOk && (!s.secondFactor.enabled || s.session.secondFactorOk));
    const twoEnrollNote = $('#twoEnrollNote');
    if (twoEnrollNote) twoEnrollNote.textContent = s.secondFactor.enabled ? $('#stTwo').textContent : twoEnrollNoteDefault;
    show('#twoVerify', s.session.passcodeOk && s.secondFactor.enabled && !s.session.secondFactorOk);
    const donorPasscode = s.account.role === 'donor' && s.session.passcodeOk && (!s.secondFactor.enabled || s.session.secondFactorOk);
    const isDonor = s.account.role === 'donor';
    const securityReady = Boolean((s.session.passcodeOk && s.session.secondFactorOk) || donorPasscode);
    show('#vaultCard', securityReady && !isDonor);
    show('#donorPasskeyCard', securityReady && isDonor);
    show('#linkCard', ((s.session.passcodeOk && s.session.secondFactorOk) || donorPasscode) && !s.account.walletLinked);
    // Wallet-first account with no email / phone sign-in yet: add one (never a second account).
    const full = Boolean(s.session.passcodeOk && s.session.secondFactorOk);
    show('#attachCard', full && !s.account.signInContact && (s.secondFactor.emailAvailable || s.secondFactor.smsAvailable));
    $('#attachMethod').querySelector('option[value="email"]').hidden = !s.secondFactor.emailAvailable;
    $('#attachMethod').querySelector('option[value="sms"]').hidden = !s.secondFactor.smsAvailable;
    if (!s.secondFactor.emailAvailable && $('#attachMethod').value === 'email') { $('#attachMethod').value = 'sms'; attachFields(); }
    show('#deleteNeedFull', !full);
    show('#deleteForm', full);
    $('#smsOpt').hidden = !s.secondFactor.smsAvailable;
    $('#emailOpt').hidden = !s.secondFactor.emailAvailable;
    $('#recoLeft').textContent = String(s.secondFactor.recoveryCodesLeft);
    show('#recoRegenRow', s.secondFactor.enabled && s.session.secondFactorOk);
    // Recovery for an email / phone-first account with no linked signing account (a linked one resets with its wallet).
    const contactReset = Boolean(s.account.signInContact) && !s.account.walletLinked;
    show('#contactResetBox', contactReset);
    show('#contactResetCodeRow', contactReset && s.secondFactor.enabled);
    $('#contactResetCodeNote').textContent = s.secondFactor.recoveryCodesLeft > 0
      ? 'Because 2-step verification is on, enter one of your recovery codes. Each recovery code works once.'
      : 'Because 2-step verification is on, a recovery code is needed, and this account has none left. Email VeriChar@proton.me for help.';
    const donorNoVault = s.account.role === 'donor' && !s.vault.present;
    show('#vaultCreate', !s.vault.present && !donorNoVault);
    show('#vaultHave', s.vault.present);
    $('#vaultState').textContent = vaultSession.isUnlocked() ? 'Unlocked on this device (keys in memory only). Lock when done.' : 'Locked.';
    show('#vaultUnlocked', vaultSession.isUnlocked() || donorNoVault);
    // Download Recovery Kit makes a NEW kit and replaces the stored slot, so offer it only when the server vault has none.
    const openNow = (typeof vaultSession.get === 'function' ? vaultSession.get() : null);
    const legacyOpen = Boolean(openNow && openNow.record && Array.isArray(openNow.record.slots) && openNow.record.slots.some((x) => x && x.kind === 'passcode'));
    show('#recoveryKitBtn', !donorNoVault && !legacyOpen && s.vault.present === true && s.vault.hasRecoveryKit === false);
    show('#vaultRotate', !donorNoVault);
    show('#vaultLock', !donorNoVault);
    if (s.vault.present && !vaultSession.isUnlocked()) {
      // Legacy vaults (with a passcode slot) may use the passcode one last time, to migrate only.
      api('/v1/account/vault?metadata=1').then((vr) => {
        const legacy = Boolean(vr.ok && vr.body && vr.body.vault && hasPasscodeSlot(vr.body.vault));
        show('#vaultLegacyPassRow', legacy); show('#vaultUnlockPass', legacy);
        if (vr.ok && vr.body && vr.body.vault && !hasRecoverySlot(vr.body.vault)) show('#recoveryUnlockBox', false);
      }).catch(() => undefined);
    } else { show('#vaultLegacyPassRow', false); show('#vaultUnlockPass', false); }
    renderMigrate();
    show('#vaultBackupPrompt', Boolean(s.vault.present && s.vault.passkeys < 2 && !s.vault.hasRecoveryKit));
    show('#recoveryUnlockBox', Boolean(s.vault.present && s.vault.hasRecoveryKit && !vaultSession.isUnlocked()));
    const pkBtn = $('#vaultUnlockPasskey');
    if (pkBtn) pkBtn.className = (s.vault.passkeys > 0 && Vault.passkeySupported()) ? 'btn gold' : 'btn';
    show('#passkeyAdd', vaultSession.isUnlocked() && Vault.passkeySupported());
    $('#done').hidden = !(s.passcode.set && s.secondFactor.enabled && s.session.secondFactorOk);
  }

  // ---------- email / phone one-time code sign-in (no wallet needed) ----------
  // contact code -> passcode -> a different 2nd factor -> full session. The server answers the
  // same whether or not an account exists; the passcode and vault never leave this device.
  function pickTab(which) {
    const p = which === 'passkey';
    const c = which === 'contact';
    const w = which === 'wallet';
    if ($('#tabPasskey')) $('#tabPasskey').setAttribute('aria-selected', String(p));
    $('#tabContact').setAttribute('aria-selected', String(c));
    $('#tabWallet').setAttribute('aria-selected', String(w));
    if ($('#panelPasskey')) show('#panelPasskey', p);
    show('#panelContact', c);
    show('#panelWallet', w);
    say('#signinMsg', '', '');
  }
  if ($('#tabPasskey')) $('#tabPasskey').addEventListener('click', () => pickTab('passkey'));
  $('#tabContact').addEventListener('click', () => pickTab('contact'));
  $('#tabWallet').addEventListener('click', () => pickTab('wallet'));
  if ($('#tabPasskey')) pickTab(Vault.passkeySupported() ? 'passkey' : 'contact');

  let passkeySignInBusy = false;
  if ($('#passkeySignInBtn')) {
    $('#passkeySignInBtn').addEventListener('click', async () => {
      if (passkeySignInBusy) return undefined;
      if (!Vault.passkeySupported()) return say('#signinMsg', 'err', ERRORS.passkey_not_supported);
      passkeySignInBusy = true;
      $('#passkeySignInBtn').disabled = true;
      say('#signinMsg', '', '');
      try {
        const o = await api('/v1/account/security/webauthn/signin/options', { method: 'POST', body: {} });
        if (!o.ok || !o.body || !o.body.publicKey) {
          return say('#signinMsg', 'err', errText(o.body, o.status));
        }
        const pk = o.body.publicKey;
        let credential;
        try {
          const got = await navigator.credentials.get({ publicKey: {
            challenge: b64uBytes(pk.challenge),
            rpId: pk.rpId || PASSKEY_RP_ID,
            timeout: pk.timeout || 120000,
            userVerification: 'required',
          } });
          if (!got) { const e = new Error('cancelled'); e.name = 'NotAllowedError'; throw e; }
          credential = Vault.assertionJSON(got);
        } catch (e) {
          return say('#signinMsg', 'err', e && e.name === 'NotAllowedError' ? 'The passkey prompt was cancelled.' : 'Could not confirm with your passkey.');
        }
        const v = await api('/v1/account/security/webauthn/signin/verify', { method: 'POST', body: { challengeId: o.body.challengeId, credential } });
        if (!v.ok || !v.body || v.body.signedIn !== true) {
          return say('#signinMsg', 'err', v.status === 403 ? 'Could not confirm with your passkey.' : errText(v.body, v.status));
        }
        accountPasskeyOk = true;
        say('#signinMsg', '', '');
        return await refresh();
      } catch (e) {
        return say('#signinMsg', 'err', 'Could not confirm with your passkey.');
      } finally {
        passkeySignInBusy = false;
        $('#passkeySignInBtn').disabled = false;
      }
    });
  }
  let contactChallenge = null;
  // Cloudflare Turnstile bot check for POST /v1/account/contact/start (action account_contact_start).
  // Same widget and site key as the Charity Portal email form. Tokens are single-use, so the
  // widget is reset after every send.
  const IS_LOCAL = ['localhost', '127.0.0.1'].includes(location.hostname);
  const metaTurnstile = document.querySelector('meta[name="turnstile-site-key"]');
  const TURNSTILE_KEY = IS_LOCAL ? '1x00000000000000000000AA' : ((metaTurnstile && metaTurnstile.content.trim()) || '');
  let turnstileId = null;
  let turnstileTimedOut = false;
  let turnstileRetry = 0;
  let turnstileToken = '';
  function ensureTurnstile() {
    if (turnstileId !== null || !TURNSTILE_KEY || !$('#contactChallenge')) return;
    if (!document.head || typeof document.head.append !== 'function' || typeof document.createElement !== 'function') return;
    turnstileId = 'loading';
    const script = document.createElement('script');
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit' + (turnstileTimedOut ? '&retry=' + (++turnstileRetry) : '');
    script.async = true;
    let finished = false;
    const failLoad = () => {
      if (finished) return;
      finished = true;
      clearTimeout(loadTimer);
      turnstileId = null;
      if (typeof script.remove === 'function') script.remove();
      else if (script.parentNode) script.parentNode.removeChild(script);
    };
    // A content blocker may drop the script without sending an error event.
    const loadTimer = setTimeout(() => { turnstileTimedOut = true; failLoad(); }, 12000);
    script.onload = () => {
      if (finished) return;
      finished = true;
      clearTimeout(loadTimer);
      try {
        turnstileId = window.turnstile.render('#contactChallenge', {
          sitekey: TURNSTILE_KEY,
          action: 'account_contact_start',
          theme: 'dark',
          callback: (t) => { turnstileToken = t; },
          'expired-callback': () => { turnstileToken = ''; },
          'error-callback': () => { turnstileToken = ''; },
        });
      } catch (e) { turnstileId = null; }
    };
    script.onerror = failLoad;
    document.head.append(script);
  }
  function resetTurnstile() {
    turnstileToken = '';
    if (window.turnstile && turnstileId !== null && turnstileId !== 'loading') {
      try { window.turnstile.reset(turnstileId); } catch (e) { /* widget gone */ }
    }
  }
  function contactFields() {
    const sms = $('#contactMethod').value === 'sms';
    $('#contactLabel').textContent = sms ? 'Mobile number (with country code)' : 'Email address';
    const input = $('#contactValue');
    input.type = sms ? 'tel' : 'email'; input.autocomplete = sms ? 'tel' : 'email'; input.placeholder = sms ? '+1 555 123 4567' : 'you@example.com';
  }
  $('#contactMethod').addEventListener('change', contactFields);
  ensureTurnstile();
  let contactSending = false;
  $('#contactStart').addEventListener('click', async () => {
    if (contactSending) return undefined;
    const method = $('#contactMethod').value; const value = $('#contactValue').value.trim();
    if (!value) return say('#signinMsg', 'err', method === 'sms' ? 'Enter your mobile number.' : 'Enter your email address.');
    if (!turnstileToken) {
      ensureTurnstile();
      return say('#signinMsg', 'err', 'The security check is unavailable right now. Please try again in a minute.');
    }
    const body = { role: $('#role').value, method };
    if (method === 'sms') body.phone = value.replace(/[\s().-]/g, ''); else body.email = value;
    body.challengeToken = turnstileToken;
    contactSending = true;
    let r;
    try { r = await api('/v1/account/contact/start', { method: 'POST', body }); }
    finally { contactSending = false; }
    resetTurnstile();
    if (!r.ok) return say('#signinMsg', 'err', (r.body && CONTACT_ERRORS[r.body.error]) || errText(r.body, r.status));
    contactChallenge = r.body.challengeId;
    reverifyChallenge = null;
    show('#contactStep1', false); show('#contactStep2', true);
    $('#contactCode').value = ''; $('#contactCode').focus();
    return say('#signinMsg', 'ok', 'Code sent to ' + r.body.sentTo + '. It expires in 10 minutes.');
  });
  $('#contactBack').addEventListener('click', () => {
    contactChallenge = null; show('#contactStep2', false); show('#contactStep1', true); say('#signinMsg', '', '');
    if (reverifyChallenge) {
      reverifyChallenge = null;
      return refresh();
    }
    return undefined;
  });
  let contactFinishing = false;
  $('#contactFinish').addEventListener('click', async () => {
    if (contactFinishing) return undefined;
    contactFinishing = true;
    try { return await finishContactSignIn(); } finally { contactFinishing = false; }
  });
  async function finishContactSignIn() {
    const code = $('#contactCode').value.trim();
    if (!/^\d{6}$/.test(code)) return say('#signinMsg', 'err', 'Enter the 6-digit code.');
    const wasReverify = Boolean(reverifyChallenge && reverifyChallenge === contactChallenge);
    let r = await api(wasReverify ? '/v1/account/contact/reverify/finish' : '/v1/account/contact/finish', { method: 'POST', body: { challengeId: contactChallenge, code } });
    for (let attempt = 1; wasReverify && attempt <= 2 && (r.status === 0 || r.status >= 500); attempt++) {
      await new Promise((resolve) => setTimeout(resolve, attempt * 300));
      r = await api('/v1/account/contact/reverify/finish', { method: 'POST', body: { challengeId: contactChallenge, code } });
    }
    if (!r.ok) {
      if (r.status === 410 || (r.body && r.body.error === 'too_many_attempts')) {
        contactChallenge = null; reverifyChallenge = null;
        show('#contactStep2', false); show('#contactStep1', true);
        if (wasReverify) return beginSignInReverify();
      } else if (wasReverify && (r.status === 0 || r.status >= 500)) {
        // The code may have been accepted before the connection failed.
        const info = await api('/v1/account/session');
        if (info.ok && info.body && info.body.setupNeedsReverify === false
            && (!reverifyAccount || (info.body.account && info.body.account.id === reverifyAccount.id))) {
          reverifyChallenge = null; contactChallenge = null;
          $('#contactCode').value = '';
          show('#contactStep2', false); show('#contactStep1', true);
          say('#signinMsg', '', '');
          return refresh();
        }
      }
      return say('#signinMsg', 'err', (r.body && CONTACT_ERRORS[r.body.error]) || errText(r.body, r.status));
    }
    saveSession({ token: r.body.token, expiresAt: r.body.expiresAt });
    reverifyChallenge = null;
    contactChallenge = null; $('#contactCode').value = ''; $('#contactValue').value = '';
    show('#contactStep2', false); show('#contactStep1', true);
    say('#signinMsg', '', '');
    return refresh();
  }

  // ---------- wallet sign-in ----------
  let challenge = null;
  const WALLET_REVERIFY_KEY = 'verichar.walletReverify';
  function walletReverifyPending() {
    try { return sessionStorage.getItem(WALLET_REVERIFY_KEY) === '1'; } catch (e) { return walletReverifyMemory; }
  }
  let walletReverifyMemory = false;
  function setWalletReverifyPending(on) {
    walletReverifyMemory = Boolean(on);
    try { if (on) sessionStorage.setItem(WALLET_REVERIFY_KEY, '1'); else sessionStorage.removeItem(WALLET_REVERIFY_KEY); } catch (e) { /* memory keeps it */ }
  }
  let mode = 'signin'; // or 'reset': wallet-signed recovery that erases vault, passcode and 2FA
  $('#signinStart').addEventListener('click', () => startChallenge('signin'));
  $('#resetStart').addEventListener('click', () => {
    if (!$('#resetConfirm').checked) return say('#signinMsg', 'err', 'Tick the box to confirm the reset erases your vault.');
    return startChallenge('reset');
  });
  async function startChallenge(which) {
    mode = which;
    const role = $('#role').value; const address = $('#address').value.trim();
    if (!CLASSIC_RE.test(address)) return say('#signinMsg', 'err', 'Enter your XRPL wallet address (starts with r).');
    const via = $('#viaXaman').checked ? 'xaman' : undefined;
    const reverifying = which === 'signin' && walletReverifyPending();
    let r = reverifying
      ? await api('/v1/account/signin/challenge', { method: 'POST', body: via ? { reverify: true, via } : { reverify: true } })
      : await api('/v1/account/' + which + '/challenge', { method: 'POST', body: via ? { role, address, via } : { role, address } });
    if (reverifying && r.status === 401) {
      // The previous session ended; the wallet itself can start a new sign-in.
      setWalletReverifyPending(null);
      r = await api('/v1/account/signin/challenge', { method: 'POST', body: via ? { role, address, via } : { role, address } });
    } else if (reverifying && r.ok && r.body && r.body.statement) {
      // Show the wallet the server chose: the signed-in account's linked wallet.
      $('#address').value = r.body.statement.address;
      $('#role').value = r.body.statement.role;
    }
    if (!r.ok) return say('#signinMsg', 'err', errText(r.body, r.status));
    challenge = r.body;
    if (via && r.body.xaman) rememberXaman({ kind: which, challengeId: r.body.challengeId, expiresAt: r.body.expiresAt, signUrl: r.body.xaman.signUrl, qrUrl: r.body.xaman.qrUrl });
    else forgetXaman(which === 'reset' ? 'reset' : 'signin');
    show('#signinManual', !via); show('#signinXaman', Boolean(via));
    if (via) { showXamanLinks('#xamanLink', '#xamanQr', r.body.xaman); watchAccountXaman(r.body.xaman.websocketUrl, () => finishSignin(challenge && challenge.requestSecret ? { requestSecret: challenge.requestSecret } : {})); }
    else $('#signMessage').textContent = r.body.messageHex;
    return say('#signinMsg', 'ok', (which === 'reset' ? 'Reset: ' : '') + (via ? 'Confirm in Xaman (a sign request, not a payment), then tap “I’ve signed”.' : 'Sign the hex message below with this wallet, then paste the public key and signature.'));
  }
  let accountXamanWs = null;
  let accountXamanRetryTimer = null;
  let accountXamanPollTimer = null;
  let accountXamanWatchGen = 0;
  function closeAccountXamanWs() {
    accountXamanWatchGen += 1;
    if (accountXamanRetryTimer && typeof clearTimeout === 'function') { clearTimeout(accountXamanRetryTimer); }
    accountXamanRetryTimer = null;
    if (accountXamanPollTimer && typeof clearInterval === 'function') { clearInterval(accountXamanPollTimer); }
    accountXamanPollTimer = null;
    if (accountXamanWs) { try { accountXamanWs.close(); } catch (e) { /* closed */ } accountXamanWs = null; }
  }
  function watchAccountXaman(url, onTrigger) {
    closeAccountXamanWs();
    const gen = accountXamanWatchGen;
    const stopAt = Date.now() + 300000;
    // Bounded polling fallback so a dropped WebSocket or backgrounded tab never stalls sign-in.
    if (typeof setInterval === 'function') {
      accountXamanPollTimer = setInterval(() => {
        if (gen !== accountXamanWatchGen || Date.now() > stopAt) { closeAccountXamanWs(); return; }
        if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
        onTrigger();
      }, 4000);
    }
    if (!url || !/^wss:\/\/xumm\.app\//.test(url) || typeof WebSocket === 'undefined') return;
    let attempts = 0;
    const connect = () => {
      if (gen !== accountXamanWatchGen || Date.now() > stopAt) return;
      try {
        const ws = new WebSocket(url);
        accountXamanWs = ws;
        ws.onopen = () => { attempts = 0; };
        ws.onmessage = (ev) => {
          let m = null; try { m = JSON.parse(ev.data); } catch (e) { return; }
          if (!m || typeof m !== 'object') return;
          if (m.expired === true) { closeAccountXamanWs(); onTrigger(); return; }
          if (typeof m.signed === 'boolean') { closeAccountXamanWs(); onTrigger(); }
        };
        ws.onerror = () => { try { ws.close(); } catch (e) { /* closing */ } };
        ws.onclose = () => {
          if (accountXamanWs === ws) accountXamanWs = null;
          if (gen !== accountXamanWatchGen || Date.now() > stopAt || attempts >= 5) return;
          const delay = Math.min(10000, 1500 * Math.pow(2, attempts));
          attempts += 1;
          if (typeof setTimeout === 'function') accountXamanRetryTimer = setTimeout(connect, delay);
        };
      } catch (e) { /* polling fallback + manual continue button still work */ }
    };
    connect();
  }
  let finishingSignin = false;
  async function finishSignin(body) {
    if (finishingSignin) return undefined;
    finishingSignin = true;
    const extra = mode === 'reset' ? { confirm: 'ERASE' } : {};
    let r;
    try {
      const finishBody = Object.assign({ challengeId: challenge && challenge.challengeId }, extra, body);
      r = await api('/v1/account/' + mode + '/finish', { method: 'POST', body: finishBody });
      for (let attempt = 1; mode === 'signin' && walletReverifyPending() && attempt <= 2 && (r.status === 0 || r.status >= 500); attempt++) {
        await new Promise((resolve) => setTimeout(resolve, attempt * 300));
        r = await api('/v1/account/signin/finish', { method: 'POST', body: finishBody });
      }
    } finally { finishingSignin = false; }
    if (r.status === 202) return say('#signinMsg', 'warn', 'Not signed yet. Finish in Xaman, then try again.');
    if (!r.ok) return say('#signinMsg', 'err', errText(r.body, r.status));
    setWalletReverifyPending(null);
    saveSession({ token: r.body.token, expiresAt: r.body.expiresAt });
    forgetXaman();
    if (mode === 'reset') { lockVault(); $('#resetConfirm').checked = false; }
    challenge = null; mode = 'signin';
    say('#signinMsg', '', '');
    return refresh();
  }
  $('#signinManualDone').addEventListener('click', () => finishSignin({ publicKey: $('#pubKey').value.trim(), signature: $('#sig').value.trim() }));
  $('#signinXamanDone').addEventListener('click', () => finishSignin(challenge && challenge.requestSecret ? { requestSecret: challenge.requestSecret } : {}));
  // ---------- recovery for an email / phone-first account with no linked signing account ----------
  // Needs only the session from the email / phone code, so it works when the passcode is lost.
  // Once 2-step verification is on, one recovery code is required. Erases vault, passcode, 2-step
  // verification and recovery codes; the sign-in email or phone is kept.
  $('#contactResetBtn').addEventListener('click', async () => {
    if (!status || !status.account.signInContact || status.account.walletLinked) return;
    if (!$('#contactResetConfirm').checked) return say('#contactResetMsg', 'err', 'Tick the box to confirm the reset erases your vault.');
    const body = { confirm: 'ERASE' };
    if (status.secondFactor.enabled) {
      const code = $('#contactResetCode').value.trim();
      if (!code) return say('#contactResetMsg', 'err', 'Enter one of your recovery codes.');
      body.recoveryCode = code;
    }
    const r = await api('/v1/account/reset/contact', { method: 'POST', body });
    $('#contactResetCode').value = '';
    if (!r.ok) return say('#contactResetMsg', 'err', errText(r.body, r.status));
    lockVault();
    $('#contactResetConfirm').checked = false; $('#contactResetBox').open = false;
    saveSession({ token: r.body.token, expiresAt: r.body.expiresAt });
    await refresh();
    return say('#passMsg', 'ok', 'Account reset. Set a new passcode, then turn on 2-step verification again.');
  });

  $('#logout').addEventListener('click', async () => {
    setWalletReverifyPending(false); await api('/v1/account/session/logout', { method: 'POST', body: {} }); forgetXaman(); lockVault(); saveSession(null); status = null; render(); });


  // First-time setup on a session that is not fresh from sign-in: the server answers
  // step_up_required with reverifySignIn. Send the existing sign-in code to the stored sign-in
  // contact and show the existing code step; finishing it renews the sign-in without losing unlock checks.
  let reverifyChallenge = null;
  let reverifyAccount = null;
  let reverifySending = null;
  const needsSignInReverify = (r) => Boolean(r && !r.ok && r.body && r.body.error === 'step_up_required' && r.body.reverifySignIn === true);
  function showSignInAgain(account, failure) {
    reverifyChallenge = null;
    status = null;
    accountPasskeyOk = false;
    render();
    show('#signinCard', true);
    show('#contactStep2', false); show('#contactStep1', true);
    if (account && account.role) $('#role').value = account.role;
    if (account && !account.signInContact && account.address) {
      pickTab('wallet');
      mode = 'signin';
      $('#address').value = account.address;
      setWalletReverifyPending(true);
      show('#signinManual', false); show('#signinXaman', false);
      return say('#signinMsg', 'warn', ERRORS.account_session_required);
    }
    pickTab('contact');
    if (failure) return say('#signinMsg', 'err', (failure.body && CONTACT_ERRORS[failure.body.error]) || errText(failure.body, failure.status));
    return undefined;
  }
  function beginSignInReverify() {
    if (!reverifySending) reverifySending = sendSignInReverify().finally(() => { reverifySending = null; });
    return reverifySending;
  }
  async function sendSignInReverify() {
    let account = status && status.account && status.account.id ? status.account : null;
    if (!account) {
      const info = await api('/v1/account/session');
      if (info.ok && info.body) account = info.body.account || null;
    }
    if (account && !account.signInContact && account.address) return showSignInAgain(account);
    let r = await api('/v1/account/contact/reverify', { method: 'POST', body: {} });
    if (r.status === 401) return undefined;
    // An offline request never reached the server; try once more.
    if (r.status === 0) {
      await new Promise((resolve) => setTimeout(resolve, 400));
      r = await api('/v1/account/contact/reverify', { method: 'POST', body: {} });
      if (r.status === 401) return undefined;
    }
    if (!r.ok || !r.body || !r.body.challengeId) return showSignInAgain(account, r);
    reverifyChallenge = r.body.challengeId;
    reverifyAccount = account;
    contactChallenge = r.body.challengeId;
    status = null;
    accountPasskeyOk = false;
    render();
    pickTab('contact');
    show('#signinCard', true);
    show('#contactStep1', false); show('#contactStep2', true);
    say('#passMsg', '', ''); say('#twoMsg', '', '');
    show('#totpBox', false); show('#otpConfirmBox', false);
    $('#contactCode').value = ''; $('#contactCode').focus();
    reveal('#signinCard');
    return say('#signinMsg', 'ok', 'Code sent to ' + r.body.sentTo + '. It expires in 10 minutes.');
  }

  // ---------- passcode ----------
  let passSetBusy = false;
  $('#passSetBtn').addEventListener('click', async () => {
    const inGate = Boolean(gateSetup);
    if (inGate && passSetBusy) return undefined;
    const p1 = $('#pass1').value; const p2 = $('#pass2').value;
    if (p1 !== p2) return say('#passMsg', 'err', 'The two passcodes do not match.');
    try { Vault.checkPasscode(p1); } catch (e) { return say('#passMsg', 'err', ERRORS[e.message] || (inGate ? ERRORS.passcode_too_short : e.message)); }
    say('#passMsg', 'warn', 'Deriving keys on this device…');
    if (inGate) passSetBusy = true;
    try {
      const kdf = Vault.newKdf();
      const { authVerifier } = await Vault.deriveSecrets(p1, kdf);
      if (!inGate) { $('#pass1').value = ''; $('#pass2').value = ''; }
      const r = await api('/v1/account/passcode', { method: 'POST', body: { authVerifier, kdf } });
      if (needsSignInReverify(r)) { $('#pass1').value = ''; $('#pass2').value = ''; return beginSignInReverify(); }
      if (inGate) {
        if (r.ok) {
          $('#pass1').value = ''; $('#pass2').value = '';
          pendingPasscode = p1;
          setTimeout(() => { pendingPasscode = null; }, 10 * 60_000);
          say('#passMsg', '', '');
          return continueAfterGatePasscode(p1);
        }
        if (r.status === 401) return gateFailure(r, '#passMsg');
        // The request may have saved the passcode, or another device may have set one.
        const info = await gateRead('/v1/account/session');
        if (info.ok && info.body && info.body.passcode && info.body.passcode.set) {
          gateSetupInfo = info.body;
          const again = await api('/v1/account/passcode/verify', { method: 'POST', body: { authVerifier } });
          $('#pass1').value = ''; $('#pass2').value = '';
          say('#passMsg', '', '');
          return continueAfterGatePasscode(again.ok ? p1 : '');
        }
        if (info.status === 401) return gateFailure(info, '#passMsg');
        return gateFailure(r, '#passMsg');
      }
      if (!r.ok) return say('#passMsg', 'err', errText(r.body, r.status));
      pendingPasscode = p1; // kept in memory only until the vault is created in this visit
      setTimeout(() => { pendingPasscode = null; }, 10 * 60_000);
      say('#passMsg', 'ok', 'Passcode set. Now turn on 2-step verification.');
      return refresh();
    } catch (e) {
      if (!inGate) throw e;
      return say('#passMsg', 'err', 'The security check is unavailable right now. Please try again in a minute.');
    } finally {
      if (inGate) passSetBusy = false;
    }
  });
  let pendingPasscode = null;
  $('#passUnlockBtn').addEventListener('click', async () => {
    const p = $('#passU').value;
    const k = await api('/v1/account/passcode/kdf');
    if (!k.ok) return say('#passMsg', 'err', errText(k.body, k.status));
    let authVerifier;
    try { ({ authVerifier } = await Vault.deriveSecrets(p, k.body.kdf)); } catch (e) { return say('#passMsg', 'err', ERRORS[e.message] || 'That passcode is not right.'); }
    const r = await api('/v1/account/passcode/verify', { method: 'POST', body: { authVerifier } });
    if (!r.ok) return say('#passMsg', 'err', errText(r.body, r.status));
    pendingPasscode = p; setTimeout(() => { pendingPasscode = null; }, 10 * 60_000);
    $('#passU').value = '';
    say('#passMsg', '', '');
    return refresh();
  });

  // ---------- 2-step verification ----------
  $('#recoRegen').addEventListener('click', async () => {
    const r = await api('/v1/account/2fa/recovery-codes', { method: 'POST', body: {} });
    if (!r.ok) return say('#twoMsg', 'err', errText(r.body, r.status));
    showRecovery(r.body.recoveryCodes);
    say('#twoMsg', 'ok', 'New recovery codes made. Your old ones no longer work.');
    return refresh();
  });
  function showRecovery(codes) {
    if (!codes) return;
    const ul = $('#recoList'); ul.textContent = '';
    for (const c of codes) { const li = document.createElement('li'); li.className = 'mono'; li.textContent = c; ul.appendChild(li); }
    show('#recoBox', true);
  }
  $('#totpStart').addEventListener('click', async () => {
    const r = await api('/v1/account/2fa/totp/enroll', { method: 'POST', body: {} });
    if (needsSignInReverify(r)) return beginSignInReverify();
    if (!r.ok) return say('#twoMsg', 'err', errText(r.body, r.status));
    $('#totpSecret').textContent = r.body.secret.replace(/(.{4})/g, '$1 ').trim();
    $('#totpLink').href = r.body.otpauthUri;
    if (window.qrcode) {
      const q = window.qrcode(0, 'M'); q.addData(r.body.otpauthUri); q.make();
      $('#totpQr').src = q.createDataURL(4, 8);
    }
    show('#totpBox', true);
    return undefined;
  });
  $('#totpConfirm').addEventListener('click', async () => {
    const r = await api('/v1/account/2fa/totp/confirm', { method: 'POST', body: { code: $('#totpCode').value.trim() } });
    if (needsSignInReverify(r)) return beginSignInReverify();
    if (!r.ok) return say('#twoMsg', 'err', errText(r.body, r.status));
    show('#totpBox', false); showRecovery(r.body.recoveryCodes);
    say('#twoMsg', 'ok', 'Authenticator app is on.');
    return refresh();
  });
  let otpChallenge = null;
  async function otpEnroll(method) {
    const body = method === 'email' ? { email: $('#emailAddr').value.trim() } : { phone: $('#phoneNum').value.trim() };
    const r = await api('/v1/account/2fa/' + method + '/enroll', { method: 'POST', body });
    if (needsSignInReverify(r)) return beginSignInReverify();
    if (!r.ok) return say('#twoMsg', 'err', errText(r.body, r.status));
    otpChallenge = r.body.challengeId;
    show('#otpConfirmBox', true);
    return say('#twoMsg', 'ok', 'Code sent to ' + r.body.sentTo + '. It expires in 10 minutes.');
  }
  $('#emailStart').addEventListener('click', () => otpEnroll('email'));
  $('#smsStart').addEventListener('click', () => otpEnroll('sms'));
  $('#otpConfirm').addEventListener('click', async () => {
    const r = await api('/v1/account/2fa/confirm', { method: 'POST', body: { challengeId: otpChallenge, code: $('#otpCode').value.trim() } });
    if (needsSignInReverify(r)) return beginSignInReverify();
    if (!r.ok) return say('#twoMsg', 'err', errText(r.body, r.status));
    show('#otpConfirmBox', false); showRecovery(r.body.recoveryCodes);
    say('#twoMsg', 'ok', (r.body.enabled === 'email' ? 'Email' : 'SMS') + ' codes are on.');
    return refresh();
  });
  let verifyChallenge = null;
  $('#verifySend').addEventListener('click', async () => {
    const method = $('#verifyMethod').value;
    if (method !== 'email' && method !== 'sms') return say('#verifyMsg', 'warn', 'Open your authenticator app, or use a recovery code.');
    const r = await api('/v1/account/2fa/send', { method: 'POST', body: { method } });
    if (!r.ok) return say('#verifyMsg', 'err', errText(r.body, r.status));
    verifyChallenge = r.body.challengeId;
    return say('#verifyMsg', 'ok', 'Code sent to ' + r.body.sentTo + '.');
  });
  $('#verifyBtn').addEventListener('click', async () => {
    const method = $('#verifyMethod').value;
    const body = { method, code: $('#verifyCode').value.trim() };
    if (method === 'email' || method === 'sms') body.challengeId = verifyChallenge;
    const r = await api('/v1/account/2fa/verify', { method: 'POST', body });
    if (!r.ok) return say('#verifyMsg', 'err', errText(r.body, r.status));
    $('#verifyCode').value = '';
    say('#verifyMsg', '', '');
    return refresh();
  });

  // ---------- zero-knowledge key vault ----------
  function lockVault() { vaultSession.lock('manual'); }
  const accountId = () => status.account.id;
  async function fetchVault(decryptPasskey = false) {
    const initial = await api('/v1/account/vault');
    let r;
    try {
      r = await Vault.fetchProtectedVault(initial, (path, body) => api(path, { method: 'POST', body }), { rpId: RP_ID, accountId: accountId(), decrypt: decryptPasskey, grant: { action: 'vault_open' } });
    } catch (e) {
      say('#vaultMsg', 'err', (e && e.name === 'NotAllowedError') ? 'The passkey prompt was cancelled.' : (ERRORS[e && e.message] || ERRORS.vault_unlock_failed));
      return null;
    }
    if (!r.ok) { say('#vaultMsg', 'err', errText(r.body, r.status)); return null; }
    return r.opened ? { ...r.body, opened: r.opened } : r.body;
  }
  async function protectedVaultRead() {
    const initial = await api('/v1/account/vault');
    try {
      return await Vault.fetchProtectedVault(initial, (path, body) => api(path, { method: 'POST', body }), { rpId: RP_ID, accountId: accountId(), decrypt: false, grant: { action: 'vault_open' } });
    } catch (e) {
      say('#vaultMsg', 'err', (e && e.name === 'NotAllowedError') ? 'The passkey prompt was cancelled.' : (ERRORS[e && e.message] || ERRORS.vault_unlock_failed));
      return initial;
    }
  }
  async function putVaultResult(record, expectedVersion, rotate) {
    return api(rotate ? '/v1/account/vault/rotate' : '/v1/account/vault', { method: 'POST', body: expectedVersion === null ? { record } : { record, expectedVersion } });
  }
  async function putVault(record, expectedVersion, rotate) {
    const r = await putVaultResult(record, expectedVersion, rotate);
    if (!r.ok) { say('#vaultMsg', 'err', errText(r.body, r.status)); return false; }
    return true;
  }
  $('#vaultLock').addEventListener('click', () => { lockVault(); say('#vaultMsg', '', ''); render(); });
  // ---------- vault setup and legacy migration (Brianne's rule, Dec 28 2026) ----------
  // The vault opens ONLY with a passkey (WebAuthn PRF) or the Vault Recovery Kit. The typed passcode
  // stays a sign-in factor and never decrypts the vault. A new vault is saved only after a PRF passkey
  // slot AND a confirmed Recovery Kit exist. If the browser or device cannot do PRF, setup stops with a
  // message instead of falling back to the passcode.
  //
  // Legacy vaults (made before this rule) still carry a passcode slot. They may be opened with the
  // passcode ONE LAST TIME, only to migrate: add a PRF passkey slot and a Recovery Kit if missing, then
  // remove the passcode slot and re-save (behind the settings gate). After that the passcode never
  // decrypts the vault again.
  const PRF_UNSUPPORTED = 'This browser or device cannot lock your vault with a passkey (no WebAuthn PRF). Use a supported phone or browser, such as a current Chrome, Safari or Edge with a synced passkey.';
  const hasPasscodeSlot = (record) => Boolean(record && Array.isArray(record.slots) && record.slots.some((x) => x && x.kind === 'passcode'));
  const hasPrfSlot = (record) => Boolean(record && record.slots.some((x) => x && x.kind === 'webauthn_prf' && x.rpId === RP_ID));
  const hasRecoverySlot = (record) => Boolean(record && record.slots.some((x) => x && x.kind === 'recovery'));
  const last4 = (key) => String(key || '').replace(/[^A-Za-z0-9]/g, '').slice(-4).toUpperCase();
  const confirmedLast4 = (typed, key) => String(typed || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase() === last4(key) && last4(key).length === 4;
  let setup = null; // { record, dek, payload, kitKey, kitText } kept in memory only until the vault is saved
  let migrate = null; // { kitKey, kitConfirmed } while a legacy vault is being updated
  const downloadText = (text, name) => {
    try {
      const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
      const a = document.createElement('a');
      a.href = url; a.download = name;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (e) { /* the key is still shown for copying or printing */ }
  };
  async function addPrfPasskeyTo(record, dek, payload) {
    const server = await passkeyServerOptions();
    if (server === 'ask') { say('#vaultMsg', 'warn', 'Confirm your passcode, then press the passkey button again. (This turns on one-tap Face ID / fingerprint confirmations.)'); return null; }
    if (server === 'bad') { say('#vaultMsg', 'err', 'That passcode is not right.'); return null; }
    let pk;
    try { pk = await Vault.registerPasskey({ rpId: RP_ID, userName: 'VeriChar ' + status.account.role + ' ' + (status.account.address || status.account.id).slice(0, 8), server: server && server.publicKey }); }
    catch (e) {
      const cancelled = e && e.name === 'NotAllowedError';
      say('#vaultMsg', 'err', cancelled ? 'The passkey prompt was cancelled.' : (e && e.message === 'prf_not_supported' ? PRF_UNSUPPORTED : (ERRORS[e && e.message] || 'Could not add a passkey on this device.')));
      return null;
    }
    try {
      const next = await Vault.addPrfSlot(record, { dek, payload, prfOutput: pk.prfOutput, credentialId: pk.credentialId, prfSalt: pk.prfSalt, rpId: pk.rpId, label: $('#passkeyLabel') ? $('#passkeyLabel').value : '', accountId: accountId() });
      if (server && pk.registration) {
        await api('/v1/account/security/webauthn/register/verify', { method: 'POST', body: { challengeId: server.challengeId, credential: pk.registration, label: ($('#passkeyLabel') && $('#passkeyLabel').value) || undefined } });
      }
      return next;
    } finally { Vault.wipe(pk.prfOutput); }
  }
  function renderSetup() {
    if (!setup) return;
    show('#vaultSetupSteps', true);
    const pk = hasPrfSlot(setup.record); const kit = Boolean(setup.kitKey);
    $('#vaultSetupState').textContent = 'Passkey: ' + (pk ? 'added' : 'not yet') + ' · Vault Recovery Kit: ' + (kit ? 'created, confirm it below' : 'not yet');
    show('#vaultSetupPasskeyBtn', !pk);
    show('#vaultSetupKitBtn', pk && !kit);
    show('#vaultSetupKitBox', kit);
  }
  $('#vaultCreateBtn').addEventListener('click', async () => {
    if (!Vault.passkeySupported()) return say('#vaultMsg', 'err', PRF_UNSUPPORTED);
    const k = await api('/v1/account/passcode/kdf');
    if (!k.ok) return say('#vaultMsg', 'err', errText(k.body, k.status));
    try {
      const made = await Vault.createVaultForPasskey({ accountId: accountId(), kdf: k.body.kdf });
      setup = { record: made.record, dek: made.dek, payload: made.payload, kitKey: null, kitText: null };
    } catch (e) { return say('#vaultMsg', 'err', ERRORS[e.message] || 'Could not create the vault on this device.'); }
    say('#vaultMsg', 'warn', 'Vault made on this device. Now add a passkey, then create and confirm your Vault Recovery Kit.');
    renderSetup();
  });
  if ($('#vaultSetupPasskeyBtn')) $('#vaultSetupPasskeyBtn').addEventListener('click', async () => {
    if (!setup) return undefined;
    const next = await addPrfPasskeyTo(setup.record, setup.dek, setup.payload);
    if (!next) return undefined;
    setup.record = next;
    say('#vaultMsg', 'ok', 'Passkey added. Now create your Vault Recovery Kit.');
    return renderSetup();
  });
  if ($('#vaultSetupKitBtn')) $('#vaultSetupKitBtn').addEventListener('click', async () => {
    if (!setup || !hasPrfSlot(setup.record)) return undefined;
    let out;
    try { out = await Vault.addRecoverySlot(setup.record, { dek: setup.dek, payload: setup.payload, accountId: accountId() }); }
    catch (e) { return say('#vaultMsg', 'err', ERRORS[e.message] || 'Could not generate a Recovery Kit on this device.'); }
    setup.record = out.record; setup.kitKey = out.recoveryKey;
    setup.kitText = Vault.formatRecoveryKitText({ accountId: accountId(), role: status.account.role, recoveryId: out.recoveryId, recoveryKey: out.recoveryKey, keyId: out.record.publicKeys.keyId });
    $('#vaultSetupKitKey').textContent = out.recoveryKey;
    setup.kitId = out.recoveryId;
    say('#vaultMsg', 'warn', 'Save your Vault Recovery Kit, then type its last 4 characters to confirm.');
    return renderSetup();
  });
  if ($('#vaultSetupKitConfirmBtn')) $('#vaultSetupKitConfirmBtn').addEventListener('click', async () => {
    if (!setup || !setup.kitKey) return undefined;
    if (!hasPrfSlot(setup.record) || !hasRecoverySlot(setup.record)) return say('#vaultMsg', 'err', 'Add a passkey and create your Vault Recovery Kit first.');
    if (!confirmedLast4($('#vaultSetupKitConfirm').value, setup.kitKey)) return say('#vaultMsg', 'err', 'Those are not the last 4 characters of your Recovery Key. Check your saved kit and try again.');
    const record = await Vault.sealAsNewVault(setup.record, { dek: setup.dek, payload: setup.payload, accountId: accountId() });
    if (!(await putVault(record, null, false))) return undefined;
    // Hand over the kit file only after the server stored it.
    if (setup.kitText) downloadText(setup.kitText, 'verichar-vault-recovery-kit-' + setup.kitId + '.txt');
    vaultSession.unlock({ payload: setup.payload, dek: setup.dek, record });
    Vault.wipe(setup.dek);
    setup = null;
    $('#vaultSetupKitConfirm').value = ''; $('#vaultSetupKitKey').textContent = '';
    show('#vaultSetupSteps', false);
    say('#vaultMsg', 'ok', 'Vault saved. It opens only with your fingerprint or passkey, or your Vault Recovery Kit. Only ciphertext and your public key were uploaded.');
    return refresh();
  });

  // Legacy migration UI.
  function renderMigrate() {
    const unlocked = (typeof vaultSession.get === 'function' ? vaultSession.get() : null);
    const legacy = Boolean(unlocked && hasPasscodeSlot(unlocked.record));
    show('#vaultMigrate', legacy);
    if (legacy) show('#recoveryKitBtn', false);
    if (!legacy) return;
    const sv = (status && status.vault && Number.isInteger(status.vault.vaultVersion)) ? status.vault.vaultVersion : unlocked.record.vaultVersion;
    if (!migrate) migrate = { kitKey: null, kitConfirmed: false, serverVersion: sv };
    else if (!Number.isInteger(migrate.serverVersion)) migrate.serverVersion = sv;
    const pk = hasPrfSlot(unlocked.record); const kit = hasRecoverySlot(unlocked.record);
    $('#vaultMigrateState').textContent = 'Passkey: ' + (pk ? 'added' : 'needed') + ' · Vault Recovery Kit: ' + (kit ? (migrate.kitKey && !migrate.kitConfirmed ? 'created, confirm it below' : 'ready to save') : 'needed');
    show('#vaultMigratePasskeyBtn', !pk);
    show('#vaultMigrateKitBtn', pk && !kit);
    show('#vaultMigrateKitBox', Boolean(migrate.kitKey) && !migrate.kitConfirmed);
  }
  if ($('#vaultMigratePasskeyBtn')) $('#vaultMigratePasskeyBtn').addEventListener('click', async () => {
    const unlocked = (typeof vaultSession.get === 'function' ? vaultSession.get() : null);
    if (!unlocked) return undefined;
    const next = await addPrfPasskeyTo(unlocked.record, unlocked.dek, unlocked.payload);
    if (!next) return undefined;
    unlocked.record = next;
    say('#vaultMsg', 'ok', 'Passkey added.');
    return renderMigrate();
  });
  if ($('#vaultMigrateKitBtn')) $('#vaultMigrateKitBtn').addEventListener('click', async () => {
    const unlocked = (typeof vaultSession.get === 'function' ? vaultSession.get() : null);
    if (!unlocked) return undefined;
    let out;
    try { out = await Vault.addRecoverySlot(unlocked.record, { dek: unlocked.dek, payload: unlocked.payload, accountId: accountId() }); }
    catch (e) { return say('#vaultMsg', 'err', ERRORS[e.message] || 'Could not generate a Recovery Kit on this device.'); }
    unlocked.record = out.record;
    if (!migrate) migrate = { kitKey: null, kitConfirmed: false };
    migrate.kitKey = out.recoveryKey; migrate.kitConfirmed = false;
    migrate.kitId = out.recoveryId;
    migrate.kitText = Vault.formatRecoveryKitText({ accountId: accountId(), role: status.account.role, recoveryId: out.recoveryId, recoveryKey: out.recoveryKey, keyId: out.record.publicKeys.keyId });
    $('#vaultMigrateKitKey').textContent = out.recoveryKey;
    say('#vaultMsg', 'warn', 'Save your Vault Recovery Kit, then type its last 4 characters to confirm.');
    return renderMigrate();
  });
  function mergeMigrationSlots(serverRecord, localRecord) {
    const merged = JSON.parse(JSON.stringify(serverRecord));
    const slots = Array.isArray(merged.slots) ? merged.slots.slice() : [];
    for (const s of (localRecord.slots || [])) {
      if (!s || s.kind === 'passcode') continue;
      if (s.kind === 'webauthn_prf' && !slots.some((x) => x.kind === 'webauthn_prf' && x.credentialId === s.credentialId)) slots.push(s);
      // A vault holds one Recovery Kit. If the server record already has one, it stays; a local kit is never added beside it.
      if (s.kind === 'recovery' && !slots.some((x) => x.kind === 'recovery')) slots.push(s);
    }
    merged.slots = slots;
    return merged;
  }
  /** The kit made on this device was not stored (another device saved a kit first). Take it off the screen. */
  async function dropUnsavedKit(unlocked, savedRecord) {
    let stored = savedRecord || null;
    if (!stored) {
      const fresh = await protectedVaultRead();
      if (fresh.ok && fresh.body && fresh.body.vault) stored = fresh.body.vault;
    }
    if (migrate) { migrate.kitKey = null; migrate.kitText = null; migrate.kitId = null; migrate.kitConfirmed = false; }
    if ($('#vaultMigrateKitKey')) $('#vaultMigrateKitKey').textContent = '';
    if ($('#recoveryKitKey')) $('#recoveryKitKey').textContent = '';
    show('#recoveryKitBox', false);
    if ($('#vaultMigrateKitConfirm')) $('#vaultMigrateKitConfirm').value = '';
    if (unlocked && stored) unlocked.record = stored;
  }
  async function finishMigration() {
    const unlocked = (typeof vaultSession.get === 'function' ? vaultSession.get() : null);
    if (!unlocked || !hasPasscodeSlot(unlocked.record)) return true;
    if (!hasPrfSlot(unlocked.record) || !hasRecoverySlot(unlocked.record)) { renderMigrate(); say('#vaultMsg', 'warn', 'Add a passkey and a Vault Recovery Kit to finish updating your vault.'); return false; }
    if (migrate && migrate.kitKey && !migrate.kitConfirmed) {
      if (!confirmedLast4($('#vaultMigrateKitConfirm').value, migrate.kitKey)) { say('#vaultMsg', 'err', 'Those are not the last 4 characters of your Recovery Key. Check your saved kit and try again.'); return false; }
      migrate.kitConfirmed = true;
    }
    const baseVersion = (migrate && Number.isInteger(migrate.serverVersion)) ? migrate.serverVersion
      : (status && status.vault && Number.isInteger(status.vault.vaultVersion) ? status.vault.vaultVersion : unlocked.record.vaultVersion);
    let saved = await Vault.removePasscodeSlot(unlocked.record, { dek: unlocked.dek, payload: unlocked.payload, accountId: accountId(), targetVersion: baseVersion + 1 });
    let res = await putVaultResult(saved, baseVersion, false);
    if (!res.ok && res.status === 409 && res.body && (res.body.error === 'vault_version_conflict' || res.body.error === 'vault_version_must_increase')) {
      const fresh = await protectedVaultRead();
      if (fresh.ok && fresh.body && fresh.body.vault) {
        const merged = mergeMigrationSlots(fresh.body.vault, unlocked.record);
        saved = await Vault.removePasscodeSlot(merged, { dek: unlocked.dek, payload: unlocked.payload, accountId: accountId(), targetVersion: fresh.body.vaultVersion + 1 });
        res = await putVaultResult(saved, fresh.body.vaultVersion, false);
      }
    }
    if (!res.ok) {
      if (res.body && res.body.error === 'recovery_kit_exists') await dropUnsavedKit(unlocked);
      say('#vaultMsg', 'err', errText(res.body, res.status)); renderMigrate(); return false;
    }
    // Hand over a kit made during this update only once the server stored that same kit.
    const madeKit = migrate && migrate.kitKey ? migrate : null;
    let otherKitWon = false;
    if (madeKit) {
      const storedSlot = (saved.slots || []).find((x) => x && x.kind === 'recovery');
      if (storedSlot && storedSlot.id === madeKit.kitId && madeKit.kitText) downloadText(madeKit.kitText, 'verichar-vault-recovery-kit-' + madeKit.kitId + '.txt');
      else { otherKitWon = true; await dropUnsavedKit(unlocked, saved); }
    }
    unlocked.record = saved;
    migrate = null;
    if ($('#vaultMigrateKitConfirm')) $('#vaultMigrateKitConfirm').value = '';
    if (otherKitWon) say('#vaultMsg', 'warn', ERRORS.recovery_kit_exists);
    else say('#vaultMsg', 'ok', 'Your vault is updated. It opens only with your fingerprint or passkey, or your Vault Recovery Kit.');
    renderMigrate();
    return true;
  }
  if ($('#vaultMigrateFinishBtn')) $('#vaultMigrateFinishBtn').addEventListener('click', async () => { await finishMigration(); return refresh(); });
  async function afterUnlock(record) {
    if (hasPasscodeSlot(record)) {
      migrate = { kitKey: null, kitConfirmed: false };
      if (hasPrfSlot(record) && hasRecoverySlot(record)) await finishMigration();
      else say('#vaultMsg', 'warn', 'Unlocked. Update your vault now: it will open only with your fingerprint or passkey, or your Vault Recovery Kit.');
    }
    renderMigrate();
  }

  $('#vaultUnlockPass').addEventListener('click', async () => {
    const v = await fetchVault(); if (!v) return undefined;
    // Migration only: the passcode opens a legacy vault one last time, and never a migrated one.
    if (!hasPasscodeSlot(v.vault)) { $('#vaultPass2').value = ''; return say('#vaultMsg', 'err', 'Your vault opens only with your fingerprint or passkey, or your Vault Recovery Kit.'); }
    let u;
    try {
      u = await Vault.unlockWithPasscode(v.vault, pendingPasscode || $('#vaultPass2').value, { accountId: accountId() });
      vaultSession.unlock({ payload: u.payload, dek: u.dek, record: v.vault });
    } catch (e) { return say('#vaultMsg', 'err', ERRORS[e.message] || ERRORS.vault_unlock_failed); }
    $('#vaultPass2').value = '';
    say('#vaultMsg', 'ok', 'Unlocked on this device.');
    await afterUnlock(v.vault);
    return render();
  });
  $('#vaultUnlockPasskey').addEventListener('click', async () => {
    const v = await fetchVault(true); if (!v) return undefined;
    try {
      const u = v.opened || await Vault.unlockWithPasskey(v.vault, { rpId: RP_ID, accountId: accountId() });
      vaultSession.unlock({ payload: u.payload, dek: u.dek, record: v.vault });
    } catch (e) { return say('#vaultMsg', 'err', (e && e.name === 'NotAllowedError') ? 'The passkey prompt was cancelled.' : (ERRORS[e && e.message] || ERRORS.vault_unlock_failed)); }
    say('#vaultMsg', 'ok', 'Unlocked with your passkey.');
    await afterUnlock(v.vault);
    return render();
  });
  /** Server registration options for a new passkey (fresh step-up needed); null = local-only passkey. */
  async function passkeyServerOptions(donor = false) {
    const passInput = donor ? '#donorPasskeyPass' : '#passkeyPass';
    const passRow = donor ? '#donorPasskeyPassRow' : '#passkeyPassRow';
    let o = await api('/v1/account/security/webauthn/register/options', { method: 'POST', body: {} });
    if (!o.ok && o.body && o.body.error === 'step_up_required') {
      const p = $(passInput).value;
      if (!p) { $(passRow).hidden = false; return 'ask'; }
      $(passInput).value = '';
      const k = await api('/v1/account/passcode/kdf');
      if (!k.ok || !k.body) return 'bad';
      let authVerifier;
      try { ({ authVerifier } = await Vault.deriveSecrets(p, k.body.kdf)); } catch (e) { return 'bad'; }
      const v = await api('/v1/account/passcode/verify', { method: 'POST', body: { authVerifier } });
      if (!v.ok) return 'bad';
      o = await api('/v1/account/security/webauthn/register/options', { method: 'POST', body: {} });
    }
    return o.ok && o.body && o.body.publicKey ? o.body : null;
  }
  const b64uToBytes = (s) => {
    const p = String(s || '').replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((String(s || '').length + 3) % 4);
    const bin = atob(p);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  };
  const bytesToB64u = (buf) => {
    const bytes = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < bytes.length; i += 1) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  // No arbitrary redirect: only the fixed /donate page is a return destination.
  const donorReturn = (() => {
    if (new URLSearchParams(location.search).get('returnPortal') === 'donate') return '/donate';
    try {
      const ref = new URL(document.referrer || '');
      if (ref.host === location.host && ['/donate', '/donate.html'].includes(ref.pathname)) return '/donate';
    } catch (e) { /* opened this page directly */ }
    return null;
  })();
  let donorPasskeyBusy = false;
  if ($('#donorPasskeyAddBtn')) $('#donorPasskeyAddBtn').addEventListener('click', async () => {
    if (donorPasskeyBusy || !status || !status.account || status.account.role !== 'donor') return undefined;
    donorPasskeyBusy = true;
    try {
      return await addDonorPasskey();
    } catch (e) {
      return say('#donorPasskeyMsg', 'err', ERRORS[e && e.message] || 'Could not add a passkey on this device.');
    } finally {
      donorPasskeyBusy = false;
    }
  });
  async function addDonorPasskey() {
      if (!window.PublicKeyCredential || !navigator.credentials || !navigator.credentials.create) return say('#donorPasskeyMsg', 'err', ERRORS.passkey_not_supported);
      const server = await passkeyServerOptions(true);
      if (server === 'ask') return say('#donorPasskeyMsg', 'warn', 'Confirm your passcode, then press Add a passkey again.');
      if (server === 'bad') return say('#donorPasskeyMsg', 'err', 'That passcode is not right.');
      if (!server || !server.publicKey) return say('#donorPasskeyMsg', 'err', 'Could not start passkey setup. Try again.');
      let created;
      try {
        const pk = server.publicKey;
        created = await navigator.credentials.create({
          publicKey: {
            challenge: b64uToBytes(pk.challenge),
            rp: pk.rp,
            user: { id: b64uToBytes(pk.user.id), name: pk.user.name, displayName: pk.user.displayName },
            pubKeyCredParams: pk.pubKeyCredParams,
            timeout: pk.timeout,
            attestation: pk.attestation || 'none',
            authenticatorSelection: pk.authenticatorSelection,
            excludeCredentials: (pk.excludeCredentials || []).map((c) => ({ type: 'public-key', id: b64uToBytes(c.id), transports: c.transports })),
          },
        });
      } catch (e) {
        return say('#donorPasskeyMsg', 'err', (e && e.name === 'NotAllowedError') ? 'The passkey prompt was cancelled.' : 'Could not add a passkey on this device.');
      }
      if (!created) return say('#donorPasskeyMsg', 'err', 'The passkey prompt was cancelled.');
      const reg = {
        id: created.id,
        rawId: bytesToB64u(created.rawId),
        type: 'public-key',
        response: {
          clientDataJSON: bytesToB64u(created.response.clientDataJSON),
          attestationObject: bytesToB64u(created.response.attestationObject),
        },
        clientExtensionResults: {},
      };
      const vr = await api('/v1/account/security/webauthn/register/verify', { method: 'POST', body: { challengeId: server.challengeId, credential: reg, label: ($('#donorPasskeyLabel') && $('#donorPasskeyLabel').value) || undefined } });
      if (!vr.ok) return say('#donorPasskeyMsg', 'err', errText(vr.body, vr.status));
      if ($('#donorPasskeyLabel')) $('#donorPasskeyLabel').value = '';
      show('#donorPasskeyPassRow', false);
      // The server has just verified this passkey registration with user verification.
      accountPasskeyOk = true;
      say('#donorPasskeyMsg', 'ok', 'Passkey added.');
      if (donorReturn) { location.assign(donorReturn); return undefined; }
      return refresh();
    }
  $('#passkeyAddBtn').addEventListener('click', async () => {
    const unlocked = (typeof vaultSession.get === 'function' ? vaultSession.get() : null);
    if (!unlocked) return undefined;
    const server = await passkeyServerOptions();
    if (server === 'ask') return say('#vaultMsg', 'warn', 'Confirm your passcode, then press Add a passkey again. (This turns on one-tap Face ID / fingerprint confirmations.)');
    if (server === 'bad') return say('#vaultMsg', 'err', 'That passcode is not right.');
    let pk;
    try { pk = await Vault.registerPasskey({ rpId: RP_ID, userName: 'VeriChar ' + status.account.role + ' ' + (status.account.address || status.account.id).slice(0, 8), server: server && server.publicKey }); } catch (e) { return say('#vaultMsg', 'err', (e && e.name === 'NotAllowedError') ? 'The passkey prompt was cancelled.' : (ERRORS[e && e.message] || 'Could not add a passkey on this device.')); }
    try {
      const next = await Vault.addPrfSlot(unlocked.record, { dek: unlocked.dek, payload: unlocked.payload, prfOutput: pk.prfOutput, credentialId: pk.credentialId, prfSalt: pk.prfSalt, rpId: pk.rpId, label: $('#passkeyLabel').value, accountId: accountId() });
      // A legacy vault still has a passcode slot, and the server rejects any save that contains one.
      // Keep the new passkey slot in this tab until migration removes the passcode slot and saves once.
      if (hasPasscodeSlot(unlocked.record)) {
        unlocked.record = next;
        renderMigrate();
      } else {
        if (!(await putVault(next, unlocked.record.vaultVersion, false))) return undefined;
        unlocked.record = next;
      }
    } finally { Vault.wipe(pk.prfOutput); }
    // Its PUBLIC key only (from the same create()): VeriChar can then verify one-tap step-ups itself.
    let oneTap = false;
    if (server && pk.registration) {
      const r = await api('/v1/account/security/webauthn/register/verify', { method: 'POST', body: { challengeId: server.challengeId, credential: pk.registration, label: $('#passkeyLabel').value || undefined } });
      oneTap = r.ok;
    }
    $('#passkeyPassRow').hidden = true;
    say('#vaultMsg', 'ok', 'Passkey added. Only its credential ID, a random salt' + (oneTap ? ' and its public key were' : ' were') + ' uploaded; the biometric check stays on your device.' + (oneTap ? ' One-tap confirmations are on.' : ' One-tap confirmations could not be turned on; your passcode or 2-step code stays the confirmation.'));
    return refresh();
  });
  $('#vaultRotate').addEventListener('click', async () => {
    const unlocked = (typeof vaultSession.get === 'function' ? vaultSession.get() : null);
    if (!unlocked) return undefined;
    say('#vaultMsg', 'warn', 'Making a new release key on this device…');
    if (hasPasscodeSlot(unlocked.record)) return say('#vaultMsg', 'warn', 'Finish updating your vault first. Then you can rotate your release key.');
    const out = await Vault.rotateReleaseKey(unlocked.record, { dek: unlocked.dek, payload: unlocked.payload, accountId: accountId() });
    if (!(await putVault(out.record, unlocked.record.vaultVersion, true))) return undefined;
    unlocked.record = out.record; unlocked.payload = out.payload;
    say('#vaultMsg', 'ok', 'New release key ' + out.record.publicKeys.keyId.slice(0, 16) + '… is current. Older keys stay in the vault to open gifts already locked to them.');
    return refresh();
  });
  if ($('#recoveryKitBtn')) $('#recoveryKitBtn').addEventListener('click', async () => {
    const unlocked = (typeof vaultSession.get === 'function' ? vaultSession.get() : null);
    if (!unlocked) return undefined;
    // During a legacy update, the kit is made only by the update's own Create Vault Recovery Kit button.
    if (hasPasscodeSlot(unlocked.record)) { show('#recoveryKitBtn', false); return undefined; }
    const onServer = await protectedVaultRead();
    if (!onServer.ok || !onServer.body || !onServer.body.vault) return say('#vaultMsg', 'err', errText(onServer.body, onServer.status));
    if (hasRecoverySlot(onServer.body.vault)) { show('#recoveryKitBtn', false); return say('#vaultMsg', 'warn', ERRORS.recovery_kit_exists); }
    say('#vaultMsg', 'warn', 'Generating a 256-bit Vault Recovery Kit on this device…');
    let out;
    try {
      out = await Vault.addRecoverySlot(unlocked.record, { dek: unlocked.dek, payload: unlocked.payload, accountId: accountId() });
    } catch (e) { return say('#vaultMsg', 'err', ERRORS[e.message] || 'Could not generate a Recovery Kit on this device.'); }
    if (hasPasscodeSlot(unlocked.record)) {
      show('#recoveryKitBtn', false);
      return undefined;
    }
    if (!(await putVault(out.record, unlocked.record.vaultVersion, false))) {
      try {
        const fresh = await api('/v1/account/vault?metadata=1');
        if (fresh.ok && fresh.body && fresh.body.vault && hasRecoverySlot(fresh.body.vault)) show('#recoveryKitBtn', false);
      } catch (e) { /* the save error is already shown */ }
      return undefined;
    }
    unlocked.record = out.record;
    const kitText = Vault.formatRecoveryKitText({
      accountId: accountId(),
      role: status.account.role,
      recoveryId: out.recoveryId,
      recoveryKey: out.recoveryKey,
      keyId: out.record.publicKeys.keyId,
    });
    if ($('#recoveryKitKey')) $('#recoveryKitKey').textContent = out.recoveryKey;
    show('#recoveryKitBox', true);
    try {
      const blob = new Blob([kitText], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'verichar-vault-recovery-kit-' + out.recoveryId + '.txt';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (e) { /* box above still displays the key for printing/copying */ }
    say('#vaultMsg', 'ok', 'Recovery Kit created on this device. Only the wrapped slot was uploaded; save the downloaded file or printed key offline.');
    return refresh();
  });
  if ($('#recoveryUnlockBtn')) $('#recoveryUnlockBtn').addEventListener('click', async () => {
    const key = ($('#recoveryKeyInput') && $('#recoveryKeyInput').value || '').trim();
    if (!key) return say('#vaultMsg', 'err', 'Enter your Recovery Key.');
    const v = await fetchVault(); if (!v) return undefined;
    try {
      const u = await Vault.unlockWithRecoveryKey(v.vault, key, { accountId: accountId() });
      vaultSession.unlock({ payload: u.payload, dek: u.dek, record: v.vault });
    } catch (e) { return say('#vaultMsg', 'err', ERRORS[e.message] || ERRORS.vault_unlock_failed); }
    $('#recoveryKeyInput').value = '';
    say('#vaultMsg', 'ok', 'Unlocked with your Recovery Kit on this device.');
    await afterUnlock(v.vault);
    return render();
  });
  $('#passChangeBtn').addEventListener('click', async () => {
    const oldP = $('#passOld').value; const newP = $('#passNew').value;
    try { Vault.checkPasscode(newP); } catch (e) { return say('#vaultMsg', 'err', ERRORS[e.message] || e.message); }
    const v = status.vault.present ? await fetchVault() : null;
    if (status.vault.present && !v) return undefined;
    if (v && hasPasscodeSlot(v.vault)) return say('#vaultMsg', 'warn', 'Update your vault first: add a passkey and your Vault Recovery Kit. Then you can change your passcode.');
    let next = null; let authVerifier; let currentAuthVerifier; let kdf;
    try {
        const k = await api('/v1/account/passcode/kdf');
        currentAuthVerifier = (await Vault.deriveSecrets(oldP, k.body.kdf)).authVerifier;
        kdf = Vault.newKdf(); authVerifier = (await Vault.deriveSecrets(newP, kdf)).authVerifier;
    } catch (e) { return say('#vaultMsg', 'err', ERRORS[e.message] || 'That passcode is not right.'); }
    if (next) {
      // With a vault, the passcode and the re-wrapped vault change together in ONE step
      // (POST /v1/account/passcode/rotate), so they can never disagree.
      const rot = await api('/v1/account/passcode/rotate', { method: 'POST', body: { currentAuthVerifier, authVerifier, kdf, record: next, expectedVersion: v.vaultVersion } });
      if (rot.status === 404 && rot.body && (rot.body.error === 'not_found' || rot.body.error === 'route_not_found')) {
        // Older API without the atomic route: change the passcode, then store the re-wrapped vault.
        const r = await api('/v1/account/passcode', { method: 'POST', body: { authVerifier, kdf, currentAuthVerifier } });
        if (!r.ok) return say('#vaultMsg', 'err', errText(r.body, r.status));
        if (!(await putVault(next, v.vaultVersion, false))) return undefined;
      } else if (!rot.ok) {
        return say('#vaultMsg', 'err', errText(rot.body, rot.status));
      }
    } else {
      const r = await api('/v1/account/passcode', { method: 'POST', body: { authVerifier, kdf, currentAuthVerifier } });
      if (!r.ok) return say('#vaultMsg', 'err', errText(r.body, r.status));
    }
    $('#passOld').value = ''; $('#passNew').value = '';
    lockVault();
    say('#vaultMsg', 'ok', 'Passcode changed. Your passkeys still work.');
    return refresh();
  });

  // ---------- add an email / phone sign-in to this account (wallet-first accounts) ----------
  let attachChallenge = null;
  function attachFields() {
    const sms = $('#attachMethod').value === 'sms';
    $('#attachLabel').textContent = sms ? 'Mobile number (with country code)' : 'Email address';
    const input = $('#attachValue');
    input.type = sms ? 'tel' : 'email'; input.autocomplete = sms ? 'tel' : 'email'; input.placeholder = sms ? '+1 555 123 4567' : 'you@example.com';
  }
  $('#attachMethod').addEventListener('change', attachFields);
  const attachReset = () => { attachChallenge = null; $('#attachCode').value = ''; show('#attachStep2', false); show('#attachStep1', true); };
  $('#attachStart').addEventListener('click', async () => {
    const method = $('#attachMethod').value; const value = $('#attachValue').value.trim();
    if (!value) return say('#attachMsg', 'err', method === 'sms' ? 'Enter your mobile number.' : 'Enter your email address.');
    const body = { method };
    if (method === 'sms') body.phone = value.replace(/[\s().-]/g, ''); else body.email = value;
    const r = await api('/v1/account/contact/attach/start', { method: 'POST', body });
    if (!r.ok) {
      show('#attachStepUp', Boolean(r.body && r.body.error === 'step_up_required'));
      return say('#attachMsg', 'err', errText(r.body, r.status));
    }
    show('#attachStepUp', false);
    attachChallenge = r.body.challengeId;
    show('#attachStep1', false); show('#attachStep2', true);
    $('#attachCode').value = ''; $('#attachCode').focus();
    return say('#attachMsg', 'ok', 'Code sent to ' + r.body.sentTo + '. It expires in 10 minutes.');
  });
  $('#attachBack').addEventListener('click', () => { attachReset(); say('#attachMsg', '', ''); });
  $('#attachStepUpBtn').addEventListener('click', async () => {
    const k = await api('/v1/account/passcode/kdf');
    if (!k.ok) return say('#attachMsg', 'err', errText(k.body, k.status));
    let authVerifier;
    try { ({ authVerifier } = await Vault.deriveSecrets($('#attachPass').value, k.body.kdf)); } catch (e) { return say('#attachMsg', 'err', ERRORS[e.message] || 'That passcode is not right.'); }
    const r = await api('/v1/account/passcode/verify', { method: 'POST', body: { authVerifier } });
    if (!r.ok) return say('#attachMsg', 'err', errText(r.body, r.status));
    $('#attachPass').value = ''; show('#attachStepUp', false);
    return say('#attachMsg', 'ok', 'Confirmed. Tap “Send my code” again.');
  });
  $('#attachFinish').addEventListener('click', async () => {
    const code = $('#attachCode').value.trim();
    if (!/^\d{6}$/.test(code)) return say('#attachMsg', 'err', 'Enter the 6-digit code.');
    const r = await api('/v1/account/contact/attach/finish', { method: 'POST', body: { challengeId: attachChallenge, code } });
    if (!r.ok) {
      if (r.status === 410 || r.status === 409 || (r.body && r.body.error === 'too_many_attempts')) attachReset();
      return say('#attachMsg', 'err', errText(r.body, r.status));
    }
    attachReset(); $('#attachValue').value = '';
    say('#attachMsg', '', '');
    await refresh();
    return say('#passMsg', 'ok', 'Email or phone sign-in added. You can now sign in with a 6-digit code.');
  });

  // ---------- delete this account (also Google Play's web deletion page: verichar.net/account) ----------
  // A full session plus the current passcode (only its one-way verifier is sent) and typing DELETE.
  $('#deleteBtn').addEventListener('click', async () => {
    if (!status) return;
    if ($('#deleteConfirm').value.trim() !== 'DELETE') return say('#deleteMsg', 'err', 'Type DELETE to confirm.');
    const p = $('#deletePass').value;
    if (!p) return say('#deleteMsg', 'err', 'Enter your passcode to confirm.');
    const k = await api('/v1/account/passcode/kdf');
    if (!k.ok) return say('#deleteMsg', 'err', errText(k.body, k.status));
    let authVerifier;
    try { ({ authVerifier } = await Vault.deriveSecrets(p, k.body.kdf)); } catch (e) { return say('#deleteMsg', 'err', ERRORS[e.message] || 'That passcode is not right.'); }
    $('#deletePass').value = '';
    const r = await api('/v1/account/delete', { method: 'POST', body: { confirm: 'DELETE', authVerifier } });
    if (!r.ok || !r.body || r.body.deleted !== true) return say('#deleteMsg', 'err', errText(r.body, r.status));
    lockVault(); pendingPasscode = null;
    $('#deleteConfirm').value = ''; $('#deleteBox').open = false; say('#deleteMsg', '', '');
    forgetXaman(); saveSession(null); status = null; render();
    return say('#signinMsg', 'ok', 'Your VeriChar account was deleted and this tab is signed out.');
  });

  // ---------- link a signing account (only when money moves or a release needs a signature) ----------
  let linkChallenge = null;
  const syncLinkAddress = () => { const wrap = $('#linkAddressWrap'); if (wrap) wrap.hidden = $('#linkViaXaman').checked; };
  if ($('#linkViaXaman')) { $('#linkViaXaman').addEventListener('change', syncLinkAddress); syncLinkAddress(); }
  $('#linkStart').addEventListener('click', async () => {
    const via = $('#linkViaXaman').checked ? 'xaman' : undefined;
    const address = $('#linkAddress').value.trim();
    if (!via && !CLASSIC_RE.test(address)) return say('#linkMsg', 'err', 'Enter your XRPL wallet address (starts with r).');
    const r = await api('/v1/account/wallet/link/challenge', { method: 'POST', body: via ? { via } : { address } });
    if (!r.ok) {
      show('#linkStepUp', Boolean(r.body && r.body.error === 'step_up_required'));
      return say('#linkMsg', 'err', errText(r.body, r.status));
    }
    show('#linkStepUp', false);
    linkChallenge = r.body;
    if (via && r.body.xaman) rememberXaman({ kind: 'link', challengeId: r.body.challengeId, accountId: status && status.account ? status.account.id : null, address: via ? null : address, expiresAt: r.body.expiresAt, signUrl: r.body.xaman.signUrl, qrUrl: r.body.xaman.qrUrl });
    else forgetXaman('link');
    show('#linkManual', !via); show('#linkXaman', Boolean(via));
    if (via) { showXamanLinks('#linkXamanLink', '#linkQr', r.body.xaman); watchAccountXaman(r.body.xaman.websocketUrl, () => finishLink(linkChallenge && linkChallenge.requestSecret ? { requestSecret: linkChallenge.requestSecret } : {})); }
    else $('#linkMessage').textContent = r.body.messageHex;
    return say('#linkMsg', 'ok', via ? 'Confirm in Xaman (a sign request, not a payment), then tap “I’ve signed”.' : 'Sign the hex message below with this wallet, then paste the public key and signature.');
  });
  $('#linkStepUpBtn').addEventListener('click', async () => {
    const k = await api('/v1/account/passcode/kdf');
    if (!k.ok) return say('#linkMsg', 'err', errText(k.body, k.status));
    let authVerifier;
    try { ({ authVerifier } = await Vault.deriveSecrets($('#linkPass').value, k.body.kdf)); } catch (e) { return say('#linkMsg', 'err', ERRORS[e.message] || 'That passcode is not right.'); }
    const r = await api('/v1/account/passcode/verify', { method: 'POST', body: { authVerifier } });
    if (!r.ok) return say('#linkMsg', 'err', errText(r.body, r.status));
    $('#linkPass').value = ''; show('#linkStepUp', false);
    return say('#linkMsg', 'ok', 'Confirmed. Tap “Link signing account” again.');
  });
  let finishingLink = false;
  async function finishLink(body) {
    if (finishingLink) return undefined;
    finishingLink = true;
    let r;
    try {
      r = await api('/v1/account/wallet/link/finish', { method: 'POST', body: Object.assign({ challengeId: linkChallenge && linkChallenge.challengeId }, body) });
    } finally { finishingLink = false; }
    if (r.status === 202) return say('#linkMsg', 'warn', 'Not signed yet. Finish in Xaman, then try again.');
    if (!r.ok) return say('#linkMsg', 'err', errText(r.body, r.status));
    linkChallenge = null; forgetXaman('link'); show('#linkManual', false); show('#linkXaman', false); $('#linkAddress').value = '';
    await refresh();
    return say('#linkDoneMsg', 'ok', 'Signing account linked.');
  }
  $('#linkManualDone').addEventListener('click', () => finishLink({ publicKey: $('#linkPubKey').value.trim(), signature: $('#linkSig').value.trim() }));
  $('#linkXamanDone').addEventListener('click', () => finishLink(linkChallenge && linkChallenge.requestSecret ? { requestSecret: linkChallenge.requestSecret } : {}));

  // ---------- back from the Xaman app on a phone browser ----------
  // On Android Chrome, returning from Xaman reloads /account, and Xaman can also open it in a new
  // tab. Either way the in-memory challenge (challengeId, requestSecret) is gone. A short-lived
  // localStorage marker keeps ONLY non-secret details (kind, challengeId, account id, the Xaman
  // links, expiry), and the Xaman return URL names the same kind and challengeId. The request
  // secret is never stored in the browser: a link is finished with the signed-in account's session,
  // and a wallet sign-in / reset with the HttpOnly resume cookie the API set when it started.
  const PENDING_XAMAN_KEY = 'verichar.pendingXaman.v1';
  const PENDING_XAMAN_MAX_MS = 15 * 60_000;
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const XAMAN_KINDS = ['signin', 'reset', 'link'];
  const safeXamanUrl = (u) => {
    if (typeof u !== 'string') return null;
    try {
      const parsed = new URL(u);
      if (parsed.protocol !== 'https:' || (parsed.hostname !== 'xumm.app' && parsed.hostname !== 'xaman.app') || parsed.username || parsed.password || parsed.port) return null;
      return parsed.href;
    } catch (e) { return null; }
  };
  function showXamanLinks(linkSelector, qrSelector, xaman) {
    const link = $(linkSelector); const qr = $(qrSelector);
    const signUrl = safeXamanUrl(xaman && xaman.signUrl); const qrUrl = safeXamanUrl(xaman && xaman.qrUrl);
    if (signUrl) link.href = signUrl; else link.removeAttribute('href');
    link.hidden = !signUrl;
    if (qrUrl) qr.src = qrUrl; else qr.removeAttribute('src');
    qr.hidden = !qrUrl;
  }
  function readPendingXaman() {
    let p = null;
    try { p = JSON.parse(localStorage.getItem(PENDING_XAMAN_KEY) || 'null'); } catch (e) { p = null; }
    const until = p ? Math.min(Date.parse(p.expiresAt), Number(p.savedAt) + PENDING_XAMAN_MAX_MS) : NaN;
    if (p && p.kind && !XAMAN_KINDS.includes(p.kind)) return null; // another portal's pending request
    if (!p || !XAMAN_KINDS.includes(p.kind) || !UUID_RE.test(String(p.challengeId || '')) || !(until > Date.now())) {
      try { localStorage.removeItem(PENDING_XAMAN_KEY); } catch (e) { /* storage unavailable */ }
      return null;
    }
    return p;
  }
  function rememberXaman(p) {
    try { localStorage.setItem(PENDING_XAMAN_KEY, JSON.stringify({ kind: p.kind, challengeId: p.challengeId, accountId: p.accountId || null, address: p.address || null, expiresAt: p.expiresAt, savedAt: Date.now(), signUrl: safeXamanUrl(p.signUrl), qrUrl: safeXamanUrl(p.qrUrl) })); } catch (e) { /* storage unavailable: the return URL still names the challenge */ }
  }
  function forgetXaman(kind) {
    try {
      const p = JSON.parse(localStorage.getItem(PENDING_XAMAN_KEY) || 'null');
      if (!kind) {
        if (!p || XAMAN_KINDS.includes(p.kind)) localStorage.removeItem(PENDING_XAMAN_KEY);
        return;
      }
      if (!p || p.kind === kind) localStorage.removeItem(PENDING_XAMAN_KEY);
    } catch (e) { /* storage unavailable */ }
  }
  function takeXamanReturn() {
    const params = new URLSearchParams(location.search);
    const kind = params.get('xaman'); const id = params.get('challenge');
    if (kind === null && id === null) return null;
    params.delete('xaman'); params.delete('challenge');
    const rest = params.toString();
    try { history.replaceState(null, '', location.pathname + (rest ? '?' + rest : '') + location.hash); } catch (e) { /* ignore */ }
    return XAMAN_KINDS.includes(kind) && UUID_RE.test(String(id || '')) ? { kind, challengeId: id.toLowerCase() } : null;
  }
  function reveal(id) {
    const el = $(id); if (!el) return;
    try { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (e) { /* ignore */ }
  }
  function restoreXamanWait(p) {
    const link = p.kind === 'link';
    const box = link ? '#linkXaman' : '#signinXaman';
    if (!link) {
      mode = p.kind;
      challenge = { challengeId: p.challengeId };
      pickTab('wallet');
      show('#signinManual', false);
    } else {
      linkChallenge = { challengeId: p.challengeId };
      if (p.address && CLASSIC_RE.test(p.address)) $('#linkAddress').value = p.address;
      show('#linkManual', false);
    }
    const a = $(link ? '#linkXamanLink' : '#xamanLink'); const qr = $(link ? '#linkQr' : '#xamanQr');
    const signUrl = safeXamanUrl(p.signUrl); const qrUrl = safeXamanUrl(p.qrUrl);
    if (signUrl) a.href = signUrl; else a.hidden = true;
    if (qrUrl) qr.src = qrUrl;
    show(box, true);
    say(link ? '#linkMsg' : '#signinMsg', 'ok', 'Confirm in Xaman (a sign request, not a payment), then tap “I’ve signed”.');
    reveal(box);
  }
  let resuming = false;
  async function resumeXaman() {
    const returned = takeXamanReturn();
    const stored = readPendingXaman();
    let p = stored;
    if (returned && (!stored || stored.challengeId.toLowerCase() !== returned.challengeId)) {
      // New tab or cleared marker: the return URL still names the challenge. Links kept only if they match.
      p = { kind: returned.kind, challengeId: returned.challengeId, expiresAt: new Date(Date.now() + PENDING_XAMAN_MAX_MS).toISOString() };
    }
    if (!p || resuming) return undefined;
    if (p.kind === 'link') {
      if (!status) return undefined; // not signed in here: keep the marker until it expires
      if (status.account.walletLinked) { forgetXaman('link'); return undefined; }
      if (p.accountId && status.account.id && p.accountId !== status.account.id) { forgetXaman('link'); return undefined; }
      if (!(status.session.passcodeOk && status.session.secondFactorOk)) return undefined;
    } else if (status) {
      forgetXaman(p.kind); // already signed in
      return undefined;
    }
    resuming = true;
    try {
      const path = p.kind === 'link' ? '/v1/account/wallet/link/finish' : '/v1/account/' + p.kind + '/finish';
      const body = p.kind === 'reset' ? { challengeId: p.challengeId, confirm: 'ERASE' } : { challengeId: p.challengeId };
      const r = await api(path, { method: 'POST', body });
      const msg = p.kind === 'link' ? '#linkMsg' : '#signinMsg';
      if (r.status === 202) { restoreXamanWait(p); return undefined; }
      if (r.ok) {
        forgetXaman();
        if (p.kind === 'link') {
          linkChallenge = null; show('#linkXaman', false);
          await refresh();
          say('#linkDoneMsg', 'ok', 'Signing account linked.');
          reveal('#stLink');
          return undefined;
        }
        saveSession({ expiresAt: r.body.expiresAt });
        if (p.kind === 'reset') { lockVault(); $('#resetConfirm').checked = false; }
        challenge = null; mode = 'signin';
        await refresh();
        say('#signinMsg', 'ok', p.kind === 'reset' ? 'Account reset. Set a new passcode, then turn on 2-step verification again.' : 'Signed in with Xaman.');
        return undefined;
      }
      if (r.status === 0) { restoreXamanWait(p); return undefined; } // offline: keep the marker, let her retry
      if (r.status === 401) return undefined;
      forgetXaman(p.kind);
      if (p.kind === 'link') show('#linkCard', true);
      say(msg, 'err', errText(r.body, r.status));
      reveal(msg);
      return undefined;
    } finally { resuming = false; }
  }

  const gateCode = (r) => (r && r.body && typeof r.body.error === 'string' ? r.body.error : '');
  const GATE_ERRORS = {
    passkey_verification_failed: 'Could not confirm with your passkey.',
    webauthn_challenge_invalid: 'Could not confirm with your passkey.',
    passkey_not_found: 'Could not confirm with your passkey.',
    webauthn_unavailable: 'Could not confirm with your passkey.',
    code_already_used: ERRORS.replayed_code,
    code_not_found: ERRORS.code_expired,
    method_not_enrolled: 'Open your authenticator app, or use a recovery code.',
    second_factor_not_enrolled: ERRORS.second_factor_required,
  };
  const own = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
  function gateErrorText(r, fallback) {
    const code = gateCode(r);
    if (r && r.status === 401) return ERRORS.account_session_required;
    if (own(GATE_ERRORS, code)) return GATE_ERRORS[code];
    if (own(ERRORS, code)) return ERRORS[code];
    if (r && r.status === 429) return ERRORS.rate_limited;
    if (fallback) return fallback;
    if (r && r.status === 0) return 'Could not reach the VeriChar API.';
    return 'The security check is unavailable right now. Please try again in a minute.';
  }
  function gateFailure(r, msg = '#accountPasskeyMsg', fallback) {
    if (r && r.status === 401) return say('#signinMsg', 'err', ERRORS.account_session_required);
    return say(msg, 'err', gateErrorText(r, fallback));
  }
  function gateTransient(r) {
    return Boolean(r && !r.ok && (r.status === 0 || r.status === 408 || r.status >= 500) && !['webauthn_unavailable', 'email_send_failed', 'sms_send_failed'].includes(gateCode(r)));
  }
  async function gateRead(path, options) {
    let r = await api(path, options);
    for (let i = 0; i < 2 && gateTransient(r); i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 400 * (i + 1)));
      r = await api(path, options);
    }
    return r;
  }

  let gateMethodInfo = null;
  function chooseGateMethod(info) {
    const sf = info && info.secondFactor;
    const sel = $('#accountFallbackMethod');
    if (!sf || !sel) return;
    gateMethodInfo = info;
    const available = ['totp', 'email', 'sms'].filter((m) => Boolean(sf[m]));
    if (available.length && sel.value !== 'recovery' && !available.includes(sel.value)) sel.value = available[0];
  }
  function openAccountFallback(focus = true) {
    const box = $('#accountFallback');
    if (gateSetup) {
      $('#pass1').focus();
      return;
    }
    if (box) { box.hidden = false; box.open = true; }
    const first = $('#accountFallbackPass');
    if (focus && first) first.focus();
  }
  function showGatePasscodeSetup(info) {
    if (info && info.ok === undefined) gateSetupInfo = info;
    const gate = $('#accountPasskeyGate');
    const form = $('#passSet');
    const formMsg = $('#passMsg');
    const anchor = $('#accountPasskeyMsg');
    if (!gate || !form || !formMsg || !anchor) return openAccountFallback(true);
    if (!gateSetup) {
      gateSetup = [form, formMsg].map((el) => ({ el, parent: el.parentNode, next: el.nextSibling }));
      gate.insertBefore(form, anchor);
      gate.insertBefore(formMsg, anchor);
    }
    form.hidden = false;
    show('#accountFallback', false);
    say('#accountPasskeyMsg', '', '');
    $('#pass1').focus();
    reveal('#passSet');
    return undefined;
  }

  // Only the server can open settings: a successful security read is required.
  async function tryOpenGate() {
    const r = await gateRead('/v1/account/security');
    if (r.ok && r.body) {
      status = r.body;
      if (r.body.session && r.body.session.expiresAt) saveSession({ expiresAt: r.body.session.expiresAt });
      accountPasskeyOk = true;
      say('#accountPasskeyMsg', '', '');
      render();
      return true;
    }
    if (r.status === 401) say('#signinMsg', 'err', ERRORS.account_session_required);
    return false;
  }

  let gateReloadPending = false;
  async function finishGateUnlock() {
    const msg = '#accountPasskeyMsg';
    const r = await gateRead('/v1/account/security');
    if (r.ok && r.body) {
      status = r.body;
      if (r.body.session && r.body.session.expiresAt) saveSession({ expiresAt: r.body.session.expiresAt });
      accountPasskeyOk = true;
      gateReloadPending = false;
      $('#accountFallbackPass').value = '';
      $('#accountFallbackCode').value = '';
      say(msg, '', '');
      return render();
    }
    accountPasskeyOk = false;
    if (r.status === 401) return gateFailure(r);
    if (r.status === 403 && gateCode(r) === 'passkey_step_up_required') {
      gateReloadPending = false;
      openAccountFallback(true);
      return say(msg, 'err', ERRORS.step_up_required);
    }
    gateReloadPending = true;
    return gateFailure(r, msg, 'Could not reach the VeriChar API.');
  }
  // The fallback stays usable while a failed passkey-status lookup recovers in the background.
  let gateLookupRecovery = null;
  function scheduleGateLookupRecovery(locked, attempt = 0) {
    if (gateLookupRecovery) clearTimeout(gateLookupRecovery.timer);
    const recovery = { locked, attempt, running: false, timer: null };
    gateLookupRecovery = recovery;
    recovery.timer = setTimeout(() => { recoverGateLookup(recovery); }, Math.min(10000 * (2 ** Math.min(attempt, 3)), 60000));
  }

  async function recoverGateLookup(recovery) {
    if (!recovery || recovery !== gateLookupRecovery || recovery.running) return;
    const locked = recovery.locked;
    clearTimeout(recovery.timer);
    if (status !== locked || !locked.sessionLookupFailed) {
      gateLookupRecovery = null;
      return;
    }
    recovery.running = true;
    let info;
    try {
      info = await api('/v1/account/session');
    } finally {
      recovery.running = false;
    }
    if (recovery !== gateLookupRecovery) return;
    if (status !== locked || !locked.sessionLookupFailed) {
      gateLookupRecovery = null;
      return;
    }
    if (info.status === 401) {
      gateLookupRecovery = null;
      status = null;
      render();
      return gateFailure(info);
    }
    if (!info.ok || !info.body || gateUnlockBusy || gateActionBusy) {
      scheduleGateLookupRecovery(locked, recovery.attempt + 1);
      return;
    }
    gateLookupRecovery = null;
    locked.sessionLookupFailed = false;
    const pass = $('#accountFallbackPass');
    const code = $('#accountFallbackCode');
    const entered = Boolean((pass && pass.value) || (code && code.value));
    const method = $('#accountFallbackMethod');
    const selected = method ? method.value : 'totp';
    if (info.body.passkeyRegistered === false) {
      locked.noPasskey = true;
      if (info.body.secondFactor && info.body.secondFactor.enabled === false) {
        // These accounts can open settings directly once the connection returns.
        const opened = !entered && await tryOpenGate();
        if (opened || status !== locked) return;
      }
      if (info.body.passcode && info.body.passcode.set === false && !entered && !gateSetup) {
        render();
        gateSetupInfo = info.body;
        showGatePasscodeSetup(info.body);
        return;
      }
    }
    if (!gateSetup) {
      chooseGateMethod(info.body);
      if (method && entered) method.value = selected;
    }
    render();
  }

  window.addEventListener('online', () => {
    if (gateReloadPending && status && !$('#accountPasskeyGate').hidden) finishGateUnlock().catch(() => undefined);
    if (gateLookupRecovery) recoverGateLookup(gateLookupRecovery).catch(() => undefined);
  });

  async function handleMissingPasskey(initialInfo) {
    const msg = '#accountPasskeyMsg';
    say(msg, '', '');
    const info = initialInfo || await gateRead('/v1/account/session');
    if (info.status === 401) return gateFailure(info);
    if (info.ok && info.body) {
      chooseGateMethod(info.body);
      if (info.body.secondFactor && info.body.secondFactor.enabled === false) {
        if (await tryOpenGate()) return undefined;
        if (!status) return undefined;
      }
      if (info.body.passcode && info.body.passcode.set === false) {
        gateSetupInfo = info.body;
        return showGatePasscodeSetup(info.body);
      }
    } else {
      const k = await api('/v1/account/passcode/kdf');
      if (k.status === 401) return gateFailure(k);
      if (gateCode(k) === 'passcode_not_set') return showGatePasscodeSetup(null);
    }
    openAccountFallback(true);
    return say(msg, '', '');
  }

  async function continueAfterGatePasscode(pass) {
    const info = await gateRead('/v1/account/session');
    if (info.status === 401) return gateFailure(info);
    const details = info.ok && info.body ? info.body : gateSetupInfo;
    chooseGateMethod(details);
    if (await tryOpenGate()) return undefined;
    if (!status) return undefined;
    restoreGateSetup();
    show('#passSet', false);
    $('#accountFallbackPass').value = pass || '';
    openAccountFallback(!pass);
    if (pass) {
      const method = $('#accountFallbackMethod').value;
      if (method === 'email' || method === 'sms') return sendGateCode();
      $('#accountFallbackCode').focus();
    }
    return undefined;
  }

  let gateUnlockBusy = false;
  const unlockBtn = $('#accountPasskeyUnlock');
  if (unlockBtn) unlockBtn.addEventListener('click', async () => {
    const msg = '#accountPasskeyMsg';
    if (gateUnlockBusy) return undefined;
    gateUnlockBusy = true;
    try {
      if (!status) return say('#signinMsg', 'err', ERRORS.account_session_required);
      if (gateReloadPending) {
        if (await tryOpenGate()) { gateReloadPending = false; return undefined; }
        if (!status) return undefined;
      }
      say(msg, '', '');
      if (!Vault.passkeySupported() || (status && !status.accountSettingsLocked && passkeyCount() === 0)) {
        if (!Vault.passkeySupported()) {
          const info = await gateRead('/v1/account/session');
          if (info.status === 401) return gateFailure(info);
          if (info.ok && info.body) {
            chooseGateMethod(info.body);
            if (info.body.passcode && info.body.passcode.set === false) return showGatePasscodeSetup(info.body);
          }
          openAccountFallback(true);
          return say(msg, 'err', 'This browser does not support passkeys.');
        }
        return await handleMissingPasskey();
      }
      const o = await gateRead('/v1/account/security/webauthn/step-up/options', { method: 'POST', body: {} });
      if (o.status === 401) return gateFailure(o);
      if (gateCode(o) === 'no_passkey_registered' || (o.ok && o.body && o.body.publicKey && Array.isArray(o.body.publicKey.allowCredentials) && o.body.publicKey.allowCredentials.length === 0)) {
        return await handleMissingPasskey();
      }
      const passkeyFailed = async (text) => {
        if (await tryOpenGate()) return undefined;
        if (!status) return undefined;
        const info = await api('/v1/account/session');
        if (info.status === 401) return gateFailure(info);
        if (info.ok && info.body) {
          chooseGateMethod(info.body);
          if (info.body.passcode && info.body.passcode.set === false) return showGatePasscodeSetup(info.body);
        }
        openAccountFallback(true);
        return say(msg, 'err', text);
      };
      if (!o.ok || !o.body || !o.body.publicKey) {
        return await passkeyFailed(gateErrorText(o, 'Could not confirm with your passkey.'));
      }
      const pk = o.body.publicKey;
      let credential;
      try {
        const got = await navigator.credentials.get({ publicKey: {
          challenge: b64uBytes(pk.challenge),
          rpId: pk.rpId,
          timeout: pk.timeout || 120000,
          userVerification: 'required',
          allowCredentials: (pk.allowCredentials || []).map((c) => ({ type: 'public-key', id: b64uBytes(c.id), transports: c.transports })),
        } });
        if (!got) { const e = new Error('cancelled'); e.name = 'NotAllowedError'; throw e; }
        credential = Vault.assertionJSON(got);
      } catch (e) {
        openAccountFallback(false);
        return say(msg, 'err', e && e.name === 'NotAllowedError' ? 'The passkey prompt was cancelled.' : 'Could not confirm with your passkey.');
      }
      const v = await api('/v1/account/security/webauthn/step-up/verify', { method: 'POST', body: { challengeId: o.body.challengeId, credential } });
      if (v.status === 401) return gateFailure(v);
      if (gateCode(v) === 'no_passkey_registered') return await handleMissingPasskey();
      if (!v.ok || !v.body || v.body.steppedUp !== true) {
        return await passkeyFailed(gateErrorText(v, 'Could not confirm with your passkey.'));
      }
      return await finishGateUnlock();
    } catch (e) {
      openAccountFallback(true);
      return say(msg, 'err', 'Could not confirm with your passkey.');
    } finally {
      gateUnlockBusy = false;
    }
  });

  let fallbackChallenge = null;
  let fallbackChallengeMethod = null;
  async function verifyGatePasscode(pass) {
    const k = await gateRead('/v1/account/passcode/kdf');
    if (gateCode(k) === 'passcode_not_set') { showGatePasscodeSetup(gateMethodInfo); return false; }
    if (k.status === 401) { gateFailure(k); return false; }
    if (!k.ok || !k.body || !k.body.kdf) { openAccountFallback(false); gateFailure(k); return false; }
    let authVerifier;
    try { ({ authVerifier } = await Vault.deriveSecrets(pass, k.body.kdf)); } catch (e) {
      openAccountFallback(true);
      say('#accountPasskeyMsg', 'err', 'That passcode is not right.');
      return false;
    }
    const p = await api('/v1/account/passcode/verify', { method: 'POST', body: { authVerifier } });
    if (p.ok) return true;
    if (gateCode(p) === 'passcode_not_set') { showGatePasscodeSetup(gateMethodInfo); return false; }
    openAccountFallback(false);
    gateFailure(p);
    return false;
  }

  async function sendGateCode() {
    const msg = '#accountPasskeyMsg';
    const pass = $('#accountFallbackPass').value;
    let method = $('#accountFallbackMethod').value;
    if (method !== 'email' && method !== 'sms') return say(msg, 'warn', 'Open your authenticator app, or use a recovery code.');
    let verified = false;
    // The server sends a sign-in code only after the passcode has been checked in this session.
    let r = await api('/v1/account/2fa/send', { method: 'POST', body: { method } });
    if (gateCode(r) === 'passcode_verification_required') {
      if (!pass) {
        openAccountFallback(true);
        return say(msg, 'warn', ERRORS.passcode_verification_required);
      }
      if (!(await verifyGatePasscode(pass))) return undefined;
      verified = true;
      r = await api('/v1/account/2fa/send', { method: 'POST', body: { method } });
    }
    if (['method_not_enrolled', 'invalid_method'].includes(gateCode(r))) {
      const info = await gateRead('/v1/account/session');
      if (info.status === 401) return gateFailure(info);
      if (info.ok && info.body && info.body.secondFactor) {
        const sf = info.body.secondFactor;
        const other = ['email', 'sms', 'totp'].find((m) => m !== method && Boolean(sf[m]));
        if (other) {
          $('#accountFallbackMethod').value = other;
          method = other;
          if (other === 'totp') {
            $('#accountFallbackCode').focus();
            return say(msg, 'warn', 'Open your authenticator app, or use a recovery code.');
          }
          if (!verified && pass) {
            // Sending to the other enrolled method still needs the passcode check above.
          }
          r = await api('/v1/account/2fa/send', { method: 'POST', body: { method } });
          if (gateCode(r) === 'passcode_verification_required' && pass) {
            if (!(await verifyGatePasscode(pass))) return undefined;
            r = await api('/v1/account/2fa/send', { method: 'POST', body: { method } });
          }
        }
      }
    }
    if (!r.ok || !r.body || !r.body.challengeId) {
      openAccountFallback(false);
      return gateFailure(r);
    }
    fallbackChallenge = r.body.challengeId;
    fallbackChallengeMethod = method;
    $('#accountFallbackCode').focus();
    return say(msg, 'ok', 'Code sent to ' + r.body.sentTo + '.');
  }

  let gateActionBusy = 0;
  function gateSerial(fn) {
    let busy = false;
    return async () => {
      if (busy) return undefined;
      busy = true;
      gateActionBusy += 1;
      try { return await fn(); } catch (e) {
        openAccountFallback(false);
        return say('#accountPasskeyMsg', 'err', 'The security check is unavailable right now. Please try again in a minute.');
      } finally { busy = false; gateActionBusy -= 1; }
    };
  }
  const fallbackSend = $('#accountFallbackSend');
  if (fallbackSend) fallbackSend.addEventListener('click', gateSerial(async () => {
    say('#accountPasskeyMsg', '', '');
    return sendGateCode();
  }));

  const fallbackGo = $('#accountFallbackGo');
  if (fallbackGo) fallbackGo.addEventListener('click', gateSerial(async () => {
    const msg = '#accountPasskeyMsg';
    if (gateReloadPending) {
      if (await tryOpenGate()) {
        gateReloadPending = false;
        $('#accountFallbackPass').value = '';
        $('#accountFallbackCode').value = '';
        return undefined;
      }
      if (!status) return undefined;
      gateReloadPending = false;
    }
    const pass = $('#accountFallbackPass').value;
    const method = $('#accountFallbackMethod').value;
    const code = $('#accountFallbackCode').value.trim();
    if (!pass || !code) {
      const k = await gateRead('/v1/account/passcode/kdf');
      if (k.status === 401) return gateFailure(k);
      if (gateCode(k) === 'passcode_not_set') return showGatePasscodeSetup(gateMethodInfo);
      openAccountFallback(false);
      $(!pass ? '#accountFallbackPass' : '#accountFallbackCode').focus();
      return say(msg, 'warn', 'Enter your passcode and a 2-step code.');
    }
    if (!(await verifyGatePasscode(pass))) return undefined;

    if ((method === 'email' || method === 'sms') && fallbackChallenge && fallbackChallengeMethod !== method) {
      // A code requested for another method cannot be verified with this one.
      return sendGateCode();
    }
    const body = { method, code };
    if ((method === 'email' || method === 'sms') && fallbackChallenge) body.challengeId = fallbackChallenge;
    else if (method === 'email' || method === 'sms') body.challengeId = null;
    const v = await api('/v1/account/2fa/verify', { method: 'POST', body });
    if (!v.ok) {
      if (v.status === 401) return gateFailure(v);
      const c = gateCode(v);
      if (gateTransient(v)) {
        // The server may have accepted the code before the connection dropped.
        if (await tryOpenGate()) {
          $('#accountFallbackPass').value = '';
          $('#accountFallbackCode').value = '';
          return undefined;
        }
        if (!status) return undefined;
      }
      if (c === 'passcode_verification_required') {
        if (!(await verifyGatePasscode(pass))) return undefined;
        const again = await api('/v1/account/2fa/verify', { method: 'POST', body });
        if (again.ok) return finishGateUnlock();
        openAccountFallback(false);
        return gateFailure(again);
      }
      if ((method === 'email' || method === 'sms') && ['code_not_found', 'code_expired', 'code_already_used', 'too_many_attempts'].includes(c)) {
        $('#accountFallbackCode').value = '';
        fallbackChallenge = null;
        return sendGateCode();
      }
      if (c === 'second_factor_not_enrolled') {
        if (await tryOpenGate()) {
          $('#accountFallbackPass').value = '';
          $('#accountFallbackCode').value = '';
          return undefined;
        }
        if (!status) return undefined;
      }
      if (['method_not_enrolled', 'invalid_method'].includes(c)) {
        const info = await gateRead('/v1/account/session');
        if (info.status === 401) return gateFailure(info);
        if (info.ok && info.body && info.body.secondFactor) {
          const sf = info.body.secondFactor;
          const other = ['totp', 'email', 'sms'].find((m) => m !== method && Boolean(sf[m]));
          if (other) {
            $('#accountFallbackMethod').value = other;
            $('#accountFallbackCode').value = '';
            if (other === 'email' || other === 'sms') return sendGateCode();
            $('#accountFallbackCode').focus();
            return say(msg, 'warn', 'Open your authenticator app, or use a recovery code.');
          }
        }
      }
      openAccountFallback(false);
      return gateFailure(v);
    }
    return finishGateUnlock();
  }));

  refresh().then(resumeXaman);
  window.addEventListener('pageshow', (ev) => { if (ev && ev.persisted) { accountPasskeyOk = false; refresh().then(resumeXaman); } });
})();
