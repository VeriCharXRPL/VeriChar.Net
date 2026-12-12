'use strict';

/**
 * Zero-PHI request guard for every medical-care route (Phase 2 Licensed Medical Professionals
 * portal, Testnet). Layers 1 and 3 of the 3-layer PHI rejection
 * (/workspace/verichar-medical-portal-security-legal-spec.md §5.2 A1-A4; layer 2 is the
 * CHECK constraints and triggers of migrations/017_medical_care_vouchers.sql):
 *
 *   Layer 1  FORBIDDEN_PHI_FIELDS: any key, at any depth of a JSON body (objects inside arrays
 *            included) or in the query string, whose normalized form (lower-case, every
 *            non-alphanumeric character removed) matches a HIPAA Safe Harbor-style identifier
 *            or clinical field (patient*, name, dob, diagnosis, icd*, cpt*, notes, address,
 *            phone, email, service date, ...) answers 400 phi_field_forbidden with the PATHS
 *            only; a value is never echoed or logged. The pattern is byte-identical to
 *            verichar_phi_key_pattern() in migration 017 (careGuard_test.js checks it).
 *   Layer 3  Hard ban on uploads, photos and location on ALL medical routes (the opposite of
 *            physical-goods delivery, which requires photo + GPS consent): multipart and any
 *            non-JSON body answer 415 uploads_forbidden; evidence / file / attachment /
 *            invoice / receipt / camera / GPS / coordinate keys answer 400
 *            upload_field_forbidden.
 *   A3       Value scanners for the few display strings that must exist (clinician display
 *            name): dates, SSNs, e-mail addresses, phone numbers, ICD-10 and CPT-shaped
 *            tokens are refused (400 phi_value_forbidden).
 *
 * VeriChar never receives individually identifiable health information: the beneficiary is not
 * a VeriChar data subject at all (spec §1.3 ZP-1).
 */

// Keep byte-identical with verichar_phi_key_pattern() in migrations/017_medical_care_vouchers.sql.
const PHI_KEY_PATTERN = '^(patient.*|beneficiar.*|client.*|name|firstname|lastname|middlename|fullname|givenname|familyname|surname|maidenname|dob|dateofbirth|birth.*|age|sex|gender|ssn|socialsecurity.*|mrn|medicalrecord.*|chart.*|diagnos.*|icd.*|cpt.*|hcpcs.*|cdt.*|procedure.*|medicalcondition.*|healthcondition.*|conditions|symptom.*|medication.*|rx|prescription.*|insurance.*|insurer.*|member(id|number)|policy.*|eob|superbill.*|intake.*|note|notes|clinicalnote.*|comment.*|freetext|treatment.*|tooth.*|photo.*|image.*|picture.*|selfie|xray|scan|lat|lng|lon|latitude|longitude|gps|geo.*|location|address|street|city|zip|zipcode|postal.*|phone|mobile|email|servicedate|dateofservice|visit(date|time)|appointment.*|admit.*|discharge.*)$';
const FORBIDDEN_PHI_FIELDS = new RegExp(PHI_KEY_PATTERN);

const UPLOAD_GPS_KEY_PATTERN = '^(evidence|evidences|file|files|filedata|filename|upload.*|attachment.*|document.*|invoice.*|receipt.*|camera|video.*|audio.*|scans|selfie|base64.*|blob|mimetype|contenttype|exif.*|coords|coordinates|altitude|accuracy.*|heading|speed|signatureimage|wetsignature)$';
const FORBIDDEN_UPLOAD_FIELDS = new RegExp(UPLOAD_GPS_KEY_PATTERN);

const MAX_DEPTH = 32;

class CareGuardError extends Error {
  constructor(code, status = 400, extra = {}) {
    super(code);
    this.name = 'CareGuardError';
    this.code = code;
    this.status = status;
    Object.assign(this, extra);
  }
}

const normalizeKey = (key) => String(key).toLowerCase().replace(/[^a-z0-9]/g, '');
const isPhiKey = (key) => FORBIDDEN_PHI_FIELDS.test(normalizeKey(key));
const isUploadKey = (key) => FORBIDDEN_UPLOAD_FIELDS.test(normalizeKey(key));

/**
 * Every forbidden key path in a value (deep). Returns { phi: [...paths], upload: [...paths], tooDeep }.
 * Paths name keys only (for example "vouchers[0].patientName"); values never appear.
 */
function scanKeys(value, path = '', out = { phi: [], upload: [], tooDeep: false }, depth = 0) {
  if (value === null || typeof value !== 'object') return out;
  if (depth > MAX_DEPTH) { out.tooDeep = true; return out; }
  if (Array.isArray(value)) {
    value.forEach((v, i) => scanKeys(v, path + '[' + i + ']', out, depth + 1));
    return out;
  }
  for (const key of Object.keys(value)) {
    const p = path ? path + '.' + key : key;
    if (isPhiKey(key)) out.phi.push(p);
    else if (isUploadKey(key)) out.upload.push(p);
    scanKeys(value[key], p, out, depth + 1);
  }
  return out;
}

/** Throw when a body or query string carries a PHI-like, upload, photo or location key. */
function assertNoPhi(body, searchParams = null) {
  const found = scanKeys(body);
  if (searchParams && typeof searchParams.keys === 'function') {
    for (const key of searchParams.keys()) {
      if (isPhiKey(key)) found.phi.push('?' + key);
      else if (isUploadKey(key)) found.upload.push('?' + key);
    }
  }
  if (found.tooDeep) throw new CareGuardError('invalid_json_depth');
  if (found.phi.length) throw new CareGuardError('phi_field_forbidden', 400, { paths: [...new Set(found.phi)].slice(0, 20) });
  if (found.upload.length) throw new CareGuardError('upload_field_forbidden', 400, { paths: [...new Set(found.upload)].slice(0, 20) });
}

/**
 * Layer 3 on the transport: medical routes accept JSON or nothing. Multipart / form / binary
 * bodies (file or photo uploads) are refused before any byte is parsed.
 */
function assertJsonOnly(request) {
  const method = request.method || 'GET';
  if (!['POST', 'PUT', 'PATCH'].includes(method)) return;
  const type = String(request.headers['content-type'] || '').toLowerCase().split(';')[0].trim();
  const length = Number(request.headers['content-length'] || 0);
  const chunked = /chunked/i.test(String(request.headers['transfer-encoding'] || ''));
  if (!type && !length && !chunked) return;
  if (type !== 'application/json') throw new CareGuardError('uploads_forbidden', 415);
}

const DATE_RES = [/\b\d{1,2}\/\d{1,2}\/\d{2,4}\b/, /\d{4}-\d{2}-\d{2}/, /\b(jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?\s+\d{1,2}(st|nd|rd|th)?,?\s+\d{4}\b/i];
const SSN_RE = /\d{3}-\d{2}-\d{4}/;
const EMAIL_RE = /[^\s@]+@[^\s@]+\.[a-z]{2,}/i;
const PHONE_RE = /\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}/;
const ICD10_TOKEN = /^[A-TV-Z][0-9][0-9AB](\.[0-9A-TV-Z]{1,4})?$/;
const CPT_TOKEN = /^\d{4}[0-9FTU]$/;

/** True when free text looks like it carries a date, SSN, e-mail, phone, ICD-10 or CPT code. */
function textHasPhiPattern(text) {
  if (typeof text !== 'string') return false;
  if (DATE_RES.some((re) => re.test(text)) || SSN_RE.test(text) || EMAIL_RE.test(text) || PHONE_RE.test(text)) return true;
  return text.split(/[\s,;:()/]+/).filter(Boolean).some((t) => {
    const u = t.toUpperCase();
    return ICD10_TOKEN.test(u) || CPT_TOKEN.test(u);
  });
}

/** A short display string (1..max chars, no markup, no PHI-shaped values). */
function safeDisplayText(value, field, max = 120) {
  if (typeof value !== 'string') throw new CareGuardError('invalid_field', 400, { field });
  const text = value.normalize('NFC').replace(/\s+/g, ' ').trim();
  if (text.length < 1 || text.length > max || /[<>\u0000-\u001f]/.test(text)) throw new CareGuardError('invalid_field', 400, { field });
  if (textHasPhiPattern(text)) throw new CareGuardError('phi_value_forbidden', 400, { field });
  return text;
}

/** Strict allowlist: every required key present, nothing else (400 unknown_field). */
function exactFields(body, required, optional = []) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new CareGuardError('invalid_body');
  for (const k of Object.keys(body)) {
    if (!required.includes(k) && !optional.includes(k)) throw new CareGuardError('unknown_field', 400, { field: k });
  }
  for (const k of required) if (!Object.prototype.hasOwnProperty.call(body, k)) throw new CareGuardError('missing_field', 400, { field: k });
  return body;
}

/** Answer a CareGuardError (paths / field only, never a value). Returns true when handled. */
function sendCareGuardError(sendJson, response, error) {
  if (!(error instanceof CareGuardError)) return false;
  const body = { error: error.code };
  if (error.paths) body.paths = error.paths;
  if (error.field) body.field = error.field;
  if (error.code === 'phi_field_forbidden' || error.code === 'phi_value_forbidden') {
    body.note = 'VeriChar never takes patient information. Remove patient names, dates, notes, diagnoses or codes and send only the voucher fields.';
  }
  if (error.code === 'uploads_forbidden' || error.code === 'upload_field_forbidden') {
    body.note = 'Medical care routes never accept photos, files, uploads or location.';
  }
  sendJson(response, error.status, body);
  return true;
}

module.exports = {
  PHI_KEY_PATTERN,
  FORBIDDEN_PHI_FIELDS,
  UPLOAD_GPS_KEY_PATTERN,
  FORBIDDEN_UPLOAD_FIELDS,
  CareGuardError,
  normalizeKey,
  isPhiKey,
  isUploadKey,
  scanKeys,
  assertNoPhi,
  assertJsonOnly,
  textHasPhiPattern,
  safeDisplayText,
  exactFields,
  sendCareGuardError,
};
