'use strict';

/**
 * Create a reviewer token for the /review workspace (npm run reviewer:token -- <reviewer-id>).
 * Run it on your own computer. It prints:
 *  1. the token (256 bits from the operating system CSPRNG, base64url): paste it into
 *     /review when you sign in and keep it in a password manager; it is shown only once;
 *  2. the API_TOKENS_JSON entry, which holds only the SHA-256 of the token. Paste that
 *     into the API service's API_TOKENS_JSON in the Render Dashboard.
 * Nothing is written to disk or sent anywhere. To revoke, remove the entry and redeploy.
 */

const { createHash, randomBytes } = require('node:crypto');

function createReviewerToken(reviewerId = 'reviewer-1', { random = randomBytes } = {}) {
  if (typeof reviewerId !== 'string' || !/^[A-Za-z0-9._:-]{1,64}$/.test(reviewerId)) {
    throw new Error('reviewer id must be 1-64 characters: letters, digits, . _ : -');
  }
  const token = random(32).toString('base64url');
  const keyHash = createHash('sha256').update(token, 'utf8').digest('hex');
  return { token, entry: { keyHash, tenantId: reviewerId, scopes: ['applications:review'] } };
}

if (require.main === module) {
  try {
    const { token, entry } = createReviewerToken(process.argv[2] || 'reviewer-1');
    process.stdout.write(`Reviewer token (shown once; store it in a password manager):\n${token}\n\n`);
    process.stdout.write(`API_TOKENS_JSON value (add to any existing entries in the array):\n${JSON.stringify([entry])}\n`);
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  }
}

module.exports = { createReviewerToken };
