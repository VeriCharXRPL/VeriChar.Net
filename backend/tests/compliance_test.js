'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  CLOSED,
  ComplianceClosed,
  assertMayAcceptDonation,
  assertMayMarkCharityVerified,
  assertMayIssueTaxReceipt,
  assertMaySubmitLedgerTransaction,
  assertMainnetClosed,
} = require('../src/compliance');

describe('compliance gates', () => {
  it('keeps every product door closed in source', () => {
    assert.deepEqual(CLOSED, {
      acceptDonation: false,
      markCharityVerified: false,
      issueTaxReceipt: false,
      submitLedgerTransaction: false,
      mainnet: false,
      careVouchers: false,
    });
  });

  it('care vouchers: closed in source, closed on Mainnet, Testnet only behind CARE_VOUCHERS_TESTNET=enabled; behavioral health closed everywhere', () => {
    const { careVouchersDoor, CARE_CATEGORY_DOORS, assertMayOperateCareVouchers } = require('../src/compliance');
    assert.throws(() => assertMayOperateCareVouchers(), ComplianceClosed);
    assert.deepEqual(careVouchersDoor({ network: 'mainnet', env: { CARE_VOUCHERS_TESTNET: 'enabled' } }), { open: false, status: 403, error: 'compliance_closed' });
    assert.deepEqual(careVouchersDoor({ network: 'devnet', env: { CARE_VOUCHERS_TESTNET: 'enabled' } }), { open: false, status: 403, error: 'compliance_closed' });
    assert.deepEqual(careVouchersDoor({ network: 'testnet', env: {} }), { open: false, status: 503, error: 'care_vouchers_disabled' });
    assert.deepEqual(careVouchersDoor({ network: 'testnet', env: { CARE_VOUCHERS_TESTNET: 'true' } }).open, false, 'only the exact value opens it');
    assert.deepEqual(careVouchersDoor({ network: 'testnet', env: { CARE_VOUCHERS_TESTNET: 'enabled' } }), { open: true });
    assert.deepEqual(CARE_CATEGORY_DOORS, { behavioral_health_session: false });
    assert.ok(Object.isFrozen(CARE_CATEGORY_DOORS));
  });

  it('refuses donations, verification, tax receipts, ledger writes, and Mainnet', () => {
    const doors = [
      ['acceptDonation', assertMayAcceptDonation],
      ['markCharityVerified', assertMayMarkCharityVerified],
      ['issueTaxReceipt', assertMayIssueTaxReceipt],
      ['submitLedgerTransaction', assertMaySubmitLedgerTransaction],
      ['mainnet', assertMainnetClosed],
    ];

    for (const [action, assertClosed] of doors) {
      assert.throws(assertClosed, (error) => {
        assert.ok(error instanceof ComplianceClosed);
        assert.equal(error.code, 'compliance_closed');
        assert.equal(error.action, action);
        return true;
      });
    }
  });
});
