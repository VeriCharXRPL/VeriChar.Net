'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, randomBytes } = require('node:crypto');
const xrpl = require('xrpl');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');
const { fullSession, jsonCall } = require('./helpers/accountSession');
const accounts = require('../src/accountSecurityStore');
const { createMemoryDeliveryStore, createPgDeliveryStore } = require('../src/deliveryStore');
const cli = require('../scripts/veriproMembers');

const modes = [['memory', null]];
if (process.env.CHARITY_PORTAL_TEST_DATABASE_URL) modes.push(['postgres', process.env.CHARITY_PORTAL_TEST_DATABASE_URL]);
const hex = (n) => randomBytes(n).toString('hex').toUpperCase();
const ok = (r, status = 200) => { assert.equal(r.status, status, JSON.stringify(r.body)); return r.body; };
const blocked = (e) => {
  assert.equal(e.code, 'active_escrow_pending');
  assert.equal(e.status, 409);
  return true;
};

async function withFixture(url, fn) {
  const c = await matchedJobsFixture({ pgUrl: url });
  try {
    c.delivery = c.pool ? createPgDeliveryStore({ pool: c.pool }) : createMemoryDeliveryStore();
    c.accounts = c.pool ? accounts.createPgAccountSecurityStore({ pool: c.pool }) : accounts.createMemoryAccountSecurityStore();
    c.base = await c.start({ deliveryStore: c.delivery, accountSecurityStore: c.accounts, verifyContactStartChallenge: async () => true });
    c.call = ((original) => (method, p, who, body) => original(method, p, who, body, c.base))(c.call);
    await fn(c);
  } finally { await c.close(); }
}

async function agree(c, who) {
  const current = ok(await c.call('GET', '/v1/veripro/confidentiality', who)).current;
  ok(await c.call('POST', '/v1/veripro/confidentiality', who, {
    agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
  }));
}

async function postJob(c, poster) {
  const job = ok(await c.call('POST', '/v1/veripro/jobs', poster, {
    posterMemberId: poster.id, tradeCategory: 'plumbing', jobTitle: 'Repair pipe',
    jurisdiction: 'Texas', scopeSummary: 'Repair the pipe', amountUsd: 80, unitPriceXrp: 5, quantity: 1,
    postalCode: '73301', listingExpiresAt: new Date(Date.now() + 10 * 86400_000).toISOString(), cancelAfterDays: 14,
  }), 201).job;
  return job.needId;
}

async function fund(c, needId) {
  const need = await c.portalStore.getNeed(needId);
  const record = {
    id: randomUUID(), needId, owner: xrpl.Wallet.generate().classicAddress, sequence: 1,
    condition: 'A0258020' + hex(32) + '810120', destination: need.vendorAddress,
    destinationTag: null, amountDrops: '1000000', cancelAfter: 900000000, finishAfter: null,
    createTxHash: hex(32), matchMethod: 'destination_tag',
  };
  const linked = await c.delivery.linkEscrow(record);
  assert.equal(linked.id, record.id, JSON.stringify(linked));
  return record.id;
}

async function scenario(c, relation) {
  const pro = await c.pro();
  const poster = await c.pro({ role: 'client' });
  await agree(c, pro);
  await agree(c, poster);
  let subject = poster;
  let needId;
  if (relation === 'owner') {
    const templateId = await postJob(c, await c.pro({ role: 'client' }));
    const template = await c.portalStore.getNeed(templateId);
    const member = await c.veriproStore.getMember(poster.id);
    const {
      destinationTag, ...rest
    } = template;
    needId = randomUUID();
    await c.portalStore.createNeed({
      ...rest, id: needId, applicationId: member.applicationId,
      vendorName: 'Accepted professional', vendorAddress: pro.address, claimedByMemberId: pro.id,
    }, { account: poster.address, method: 'wallet' });
  } else if (relation === 'poster') {
    needId = await postJob(c, poster);
    ok(await c.accept({ id: needId }, pro, c.base));
  } else {
    const charity = await c.charity();
    needId = (await c.need(charity)).id;
    ok(await c.accept({ id: needId }, pro, c.base));
    subject = pro;
  }
  assert.ok(await c.veriproStore.getConfidentialityAcceptance(subject.id));
  return { subject, pro, poster, needId, escrow: await fund(c, needId) };
}

for (const [mode, url] of modes) {
  describe('VeriPro deletion with funded escrows (' + mode + ')', () => {
    for (const relation of ['poster', 'owner', 'accepted professional']) {
      it('blocks operator and self-service deletion for the ' + relation + ' until the escrow closes', async () => withFixture(url, async (c) => {
        const x = await scenario(c, relation);
        const subject = x.subject;
        const unrelated = await c.pro();
        const account = await c.accounts.createAccount({ id: randomUUID(), role: 'vendor', address: subject.address });
        const previewLines = [];
        if (c.pool) {
          await cli.run(['delete', subject.id], c.veriproStore, (line) => previewLines.push(line));
          const preview = JSON.parse(previewLines[1]);
          assert.equal(preview.fundedEscrows, 1);
          assert.equal(preview.deletionBlocker, 'active_escrow_pending');
          await assert.rejects(cli.run(['delete', subject.id, '--confirm', 'DELETE'], c.veriproStore, () => {}), blocked);
        }
        await assert.rejects(c.veriproStore.deleteMember(subject.id), blocked);
        await assert.rejects(c.accounts.deleteAccount(account.id), blocked);
        assert.ok(await c.veriproStore.getMember(subject.id));
        assert.ok(await c.veriproStore.getConfidentialityAcceptance(subject.id));
        assert.equal((await c.accounts.getAccountById(account.id)).deletedAt || null, null);
        assert.equal((await c.accounts.getAccountById(account.id)).address, subject.address);
        assert.equal((await c.delivery.getEscrow(x.escrow)).status, 'funded');
        assert.equal(await c.veriproStore.deleteMember(unrelated.id), true);

        await c.delivery.closeEscrow(x.escrow, {
          status: relation === 'owner' ? 'refunded' : 'released', closeTxHash: hex(32), closedAt: new Date().toISOString(),
        });
        if (c.pool) {
          const preview = await c.veriproStore.previewMemberDeletion(subject.id);
          assert.equal(preview.fundedEscrows, 0);
          assert.equal(preview.deletionBlocker, undefined);
        }
        assert.ok(await c.accounts.deleteAccount(account.id));
        assert.equal(await c.veriproStore.getMember(subject.id), null);
      }));
    }

    it('returns HTTP 409 to self-service deletion and keeps the account signed in', async () => withFixture(url, async (c) => {
      const wallet = xrpl.Wallet.generate();
      const member = await c.veriproStore.createMember({
        id: randomUUID(), memberRole: 'professional', organizationName: 'Self Service Plumbing',
        tradeCategory: 'plumbing', jurisdiction: 'TX', xrplAddress: wallet.classicAddress,
        publicRecord: { source: 'state_business_registry', matchResult: 'matched', recordId: 'TX-' + randomUUID() },
        contactEmail: { address: randomUUID() + '@example.org', verified: true }, status: 'verified',
      });
      await c.veriproStore.ensureAnchorApplication(member);
      const charity = await c.charity();
      const need = await c.need(charity);
      const claimed = await c.portalStore.claimNeed(need.id, {
        vendorName: member.organizationName, vendorAddress: member.xrplAddress, claimedByMemberId: member.id,
      }, { account: member.xrplAddress, method: 'wallet' });
      assert.equal(claimed.claimedByMemberId, member.id, JSON.stringify(claimed));
      const escrow = await fund(c, need.id);
      const session = await fullSession(c.base, 'vendor', wallet, Date.now);
      const del = () => jsonCall(c.base, 'POST', '/v1/account/delete', {
        token: session.token, body: { confirm: 'DELETE', authVerifier: session.authVerifier },
      });
      const refused = await del();
      assert.equal(refused.status, 409, JSON.stringify(refused.body));
      assert.equal(refused.body.error, 'active_escrow_pending');
      const status = await jsonCall(c.base, 'GET', '/v1/account/security', { token: session.token });
      assert.equal(status.status, 200, JSON.stringify(status.body));
      assert.ok(await c.veriproStore.getMember(member.id));
      await c.delivery.closeEscrow(escrow, { status: 'refunded', closeTxHash: hex(32), closedAt: new Date().toISOString() });
      const deleted = await del();
      assert.equal(deleted.status, 200, JSON.stringify(deleted.body));
      assert.equal(deleted.body.deleted, true);
    }));

    it('retains an anonymized posting member and removes a member who never posted', async () => withFixture(url, async (c) => {
      for (const selfService of [false, true]) {
        const poster = await c.pro({ role: 'client', name: 'Private Posting Member' });
        const pro = await c.pro();
        await agree(c, pro);
        const needId = await postJob(c, poster);
        ok(await c.accept({ id: needId }, pro, c.base));
        await fund(c, needId);
        const rows = await c.delivery.listEscrowsForNeeds([needId]);
        for (const e of rows) {
          await c.delivery.closeEscrow(e.id, { status: 'released', closeTxHash: hex(32), closedAt: new Date().toISOString() });
        }

        if (selfService) {
          const account = await c.accounts.createAccount({ id: randomUUID(), role: 'enterprise', address: poster.address });
          assert.ok(await c.accounts.deleteAccount(account.id));
        } else {
          assert.equal(await c.veriproStore.deleteMember(poster.id), true);
        }
        const tomb = c.pool
          ? await (async () => {
            const r = (await c.pool.query('SELECT * FROM veripro_members WHERE id=$1', [poster.id])).rows[0];
            assert.ok(r);
            return {
              organizationName: r.organization_name, xrplAddress: r.xrpl_address, applicationId: r.application_id,
              status: r.status, deletedAt: r.deleted_at, contactEmail: { address: r.contact_email }, raw: r,
            };
          })()
          : typeof c.veriproStore.getDeletedMember === 'function' ? await c.veriproStore.getDeletedMember(poster.id) : null;
        assert.ok(tomb, 'posting member must be retained');
        assert.equal(tomb.organizationName, 'Deleted');
        assert.equal(tomb.xrplAddress, null);
        assert.equal(tomb.applicationId, null);
        assert.equal(tomb.status, 'rejected');
        assert.ok(tomb.deletedAt);
        assert.equal(tomb.contactEmail.address, '');
        assert.equal(JSON.stringify(tomb).includes(poster.address), false);
        assert.equal(JSON.stringify(tomb).includes('Private Posting Member'), false);
        assert.equal(await c.veriproStore.getMember(poster.id), null);
        assert.deepEqual(await c.veriproStore.getMembers([poster.id]), []);
        assert.equal((await c.veriproStore.listMembers()).some((m) => m.id === poster.id), false);
        assert.equal(await c.veriproStore.getMemberByAddress(poster.address), null);
        assert.equal(await c.veriproStore.updateMember(poster.id, { status: 'verified' }), null);
        assert.equal(await c.veriproStore.deleteMember(poster.id), false);
        const job = await c.veriproStore.getJob(needId);
        assert.equal(job.posterMemberId, poster.id);
        assert.equal(job.acceptedProId, pro.id);

        assert.equal(await c.veriproStore.deleteMember(pro.id), true);
        assert.equal(await c.veriproStore.getMember(pro.id), null);
        assert.equal((await c.veriproStore.getJob(needId)).acceptedProId, null);
      }
    }));
  });
}
