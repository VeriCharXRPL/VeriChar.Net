'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createHmac, hkdfSync } = require('node:crypto');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');

const modes = [['memory', null]];
if (process.env.CHARITY_PORTAL_TEST_DATABASE_URL) modes.push(['postgres', process.env.CHARITY_PORTAL_TEST_DATABASE_URL]);

function expectedFingerprint(address) {
  const key = Buffer.from(hkdfSync('sha256', Buffer.from(process.env.APPLICATION_DATA_KEY, 'hex'),
    Buffer.alloc(0), 'verichar deleted pro confidentiality v1', 64));
  return createHmac('sha512', key).update(address, 'utf8').digest('hex');
}

for (const [mode, pgUrl] of modes) {
  describe('confidentiality retention after member deletion (' + mode + ')', () => {
    it('scrubs the member, wallet and agreement text once and keeps a verifiable keyed fingerprint', async () => {
      const c = await matchedJobsFixture({ pgUrl });
      try {
        const pro = await c.pro();
        const other = await c.pro();
        for (const who of [pro, other]) {
          const current = (await c.call('GET', '/v1/veripro/confidentiality', who)).body.current;
          const r = await c.call('POST', '/v1/veripro/confidentiality', who, {
            agreed: true, version: current.version, textSha256: current.textSha256, platform: 'web',
          });
          assert.equal(r.status, 200, r.text);
        }
        const before = await c.veriproStore.getConfidentialityAcceptance(pro.id);
        const otherBefore = await c.veriproStore.getConfidentialityAcceptance(other.id);
        assert.equal(before.account, pro.address);
        assert.equal(typeof before.text, 'string');
        assert.equal(before.accountFingerprint, undefined);
        assert.equal(before.platform, 'web');
        const fp = expectedFingerprint(pro.address);

        const savedKey = process.env.APPLICATION_DATA_KEY;
        try {
          delete process.env.APPLICATION_DATA_KEY;
          await assert.rejects(c.veriproStore.deleteMember(pro.id), /APPLICATION_DATA_KEY/);
        } finally {
          process.env.APPLICATION_DATA_KEY = savedKey;
        }
        assert.ok(await c.veriproStore.getMember(pro.id));
        assert.deepEqual(await c.veriproStore.getConfidentialityAcceptance(pro.id), before);

        if (c.pool) {
          await assert.rejects(c.pool.query(
            "UPDATE pro_confidentiality_acceptances SET member_id=NULL, account=NULL, accepted_text=NULL, platform=NULL, account_fingerprint=$2, account_fingerprint_key_id='0123456789abcdef' WHERE member_id=$1",
            [pro.id, fp]));
          await assert.rejects(c.pool.query('DELETE FROM veripro_members WHERE id=$1', [pro.id]));

          const attempts = [
            ["account=NULL", []],
            ["accepted_text=NULL", []],
            ["member_id=NULL, account=NULL, accepted_text=NULL", []],
            ["member_id=NULL, account=NULL, accepted_text=NULL, platform=NULL, account_fingerprint='bad'", []],
            ["account=NULL, accepted_text=NULL, platform=NULL, account_fingerprint=$2, account_fingerprint_key_id='0123456789abcdef'", [fp]],
            ["member_id=NULL, accepted_text=NULL, platform=NULL, account_fingerprint=$2, account_fingerprint_key_id='0123456789abcdef'", [fp]],
            ["member_id=NULL, account=NULL, platform=NULL, account_fingerprint=$2, account_fingerprint_key_id='0123456789abcdef'", [fp]],
            ["member_id=NULL, account=NULL, accepted_text=NULL, platform=NULL, account_fingerprint=$2, account_fingerprint_key_id='0123456789abcdef', version='2'", [fp]],
            ["member_id=NULL, account=NULL, accepted_text=NULL, account_fingerprint=$2, account_fingerprint_key_id='0123456789abcdef', platform='android'", [fp]],
            ["member_id=NULL, account=NULL, accepted_text=NULL, account_fingerprint=$2, account_fingerprint_key_id='0123456789abcdef'", [fp]],
            ["platform=NULL", []],
            ["member_id=NULL, account=NULL, accepted_text=NULL, platform=NULL, account_fingerprint=$2", [fp]],
            ["member_id=NULL, account=NULL, accepted_text=NULL, platform=NULL, account_fingerprint=$2, account_fingerprint_key_id='0123456789abcdef', accepted_at=NOW()+INTERVAL '1 day'", [fp]],
            ["member_id=NULL, account=NULL, accepted_text=NULL, platform=NULL, account_fingerprint=$2, account_fingerprint_key_id='0123456789abcdef', text_sha256=repeat('a',64)", [fp]],
          ];
          for (const [set, args] of attempts) {
            const client = await c.pool.connect();
            let failure = null;
            try {
              await client.query('BEGIN');
              await client.query('UPDATE pro_confidentiality_acceptances SET ' + set + ' WHERE member_id=$1', [pro.id, ...args]);
              await client.query('DELETE FROM veripro_members WHERE id=$1', [pro.id]);
              await client.query('COMMIT');
            } catch (error) {
              failure = error;
            } finally {
              await client.query('ROLLBACK');
              client.release();
            }
            assert.ok(failure, 'expected rejection: ' + set);
          }
          assert.deepEqual(await c.veriproStore.getConfidentialityAcceptance(pro.id), before);
        }

        const { run } = require('../scripts/veriproMembers');
        await assert.rejects(run(['delete', pro.id, '--confirm', 'NO'], c.veriproStore, () => {}), /Usage/);
        assert.ok(await c.veriproStore.getMember(pro.id));
        await run(['delete', pro.id, '--confirm', 'DELETE'], c.veriproStore, () => {});
        assert.equal(await c.veriproStore.getMember(pro.id), null);
        const output = [];
        await run(['find', pro.address], c.veriproStore, (line) => output.push(line));
        assert.equal(JSON.parse(output[0]).length, 1);
        assert.equal(output[0].includes(pro.address), false);
        assert.equal(Object.hasOwn(JSON.parse(output[0])[0], 'platform'), false);
        assert.equal(await c.veriproStore.deleteMember(pro.id), false);
        assert.equal(await c.veriproStore.getConfidentialityAcceptance(pro.id), null);

        const found = await c.veriproStore.findDeletedConfidentialityAcceptances(pro.address);
        assert.equal(found.length, 1);
        const sort = (r) => Object.fromEntries(Object.entries(r).sort(([a], [b]) => a.localeCompare(b)));
        const { scrubbedAt, ...retained } = found[0];
        if (!c.pool) assert.ok(Number.isFinite(Date.parse(scrubbedAt)));
        assert.deepEqual(sort(retained), sort({
          memberId: null, account: null, accountFingerprint: fp,
          accountFingerprintKeyId: require('../src/sealedRecordKey').sealedKeyId(Buffer.from(process.env.APPLICATION_DATA_KEY, 'hex')).toString('hex'),
          version: before.version, textSha256: before.textSha256, text: null,
          acceptedAt: before.acceptedAt, platform: null,
        }));
        assert.deepEqual(await c.veriproStore.findDeletedConfidentialityAcceptances(other.address), []);
        assert.deepEqual(await c.veriproStore.getConfidentialityAcceptance(other.id), otherBefore);

        if (c.pool) {
          const { rows } = await c.pool.query('SELECT * FROM pro_confidentiality_acceptances WHERE account_fingerprint=$1', [fp]);
          assert.equal(rows.length, 1);
          assert.equal(rows[0].member_id, null);
          assert.equal(rows[0].account, null);
          assert.equal(rows[0].accepted_text, null);
          assert.equal(rows[0].platform, null);
          assert.deepEqual(Object.entries(rows[0]).filter(([, v]) => v !== null).map(([k]) => k).sort(),
            ['accepted_at', 'account_fingerprint', 'account_fingerprint_key_id', 'scrubbed_at', 'text_sha256', 'version']);
          const all = JSON.stringify((await c.pool.query('SELECT * FROM pro_confidentiality_acceptances')).rows);
          assert.equal(all.includes(pro.address), false);
          assert.equal(all.includes(pro.id), false);

          const attempts = [
            "UPDATE pro_confidentiality_acceptances SET account_fingerprint=repeat('b',128) WHERE account_fingerprint=$1",
            "UPDATE pro_confidentiality_acceptances SET platform='android' WHERE account_fingerprint=$1",
            "UPDATE pro_confidentiality_acceptances SET account_fingerprint_key_id=repeat('b',16) WHERE account_fingerprint=$1",
            "UPDATE pro_confidentiality_acceptances SET member_id='restored', account='restored', accepted_text='restored', account_fingerprint=NULL WHERE account_fingerprint=$1",
            "UPDATE pro_confidentiality_acceptances SET account=NULL, accepted_text=NULL, member_id=NULL WHERE account_fingerprint=$1",
            "DELETE FROM pro_confidentiality_acceptances WHERE account_fingerprint=$1",
          ];
          for (const sql of attempts) await assert.rejects(c.pool.query(sql, [fp]), /cannot be changed or removed/);
          await assert.rejects(c.pool.query('DELETE FROM pro_confidentiality_acceptances WHERE member_id=$1', [other.id]), /cannot be changed or removed/);
          await assert.rejects(c.pool.query("UPDATE pro_confidentiality_acceptances SET account='changed' WHERE member_id=$1", [other.id]), /cannot be changed or removed/);
          await assert.rejects(c.pool.query('TRUNCATE pro_confidentiality_acceptances'), /cannot be changed or removed/);
          await c.pool.query(fs.readFileSync(path.join(__dirname, '../migrations/043_pro_confidentiality_acceptances.sql'), 'utf8'));
          assert.deepEqual((await c.pool.query('SELECT * FROM pro_confidentiality_acceptances WHERE account_fingerprint=$1', [fp])).rows, rows);
        } else {
          found[0].account = pro.address;
          assert.equal((await c.veriproStore.findDeletedConfidentialityAcceptances(pro.address))[0].account, null);
        }
      } finally {
        await c.close();
      }
    });
  });
}
