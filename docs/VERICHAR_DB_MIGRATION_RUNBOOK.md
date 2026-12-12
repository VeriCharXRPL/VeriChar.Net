# VeriChar `verichar-db` Backup & Migration Runbook (pre-Dec-30-2026)

**Owner:** VeriChar operator on duty · **Status:** Testnet only (`NETWORK=testnet`, Mainnet stays fail-closed) · **Secrets in this file:** none

> **Deadline.** The free-tier Render Postgres instance `verichar-db` expires **Wednesday, Dec 30, 2026 at 8:35 PM CST**.
> Confirm the exact expiry and any grace period on the database's page in the Render Dashboard before you start;
> Render's free-database policy, not this runbook, is the source of truth for what happens after expiry.
> **Target:** dry run done by **Wed Dec 23**, production cutover done by **Sun Dec 27, 2026**, leaving three days of slack.

This runbook moves every row of `verichar-db` to a paid Render Postgres instance **or** a Neon project with zero data
loss, then brings the schema to migrations `001–018` (including the Wave 4 tracking-number encryption at rest, migration
`018_dv_tracking_encryption.sql`). Every command uses placeholders. **Never paste real connection strings, passwords, or
`APPLICATION_DATA_KEY` into this file, a ticket, a chat, a shell history you share, or a commit.**

| Placeholder | Meaning |
|---|---|
| `$OLD_DATABASE_URL` | External connection URL of the current free `verichar-db` (Render Dashboard → verichar-db → Connect → External) |
| `$NEW_DATABASE_URL` | URL of the new database (Render paid: External URL for the restore, Internal URL for the API; Neon: the **direct**, non-pooler URL with `sslmode=require`) |
| `$DRYRUN_DATABASE_URL` | A throwaway local Postgres 17 database used only for the restore rehearsal |
| `$APPLICATION_DATA_KEY` | The API's existing 64-hex data key, loaded from the password manager into the shell **only** for step 7, never typed into a file |
| `$DUMP` | e.g. `verichar-db-$(date +%Y%m%d-%H%M).dump` |

---

## 0. Why order matters (read once)

* **Phase A, move the data (this runbook, steps 1–6):** copy the database exactly as it is, cut the API over, and change no schema.
* **Phase B, Wave 4 schema (step 7):** happens only after Brianne approves merging `feature/wave4-dv-privacy-hardening`. Its
  first boot runs `018` automatically (`server.js` applies every migration on boot) and seals any legacy plaintext tracking numbers.
* Keeping A and B separate means every step can be rolled back on its own.
* **`APPLICATION_DATA_KEY` must be byte-for-byte identical on the new database's API.** Applications, charity e-mail logins,
  2FA secrets, and (after 018) tracking numbers are encrypted with keys derived from it. A different key makes that data
  unreadable. Do **not** rotate the key during this migration.

## 1. Pre-flight (T-3 days or earlier)

1. **Tools:** `psql`, `pg_dump`, `pg_restore` whose **major version is at least the server's**:
   ```bash
   psql "$OLD_DATABASE_URL" -XAtc "SHOW server_version;"   # e.g. 16.x or 17.x
   pg_dump --version                                        # must be >= the server major
   ```
2. **Size and inventory** (keep this output; it is the baseline for step 6):
   ```bash
   psql "$OLD_DATABASE_URL" -XAtc "SELECT pg_size_pretty(pg_database_size(current_database()));"
   psql "$OLD_DATABASE_URL" -XAtc "SELECT extname FROM pg_extension ORDER BY 1;"          # expect only plpgsql
   psql "$OLD_DATABASE_URL" -XAt -F, -f - > counts-old.csv <<'SQL'
   SELECT table_name,
          (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text::bigint
     FROM information_schema.tables
    WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
    ORDER BY 1;
   SQL
   ```
3. **Create the target** (choose one):
   * **Render paid Postgres:** same region as `verichar-api` (**Oregon**) and Postgres major **≥ the old server**. Use its External URL as `$NEW_DATABASE_URL` for the restore and its **Internal URL** for the API in step 5.
     (Render can also upgrade the free instance in place to a paid plan. That keeps the data with no dump or restore, but you should still take the step 2 backup first.)
   * **Neon:** Postgres 17 project, region close to Oregon (e.g. AWS us-west-2). Use the **direct** (non-`-pooler`) host with `?sslmode=require` for both `pg_restore` and the API.
4. **Backups never leave the operator's machine unencrypted.** Pre-018 dumps contain **plaintext carrier tracking numbers**, and a
   tracking number can locate a domestic-violence shelter through the carrier's public tracking page. Store dumps only on an
   encrypted disk or encrypt them (e.g. `age -p` / `gpg --symmetric`), never in a repo, a shared drive, or a chat. Delete them 30 days after cutover.

## 2. Maintenance window: freeze writes

1. Announce the window (about 30 minutes, low-traffic hours Central Time).
2. **Suspend `verichar-api`** in the Render Dashboard (Settings → Suspend). That stops every writer, since the registry-sync
   cron in `render.yaml` is commented out. Confirm that no other client is connected:
   ```bash
   psql "$OLD_DATABASE_URL" -XAtc "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid();"   # expect 0
   ```
3. Optional belt-and-braces (only if your role owns the database). It makes new sessions read-only, so undo it on rollback:
   ```bash
   psql "$OLD_DATABASE_URL" -XAtc 'ALTER DATABASE <database_name> SET default_transaction_read_only = on;'   # <database_name> = SELECT current_database();
   ```
4. Re-run the step 1.2 counts **now** into `counts-old.csv`: this is the frozen baseline.

## 3. Logical backup + checksum + verification

```bash
pg_dump "$OLD_DATABASE_URL" --format=custom --no-owner --no-privileges --file "$DUMP"
sha256sum "$DUMP" | tee "$DUMP.sha256"
pg_restore --list "$DUMP" > "$DUMP.toc" && grep -c "TABLE DATA" "$DUMP.toc"   # one entry per table with rows
```
Keep `$DUMP`, `$DUMP.sha256`, and `counts-old.csv` together. Before every later restore, run `sha256sum -c "$DUMP.sha256"`, which must print `OK`.

## 4. Restore dry run (rehearsal, mandatory)

```bash
# Throwaway local Postgres 17 (example; any disposable instance works)
createdb dryrun_verichar   # $DRYRUN_DATABASE_URL points here
sha256sum -c "$DUMP.sha256"
pg_restore --no-owner --no-privileges --exit-on-error --single-transaction --dbname "$DRYRUN_DATABASE_URL" "$DUMP"
```
Then run the step 6.1 counts against `$DRYRUN_DATABASE_URL` and `diff` them with `counts-old.csv`: **there must be no
difference.** Run the duplicate-tracking pre-check (step 4a) here too. Drop the rehearsal database when you are done.

### 4a. Duplicate-tracking pre-check (required before migration `016` runs anywhere)

Migration `016_shipping_hardening.sql` adds `UNIQUE (lower(carrier), upper(tracking_number))`. If two gifts already share a
parcel, `016` fails and the API **refuses to boot** (fail closed). This query prints **only the last four characters**, never a full number:
```sql
SELECT lower(carrier)                         AS carrier,
       right(upper(tracking_number), 4)       AS last4,
       count(*)                               AS gifts,
       array_agg(escrow_id ORDER BY attached_at) AS escrow_ids,
       array_agg(status    ORDER BY attached_at) AS statuses
  FROM delivery_shipping_tracking
 WHERE tracking_number IS NOT NULL
 GROUP BY lower(carrier), upper(tracking_number)
HAVING count(*) > 1;
```
* **0 rows:** continue.
* **Rows returned:** resolve **on the restored copy, before step 5**, with the backup in hand:
  1. Ask the vendor(s) which gift the parcel really belongs to. The default is the earliest `attached_at`, and a `delivered` row always wins.
  2. For every other row in the group, check whether a charity notice points at it:
     `SELECT id FROM charity_delivery_notifications WHERE shipment_id = '<shipment id>';`
     * **No notice:** delete that shipment row only (`DELETE FROM delivery_shipping_tracking WHERE id = '<shipment id>';`).
       The vendor re-attaches the correct number in the portal. Escrows, proofs, and release state are untouched.
     * **A notice exists:** do **not** delete it. Stop and escalate to VeriChar Core & Oracle, because a charity was already told the gift was delivered.
  3. Re-run the query until it returns 0 rows, and record each decision (escrow IDs only) in the ops log.

Once `018` is live the same guarantee is enforced on the keyed blind index, and duplicates there are impossible by construction.

## 5. Production restore and cutover

```bash
sha256sum -c "$DUMP.sha256"
pg_restore --no-owner --no-privileges --exit-on-error --single-transaction --dbname "$NEW_DATABASE_URL" "$DUMP"
```
1. Run the step 4a pre-check on `$NEW_DATABASE_URL` (0 rows, or resolve as above).
2. Run the step 6 verification against `$NEW_DATABASE_URL` **before** switching traffic.
3. **Render env cutover** (`verichar-api` → Environment; `DATABASE_URL` is `sync: false`, so a Blueprint sync never overwrites it):
   * `DATABASE_URL` = the new **Internal** URL (Render) or the Neon direct URL with `sslmode=require`.
   * `DATABASE_SSL` stays `"true"`.
   * **`APPLICATION_DATA_KEY` is unchanged.** `NETWORK` stays `testnet`.
4. **Resume** `verichar-api`. On boot it applies migrations idempotently, re-running every file. The logs must show
   `Database migrations are up to date.`, and a failed migration stops boot (fail closed).
5. Smoke test: `GET /healthz` → 200; the Charity Portal sign-in loads; a vendor sees its shipments; `/v1/mainnet/readiness` still reports not ready.

## 6. Post-migration verification (zero data loss)

1. **Row counts match exactly:**
   ```bash
   psql "$NEW_DATABASE_URL" -XAt -F, -f - > counts-new.csv <<'SQL'
   SELECT table_name,
          (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text::bigint
     FROM information_schema.tables
    WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
    ORDER BY 1;
   SQL
   diff counts-old.csv counts-new.csv && echo "ROW COUNTS IDENTICAL"
   ```
   (After step 7, `delivery_shipping_tracking` keeps the same row count; only its columns change.)
2. **Content spot checks** (hashes, no plaintext printed):
   ```sql
   SELECT md5(string_agg(id::text || status, ',' ORDER BY id)) FROM applications;
   SELECT md5(string_agg(id::text || status || coalesce(close_tx_hash, ''), ',' ORDER BY id)) FROM charity_need_escrows;
   ```
   Run each on the old and new databases; the hashes must match.
3. **Schema level:** the newest migration is present, e.g. `SELECT to_regclass('carrier_webhook_replays');` is not null.
4. **Keep the old database untouched** until its expiry. It is the rollback target.

## 7. Phase B: migrations `001–018` and tracking-number encryption at rest (after merge approval)

Migrations are idempotent and run in file order on every boot (`001` … `016`, Miss Cleo's `017` once merged, then `018`).
To run them by hand (same code path as boot):
```bash
cd backend && npm ci --omit=dev
DATABASE_URL="$NEW_DATABASE_URL" DATABASE_SSL=true npm run db:migrate   # run it twice: the second run must also succeed with no changes
```
What `018` does on a database that already has shipments:
* adds `tracking_ciphertext`, `tracking_nonce`, `tracking_auth_tag`, `tracking_blind_index`, `tracking_last4`, and makes `tracking_number` nullable;
* adds `delivery_shipping_tracking_no_plaintext CHECK (tracking_number IS NULL)` **NOT VALID**, so every *new* plaintext write is refused at once and existing legacy rows are left to be sealed;
* adds the unique index `(lower(carrier), tracking_blind_index)` (one parcel per gift, `409 tracking_number_in_use`).

**Sealing legacy rows (re-encryption backfill).** SQL cannot encrypt them, because the key lives only in the app. The API's Postgres
vendor store seals them automatically before its first tracking read or write. To do it explicitly right after deploy, and to
prove the result, run this from a trusted machine with the key loaded from the password manager into the environment (never typed into a file):
```bash
cd backend
DATABASE_URL="$NEW_DATABASE_URL" DATABASE_SSL=true APPLICATION_DATA_KEY="$APPLICATION_DATA_KEY" node -e "
  require('./src/vendorStore').createPgVendorStore().encryptLegacyTrackingNumbers()
    .then((r) => { console.log(r); process.exit(0); })
    .catch((e) => { console.error(e.message); process.exit(1); });"
# prints { sealed: <n> }; a second run prints { sealed: 0 }
DATABASE_URL="$NEW_DATABASE_URL" DATABASE_SSL=true npm run db:migrate    # this run VALIDATES the zero-plaintext constraint
```
The backfill is batched, row-locked (`FOR UPDATE SKIP LOCKED`), and safe to run while the API is up or on several instances at once.

**Zero-plaintext verification (must all pass):**
```sql
SELECT count(*) AS plaintext_rows FROM delivery_shipping_tracking WHERE tracking_number IS NOT NULL;           -- 0
SELECT count(*) AS unsealed_rows  FROM delivery_shipping_tracking WHERE tracking_blind_index IS NULL;          -- 0
SELECT conname, convalidated FROM pg_constraint
 WHERE conrelid = 'delivery_shipping_tracking'::regclass
   AND conname IN ('delivery_shipping_tracking_no_plaintext', 'delivery_shipping_tracking_tracking_one_form',
                   'delivery_shipping_tracking_encrypted_shape');                                              -- all true
SELECT count(*) FROM pg_indexes WHERE indexname = 'delivery_shipping_tracking_carrier_blind_uidx';            -- 1
```
Then confirm in the portal that the vendor still sees its full tracking number and carrier link (decrypted on read), and that the
charity and enterprise views still show only `••••1234`.

> After sealing, take a **fresh** post-018 `pg_dump` (step 3) and securely delete the pre-018 dumps (step 1.4).
> They are the only remaining copies of plaintext tracking numbers.

## 8. Rollback plan

| When | Action |
|---|---|
| Before step 5.3 | Nothing to undo. Resume `verichar-api` on the old URL (and undo step 2.3 if you used it: `ALTER DATABASE … SET default_transaction_read_only = off;`). |
| After cutover, Phase A only | Suspend `verichar-api` → set `DATABASE_URL` back to the old URL → resume. **Rows written to the new database after cutover are not in the old one.** Export them first (compare `updated_at` / `created_at` after the cutover time), or keep the rollback window short. The old free database disappears at **Dec 30, 2026 8:35 PM CST**, so rollback to it is impossible after that. |
| After step 7 (018 live) | **Prefer a forward fix.** `018` is additive (no table or column is dropped), but pre-Wave-4 code writes plaintext, which the new constraint refuses, and it cannot read sealed rows. For an emergency code rollback only, drop the guards (`ALTER TABLE delivery_shipping_tracking DROP CONSTRAINT delivery_shipping_tracking_no_plaintext, DROP CONSTRAINT delivery_shipping_tracking_tracking_one_form;`). Already-sealed shipments stay unreadable to the old code until Wave 4 is redeployed. Never restore a pre-018 dump over a post-018 database without repeating step 7. |

## 9. Sign-off checklist

- [ ] Step 1 pre-flight output saved (versions, size, `counts-old.csv`)
- [ ] Write freeze confirmed (0 other sessions)
- [ ] `$DUMP` + `$DUMP.sha256` created; `sha256sum -c` OK before every restore
- [ ] Dry-run restore: `diff` of row counts is empty
- [ ] Duplicate-tracking pre-check: 0 rows (or each collision resolved and logged by escrow ID)
- [ ] Production restore: row counts and content hashes identical
- [ ] Render env: `DATABASE_URL` switched; `APPLICATION_DATA_KEY` unchanged; `NETWORK=testnet`; `/healthz` 200; Mainnet readiness still closed
- [ ] (Phase B, after approval) `018` applied twice; `{ sealed: n }` then `{ sealed: 0 }`; zero-plaintext queries all pass
- [ ] Pre-018 dumps securely deleted; post-018 dump stored encrypted
- [ ] Old `verichar-db` left untouched until expiry (Dec 30, 2026 8:35 PM CST)
