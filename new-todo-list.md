# Open items after the 17 Nov 2026 security audit

What the 17 Nov audit and its fix pass left unfinished. Everything else in
that audit shipped with regression tests; the full report, with the finding
IDs used below, is `security_audit_2026-11-17.md` in the core gem's working
tree.

Repo prefixes: **core** (`mail_on_rails`), **smtp**, **imap**, **admin**.
Check a box when the item ships with a regression test.

Suggested order: web sign-in throttle → ban page pagination → IMAP reserved
slots → the DNSSEC wire check → the rest.

---

## Code

### [ ] Web sign-in does not get the known-source exemption or count-before-verdict (M2 / L8)

**Repo:** admin · `app/controllers/sessions_controller.rb`

SMTP and IMAP logins now skip the account-scope throttle block for a source
that recently logged in to that account, and count each attempt before the
password is checked. The web sign-in still calls the plain
`AuthThrottle.check` + `record_failure`, so a stranger guessing at the
owner's address can still keep the web login blocked, and parallel guesses
can still overshoot the budget there.

**Fix:** pass `exempt_known_source: -> { <a recent full web sign-in for
this user from this IP> }` to `AuthThrottle.check` (not on the 2FA
challenge), and replace check + `record_failure` with
`AuthThrottle.reserve` / `AuthThrottle.refund`.

### [ ] Ban page loads every `BannedIp` row

**Repo:** admin · the banned-IPs / auth-attempts pages

Automatic bans are now capped at 20,000 rows rather than unbounded, and the
pages still do `BannedIp.order(created_at: :desc).to_a`. Only matters with
an auto-ban setting on.

**Fix:** paginate or limit, with a count and a search by address.

### [ ] No IMAP connection slots reserved for known addresses (M8, remainder)

**Repo:** core · `lib/mail_on_rails/netserv/server.rb`, `conn_limiter.rb`

The pre-auth deadline and command budget shipped, so a held connection now
lasts 120 s, not 24 h. But all `imap_max_conn` slots are still first come,
first served: enough source addresses reconnecting every two minutes can
still crowd the owner out.

**Fix:** have the accept path keep a share of the global cap for addresses
with a recent successful login (the `ClosedConnection.logged_in_from?`
evidence the throttle exemption already uses).

### [ ] IDLE poll re-reads the mailbox snapshot (H4, longer term)

**Repo:** imap + core store contract

Each poll now reads three small columns per message, not the raw bytes,
which removed the memory problem. It is still O(messages) every 30 s per
idle session.

**Fix:** a store method returning `highest_modseq` / `uid_next` for the
mailbox, compared before the snapshot is re-read.

### [ ] SEARCH: distinct store-answered keys each hold a uid set (M5, residual)

**Repo:** imap

Keys are capped at 128 per command and repeated keys resolve once, but 128
different `LARGER n` keys still hold 128 sets of the mailbox's uids.

**Fix:** intersect as the keys are evaluated, or cap the total uids held
per command.

### [ ] Names under an over-iterated NSEC3 ancestor can still be downgraded (L12, residual)

**Repo:** core · `lib/mail_on_rails/dnssec/resolver.rb`

The validator now walks DS from the SOA owner down to the queried name
before accepting "insecure" for a zone above the 100-iteration cap. An
attacker who can forge every DS answer on that path can still downgrade.

**Fix:** none without a cost — treating over-iterated zones as bogus closes
it and defers all mail to them. Decide whether that trade is wanted.

### [ ] Wire-check one NXDOMAIN shape against live NSEC zones (L13)

**Repo:** core · `lib/mail_on_rails/dnssec/nsec_proof.rb`

An NXDOMAIN whose NSEC "next" name is `\000.<queried name>` is now read as
"this name is an empty non-terminal" and comes out bogus (mail defers).
Believed to match BIND, and the large providers answer NOERROR instead, but
it was not checked against real zones.

**Fix:** resolve a few nonexistent names in zones signed with online NSEC
and confirm none turn bogus; relax `name_error` if any do.

### [ ] `MimeLimits` reads lines on LF only

**Repo:** core · `lib/mail_on_rails/mime_limits.rb`

A `Content-Type` separated by a lone CR could still hide nesting depth from
the limit pass. The SMTP edge canonicalizes line endings, so only IMAP
APPEND can deliver such bytes, and the parse-error rescue is the backstop.

**Fix:** canonicalize in `MimeLimits` (or on APPEND) before measuring.

### [ ] No response-header size cap in the HTTPS fetchers

**Repo:** core · `app/models/mail_on_rails/bimi_fetcher.rb`,
`mta_sts_policy.rb`

Bodies are streamed with a byte cap and connections are pinned to the
vetted address, but `Net::HTTP` reads response headers without a limit;
only the request deadline bounds a server that streams headers forever.

**Fix:** read the response with a capped header reader, or lower the
deadline.

### [ ] Malformed WebAuthn `credential` raises a 500

**Repo:** admin · `app/controllers/two_factor/passkeys_controller.rb:34`
(and probably the sign-in challenge and step-up endpoints, which make the
same call)

Found during the fix work, not in the audit. A hash such as `{id: "x"}`
raises `NoMethodError` inside the webauthn gem. The passkeys endpoint is
signed-in and step-up gated.

**Fix:** rescue and answer as a failed ceremony; test all three endpoints.

---

## Deploy configuration and operations

### [ ] Scope the Cloudflare token and the backup key to the web role

**Repo:** admin · `config/deploy.yml`

Both secrets are injected into the internet-facing smtp and imap
containers. The Cloudflare token is only read in the web role. The backup
key is read wherever `bin/db-backup` runs, and the `backup` alias has no
role filter, so it runs in all three.

**Fix:** move both to `servers.web.env.secret` and pin the alias:
`backup: app exec --reuse --roles web "bin/db-backup"`. Validate with
`kamal config -d prod` before deploying.

### [ ] Backup encryption key lives on the server it protects

**Repo:** admin · `app/jobs/database_backup_job.rb`, `bin/db-backup`

The web container encrypts with a symmetric key it holds, so a disk
snapshot contains key and ciphertext together.

**Fix:** public-key encryption (age / X25519) with the private key kept off
the server.

### [ ] Delete the unencrypted production dumps on the development machine

Three `mail_on_rails_production_20260818_*.dump` files, mode 0644, in this
repo's working tree (gitignored).

### [ ] Publish a TLSA record for the MX host

The hosted zones are DNSSEC-signed but offer no inbound DANE. MTA-STS is in
`enforce`, so this is hardening, and it needs a certificate-rotation plan
that keeps the pinned key stable.

### [ ] Tighten CAA

Two hosted domains allow five CAs (the DNS provider's default set) and one
has no CAA record at all. Restrict issuance to the CA actually in use.

---

## Older list

The 21 Aug `todo.md` in the core gem's working tree still has open items
that were outside this audit: M2, M3, M5, M8, L1, L2, L5–L9, and M12 (not
re-checked). Its H1, M9, M10 and M11 are fixed in code and can be ticked.
