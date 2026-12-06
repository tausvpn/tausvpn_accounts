# tausvpn_accounts

Account service for TausVPN. An account is a random 20-digit number, shown as 5 groups of 4: no email, name or password. Paying adds time to the number. The service signs short-lived tickets; exits verify them offline and never contact this service.

The service is Linux-only: it relies on Unix file ownership and permissions to protect its secrets, and refuses to start elsewhere. (`keys generate` runs anywhere but warns on Windows that it applies no access control.)

## Privacy

- Only `HMAC-SHA256(pepper, number)` is stored, never the number. Voucher codes are stored as hashes too.
- `created_on` and the credits' `created_on` are dates, not timestamps. `paid_until` is a unix time but always midnight UTC: credit starts at the next UTC midnight (`paid_until = max(paid_until, next UTC midnight) + days * 86400`), so it never reveals when a payment was made. Tickets carry a random id, not an account.
- Never logged: account numbers, voucher codes, tickets, client addresses. Rate-limit state is in memory and lost on restart.
- Keep the pepper out of the database backups. If it leaks together with the database, numbers (~66 bits) can be brute-forced.
- Accounts that never paid, have no credits and are older than 30 days are deleted by `prune`. So are checkouts never paid: card ones after 2 days, crypto ones after 14 (an invoice can be paid late). An account with a pending checkout is never pruned.
- Card payments: Stripe gets a random one-time reference, never an account number. Credits keep the Stripe payment intent id (`pi_...`) as reference, and crypto credits the BTCPay invoice id, so a refund or chargeback can be matched. `prune` clears `credits.reference` after **180 days** (`created_on` older than today minus 180). That is the window in which `debit --reference` works. Idempotency does not need it longer: the pending row is long gone by then, so a late redelivery completes nothing.

## Run

Plain HTTP on `LISTEN`, behind a TLS-terminating reverse proxy (Caddy, nginx). The proxy handles certificates and renewal, which the website's browser calls require anyway.

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | Postgres URL. Migrations run on start. Use `sslmode=verify-full` (with `sslrootcert`) or a unix socket (`host=/run/postgresql`); anything else sends account hashes and credits in the clear or to an unverified server. |
| `PEPPER_FILE` | File with the pepper: hex or base64 that decodes to at least 32 bytes, e.g. `openssl rand -hex 32 > pepper`. Mode 0600 and owned by the service user, or the service refuses to start. Changing the pepper invalidates every account. There is no `PEPPER` variable: environment variables leak through `/proc` and child processes. |
| `SIGNING_KEY_FILE` | Ticket signing key from `keys generate`. Same rules: mode 0600, owned by the service user. |
| `LISTEN` | `host:port`, default `127.0.0.1:8080`. |
| `METRICS_LISTEN` | `host:port` for `GET /metrics` (Prometheus text), default `127.0.0.1:9310`, empty turns it off. Must be a loopback address. The service does not start if it cannot bind it. With it empty, no failure sources are kept at all. A separate listener: the public router has no `/metrics`. Counts live in memory and restart at zero. Cash credits made with the `credit` CLI run in another process and show only in the `stats_daily_payments` view. |
| `CLIENT_IP_HEADER` | The header in which the proxy puts the client address, e.g. `X-Real-IP`. The whole value must be one IP address. If set, a request without a valid one gets 400 (it does not fall back to the peer address). If set, `LISTEN` must be a loopback address or the service refuses to start. If unset, the peer address is used. |
| `STRIPE_SECRET_KEY_FILE` | Optional. File with the Stripe secret key (`sk_test_...`, or a restricted `rk_test_...` / `rk_live_...` key that may only create Checkout Sessions). `sk_live_...` keys are refused at startup. Same file rules as the pepper. Set together with `STRIPE_WEBHOOK_SECRET_FILE`, or not at all. |
| `STRIPE_WEBHOOK_SECRET_FILE` | Optional. File with the webhook signing secret (`whsec_...`). Same rules. Without both files, `POST /v1/checkout/card` and `POST /v1/webhooks/stripe` answer 503 "card payments not configured". |
| `BTCPAY_URL` | Optional. Base URL of your BTCPay Server, `https://` only (the API key is sent there). |
| `BTCPAY_STORE_ID` | Optional. The store's id (letters and digits). |
| `BTCPAY_API_KEY_FILE` | Optional. File with a Greenfield API key. Same file rules as the pepper. |
| `BTCPAY_WEBHOOK_SECRET_FILE` | Optional. File with the store webhook's secret. Same rules. Set all four `BTCPAY_*` settings or none: a partial set is a startup error. With none, `POST /v1/checkout/crypto` and `POST /v1/webhooks/btcpay` answer 503 "crypto payments not configured". |
| `SITE_URL` | Where Stripe and BTCPay send the customer back, default `https://tausvpn.net`. Must be `https://`. |
| `EXITS_FILE` | Optional, with `EXIT_LIST_KEY_FILE`: a JSON array of exits (`id`, `country`, `city`, `api_url`, `api_cert`, `wg_endpoint`; see `taus_library::exits`). `wg_endpoint` is an IP address and port (`[v6]:port` for IPv6), not a DNS name. Public data, not secret. Read and signed at request time, kept for a minute, so an edit shows without a restart. A file that turns bad is not re-read for a minute, is logged at most once a minute, and the last good list keeps being served, signed afresh. Without both variables, or with a bad file at start, `GET /v1/exits` answers 503. Check a file with `tausvpn_accounts exits check FILE`. |
| `EXIT_LIST_KEY_FILE` | The exit-list signing key, from `keys generate`. Same rules as `SIGNING_KEY_FILE` (mode 0600, owned by the user the service runs as). A separate, long-lived key: the client embeds its public half, so it is not rotated with the ticket key. Where the key is root's file and systemd hands the service a copy (`LoadCredential=`), so this points into `$CREDENTIALS_DIRECTORY` and the service user cannot modify or delete the original. |
| `EXIT_LIST_PQ_KEY_FILE` | Optional during the post-quantum rollout. The exit list's ML-DSA-65 key (`keys generate-pq`, file `mldsa65-seed:<base64 seed>`), same rules and the same `LoadCredential=` handling as `EXIT_LIST_KEY_FILE`. Without it the list is signed with Ed25519 only and one line is logged at start; clients that embed PQ keys (`LIST_PQ_KEYS`) then refuse it, so set it before shipping such a client. |
| `EXIT_IPS` | Optional, comma-separated addresses and CIDR ranges of our exits, e.g. `203.0.113.7,2001:db8::/48`. Every user connected through an exit shares its address, so these get a separate, larger failure budget (500 per hour per address instead of 10). The per-account limits still apply. |

```
tausvpn_accounts keys generate --out /etc/tausvpn/signing.key   # prints the public key (base64)
tausvpn_accounts keys generate-pq --out /etc/tausvpn/exit-list-pq.key   # ML-DSA-65 exit-list key, prints its public key (base64)
tausvpn_accounts                                                # serve
```

Admin commands (need `DATABASE_URL` and `PEPPER_FILE`). The account number is never an argument, which would put it in shell history and `ps`: it is read from stdin (one line; on a terminal there is a prompt, without hiding the input, so prefer a pipe).

```
tausvpn_accounts credit --days 30 --method cash|card|crypto|voucher   # number on stdin
tausvpn_accounts debit 30                                             # number on stdin: takes days off (refunds), floored at 0
tausvpn_accounts debit --reference pi_3Abc...                         # no number: takes off the days of the credit with that Stripe payment intent or BTCPay invoice id
tausvpn_accounts vouchers generate --days 30 --count 50               # prints codes once; only hashes are stored
tausvpn_accounts exits check exits.json                               # validates an exit list file the way the service does; needs no environment
tausvpn_accounts prune                                                # deletes accounts that never paid, 30+ days old, no credits, plus unpaid checkouts (card 2 days, crypto 14), and clears provider references older than 180 days
```

`debit` does not delete the credit rows, so an account that was refunded is never pruned. `debit --reference` takes the days off every time it runs: run it once per refund.


## API

Wire types are in `taus_library::api`. Authenticated calls send `Authorization: Account <number>`. Errors are `{ "error": "..." }`. Responses that carry a number or a ticket have `Cache-Control: no-store`.

| Call | Answer |
|---|---|
| `POST /v1/accounts` | 201 `{ number }` (20 digits), shown once; 429 after 10 per hour per client |
| `GET /v1/accounts/me` | `{ paid_until }` (unix seconds, 0 for none) |
| `POST /v1/tickets` | `{ ticket, expires }`; 402 if no time left; 429 with `{"error":"tickets"}` when the account's bucket is empty (burst of 20, one more every 30 min) |
| `POST /v1/tickets` `{ renew }` | Same answer with the **same ticket id** and a new expiry; see below |
| `POST /v1/vouchers/redeem` `{ code }` | `{ paid_until }`; 404 if unknown or used |
| `GET /v1/exits` | Public, no auth, `Cache-Control: public, max-age=300`: the signed exit list `{ list, sig, sig_pq }` (base64url of the list JSON, of an Ed25519 signature over those exact bytes, and, when `EXIT_LIST_PQ_KEY_FILE` is set, of an ML-DSA-65 signature over the same bytes with context `tausvpn/exit-list/v1`; clients that embed PQ keys refuse a list without it). Verified by `taus_library::exits::verify_exit_list`; clients refuse a list older than 7 days, and one older than the newest they have accepted. 503 if not configured or the file is missing or invalid |
| `GET /v1/plans` | Public, no auth: `[{ id, days, usd_cents }]`. The plan table in `card.rs` is the one source of truth |
| `POST /v1/checkout/card` `{ plan }` | `{ url }`, a Stripe Checkout page; 400 unknown plan; 429 after a burst of 10 (one more every 10 min); 503 if card payments are off |
| `POST /v1/webhooks/stripe` | Called by Stripe only. 400 on a bad signature, otherwise 200 |
| `POST /v1/checkout/crypto` `{ plan }` | `{ url }`, a BTCPay invoice page; same errors and the same per-account limit as card (they share one bucket); 502 if BTCPay fails; 503 if crypto payments are off |
| `POST /v1/webhooks/btcpay` | Called by BTCPay only. 400 on a bad signature, 502 if the invoice fetch failed (BTCPay may retry), otherwise 200 |

### Plans and card payments

Flat price: $5 (USD) per 30 days, no discounts, no subscription. Plans `1m`, `3m`, `6m`, `12m`: days = 30 x months, price = 500 cents x months.

Stripe sees no account number and no Customer object (`customer_creation=if_required`, and we send no customer email), but Checkout itself collects the buyer's email for Stripe's receipt. After Stripe creates the session, checkout stores `reference -> (account, Stripe session id, days, price)` in `pending_checkouts`, with a random one-time reference that Stripe gets as `client_reference_id` and metadata, and a date-only `created_on`. The days and price are those of the plan at checkout time, so a plan removed later can't strand the row. The session expires after 1 hour and is created with `Idempotency-Key: <reference>`. The row is deleted when the payment completes, and by `prune` after 2 days. The webhook verifies `Stripe-Signature` (HMAC-SHA256 over `"{t}.{body}"`, 5 minute tolerance, constant-time compare, any one of the first 4 `v1` values) over the raw body before parsing it. On `checkout.session.completed` with `payment_status=paid` it credits the stored days with method `card` and the payment intent (`pi_...`) as credit reference, but only if the session id (`cs_...`) equals the stored one, `amount_total` equals the stored cents and `currency` is `usd`; a unique index on that reference and the deletion of the pending row make a repeated delivery a no-op (200, nothing credited). Other events get 200. `charge.refunded` and `charge.dispute.created` log one line with the `pi_...` id and nothing else: the admin runs `debit --reference <pi_...>` (automatic debit is not built). No other event is handled, which is enough for cards (no delayed payment methods).

A payment that completes nothing (unknown reference, pruned, wrong session id, wrong amount or currency, or a duplicate) gets 200, since Stripe's retries could not fix it. One line is logged with the payment intent: `already credited pi_...` if a credit has that reference (a repeated delivery), otherwise `UNMATCHED payment pi_...: credit or refund manually`. The id is Stripe's and carries no account data. Store errors and BTCPay 502s log the provider id too.

### Crypto payments (BTCPay Server)

Bitcoin and Monero through your own BTCPay Server, no third party. `POST /v1/checkout/crypto` stores a pending checkout with method `crypto`, then creates an invoice with the Greenfield API (`POST {BTCPAY_URL}/api/v1/stores/{BTCPAY_STORE_ID}/invoices`, `Authorization: token <key>`): `amount` and `currency: "USD"` from the plan table, `metadata.orderId` = the random one-time reference, `checkout.redirectURL` = `{SITE_URL}/account.html?paid=1` with `redirectAutomatically`. No account number, email, name or address is sent. The answer is the invoice's `checkoutLink`.

The webhook verifies `BTCPay-Sig: sha256=<hex>` (HMAC-SHA256 of the raw body with the webhook secret, constant-time compare) before parsing, with the same 64 KiB body limit as Stripe's. Only `InvoiceSettled` credits. The payload names the invoice, so the service fetches `GET .../invoices/{invoiceId}` with the API key and requires `status == Settled`, `currency == USD`, `amount` equal to the stored price, and `metadata.orderId` equal to a pending row whose stored invoice id is this one. The invoice request has `paymentTolerance: 0`. It then credits the stored days with method `crypto` and the invoice id as credit reference, once: the pending row is claimed atomically and only by a checkout of the same method, and the unique index on the reference is the backstop. A settled invoice that completes nothing gets 200 and one log line with the invoice id: `already credited <id>` or `UNMATCHED payment <id>: credit or refund manually`. `InvoiceExpired` with a partial or late payment in the payload, and `InvoiceReceivedPayment` on an invoice with no pending row, are logged with the invoice id and credit nothing. Every other type gets 200. BTCPay's signature has no timestamp, so replay protection is the once-only credit.

## Test

`cargo test` uses the in-memory store. Set `TAUSVPN_TEST_DATABASE_URL` (e.g. `postgres://user@localhost:5432/db`) to also run the Postgres store tests: each test migrates its own schema in that database. The Unix-only checks on secret files (ownership, mode) are compiled and tested on Linux only.

---

## About this source release

The account service: 20-digit accounts stored as keyed hashes, signed tickets, payments, rate limits.

Part of TausVPN's source release: a snapshot of the released source, without history, under GPL-3.0-only (see `LICENSE`). The repositories are meant to sit side by side (relative `path` dependencies): `git clone` all of them into one folder. Deployment configuration, provider tooling and secrets are not published. Source: https://github.com/tausvpn/tausvpn_accounts

### Build

On Linux: `cargo build --release --locked`; `cargo test --locked`. Needs PostgreSQL only at run time (see the Run section).

### Verify

This repository is the server side; it publishes no binaries. Build with `--locked` and read the code that checks signatures:

- Tickets are Ed25519; the exit daemon is handed the account service's ticket public keys at start (`TAUS_TICKET_KEYS`), they are not compiled in.
- The exit list is signed with Ed25519 and ML-DSA-65 (context `tausvpn/exit-list/v1`); the public keys clients check it against are `LIST_KEYS` and `LIST_PQ_KEYS` in `tausvpn_client/src/exits.rs` and `tausvpn_service/src/exits.rs`.
- Keys are standard base64; envelopes and signatures are base64url without padding. The code is `tausvp_library/taus_library/src/exits.rs`, `ticket.rs` and `pq.rs`.


### Security

Report vulnerabilities to support@tausvpn.net (see `SECURITY.md`).
