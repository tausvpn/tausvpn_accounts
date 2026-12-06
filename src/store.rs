//! Storage. The trait is what the handlers and the CLI see; `Memory` is for
//! tests, `Postgres` is the real one.

use std::str::FromStr;

use crate::codes::Hash;
#[cfg(test)]
use std::{collections::HashMap, sync::Mutex};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const DAY: u64 = 86_400;

#[derive(Debug, Clone, Copy)]
pub struct Account {
    pub id: i64,
    /// Unix seconds; 0 for an account that never had time.
    pub paid_until: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Card,
    Crypto,
    Cash,
    Voucher,
}

impl Method {
    fn as_str(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::Crypto => "crypto",
            Self::Cash => "cash",
            Self::Voucher => "voucher",
        }
    }
}

impl FromStr for Method {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        [Self::Card, Self::Crypto, Self::Cash, Self::Voucher]
            .into_iter()
            .find(|m| m.as_str() == s)
            .ok_or_else(|| format!("unknown method {s:?}, expected cash, card, crypto or voucher"))
    }
}

/// The next 00:00 UTC strictly after `now`.
pub fn next_utc_midnight(now: u64) -> u64 {
    (now / DAY + 1) * DAY
}

/// `paid_until` after adding `days`: time stacks on what is left, and starts at the next
/// UTC midnight if none is. So `paid_until` is always a whole number of days, and a payment
/// never reveals the time of day it was made.
#[cfg(test)]
fn extend(paid_until: u64, now: u64, days: u32) -> u64 {
    paid_until.max(next_utc_midnight(now)) + u64::from(days) * DAY
}

/// A checkout as it was when the provider created it.
pub struct Checkout<'a> {
    /// The random one-time value the provider sends back.
    pub reference: &'a str,
    /// The provider's id for its object: Stripe session `cs_...`, BTCPay invoice id.
    pub provider_id: &'a str,
    pub method: Method,
    pub account: i64,
    pub plan: &'a str,
    /// Days and price of the plan now: the plan table may change before the payment arrives.
    pub days: u32,
    pub usd_cents: u32,
}

pub trait Store: Send + Sync + 'static {
    /// False if an account with this hash already exists.
    fn create_account(&self, hash: Hash, now: u64) -> impl Future<Output = Result<bool>> + Send;
    fn find_account(&self, hash: &Hash) -> impl Future<Output = Result<Option<Account>>> + Send;
    /// Adds `days` and records the credit. Returns the new `paid_until`.
    fn credit(
        &self,
        id: i64,
        days: u32,
        method: Method,
        now: u64,
    ) -> impl Future<Output = Result<u64>> + Send;
    /// Removes `days` (floored at 0), e.g. for a refund. Returns the new `paid_until`.
    fn debit(&self, id: i64, days: u32) -> impl Future<Output = Result<u64>> + Send;
    /// Deletes accounts that never paid, have no credits or pending checkouts and are older
    /// than `min_age_days`.
    /// Returns how many.
    fn prune(&self, now: u64, min_age_days: u32) -> impl Future<Output = Result<u64>> + Send;
    /// Remembers a checkout the provider has created (see `Checkout`).
    fn add_checkout(&self, c: &Checkout<'_>, now: u64) -> impl Future<Output = Result<()>> + Send;
    /// Atomically deletes the pending checkout with this `reference`, `method`, `provider_id`
    /// and price `usd_cents`, and credits its stored days with `credit_reference` (the id a
    /// refund will be asked about). Returns the new `paid_until` and the days credited, or `None` if nothing matches
    /// (unknown, wrong method, wrong provider id or amount, already completed or pruned), so a
    /// repeated delivery credits nothing.
    fn complete_checkout(
        &self,
        reference: &str,
        method: Method,
        provider_id: &str,
        usd_cents: u32,
        credit_reference: &str,
        now: u64,
    ) -> impl Future<Output = Result<Option<(u64, u32)>>> + Send;
    /// Whether a credit with this reference exists.
    fn credit_exists(&self, reference: &str) -> impl Future<Output = Result<bool>> + Send;
    /// Whether a checkout with this provider id is pending.
    fn has_pending(&self, provider_id: &str) -> impl Future<Output = Result<bool>> + Send;
    /// Removes the days of the credit with this reference from its account (floored at 0), e.g.
    /// for a refund. Returns the new `paid_until`, or `None` if no credit has the reference.
    /// Running it twice takes the days off twice.
    fn debit_reference(&self, reference: &str) -> impl Future<Output = Result<Option<u64>>> + Send;
    /// Deletes pending checkouts older than `card_days` (card) or `crypto_days` (crypto).
    /// Returns how many.
    fn prune_checkouts(
        &self,
        now: u64,
        card_days: u32,
        crypto_days: u32,
    ) -> impl Future<Output = Result<u64>> + Send;
    /// Forgets the provider reference of credits older than `max_age_days`. Returns how many.
    fn prune_references(
        &self,
        now: u64,
        max_age_days: u32,
    ) -> impl Future<Output = Result<u64>> + Send;
    fn add_vouchers(&self, days: u32, hashes: &[Hash]) -> impl Future<Output = Result<()>> + Send;
    /// Atomically marks the voucher used and credits the account. Returns the new
    /// `paid_until` and the days credited, or `None` if the code is unknown or already used.
    fn redeem(
        &self,
        code: &Hash,
        account: i64,
        now: u64,
    ) -> impl Future<Output = Result<Option<(u64, u32)>>> + Send;
}

/// For tests only.
#[cfg(test)]
#[derive(Default)]
pub struct Memory(Mutex<MemoryInner>);

#[cfg(test)]
#[derive(Default)]
struct MemoryInner {
    /// Account id is index + 1. Pruned accounts leave a `None`.
    accounts: Vec<Option<Mem>>,
    /// code hash -> (days, redeemed)
    vouchers: HashMap<Hash, (u32, bool)>,
    pending: HashMap<String, Pending>,
    /// Credit reference -> (account id, days, day number of creation). Unique, like the index.
    references: HashMap<String, (i64, u32, u64)>,
}

#[cfg(test)]
struct Pending {
    account: i64,
    provider_id: String,
    method: Method,
    days: u32,
    usd_cents: u32,
    /// Day number (unix seconds / DAY) of creation.
    day: u64,
}

#[cfg(test)]
struct Mem {
    hash: Hash,
    paid_until: u64,
    /// Day number (unix seconds / DAY) of creation.
    created_day: u64,
    credits: u32,
}

#[cfg(test)]
impl MemoryInner {
    fn get(&mut self, id: i64) -> Result<&mut Mem> {
        usize::try_from(id - 1)
            .ok()
            .and_then(|i| self.accounts.get_mut(i))
            .and_then(Option::as_mut)
            .ok_or_else(|| "no such account".into())
    }

    fn credit(&mut self, id: i64, days: u32, now: u64) -> Result<u64> {
        let a = self.get(id)?;
        a.paid_until = extend(a.paid_until, now, days);
        a.credits += 1;
        Ok(a.paid_until)
    }
}

#[cfg(test)]
impl Store for Memory {
    async fn create_account(&self, hash: Hash, now: u64) -> Result<bool> {
        let mut m = self.0.lock().unwrap();
        if m.accounts.iter().flatten().any(|a| a.hash == hash) {
            return Ok(false);
        }
        m.accounts.push(Some(Mem {
            hash,
            paid_until: 0,
            created_day: now / DAY,
            credits: 0,
        }));
        Ok(true)
    }

    async fn find_account(&self, hash: &Hash) -> Result<Option<Account>> {
        let m = self.0.lock().unwrap();
        Ok(m.accounts.iter().enumerate().find_map(|(i, a)| {
            a.as_ref().filter(|a| a.hash == *hash).map(|a| Account {
                id: i as i64 + 1,
                paid_until: a.paid_until,
            })
        }))
    }

    async fn credit(&self, id: i64, days: u32, _method: Method, now: u64) -> Result<u64> {
        self.0.lock().unwrap().credit(id, days, now)
    }

    async fn debit(&self, id: i64, days: u32) -> Result<u64> {
        let mut m = self.0.lock().unwrap();
        let a = m.get(id)?;
        a.paid_until = a.paid_until.saturating_sub(u64::from(days) * DAY);
        Ok(a.paid_until)
    }

    async fn prune(&self, now: u64, min_age_days: u32) -> Result<u64> {
        let mut m = self.0.lock().unwrap();
        let mut n = 0;
        let busy: Vec<i64> = m.pending.values().map(|p| p.account).collect();
        for (i, slot) in m.accounts.iter_mut().enumerate() {
            let stale = slot.as_ref().is_some_and(|a| {
                a.paid_until == 0
                    && a.credits == 0
                    && a.created_day + u64::from(min_age_days) < now / DAY
            });
            let id = i as i64 + 1;
            let stale = stale && !busy.contains(&id);
            if stale {
                *slot = None;
                n += 1;
            }
        }
        Ok(n)
    }

    async fn add_checkout(&self, c: &Checkout<'_>, now: u64) -> Result<()> {
        let mut m = self.0.lock().unwrap();
        m.get(c.account)?;
        let row = Pending {
            account: c.account,
            provider_id: c.provider_id.to_owned(),
            method: c.method,
            days: c.days,
            usd_cents: c.usd_cents,
            day: now / DAY,
        };
        if m.pending.contains_key(c.reference) {
            return Err("duplicate checkout reference".into());
        }
        m.pending.insert(c.reference.to_owned(), row);
        Ok(())
    }

    async fn complete_checkout(
        &self,
        reference: &str,
        method: Method,
        provider_id: &str,
        usd_cents: u32,
        credit_reference: &str,
        now: u64,
    ) -> Result<Option<(u64, u32)>> {
        let mut m = self.0.lock().unwrap();
        let matches = m.pending.get(reference).is_some_and(|p| {
            p.method == method && p.provider_id == provider_id && p.usd_cents == usd_cents
        });
        if !matches {
            return Ok(None);
        }
        let p = m.pending.remove(reference).expect("just matched");
        if m.references.contains_key(credit_reference) {
            return Err("duplicate credit reference".into());
        }
        m.references
            .insert(credit_reference.to_owned(), (p.account, p.days, now / DAY));
        m.credit(p.account, p.days, now).map(|u| Some((u, p.days)))
    }

    async fn credit_exists(&self, reference: &str) -> Result<bool> {
        Ok(self.0.lock().unwrap().references.contains_key(reference))
    }

    async fn has_pending(&self, provider_id: &str) -> Result<bool> {
        let m = self.0.lock().unwrap();
        Ok(m.pending.values().any(|p| p.provider_id == provider_id))
    }

    async fn debit_reference(&self, reference: &str) -> Result<Option<u64>> {
        let mut m = self.0.lock().unwrap();
        let Some(&(account, days, _)) = m.references.get(reference) else {
            return Ok(None);
        };
        let a = m.get(account)?;
        a.paid_until = a.paid_until.saturating_sub(u64::from(days) * DAY);
        Ok(Some(a.paid_until))
    }

    async fn prune_checkouts(&self, now: u64, card_days: u32, crypto_days: u32) -> Result<u64> {
        let mut m = self.0.lock().unwrap();
        let before = m.pending.len();
        m.pending.retain(|_, p| {
            let keep = if p.method == Method::Crypto {
                crypto_days
            } else {
                card_days
            };
            p.day + u64::from(keep) >= now / DAY
        });
        Ok((before - m.pending.len()) as u64)
    }

    async fn prune_references(&self, now: u64, max_age_days: u32) -> Result<u64> {
        let mut m = self.0.lock().unwrap();
        let before = m.references.len();
        m.references
            .retain(|_, (_, _, day)| *day + u64::from(max_age_days) >= now / DAY);
        Ok((before - m.references.len()) as u64)
    }

    async fn add_vouchers(&self, days: u32, hashes: &[Hash]) -> Result<()> {
        let mut m = self.0.lock().unwrap();
        for h in hashes {
            m.vouchers.insert(*h, (days, false));
        }
        Ok(())
    }

    async fn redeem(&self, code: &Hash, account: i64, now: u64) -> Result<Option<(u64, u32)>> {
        let mut m = self.0.lock().unwrap();
        let Some((days, used)) = m.vouchers.get_mut(code) else {
            return Ok(None);
        };
        if std::mem::replace(used, true) {
            return Ok(None);
        }
        let days = *days;
        m.credit(account, days, now).map(|u| Some((u, days)))
    }
}

pub struct Postgres(sqlx::PgPool);

impl Postgres {
    /// Connects and applies `migrations/`.
    pub async fn connect(url: &str) -> Result<Self> {
        let pool = sqlx::PgPool::connect(url).await?;
        sqlx::migrate!().run(&pool).await?;
        Ok(Self(pool))
    }
}

fn to_i64(v: u64) -> Result<i64> {
    Ok(i64::try_from(v)?)
}

/// `UPDATE ... RETURNING paid_until` plus the credits row, inside `tx`.
async fn credit_in(
    tx: &mut sqlx::PgConnection,
    id: i64,
    days: u32,
    method: Method,
    reference: Option<&str>,
    now: u64,
) -> Result<u64> {
    let days = i32::try_from(days)?;
    let (paid_until,): (i64,) = sqlx::query_as(
        "UPDATE accounts SET paid_until = GREATEST(paid_until, $2) + $3::bigint * 86400 \
         WHERE id = $1 RETURNING paid_until",
    )
    .bind(id)
    .bind(to_i64(next_utc_midnight(now))?)
    .bind(days)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO credits (account_id, days, method, reference, created_on) \
         VALUES ($1, $2, $3, $4, (to_timestamp($5::bigint) AT TIME ZONE 'UTC')::date)",
    )
    .bind(id)
    .bind(days)
    .bind(method.as_str())
    .bind(reference)
    .bind(to_i64(now)?)
    .execute(&mut *tx)
    .await?;
    Ok(u64::try_from(paid_until)?)
}

impl Store for Postgres {
    async fn create_account(&self, hash: Hash, now: u64) -> Result<bool> {
        // `created_on` is the UTC date of `now` ($1): a date, never a time.
        let r = sqlx::query(
            "INSERT INTO accounts (number_hash, created_on) \
             VALUES ($2, (to_timestamp($1::bigint) AT TIME ZONE 'UTC')::date) \
             ON CONFLICT (number_hash) DO NOTHING",
        )
        .bind(to_i64(now)?)
        .bind(&hash[..])
        .execute(&self.0)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    async fn find_account(&self, hash: &Hash) -> Result<Option<Account>> {
        let row: Option<(i64, i64)> =
            sqlx::query_as("SELECT id, paid_until FROM accounts WHERE number_hash = $1")
                .bind(&hash[..])
                .fetch_optional(&self.0)
                .await?;
        Ok(row.map(|(id, p)| Account {
            id,
            paid_until: u64::try_from(p).unwrap_or(0),
        }))
    }

    async fn credit(&self, id: i64, days: u32, method: Method, now: u64) -> Result<u64> {
        let mut tx = self.0.begin().await?;
        let paid_until = credit_in(&mut tx, id, days, method, None, now).await?;
        tx.commit().await?;
        Ok(paid_until)
    }

    async fn debit(&self, id: i64, days: u32) -> Result<u64> {
        let row: Option<(i64,)> = sqlx::query_as(
            "UPDATE accounts SET paid_until = GREATEST(paid_until - $2::bigint * 86400, 0) \
             WHERE id = $1 RETURNING paid_until",
        )
        .bind(id)
        .bind(i64::from(days))
        .fetch_optional(&self.0)
        .await?;
        let (paid_until,) = row.ok_or("no such account")?;
        Ok(u64::try_from(paid_until)?)
    }

    async fn prune(&self, now: u64, min_age_days: u32) -> Result<u64> {
        let r = sqlx::query(
            "DELETE FROM accounts WHERE paid_until = 0 \
             AND created_on < (to_timestamp($1::bigint) AT TIME ZONE 'UTC')::date - $2::int \
             AND NOT EXISTS (SELECT 1 FROM credits WHERE credits.account_id = accounts.id) \
             AND NOT EXISTS (SELECT 1 FROM vouchers WHERE vouchers.redeemed_by = accounts.id) \
             AND NOT EXISTS (SELECT 1 FROM pending_checkouts WHERE pending_checkouts.account_id = accounts.id)",
        )
        .bind(to_i64(now)?)
        .bind(i32::try_from(min_age_days)?)
        .execute(&self.0)
        .await?;
        Ok(r.rows_affected())
    }

    async fn add_checkout(&self, c: &Checkout<'_>, now: u64) -> Result<()> {
        sqlx::query(
            "INSERT INTO pending_checkouts \
             (reference, provider_id, method, account_id, plan, days, usd_cents, created_on) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, (to_timestamp($8::bigint) AT TIME ZONE 'UTC')::date)",
        )
        .bind(c.reference)
        .bind(c.provider_id)
        .bind(c.method.as_str())
        .bind(c.account)
        .bind(c.plan)
        .bind(i32::try_from(c.days)?)
        .bind(i32::try_from(c.usd_cents)?)
        .bind(to_i64(now)?)
        .execute(&self.0)
        .await?;
        Ok(())
    }

    async fn complete_checkout(
        &self,
        reference: &str,
        method: Method,
        provider_id: &str,
        usd_cents: u32,
        credit_reference: &str,
        now: u64,
    ) -> Result<Option<(u64, u32)>> {
        let mut tx = self.0.begin().await?;
        // One statement claims the checkout: of two concurrent deliveries only one gets the row.
        // The unique index on `credits.reference` is the backstop.
        let claimed: Option<(i64, i32)> = sqlx::query_as(
            "DELETE FROM pending_checkouts \
             WHERE reference = $1 AND method = $2 AND provider_id = $3 AND usd_cents = $4 \
             RETURNING account_id, days",
        )
        .bind(reference)
        .bind(method.as_str())
        .bind(provider_id)
        .bind(i32::try_from(usd_cents)?)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((account, days)) = claimed else {
            return Ok(None);
        };
        let days = u32::try_from(days)?;
        let paid_until =
            credit_in(&mut tx, account, days, method, Some(credit_reference), now).await?;
        tx.commit().await?;
        Ok(Some((paid_until, days)))
    }

    async fn credit_exists(&self, reference: &str) -> Result<bool> {
        let (found,): (bool,) =
            sqlx::query_as("SELECT EXISTS (SELECT 1 FROM credits WHERE reference = $1)")
                .bind(reference)
                .fetch_one(&self.0)
                .await?;
        Ok(found)
    }

    async fn has_pending(&self, provider_id: &str) -> Result<bool> {
        let (found,): (bool,) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM pending_checkouts WHERE provider_id = $1)",
        )
        .bind(provider_id)
        .fetch_one(&self.0)
        .await?;
        Ok(found)
    }

    async fn debit_reference(&self, reference: &str) -> Result<Option<u64>> {
        let row: Option<(i64,)> = sqlx::query_as(
            "UPDATE accounts SET paid_until = GREATEST(accounts.paid_until - c.days::bigint * 86400, 0) \
             FROM credits c WHERE c.reference = $1 AND accounts.id = c.account_id \
             RETURNING accounts.paid_until",
        )
        .bind(reference)
        .fetch_optional(&self.0)
        .await?;
        row.map(|(p,)| Ok(u64::try_from(p)?)).transpose()
    }

    async fn prune_checkouts(&self, now: u64, card_days: u32, crypto_days: u32) -> Result<u64> {
        let r = sqlx::query(
            "DELETE FROM pending_checkouts \
             WHERE created_on < (to_timestamp($1::bigint) AT TIME ZONE 'UTC')::date \
                 - CASE method WHEN 'crypto' THEN $3::int ELSE $2::int END",
        )
        .bind(to_i64(now)?)
        .bind(i32::try_from(card_days)?)
        .bind(i32::try_from(crypto_days)?)
        .execute(&self.0)
        .await?;
        Ok(r.rows_affected())
    }

    async fn prune_references(&self, now: u64, max_age_days: u32) -> Result<u64> {
        let r = sqlx::query(
            "UPDATE credits SET reference = NULL WHERE reference IS NOT NULL \
             AND created_on < (to_timestamp($1::bigint) AT TIME ZONE 'UTC')::date - $2::int",
        )
        .bind(to_i64(now)?)
        .bind(i32::try_from(max_age_days)?)
        .execute(&self.0)
        .await?;
        Ok(r.rows_affected())
    }

    async fn add_vouchers(&self, days: u32, hashes: &[Hash]) -> Result<()> {
        let days = i32::try_from(days)?;
        let mut tx = self.0.begin().await?;
        for h in hashes {
            sqlx::query("INSERT INTO vouchers (code_hash, days) VALUES ($1, $2)")
                .bind(&h[..])
                .bind(days)
                .execute(&mut *tx)
                .await?;
        }
        Ok(tx.commit().await?)
    }

    async fn redeem(&self, code: &Hash, account: i64, now: u64) -> Result<Option<(u64, u32)>> {
        let mut tx = self.0.begin().await?;
        // One statement claims the voucher: of two concurrent redemptions only one matches.
        let claimed: Option<(i32,)> = sqlx::query_as(
            "UPDATE vouchers SET redeemed_on = (to_timestamp($3::bigint) AT TIME ZONE 'UTC')::date, \
             redeemed_by = $2 WHERE code_hash = $1 AND redeemed_on IS NULL RETURNING days",
        )
        .bind(&code[..])
        .bind(account)
        .bind(to_i64(now)?)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((days,)) = claimed else {
            return Ok(None);
        };
        let days = u32::try_from(days)?;
        let paid_until = credit_in(&mut tx, account, days, Method::Voucher, None, now).await?;
        tx.commit().await?;
        Ok(Some((paid_until, days)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn midnight() {
        assert_eq!(next_utc_midnight(0), DAY);
        assert_eq!(next_utc_midnight(DAY - 1), DAY);
        assert_eq!(next_utc_midnight(DAY), 2 * DAY, "strictly after");
    }

    #[test]
    fn time_stacks_or_starts_at_next_midnight() {
        let now = 10 * DAY + 5000;
        assert_eq!(extend(0, now, 1), 12 * DAY);
        assert_eq!(extend(500, now, 1), 12 * DAY);
        assert_eq!(extend(20 * DAY, now, 2), 22 * DAY);
        // Whatever the time of day, the result is whole days.
        assert_eq!(extend(0, now, 7) % DAY, 0);
    }

    #[test]
    fn method_parses() {
        assert_eq!("cash".parse::<Method>(), Ok(Method::Cash));
        assert!("paypal".parse::<Method>().is_err());
    }

    #[tokio::test]
    async fn memory_voucher_is_single_use() {
        let s = Memory::default();
        s.create_account([1; 32], 0).await.unwrap();
        assert!(!s.create_account([1; 32], 0).await.unwrap());
        s.add_vouchers(30, &[[9; 32]]).await.unwrap();
        assert_eq!(
            s.redeem(&[9; 32], 1, 0).await.unwrap().map(|(u, _)| u),
            Some(31 * DAY)
        );
        assert_eq!(
            s.redeem(&[9; 32], 1, 0).await.unwrap().map(|(u, _)| u),
            None
        );
        assert_eq!(
            s.redeem(&[8; 32], 1, 0).await.unwrap().map(|(u, _)| u),
            None
        );
    }

    fn checkout<'a>(reference: &'a str, provider_id: &'a str, method: Method) -> Checkout<'a> {
        Checkout {
            reference,
            provider_id,
            method,
            account: 1,
            plan: "3m",
            days: 90,
            usd_cents: 1500,
        }
    }

    async fn complete(
        s: &Memory,
        r: &str,
        m: Method,
        id: &str,
        cents: u32,
        cr: &str,
    ) -> Option<u64> {
        s.complete_checkout(r, m, id, cents, cr, 0)
            .await
            .unwrap()
            .map(|(u, _)| u)
    }

    #[tokio::test]
    async fn memory_checkout_credits_once() {
        let s = Memory::default();
        s.create_account([1; 32], 0).await.unwrap();
        s.add_checkout(&checkout("ref", "cs_1", Method::Card), 0)
            .await
            .unwrap();
        assert!(
            s.add_checkout(&checkout("ref", "cs_1", Method::Card), 0)
                .await
                .is_err()
        );
        assert!(s.has_pending("cs_1").await.unwrap());
        assert_eq!(
            complete(&s, "ref", Method::Card, "cs_1", 1500, "pi_1").await,
            Some(91 * DAY)
        );
        assert_eq!(
            complete(&s, "ref", Method::Card, "cs_1", 1500, "pi_1").await,
            None
        );
        assert_eq!(
            complete(&s, "nope", Method::Card, "cs_2", 1500, "pi_2").await,
            None
        );
        assert!(!s.has_pending("cs_1").await.unwrap());
        assert!(s.credit_exists("pi_1").await.unwrap());
        assert!(!s.credit_exists("cs_1").await.unwrap());
    }

    #[tokio::test]
    async fn checkout_needs_the_stored_id_amount_and_method() {
        let s = Memory::default();
        s.create_account([1; 32], 0).await.unwrap();
        s.add_checkout(&checkout("ref", "cs_1", Method::Card), 0)
            .await
            .unwrap();
        assert_eq!(
            complete(&s, "ref", Method::Card, "cs_other", 1500, "pi_1").await,
            None
        );
        assert_eq!(
            complete(&s, "ref", Method::Card, "cs_1", 500, "pi_1").await,
            None
        );
        assert_eq!(
            complete(&s, "ref", Method::Card, "cs_1", 1501, "pi_1").await,
            None
        );
        assert_eq!(
            complete(&s, "ref", Method::Crypto, "cs_1", 1500, "pi_1").await,
            None
        );
        assert!(!s.credit_exists("pi_1").await.unwrap());
        // The row survived every one of those.
        assert_eq!(
            complete(&s, "ref", Method::Card, "cs_1", 1500, "pi_1").await,
            Some(91 * DAY)
        );
    }

    #[tokio::test]
    async fn the_stored_days_are_credited() {
        let s = Memory::default();
        s.create_account([1; 32], 0).await.unwrap();
        let mut c = checkout("ref", "inv1", Method::Crypto);
        c.plan = "no-longer-a-plan";
        c.days = 7;
        s.add_checkout(&c, 0).await.unwrap();
        assert_eq!(
            complete(&s, "ref", Method::Crypto, "inv1", 1500, "inv1").await,
            Some(8 * DAY)
        );
    }

    #[tokio::test]
    async fn debit_by_reference() {
        let s = Memory::default();
        s.create_account([1; 32], 0).await.unwrap();
        s.add_checkout(&checkout("ref", "cs_1", Method::Card), 0)
            .await
            .unwrap();
        complete(&s, "ref", Method::Card, "cs_1", 1500, "pi_1").await;
        assert_eq!(s.debit_reference("pi_1").await.unwrap(), Some(DAY));
        assert_eq!(s.debit_reference("pi_1").await.unwrap(), Some(0));
        assert_eq!(s.debit_reference("pi_nope").await.unwrap(), None);
        // The session id is not the credit reference.
        assert_eq!(s.debit_reference("cs_1").await.unwrap(), None);
    }

    #[tokio::test]
    async fn prune_checkouts_after_max_age_by_method() {
        let s = Memory::default();
        s.create_account([1; 32], 0).await.unwrap();
        for (r, m, at) in [
            ("card-old", Method::Card, 7),
            ("crypto-old", Method::Crypto, 7),
            ("card-new", Method::Card, 14 * DAY + 7),
        ] {
            s.add_checkout(&checkout(r, r, m), at).await.unwrap();
        }
        // Exactly 2 days (card) and 14 days (crypto) old are kept.
        assert_eq!(s.prune_checkouts(2 * DAY + 9, 2, 14).await.unwrap(), 0);
        assert_eq!(s.prune_checkouts(3 * DAY + 9, 2, 14).await.unwrap(), 1);
        assert!(s.has_pending("crypto-old").await.unwrap());
        assert_eq!(s.prune_checkouts(14 * DAY + 9, 2, 14).await.unwrap(), 0);
        assert_eq!(s.prune_checkouts(15 * DAY + 9, 2, 14).await.unwrap(), 1);
        assert!(!s.has_pending("crypto-old").await.unwrap());
        assert!(s.has_pending("card-new").await.unwrap());
    }

    #[tokio::test]
    async fn references_are_forgotten_after_max_age() {
        let s = Memory::default();
        s.create_account([1; 32], 0).await.unwrap();
        for (r, id, at) in [("a", "pi_old", 7), ("b", "pi_new", 10 * DAY + 7)] {
            s.add_checkout(&checkout(r, r, Method::Card), at)
                .await
                .unwrap();
            s.complete_checkout(r, Method::Card, r, 1500, id, at)
                .await
                .unwrap();
        }
        // Exactly 180 days old is kept.
        assert_eq!(s.prune_references(180 * DAY + 9, 180).await.unwrap(), 0);
        assert_eq!(s.prune_references(181 * DAY + 9, 180).await.unwrap(), 1);
        assert!(!s.credit_exists("pi_old").await.unwrap());
        assert!(s.credit_exists("pi_new").await.unwrap());
        assert_eq!(s.debit_reference("pi_old").await.unwrap(), None);
    }

    #[tokio::test]
    async fn an_account_with_a_pending_checkout_is_not_pruned() {
        let s = Memory::default();
        s.create_account([1; 32], 0).await.unwrap();
        s.create_account([2; 32], 0).await.unwrap();
        let mut c = checkout("ref", "cs_1", Method::Card);
        c.account = 2;
        s.add_checkout(&c, 0).await.unwrap();
        assert_eq!(s.prune(40 * DAY, 30).await.unwrap(), 1);
        assert!(s.find_account(&[2; 32]).await.unwrap().is_some());
        s.prune_checkouts(40 * DAY, 2, 14).await.unwrap();
        assert_eq!(s.prune(40 * DAY, 30).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn debit_floors_at_zero() {
        let s = Memory::default();
        s.create_account([1; 32], 0).await.unwrap();
        s.credit(1, 10, Method::Cash, 0).await.unwrap();
        assert_eq!(s.debit(1, 3).await.unwrap(), 8 * DAY);
        assert_eq!(s.debit(1, 100).await.unwrap(), 0);
        assert!(s.debit(2, 1).await.is_err());
    }

    #[tokio::test]
    async fn prune_only_old_unpaid_accounts_without_credits() {
        let s = Memory::default();
        let day = |d: u64| d * DAY + 7;
        for h in 1..=4u8 {
            s.create_account([h; 32], day(0)).await.unwrap();
        }
        s.create_account([5; 32], day(40)).await.unwrap(); // young
        s.credit(2, 1, Method::Cash, day(0)).await.unwrap(); // paid
        s.credit(3, 1, Method::Cash, day(0)).await.unwrap();
        s.debit(3, 5).await.unwrap(); // paid_until back to 0, but it has a credit
        let now = day(41);
        assert_eq!(s.prune(now, 30).await.unwrap(), 2);
        assert!(s.find_account(&[1; 32]).await.unwrap().is_none());
        assert!(s.find_account(&[4; 32]).await.unwrap().is_none());
        for h in [2, 3, 5] {
            assert!(s.find_account(&[h; 32]).await.unwrap().is_some());
        }
        assert_eq!(s.prune(now, 30).await.unwrap(), 0);
        // Exactly 30 days old is kept.
        assert_eq!(s.prune(day(30), 30).await.unwrap(), 0);
    }
}

/// The same assertions against `Memory` and, when `TAUSVPN_TEST_DATABASE_URL` is set, `Postgres`.
#[cfg(test)]
mod shared_tests {
    use super::*;
    use std::sync::Arc;

    const URL_VAR: &str = "TAUSVPN_TEST_DATABASE_URL";

    /// A `Postgres` on its own fresh schema (the real migrations run in it), or `None`
    /// (with a note) when no test database is configured.
    async fn pg() -> Option<Postgres> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let Ok(url) = std::env::var(URL_VAR) else {
            eprintln!("skipped: {URL_VAR} is not set");
            return None;
        };
        let schema = format!(
            "t_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .unwrap();
        let sep = if url.contains('?') { '&' } else { '?' };
        let url = format!("{url}{sep}options=-c%20search_path%3D{schema}");
        Some(Postgres::connect(&url).await.unwrap())
    }

    async fn id_of<S: Store>(s: &S, h: u8) -> i64 {
        s.find_account(&[h; 32]).await.unwrap().unwrap().id
    }

    fn co<'a>(
        reference: &'a str,
        provider_id: &'a str,
        method: Method,
        account: i64,
    ) -> Checkout<'a> {
        Checkout {
            reference,
            provider_id,
            method,
            account,
            plan: "3m",
            days: 90,
            usd_cents: 1500,
        }
    }

    // Reference strings must be 32 chars for the real table.
    fn r(n: &str) -> String {
        format!("{n:_<32}")
    }

    async fn accounts_and_credit<S: Store>(s: &S) {
        assert!(s.find_account(&[1; 32]).await.unwrap().is_none());
        assert!(s.create_account([1; 32], 5 * DAY + 77).await.unwrap());
        assert!(!s.create_account([1; 32], 5 * DAY).await.unwrap());
        let a = s.find_account(&[1; 32]).await.unwrap().unwrap();
        assert_eq!(a.paid_until, 0);
        let now = 10 * DAY + 5000;
        assert_eq!(
            s.credit(a.id, 1, Method::Cash, now).await.unwrap(),
            12 * DAY
        );
        assert_eq!(
            s.credit(a.id, 2, Method::Card, now).await.unwrap(),
            14 * DAY
        );
        assert_eq!(
            s.find_account(&[1; 32]).await.unwrap().unwrap().paid_until,
            14 * DAY
        );
        assert_eq!(s.debit(a.id, 3).await.unwrap(), 11 * DAY);
        assert_eq!(s.debit(a.id, 100).await.unwrap(), 0);
        assert!(s.debit(a.id + 99, 1).await.is_err());
    }

    async fn vouchers<S: Store>(s: &S) {
        s.create_account([1; 32], 0).await.unwrap();
        let id = id_of(s, 1).await;
        s.add_vouchers(30, &[[9; 32], [7; 32]]).await.unwrap();
        assert_eq!(
            s.redeem(&[9; 32], id, 7).await.unwrap().map(|(u, _)| u),
            Some(31 * DAY)
        );
        assert_eq!(
            s.redeem(&[9; 32], id, 7).await.unwrap().map(|(u, _)| u),
            None
        );
        assert_eq!(
            s.redeem(&[8; 32], id, 7).await.unwrap().map(|(u, _)| u),
            None
        );
        assert_eq!(
            s.redeem(&[7; 32], id, 7).await.unwrap().map(|(u, _)| u),
            Some(61 * DAY)
        );
    }

    async fn concurrent_redeem<S: Store>(s: S) {
        let s = Arc::new(s);
        s.create_account([1; 32], 0).await.unwrap();
        s.create_account([2; 32], 0).await.unwrap();
        let (a, b) = (id_of(&*s, 1).await, id_of(&*s, 2).await);
        s.add_vouchers(30, &[[9; 32]]).await.unwrap();
        let t = |acct| {
            let s = s.clone();
            tokio::spawn(async move { s.redeem(&[9; 32], acct, 0).await.unwrap() })
        };
        let (x, y) = (t(a), t(b));
        let wins = [x.await.unwrap(), y.await.unwrap()];
        assert_eq!(wins.iter().flatten().count(), 1, "{wins:?}");
    }

    async fn checkouts<S: Store>(s: &S) {
        s.create_account([1; 32], 0).await.unwrap();
        let id = id_of(s, 1).await;
        let (rf, rf2) = (r("ref"), r("ref2"));
        s.add_checkout(&co(&rf, "cs_1", Method::Card, id), 0)
            .await
            .unwrap();
        assert!(
            s.add_checkout(&co(&rf, "cs_2", Method::Card, id), 0)
                .await
                .is_err(),
            "dup reference"
        );
        assert!(s.has_pending("cs_1").await.unwrap());
        let done = |rf: &str, m, pid: &str, cents, cr: &str| {
            let (rf, pid, cr) = (rf.to_owned(), pid.to_owned(), cr.to_owned());
            async move {
                s.complete_checkout(&rf, m, &pid, cents, &cr, 0)
                    .await
                    .unwrap()
                    .map(|(u, _)| u)
            }
        };
        assert_eq!(
            done(&rf, Method::Card, "cs_other", 1500, "pi_1").await,
            None
        );
        assert_eq!(done(&rf, Method::Card, "cs_1", 1499, "pi_1").await, None);
        assert_eq!(done(&rf, Method::Crypto, "cs_1", 1500, "pi_1").await, None);
        assert!(!s.credit_exists("pi_1").await.unwrap());
        assert!(s.has_pending("cs_1").await.unwrap(), "row survives");
        assert_eq!(
            done(&rf, Method::Card, "cs_1", 1500, "pi_1").await,
            Some(91 * DAY)
        );
        assert_eq!(done(&rf, Method::Card, "cs_1", 1500, "pi_1").await, None);
        assert_eq!(
            s.find_account(&[1; 32]).await.unwrap().unwrap().paid_until,
            91 * DAY
        );
        assert!(!s.has_pending("cs_1").await.unwrap());
        assert!(s.credit_exists("pi_1").await.unwrap());
        // Refund by reference.
        assert_eq!(s.debit_reference("pi_1").await.unwrap(), Some(DAY));
        assert_eq!(s.debit_reference("pi_1").await.unwrap(), Some(0));
        assert_eq!(s.debit_reference("pi_nope").await.unwrap(), None);
        assert_eq!(s.debit_reference("cs_1").await.unwrap(), None);
        // A reused credit reference is an error and credits nothing.
        s.add_checkout(&co(&rf2, "cs_2", Method::Card, id), 0)
            .await
            .unwrap();
        assert!(
            s.complete_checkout(&rf2, Method::Card, "cs_2", 1500, "pi_1", 0)
                .await
                .is_err()
        );
        assert_eq!(
            s.find_account(&[1; 32]).await.unwrap().unwrap().paid_until,
            0
        );
    }

    async fn pruning<S: Store>(s: &S) {
        let day = |d: u64| d * DAY + 7;
        for h in 1..=4u8 {
            s.create_account([h; 32], day(0)).await.unwrap();
        }
        s.create_account([5; 32], day(40)).await.unwrap();
        s.create_account([6; 32], day(0)).await.unwrap(); // pending checkout
        let (i2, i3, i6) = (id_of(s, 2).await, id_of(s, 3).await, id_of(s, 6).await);
        s.credit(i2, 1, Method::Cash, day(0)).await.unwrap();
        s.credit(i3, 1, Method::Cash, day(0)).await.unwrap();
        s.debit(i3, 5).await.unwrap();
        let (a, b, c) = (r("a"), r("b"), r("c"));
        s.add_checkout(&co(&a, "cs_p", Method::Card, i6), day(41))
            .await
            .unwrap();
        assert_eq!(
            s.prune(day(30), 30).await.unwrap(),
            0,
            "exactly 30 days is kept"
        );
        assert_eq!(s.prune(day(41), 30).await.unwrap(), 2);
        for h in [1, 4] {
            assert!(s.find_account(&[h; 32]).await.unwrap().is_none());
        }
        for h in [2, 3, 5, 6] {
            assert!(s.find_account(&[h; 32]).await.unwrap().is_some());
        }
        assert_eq!(s.prune(day(41), 30).await.unwrap(), 0);
        // Checkout windows: card 2 days, crypto 14.
        s.prune_checkouts(day(100), 2, 14).await.unwrap();
        s.add_checkout(&co(&a, "card", Method::Card, i2), day(0))
            .await
            .unwrap();
        s.add_checkout(&co(&b, "crypto", Method::Crypto, i2), day(0))
            .await
            .unwrap();
        assert_eq!(s.prune_checkouts(day(2), 2, 14).await.unwrap(), 0);
        assert_eq!(s.prune_checkouts(day(3), 2, 14).await.unwrap(), 1);
        assert!(s.has_pending("crypto").await.unwrap());
        assert_eq!(s.prune_checkouts(day(14), 2, 14).await.unwrap(), 0);
        assert_eq!(s.prune_checkouts(day(15), 2, 14).await.unwrap(), 1);
        // References: 180 days.
        s.add_checkout(&co(&a, "o", Method::Card, i2), day(0))
            .await
            .unwrap();
        s.add_checkout(&co(&c, "n", Method::Card, i2), day(10))
            .await
            .unwrap();
        s.complete_checkout(&a, Method::Card, "o", 1500, "pi_old", day(0))
            .await
            .unwrap();
        s.complete_checkout(&c, Method::Card, "n", 1500, "pi_new", day(10))
            .await
            .unwrap();
        assert_eq!(s.prune_references(day(180), 180).await.unwrap(), 0);
        assert_eq!(s.prune_references(day(181), 180).await.unwrap(), 1);
        assert!(!s.credit_exists("pi_old").await.unwrap());
        assert!(s.credit_exists("pi_new").await.unwrap());
        assert_eq!(s.debit_reference("pi_old").await.unwrap(), None);
    }

    #[tokio::test]
    async fn memory_shared() {
        accounts_and_credit(&Memory::default()).await;
        vouchers(&Memory::default()).await;
        concurrent_redeem(Memory::default()).await;
        checkouts(&Memory::default()).await;
        pruning(&Memory::default()).await;
    }

    #[tokio::test]
    async fn pg_accounts_and_credit() {
        if let Some(s) = pg().await {
            accounts_and_credit(&s).await;
        }
    }

    #[tokio::test]
    async fn pg_vouchers() {
        if let Some(s) = pg().await {
            vouchers(&s).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pg_concurrent_redeem() {
        if let Some(s) = pg().await {
            concurrent_redeem(s).await;
        }
    }

    #[tokio::test]
    async fn pg_checkouts() {
        if let Some(s) = pg().await {
            checkouts(&s).await;
        }
    }

    #[tokio::test]
    async fn pg_pruning() {
        if let Some(s) = pg().await {
            pruning(&s).await;
        }
    }

    /// `created_on` is a date, and the schema/constraints hold.
    #[tokio::test]
    async fn pg_dates_and_constraints() {
        let Some(s) = pg().await else { return };
        s.create_account([1; 32], 5 * DAY + 86_399).await.unwrap();
        let (d, ty): (String, String) =
            sqlx::query_as("SELECT created_on::text, pg_typeof(created_on)::text FROM accounts")
                .fetch_one(&s.0)
                .await
                .unwrap();
        assert_eq!((d.as_str(), ty.as_str()), ("1970-01-06", "date"));
        let id = id_of(&s, 1).await;
        s.add_checkout(&co(&r("x"), "cs", Method::Card, id), 5 * DAY + 86_399)
            .await
            .unwrap();
        let (d,): (String,) = sqlx::query_as("SELECT created_on::text FROM pending_checkouts")
            .fetch_one(&s.0)
            .await
            .unwrap();
        assert_eq!(d, "1970-01-06");
        // provider_id is unique (the Memory store does not enforce this).
        assert!(
            s.add_checkout(&co(&r("dup"), "cs", Method::Card, id), 0)
                .await
                .is_err()
        );
        // A checkout with a bad reference length is rejected by the table.
        assert!(
            s.add_checkout(&co("short", "cs9", Method::Card, id), 0)
                .await
                .is_err()
        );
        // Vouchers record a day-level redeemed_on.
        s.add_vouchers(1, &[[3; 32]]).await.unwrap();
        s.redeem(&[3; 32], id, 5 * DAY).await.unwrap();
        let (d,): (String,) = sqlx::query_as("SELECT redeemed_on::text FROM vouchers")
            .fetch_one(&s.0)
            .await
            .unwrap();
        assert_eq!(d, "1970-01-06", "redeemed_on should follow `now`");
    }
}
