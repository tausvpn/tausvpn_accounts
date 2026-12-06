-- A pending checkout is bound to the provider's own object (Stripe session, BTCPay invoice) and
-- to the days and price at checkout time: a webhook completes it only if its id and amount
-- match, and a plan removed later can't strand it. Rows from before this can't be bound, and
-- are at most 2 days old: they are dropped (a payment for one is logged as unmatched).
DELETE FROM pending_checkouts;
ALTER TABLE pending_checkouts
    ADD COLUMN provider_id text    NOT NULL,
    ADD COLUMN days        integer NOT NULL CHECK (days > 0),
    ADD COLUMN usd_cents   integer NOT NULL CHECK (usd_cents > 0);
CREATE UNIQUE INDEX pending_checkouts_provider_key ON pending_checkouts (provider_id);
