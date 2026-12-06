-- Card checkouts. Stripe gets only `reference`, a random one-time value: never an account number.
-- Deleted when the payment completes, or by `prune` after 2 days. Day-level dates only.
CREATE TABLE pending_checkouts (
    reference  text   PRIMARY KEY CHECK (length(reference) = 32),
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    plan       text   NOT NULL,
    created_on date   NOT NULL DEFAULT current_date
);

-- A provider reference (Stripe session id) credits at most once.
CREATE UNIQUE INDEX credits_reference_key ON credits (reference) WHERE reference IS NOT NULL;
