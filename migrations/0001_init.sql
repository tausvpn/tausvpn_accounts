-- Nothing here identifies a person. Dates are day-level; paid_until is unix seconds on UTC-midnight boundaries.

CREATE TABLE accounts (
    id          bigserial PRIMARY KEY,
    -- HMAC-SHA256(pepper, number)
    number_hash bytea  NOT NULL UNIQUE CHECK (length(number_hash) = 32),
    paid_until  bigint NOT NULL DEFAULT 0, -- unix seconds
    created_on  date   NOT NULL DEFAULT current_date
);

CREATE TABLE credits (
    id         bigserial PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts (id),
    days       integer NOT NULL CHECK (days > 0),
    method     text   NOT NULL CHECK (method IN ('card', 'crypto', 'cash', 'voucher')),
    -- Payment provider reference, for refunds and chargebacks only.
    reference  text,
    created_on date   NOT NULL DEFAULT current_date
);

CREATE TABLE vouchers (
    code_hash   bytea   PRIMARY KEY CHECK (length(code_hash) = 32),
    days        integer NOT NULL CHECK (days > 0),
    redeemed_on date,
    redeemed_by bigint REFERENCES accounts (id)
);
