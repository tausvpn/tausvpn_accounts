-- Pending checkouts now cover crypto (BTCPay) as well as card (Stripe). A webhook can only
-- complete a checkout of its own method. Existing rows are card checkouts.
ALTER TABLE pending_checkouts
    ADD COLUMN method text NOT NULL DEFAULT 'card' CHECK (method IN ('card', 'crypto'));
