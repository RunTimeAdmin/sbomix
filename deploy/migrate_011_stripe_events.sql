-- Stripe webhook events already handled. Stripe delivers each event at least
-- once, so the webhook claims event_id in the same transaction as its writes
-- and skips an id it has seen (no second trial email on a redelivery).
-- Run this BEFORE the new API starts taking webhooks: without the table every
-- webhook is a 500 (Stripe keeps retrying, so nothing is lost, only delayed).
CREATE TABLE IF NOT EXISTS stripe_events (
    event_id     TEXT        PRIMARY KEY,
    event_type   TEXT        NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
