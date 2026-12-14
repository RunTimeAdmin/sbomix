-- API keys can expire (S-18). NULL means the key never expires.
-- Existing keys keep NULL, so nothing that works today stops working.
-- New keys default to 365 days in the app (keysRepo.createKey); the
-- dashboard and POST /api/v1/keys also offer 30, 90 and "never".
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
