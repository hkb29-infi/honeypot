-- The Cloudflare location that handled the request, such as EWR.
ALTER TABLE attack_logs ADD COLUMN colo TEXT;
-- Cloudflare's Ray ID, for finding the request in other logs.
ALTER TABLE attack_logs ADD COLUMN request_id TEXT;
-- 'enforce': a decoy was served. 'shadow': the request went to the origin.
ALTER TABLE attack_logs ADD COLUMN mode TEXT NOT NULL DEFAULT 'enforce'
  CHECK (mode IN ('enforce', 'shadow'));
