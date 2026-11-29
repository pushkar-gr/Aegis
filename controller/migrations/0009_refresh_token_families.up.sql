ALTER TABLE refresh_tokens ADD COLUMN family_id TEXT;
ALTER TABLE refresh_tokens ADD COLUMN used_at DATETIME;

UPDATE refresh_tokens SET family_id = lower(hex(randomblob(16))) WHERE family_id IS NULL;

CREATE INDEX idx_refresh_tokens_family_id ON refresh_tokens(family_id);
