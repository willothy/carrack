-- Wrong second factors count per session or token as well as per account: someone holding only the first factor
-- spends their own attempts, not the owner's. `credential` is the session or token that made the attempt.
ALTER TABLE two_factor_failures ADD COLUMN credential TEXT;

CREATE INDEX two_factor_failures_by_credential ON two_factor_failures (user_id, credential, failed_at);
