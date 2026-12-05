-- Sign-in links sent, for rate limits per address and per client.
CREATE TABLE magic_link_sends (
    id BIGSERIAL PRIMARY KEY,
    email TEXT NOT NULL,
    ip TEXT,
    sent_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX magic_link_sends_by_email ON magic_link_sends (email, sent_at);
CREATE INDEX magic_link_sends_by_ip ON magic_link_sends (ip, sent_at);
