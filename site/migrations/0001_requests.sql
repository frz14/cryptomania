-- History of the requests the hosted node has seen. The chain is the truth; this is what it showed.
-- The proof and the account fields are kept so a closed request can still be re-checked.
CREATE TABLE requests (
  request TEXT PRIMARY KEY,
  requester TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'fulfilled', 'cancelled')),
  demo INTEGER NOT NULL DEFAULT 0,
  closed INTEGER NOT NULL DEFAULT 0, -- demo rolls: the rent is back
  created_ms INTEGER NOT NULL,
  requested_slot INTEGER, -- null between a roll's intent and the node seeing it
  vrf_slot INTEGER,
  salt TEXT,
  root TEXT,
  slot_hash TEXT,
  proof TEXT,
  randomness TEXT,
  fulfill_signature TEXT,
  answer_ms INTEGER,
  fulfilled_ms INTEGER
);
CREATE INDEX requests_created ON requests (created_ms);
CREATE INDEX requests_status ON requests (status, created_ms);
CREATE INDEX requests_fulfilled ON requests (fulfilled_ms);
