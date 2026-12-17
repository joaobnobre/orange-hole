CREATE TABLE settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  device_stats INTEGER NOT NULL DEFAULT 0,
  history_epoch INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL DEFAULT 0,
  history_hours INTEGER NOT NULL DEFAULT 0 CHECK (history_hours BETWEEN 0 AND 168)
) STRICT;

CREATE TABLE profiles (
  id TEXT PRIMARY KEY,
  position INTEGER NOT NULL,
  data TEXT NOT NULL CHECK (json_valid(data))
) STRICT;

CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  position INTEGER NOT NULL,
  name TEXT NOT NULL,
  profile_id TEXT NOT NULL REFERENCES profiles(id),
  token_hash TEXT NOT NULL UNIQUE
) STRICT;

CREATE TABLE clients (
  ip TEXT PRIMARY KEY,
  position INTEGER NOT NULL,
  profile_id TEXT NOT NULL REFERENCES profiles(id)
) STRICT;

-- Totals only: no names, addresses or devices.
CREATE TABLE stats (
  decision TEXT PRIMARY KEY CHECK (decision IN ('blocked', 'local', 'cached', 'forwarded', 'error')),
  count INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Written only while settings.history_hours > 0. Never stores client IPs or device ids.
CREATE TABLE history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  time INTEGER NOT NULL,
  name TEXT NOT NULL,
  type INTEGER NOT NULL,
  decision TEXT NOT NULL,
  transport TEXT NOT NULL,
  profile_id TEXT NOT NULL
) STRICT;
CREATE INDEX history_time ON history(time);

INSERT INTO settings (id, history_hours) VALUES (1, 0);
INSERT INTO stats (decision) VALUES ('blocked'), ('local'), ('cached'), ('forwarded'), ('error');
INSERT INTO profiles (id, position, data) VALUES (
  'default', 0,
  '{"id":"default","name":"Default","ads":true,"trackers":true,"parental":false,"allow":[],"block":[],"records":[]}'
);

-- One snapshot per source, shared by all subscribing profiles.
CREATE TABLE blocklists (
  source TEXT PRIMARY KEY,
  url TEXT,
  title TEXT,
  checked INTEGER NOT NULL DEFAULT 0,
  updated INTEGER NOT NULL DEFAULT 0,
  domains INTEGER NOT NULL DEFAULT 0,
  etag TEXT,
  failed INTEGER NOT NULL DEFAULT 0,
  lease TEXT,
  expires INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO blocklists (source) VALUES ('stevenblack'), ('kadhosts'), ('hagezi');

-- Hashes only select a bucket. A match still requires the complete DNS name.
CREATE TABLE blocklist_buckets (
  source TEXT NOT NULL REFERENCES blocklists(source) ON DELETE CASCADE,
  bucket INTEGER NOT NULL,
  names TEXT NOT NULL,
  PRIMARY KEY (source, bucket)
) STRICT, WITHOUT ROWID;


-- Optional per-device counters. Purged on opt-out, removal or key rotation.
CREATE TABLE device_totals (
  device TEXT PRIMARY KEY,
  total INTEGER NOT NULL,
  blocked INTEGER NOT NULL,
  errors INTEGER NOT NULL
) STRICT;
