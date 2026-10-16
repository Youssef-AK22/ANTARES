-- AINT-RS Database Indexes
-- Run once to speed up dashboard queries
-- Usage: sqlite3 data/antares.db < scripts/add_indexes.sql

CREATE INDEX IF NOT EXISTS idx_packets_timestamp    ON packets(timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_severity     ON packets(severity);
CREATE INDEX IF NOT EXISTS idx_packets_src_ip       ON packets(src_ip);
CREATE INDEX IF NOT EXISTS idx_packets_attack_type  ON packets(attack_type);
CREATE INDEX IF NOT EXISTS idx_blocked_ips          ON blocked_ips(ip_address);

-- Show created indexes
.indexes
