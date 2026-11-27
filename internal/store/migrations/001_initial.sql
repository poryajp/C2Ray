CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    password_hash TEXT NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    update_interval_min INTEGER NOT NULL DEFAULT 0,
    filter_regex TEXT NOT NULL DEFAULT '',
    exclude_regex TEXT NOT NULL DEFAULT '',
    use_proxy INTEGER NOT NULL DEFAULT 0,
    upload_used INTEGER NOT NULL DEFAULT 0,
    download_used INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    expire_at DATETIME,
    last_updated_at DATETIME,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subscription_id INTEGER REFERENCES subscriptions(id) ON DELETE CASCADE,
    remark TEXT NOT NULL,
    protocol TEXT NOT NULL,
    address TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    network TEXT NOT NULL DEFAULT '',
    security TEXT NOT NULL DEFAULT '',
    settings_json TEXT NOT NULL,
    share_link TEXT NOT NULL DEFAULT '',
    is_custom INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS test_results (
    profile_id INTEGER PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    tcping_ms INTEGER,
    delay_ms INTEGER,
    speed_mbps REAL,
    exit_ip TEXT NOT NULL DEFAULT '',
    exit_country TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    tested_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS routing_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    outbound_tag TEXT NOT NULL,
    domains_json TEXT NOT NULL DEFAULT '[]',
    ips_json TEXT NOT NULL DEFAULT '[]',
    ports TEXT NOT NULL DEFAULT '',
    network TEXT NOT NULL DEFAULT '',
    protocols_json TEXT NOT NULL DEFAULT '[]',
    sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS balancer_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    strategy TEXT NOT NULL DEFAULT 'leastPing',
    fallback_profile_id INTEGER REFERENCES profiles(id) ON DELETE SET NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS balancer_members (
    balancer_id INTEGER NOT NULL REFERENCES balancer_groups(id) ON DELETE CASCADE,
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    PRIMARY KEY (balancer_id, profile_id)
);

CREATE TABLE IF NOT EXISTS traffic_daily (
    day TEXT NOT NULL,
    profile_id INTEGER NOT NULL DEFAULT 0,
    uplink_bytes INTEGER NOT NULL DEFAULT 0,
    downlink_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, profile_id)
);

CREATE INDEX IF NOT EXISTS idx_profiles_subscription_id ON profiles(subscription_id);
CREATE INDEX IF NOT EXISTS idx_profiles_is_active ON profiles(is_active);
CREATE INDEX IF NOT EXISTS idx_routing_rules_sort_order ON routing_rules(sort_order);
