import json
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, started TEXT, ended TEXT, data_as_of TEXT, scanner_version TEXT,
    bloodhound_version TEXT, status TEXT, config_error TEXT);
CREATE TABLE IF NOT EXISTS rule_runs (
    run_id INTEGER, rule_id TEXT, status TEXT, reason TEXT, count INTEGER, appeared INTEGER, gone INTEGER,
    excluded INTEGER, truncated INTEGER, duration REAL, PRIMARY KEY (run_id, rule_id));
CREATE TABLE IF NOT EXISTS rules (
    rule_id TEXT PRIMARY KEY, cypher_hash TEXT, first_run INTEGER, last_ok_run INTEGER);
CREATE TABLE IF NOT EXISTS env_counts (
    run_id INTEGER, rule_id TEXT, environment TEXT, count INTEGER, PRIMARY KEY (run_id, rule_id, environment));
CREATE TABLE IF NOT EXISTS items (
    rule_id TEXT, key TEXT, item TEXT, first_seen TEXT, last_seen TEXT, last_sent TEXT,
    PRIMARY KEY (rule_id, key));
"""


class State:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)

    def known_rules(self):
        return {row[0]: {"hash": row[1], "first_run": row[2], "last_ok_run": row[3]}
                for row in self.db.execute("SELECT rule_id, cypher_hash, first_run, last_ok_run FROM rules")}

    def seen_rules(self):
        # every rule a run has met, whatever it did (a skipped rule is no new rule at the next update), except a new
        # rule held back by new_rules: disabled, which stays new until the user enables it
        return {row[0] for row in self.db.execute("SELECT DISTINCT rule_id FROM rule_runs WHERE reason IS NULL "
                                                  "OR reason <> 'new rule, new_rules: disabled'")}

    def has_runs(self):
        return self.db.execute("SELECT 1 FROM runs LIMIT 1").fetchone() is not None

    def retry_failed(self, data_as_of, retries):
        # True when the last finished run of this analysis had a failed rule and the analysis had at most `retries`
        # runs after the first one: a rule that failed on a timeout or a BloodHound restart gets another chance
        # before the next collection, a rule that always fails stops being retried
        runs = [row[0] for row in self.db.execute(
            "SELECT id FROM runs WHERE data_as_of = ? AND status LIKE 'done%' ORDER BY id DESC", (data_as_of,))]
        if not runs or len(runs) > retries:
            return False
        return self.db.execute("SELECT 1 FROM rule_runs WHERE run_id = ? AND status = 'failed' LIMIT 1",
                               (runs[0],)).fetchone() is not None

    def last_data_as_of(self):
        row = self.db.execute("SELECT data_as_of FROM runs WHERE status LIKE 'done%' ORDER BY id DESC LIMIT 1").fetchone()
        return row[0] if row else None

    def start_run(self, started, data_as_of, scanner_version, bloodhound_version, config_error):
        cur = self.db.execute("INSERT INTO runs (started, data_as_of, scanner_version, bloodhound_version, status, "
                              "config_error) VALUES (?, ?, ?, ?, 'running', ?)",
                              (started, data_as_of, scanner_version, bloodhound_version,
                               "\n".join(config_error) if config_error else None))
        self.db.commit()
        return cur.lastrowid

    def end_run(self, run_id, ended, status):
        self.db.execute("UPDATE runs SET ended = ?, status = ? WHERE id = ?", (ended, status, run_id))
        self.db.commit()

    def items(self, rule_id):
        return {key: {"item": json.loads(item), "first_seen": first, "last_seen": last, "last_sent": sent}
                for key, item, first, last, sent in self.db.execute(
                    "SELECT key, item, first_seen, last_seen, last_sent FROM items WHERE rule_id = ?", (rule_id,))}

    def save_rule(self, run_id, rule_id, cypher_hash, current, now, sent_keys):
        # the rule's items become exactly `current` (the items of the last run that worked)
        old = self.items(rule_id)
        self.db.execute("DELETE FROM items WHERE rule_id = ?", (rule_id,))
        for key, item in current.items():
            prev = old.get(key) or {}
            self.db.execute("INSERT INTO items VALUES (?, ?, ?, ?, ?, ?)",
                            (rule_id, key, json.dumps(item), prev.get("first_seen") or now, now,
                             now if key in sent_keys else prev.get("last_sent")))
        self.db.execute("INSERT INTO rules VALUES (?, ?, ?, ?) ON CONFLICT(rule_id) DO UPDATE SET "
                        "cypher_hash = excluded.cypher_hash, last_ok_run = excluded.last_ok_run",
                        (rule_id, cypher_hash, run_id, run_id))
        self.db.commit()

    def rule_run(self, run_id, rule_id, status, reason=None, count=None, appeared=None, gone=None, excluded=None,
                 truncated=False, duration=None):
        self.db.execute("INSERT OR REPLACE INTO rule_runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (run_id, rule_id, status, reason, count, appeared, gone, excluded, int(bool(truncated)),
                         duration))
        self.db.commit()

    def env_counts(self, run_id, rule_id, counts):
        self.db.executemany("INSERT OR REPLACE INTO env_counts VALUES (?, ?, ?, ?)",
                            [(run_id, rule_id, env, n) for env, n in counts.items()])
        self.db.commit()

    def runs(self, limit=50):
        cols = ["id", "started", "ended", "data_as_of", "scanner_version", "bloodhound_version", "status",
                "config_error"]
        return [dict(zip(cols, row)) for row in
                self.db.execute(f"SELECT {', '.join(cols)} FROM runs ORDER BY id DESC LIMIT ?", (limit,))]

    def rule_runs(self, run_id):
        cols = ["rule_id", "status", "reason", "count", "appeared", "gone", "excluded", "truncated", "duration"]
        return {row[0]: dict(zip(cols, row)) for row in
                self.db.execute(f"SELECT {', '.join(cols)} FROM rule_runs WHERE run_id = ?", (run_id,))}

    def history(self, rule_id, limit=30, environment=None):
        # counts of the last runs that worked, oldest first: the posture curve (of one environment if given;
        # a run where the rule found nothing there counts 0)
        if environment is not None:
            rows = self.db.execute("SELECT r.data_as_of, COALESCE(e.count, 0) FROM rule_runs rr JOIN runs r ON "
                                   "r.id = rr.run_id LEFT JOIN env_counts e ON e.run_id = rr.run_id AND e.rule_id = "
                                   "rr.rule_id AND e.environment = ? WHERE rr.rule_id = ? AND rr.status IN ('ok', "
                                   "'baseline') ORDER BY rr.run_id DESC LIMIT ?",
                                   (environment, rule_id, limit)).fetchall()
            return list(reversed(rows))
        rows = self.db.execute("SELECT r.data_as_of, rr.count FROM rule_runs rr JOIN runs r ON r.id = rr.run_id "
                               "WHERE rr.rule_id = ? AND rr.status IN ('ok', 'baseline') ORDER BY rr.run_id DESC "
                               "LIMIT ?", (rule_id, limit)).fetchall()
        return list(reversed(rows))
