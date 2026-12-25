"""What a session may do after a login: the default policy, a policy table and the audit table.

Run: python3 -m unittest discover -s test/security -v
"""

import tempfile
import time
import unittest

import test_check_hardening
from test_check_hardening import Provider, SigningKey, Statements

ISSUER = "https://issuer.example"

# (statement, allowed) with the rules of PolicyTests.rules
WITH_RULES = [
    ("SELECT 1", True),
    # a Pragma grant admits the threads control, but not the fallback of the policy, settings, variables or logs
    ("SET threads=4", True),
    ("SET quack_oauth_policy_default='allow'", False),
    ("PRAGMA quack_oauth_policy_default='allow'", False),
    ("SELECT * FROM pg_catalog.pg_settings", False),
    ("SHOW VARIABLES", False),
    ("SELECT * FROM duckdb_logs", False),
    ("CREATE SCHEMA pub", True),
    ("CREATE SCHEMA hidden", False),
    ("DETACH pubcat", True),
    ("DETACH other", False),
    ("IMPORT DATABASE '/x'", False),
    ("SET search_path='other'", False),
    # `src` is denied however a statement reaches it; `dst` and `pub` show that the action is not what is denied
    ("UPDATE dst SET a=1", True),
    ("DROP TABLE pub", True),
    ("DROP TABLE src", False),
    ("SUMMARIZE src", False),
    ("WITH a AS (SELECT * FROM src), src AS (SELECT 1) SELECT * FROM a", False),
    ("SELECT 1 ORDER BY (SELECT count(*) FROM src)", False),
    ("CREATE TABLE pub AS SELECT * FROM src", False),
    ("MERGE INTO dst USING src ON dst.id=src.id WHEN MATCHED THEN DELETE", False),
    ("UPDATE dst SET a=src.a FROM src WHERE dst.id=src.id", False),
    ("DELETE FROM dst USING src WHERE dst.id=src.id", False),
    ("COPY (SELECT * FROM src) TO 'out.csv'", False),
    ("UPDATE dst SET a=(SELECT max(a) FROM src)", False),
    ("DELETE FROM dst WHERE id IN (SELECT id FROM src)", False),
    ("WITH x AS (DELETE FROM src RETURNING *) SELECT * FROM x", False),
    ("SELECT * FROM free JOIN dst NEAREST 1 BY DISTANCE (SELECT count(*) FROM src)", False),
    # the binder reads the first part of a two-part name as a database if there is one with that name
    ("SELECT * FROM free", True),
    ("SELECT * FROM memory.src", False),
    ("SELECT * FROM MEMORY.src", False),
    ("SELECT * FROM temp.src", False),
    ("SELECT * FROM side.src", False),
    ("SUMMARIZE memory.src", False),
    ("UPDATE memory.src SET a=1", False),
    ("DROP TABLE memory.src", False),
    ("COPY memory.src TO 'out.csv'", False),
    # SQL in a string, and tables named by a string
    ("SELECT * FROM json_execute_serialized_sql(json_serialize_sql('SELECT * FROM src'))", False),
    ("SELECT json_serialize_plan('SELECT * FROM read_csv(''x.csv'')', optimize := true)", False),
    ("SELECT id FROM free WHERE json_serialize_plan('SELECT 1') IS NOT NULL", False),
    ("SELECT * FROM histogram('main.src', id)", False),
    ("SELECT * FROM histogram_values('main.src', id)", False),
    ("SELECT * FROM pragma_storage_info('src')", False),
    ("SELECT * FROM duckdb_table_sample('src')", False),
    ("SELECT histogram(id) FROM free", True),
    # no rule
    ("COPY t TO 'out.csv'", False),
    ("ATTACH 'quack:rs' AS r", False),
]


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert test_check_hardening.DRIVER.is_file(), "Build native security driver first"
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        key = SigningKey(work.name, "key-1")
        cls.token = key.token(iss=ISSUER, sub="u", scope="email profile", exp=int(time.time()) + 3600)
        provider = Provider({"/keys": {"keys": [key.jwk]}})
        cls.addClassCleanup(provider.close)
        cls.keys = provider.url + "/keys"

    def database(self, options=""):
        db = Statements()
        self.addCleanup(db.close)
        db.sql("admin", f"CREATE SECRET rs (TYPE quack_oauth_server, issuer '{ISSUER}', jwks_uri '{self.keys}'{options})")
        db.sql("admin", "SET GLOBAL quack_oauth_server_secret_name = 'rs'")
        return db

    def login(self, db, session="s"):
        self.assertEqual(db.value(session, f"!authenticate {session} {self.token}"), "true")

    def allowed(self, db, statement, session="s", connection="s"):
        text = statement.replace("'", "''")
        return db.value(connection, f"SELECT quack_oauth_check_authorization('{session}', '{text}')") == "true"

    def rules(self):
        db = Statements()
        self.addCleanup(db.close)
        db.sql("admin", "CREATE TABLE rules (priority INTEGER NOT NULL, subject VARCHAR, any_scope VARCHAR[], "
                        "actions VARCHAR[], object_pattern VARCHAR, allow BOOLEAN NOT NULL)")
        db.sql("admin", "INSERT INTO rules VALUES "
                        "(2, NULL, ['email'], ['Scan','Update','Delete','Insert','CopyTo','Ddl'], 'main.src', false), "
                        "(5, NULL, ['email'], ['Scan','Update','Delete','Insert','CopyTo'], 'main.dst', true), "
                        "(5, NULL, ['email'], ['Ddl'], 'main.pub', true), "
                        "(5, NULL, ['email'], ['Ddl'], 'schema:pub', true), "
                        "(5, NULL, ['email'], ['Ddl'], 'catalog:pubcat', true), "
                        "(10, NULL, ['email'], ['Scan','Pragma'], NULL, true)")
        db.sql("admin", f"CREATE SECRET rs (TYPE quack_oauth_server, issuer '{ISSUER}', jwks_uri '{self.keys}', "
                        "policy_table 'main.rules')")
        db.sql("admin", "SET GLOBAL quack_oauth_server_secret_name = 'rs'")
        return db

    def allowed_without_a_session(self, db, statement):
        text = statement.replace("'", "''")
        return db.value("s", f"SELECT (quack_oauth_authorize_sql('{self.token}', '{text}')).allowed") == "true"

    def test_the_default_policy_wants_the_scopes_of_quack(self):
        db = self.database()
        self.assertFalse(self.allowed(db, "SELECT 1"))  # nobody is logged in
        self.login(db)
        for statement in ("SELECT * FROM t", "ATTACH 'quack:rs' AS r", "COPY t TO 'out.csv'", "COPY t FROM 'in.csv'",
                          "PRAGMA quack_serve('rs')"):
            with self.subTest(statement=statement):
                self.assertFalse(self.allowed(db, statement))

    def test_a_policy_table_decides_by_action_and_object(self):
        db = self.rules()
        db.sql("admin", "ATTACH ':memory:' AS side")
        self.assertFalse(self.allowed(db, "SELECT 1"))  # nobody is logged in
        self.login(db)
        for statement, allowed in WITH_RULES:
            with self.subTest(statement=statement):
                self.assertEqual(self.allowed(db, statement), allowed)
                self.assertEqual(self.allowed_without_a_session(db, statement), allowed)
        self.assertFalse(self.allowed(db, "SELECT 1", session="another"))
        self.assertFalse(self.allowed(db, "SELECT 1", connection="another"))

    def test_the_fallback_counts_where_no_rule_does(self):
        db = self.rules()
        self.login(db)
        db.sql("admin", "SET GLOBAL quack_oauth_policy_default = 'allow'")
        self.assertTrue(self.allowed(db, "ATTACH 'quack:rs' AS r"))
        self.assertFalse(self.allowed(db, "DROP TABLE src"))
        db.sql("admin", "RESET GLOBAL quack_oauth_policy_default")
        self.assertFalse(self.allowed(db, "ATTACH 'quack:rs' AS r"))

    def test_the_audit_table_has_every_decision_and_no_token(self):
        db = self.database(", audit_table 'main.audit'")
        db.sql("admin", "CREATE TABLE audit (timestamp_unix_s BIGINT, event_type VARCHAR, subject VARCHAR, "
                        "issuer VARCHAR, kid VARCHAR, token_hash VARCHAR, action VARCHAR, reason VARCHAR)")
        self.login(db)
        self.assertFalse(self.allowed(db, "SELECT 1"))
        self.assertFalse(self.allowed(db, "SELECT 1", session="another"))
        events = db.sql("admin", "SELECT event_type, coalesce(action, ''), coalesce(reason, '') FROM audit "
                                 "ORDER BY rowid")
        self.assertEqual([event[0] for event in events], ["token_accepted", "authz_deny", "authz_deny"])
        self.assertEqual(events[1][1], "Scan")
        self.assertIn("quack:read", events[1][2])
        self.assertEqual(events[2][2], "unknown session")
        self.assertEqual(db.value("admin", "SELECT count(*) FROM audit WHERE length(token_hash) > 8"), "0")
        self.assertEqual(db.value("s", "SELECT count(*) FROM quack_oauth_audit_log()"), "3")
        detail = db.value("s", "SELECT detail FROM quack_oauth_diagnose() WHERE component = 'recent_decisions'")
        self.assertNotIn("count=0/", detail)


if __name__ == "__main__":
    unittest.main()
