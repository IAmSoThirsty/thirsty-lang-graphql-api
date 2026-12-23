import hashlib
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from websockets.sync.client import connect

APP=[str(Path(sys.executable).parent/"tl-graphql")] if os.environ.get("GRAPHQL_INSTALLED") else [sys.executable,"-m","tl_graphql.cli"]


class Verify(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.base=Path(cls.temp.name)/"base.db"
        p=subprocess.run([*APP,"--db",str(cls.base),"--role","editor","init"],capture_output=True,timeout=90)
        if p.returncode or p.stderr:
            raise RuntimeError((p.returncode,p.stdout,p.stderr))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"fixture.db"
        self.db.write_bytes(self.base.read_bytes())

    def query(self,q,role="reader",code=0,variables=None):
        data={"query":q}
        if variables is not None:data["variables"]=variables
        p=subprocess.run([*APP,"--db",str(self.db),"--role",role,"query"],input=json.dumps(data).encode(),
                         capture_output=True,timeout=120)
        self.assertEqual((p.returncode,p.stderr),(code,b""),(p.stdout,p.stderr))
        return json.loads(p.stdout)

    def sha(self):
        return hashlib.sha256(self.db.read_bytes()).hexdigest()

    def test_01_query_and_batch(self):
        r=self.query("{ books(first:3) { id title author { name } } }")
        self.assertEqual([p["author"]["name"] for p in r["data"]["books"]],["Ada","Ada","Ben"])
        self.assertEqual(r["extensions"]["sql_selects"],2)
        paged=self.query("{ books(first:1,after:1) { id } }")
        self.assertEqual(paged["data"]["books"],[{"id":2}])

    def test_02_mutation_auth_and_audit(self):
        query='mutation Add($title:String!){addBook(title:$title,authorId:1){id title}}'
        before=self.sha()
        denied=self.query(query,variables={"title":"Rebuilding"})
        self.assertEqual(denied["errors"][0]["message"],"Authority required")
        self.assertEqual(self.sha(),before)
        allowed=self.query(query,"editor",variables={"title":"Rebuilding"})
        self.assertEqual(allowed["data"]["addBook"],{"id":4,"title":"Rebuilding"})
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT bookId FROM audit").fetchone(),(4,))

    def test_03_private_fields(self):
        q="{ books(first:2) { id internalNote } }"
        r=self.query(q)
        self.assertTrue(all(x["internalNote"] is None for x in r["data"]["books"]))
        self.assertEqual(r["errors"][0]["message"],"Authority required")
        actual=self.query(q,"editor")
        self.assertEqual(actual["data"]["books"][0]["internalNote"],"fixture restricted note")

    def test_04_rollback(self):
        with sqlite3.connect(self.db) as db:
            db.execute("DROP TABLE audit")
        before=self.sha()
        failed=self.query('mutation {addBook(title:"Refuse",authorId:1){id}}',"editor")
        self.assertEqual(failed["errors"][0]["message"],"Storage error")
        self.assertEqual(self.sha(),before)

    def test_05_schema_and_bounds(self):
        self.assertEqual(self.query("{books {invalid}}")["errors"][0]["message"],"Schema validation failed")
        self.query("{__schema{types{name}}}",code=2)
        self.query("{ x: books {id} }",code=2)
        self.assertEqual(self.query("{books(first:25){id}}")["errors"][0]["message"],"Invalid pagination")

    def test_06_websocket_subscription_and_expiry(self):
        p=subprocess.Popen([*APP,"--db",str(self.db),"--role","editor","serve","--grant-ttl","12"],
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            ready,_,_=select.select([p.stdout],[],[],80)
            self.assertTrue(ready)
            info=json.loads(p.stdout.readline())
            with connect(f"ws://127.0.0.1:{info['port']}",subprotocols=["graphql-transport-ws"],open_timeout=5) as ws:
                ws.send(json.dumps({"type":"connection_init","payload":{"token":info["reader_token"]}}))
                self.assertEqual(json.loads(ws.recv(timeout=5))["type"],"connection_ack")
                ws.send(json.dumps({"type":"subscribe","id":"1","payload":{"query":"subscription { bookAdded(after:2){id title} }"}}))
                first=json.loads(ws.recv(timeout=16))
                self.assertEqual(first,{"id":"1","type":"next","payload":{"data":{"bookAdded":{"id":3,"title":"Maps"}}}})
                self.assertEqual(json.loads(ws.recv(timeout=24)),{"id":"1","type":"complete"})
        finally:
            p.terminate();p.communicate(timeout=20)


if __name__=="__main__":
    unittest.main(verbosity=2)
