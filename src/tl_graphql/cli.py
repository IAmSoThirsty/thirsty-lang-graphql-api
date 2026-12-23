from __future__ import annotations
import argparse
import asyncio
from contextlib import closing
import json
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time

from graphql import GraphQLError, build_schema, execute_sync, parse, subscribe, validate
from graphql.language.ast import FieldNode, OperationDefinitionNode
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

ROOT=Path(__file__).resolve().parent
CAP=8192


class Refusal(Exception):
    pass


def codec(v):
    return json.dumps(v,sort_keys=True,allow_nan=False,separators=(",",":"))


def unique(entries):
    out={}
    for k,v in entries:
        if k in out:
            raise ValueError
        out[k]=v
    return out


def bad(_):
    raise ValueError


def decode(raw):
    if len(raw)>CAP:
        raise ValueError
    return json.loads(raw,object_pairs_hook=unique,parse_constant=bad)


def document(q, expected=None):
    if type(q) is not str or len(q.encode())>4096:
        raise Refusal("document_limit")
    ast=parse(q,max_tokens=180)
    if len(ast.definitions)!=1 or not isinstance(ast.definitions[0],OperationDefinitionNode):
        raise Refusal("one_operation_required")
    op=ast.definitions[0]
    if (expected and op.operation.value!=expected) or op.directives:
        raise Refusal("operation_not_supported")
    nodes=0
    def walk(sel,depth):
        nonlocal nodes
        if depth>4:
            raise Refusal("selection_limit")
        for x in sel.selections:
            nodes+=1
            if (nodes>24 or not isinstance(x,FieldNode) or x.name.value.startswith("__")
                    or x.alias or x.directives):
                raise Refusal("selection_not_supported")
            if x.selection_set:
                walk(x.selection_set,depth+1)
    walk(op.selection_set,1)
    return ast


class Guard:
    def __init__(self):
        self.exe=shutil.which("thirsty")
        if not self.exe or self.invoke(["--version"])!=b"Thirsty-Lang 0.9.25\n":
            raise Refusal("runtime_mismatch")

    def invoke(self,argv,data=b""):
        try:
            p=subprocess.run([self.exe,*argv],input=data,capture_output=True,timeout=35)
        except (OSError,subprocess.TimeoutExpired) as exc:
            raise Refusal("runtime_unavailable") from exc
        if p.returncode or p.stderr:
            raise Refusal("runtime_refused")
        return p.stdout

    def allowed(self,op,role,active=True):
        if not active:
            return False
        data=codec({"op":op,"role":role,"active":active}).encode()+b"\n"
        return self.invoke(["run","--policy",str(ROOT/"runner.tarl"),"--authority","catalog-fixture",
                            "--max-steps","5000","--max-stdin-bytes","1024","--max-stdout-bytes","1024",
                            str(ROOT/"guard.thirsty")],data)==codec(op).encode()+b"\n"


def connection(path,mode):
    db=sqlite3.connect(path.resolve().as_uri()+"?mode="+mode,uri=True,timeout=2,isolation_level=None)
    db.row_factory=sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def setup(path):
    with closing(connection(path,"rwc")) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("CREATE TABLE IF NOT EXISTS author(id INTEGER PRIMARY KEY,name TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS book(id INTEGER PRIMARY KEY,title TEXT NOT NULL,authorId INTEGER NOT NULL REFERENCES author(id),note TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,bookId INTEGER NOT NULL REFERENCES book(id))")
            db.execute("INSERT OR IGNORE INTO author VALUES (1,'Ada'),(2,'Ben')")
            db.execute("INSERT OR IGNORE INTO book VALUES (1,'Signals',1,'fixture restricted note'),(2,'Archive',1,'fixture restricted note'),(3,'Maps',2,'fixture restricted note')")
            db.commit()
        except BaseException:
            db.rollback();raise


class Catalog:
    def __init__(self,path,guard):
        self.path=path;self.guard=guard
        self.schema=build_schema((ROOT/"catalog.graphql").read_text())
        types=self.schema.type_map
        types["Query"].fields["books"].resolve=self.books
        types["Book"].fields["author"].resolve=self.author
        types["Book"].fields["internalNote"].resolve=self.internal
        types["Mutation"].fields["addBook"].resolve=self.add
        types["Subscription"].fields["bookAdded"].subscribe=self.stream
        types["Subscription"].fields["bookAdded"].resolve=lambda value,info,**_:value

    def permit(self,info,op):
        ctx=info.context
        if not self.guard.allowed(op,ctx["role"],time.monotonic()<ctx["expires"]):
            raise GraphQLError("Authority required")
        # Guard can block on cold startup; check expiry again at the effect boundary.
        if time.monotonic()>=ctx["expires"]:
            raise GraphQLError("Authority expired")

    def read_batch(self,after,limit):
        with closing(connection(self.path,"ro")) as db:
            db.execute("BEGIN")
            books=[dict(r) for r in db.execute("SELECT id,title,authorId,note FROM book WHERE id>? ORDER BY id LIMIT ?",(after,limit))]
            authors={}
            if books:
                ids=sorted({r["authorId"] for r in books})
                authors={r["id"]:dict(r) for r in db.execute("SELECT id,name FROM author WHERE id IN ("+",".join("?"*len(ids))+")",ids)}
            for row in books:
                row["author"]=authors[row["authorId"]]
            db.commit()
            return books,1+bool(books)

    def books(self,_,info,first=10,after=0):
        self.permit(info,"read")
        if type(first) is not int or not 1<=first<=20 or type(after) is not int or after<0:
            raise GraphQLError("Invalid pagination")
        rows,n=self.read_batch(after,first)
        info.context["selects"]+=n
        return rows

    def author(self,row,info):
        return row["author"]

    def internal(self,row,info):
        if "internal" not in info.context["granted"]:
            self.permit(info,"internal"); info.context["granted"].add("internal")
        if time.monotonic()>=info.context["expires"]:
            raise GraphQLError("Authority expired")
        return row["note"]

    def add(self,_,info,title,authorId):
        self.permit(info,"write")
        if not 1<=len(title)<=120 or not title.strip() or any(ord(c)<32 for c in title):
            raise GraphQLError("Invalid title")
        try:
            with closing(connection(self.path,"rw")) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    author=db.execute("SELECT id,name FROM author WHERE id=?",(authorId,)).fetchone()
                    if author is None or time.monotonic()>=info.context["expires"]:
                        raise GraphQLError("Author unavailable or authority expired")
                    ident=db.execute("INSERT INTO book(title,authorId,note) VALUES (?,?,?)",(title.strip(),authorId,"")).lastrowid
                    db.execute("INSERT INTO audit(bookId) VALUES (?)",(ident,))
                    db.commit()
                except BaseException:
                    db.rollback();raise
        except sqlite3.Error as exc:
            raise GraphQLError("Storage error") from exc
        return {"id":ident,"title":title.strip(),"author":dict(author),"note":""}

    async def stream(self,_,info,after=0):
        if type(after) is not int or after<0:
            raise GraphQLError("Invalid subscription cursor")
        ctx=info.context
        cursor=after; expires=min(ctx["expires"],time.monotonic()+20)
        sent=0
        while time.monotonic()<expires and sent<20:
            if not await asyncio.to_thread(self.guard.allowed,"subscribe",ctx["role"],time.monotonic()<expires):
                return
            rows,_=await asyncio.to_thread(self.read_batch,cursor,1)
            if time.monotonic()>=expires:
                return
            if rows:
                cursor=rows[0]["id"]; sent+=1
                yield rows[0]
            await asyncio.sleep(.1)

    @staticmethod
    def context(role,expires=None):
        return {"role":role,"expires":time.monotonic()+300 if expires is None else expires,"granted":set(),"selects":0}

    def query(self,payload,role,expires=None):
        if type(payload) is not dict or not {"query"} <= set(payload) <= {"query","variables"}:
            raise Refusal("invalid_request")
        ast=document(payload["query"])
        operation=ast.definitions[0].operation.value
        if operation=="subscription":
            raise Refusal("use_subscription_socket")
        if operation=="mutation" and len(ast.definitions[0].selection_set.selections)!=1:
            raise Refusal("one_mutation_per_request")
        errors=validate(self.schema,ast,max_errors=5)
        if errors:
            return {"errors":[{"message":"Schema validation failed"}]}
        vars=payload.get("variables")
        if vars is not None and type(vars) is not dict:
            raise Refusal("invalid_variables")
        ctx=self.context(role,expires)
        result=execute_sync(self.schema,ast,context_value=ctx,variable_values=vars,check_sync=True)
        report={"data":result.data,"extensions":{"sql_selects":ctx["selects"]}}
        if result.errors:
            report["errors"]=[{"message":e.message if e.message in
               {"Authority required","Authority expired","Invalid pagination","Invalid title","Storage error",
                "Author unavailable or authority expired"} else "Resolver refused request"} for e in result.errors]
        return report


async def endpoint(catalog,port,ttl):
    reader=secrets.token_urlsafe(24);editor=secrets.token_urlsafe(24)
    async def handler(ws):
        try:
            init=decode(await asyncio.wait_for(ws.recv(),3))
            if type(init) is not dict or init.get("type")!="connection_init":
                await ws.close(4400,"Expected connection_init");return
            p=init.get("payload")
            token=p.get("token") if type(p) is dict else None
            role=None
            if type(token) is str and token.isascii():
                if secrets.compare_digest(token,reader):role="reader"
                if secrets.compare_digest(token,editor):role="editor"
            if role is None:
                await ws.close(4401,"Unauthorized");return
            until=time.monotonic()+ttl
            await ws.send(codec({"type":"connection_ack"}))
            req=decode(await asyncio.wait_for(ws.recv(),3))
            if type(req) is not dict or req.get("type")!="subscribe" or type(req.get("id")) is not str or not 1<=len(req["id"])<=30:
                await ws.close(4400,"Expected subscribe");return
            ident=req["id"];data=req.get("payload")
            if type(data) is not dict or not {"query"}<=set(data)<={"query","variables"}:
                await ws.close(4400,"Invalid request");return
            ast=document(data["query"])
            if ast.definitions[0].operation.value!="subscription":
                out=await asyncio.to_thread(catalog.query,data,role,until)
                await ws.send(codec({"type":"next","id":ident,"payload":out}))
            elif validate(catalog.schema,ast,max_errors=5):
                await ws.send(codec({"type":"error","id":ident,"payload":[{"message":"Schema validation failed"}]}));return
            else:
                if not await asyncio.to_thread(catalog.guard.allowed,"subscribe",role,time.monotonic()<until):
                    raise Refusal("authority_required")
                iterator=await subscribe(catalog.schema,ast,context_value=catalog.context(role,until),
                                         variable_values=data.get("variables"))
                if not hasattr(iterator,"__aiter__"):
                    await ws.send(codec({"type":"error","id":ident,"payload":[{"message":"Invalid subscription"}]}));return
                try:
                    async for item in iterator:
                        if time.monotonic()>=until:
                            break
                        out={"data":item.data}
                        if item.errors:out["errors"]=[{"message":"Resolver refused request"}]
                        await ws.send(codec({"type":"next","id":ident,"payload":out}))
                finally:
                    await iterator.aclose()
            await ws.send(codec({"type":"complete","id":ident}))
        except (ValueError,TypeError,Refusal,GraphQLError,sqlite3.Error,asyncio.TimeoutError,RecursionError):
            await ws.close(4400,"Invalid local request")
        except ConnectionClosed:
            return
    async with serve(handler,"127.0.0.1",port,subprotocols=["graphql-transport-ws"],max_size=CAP,
                     max_queue=4,open_timeout=3) as server:
        print(codec({"port":server.sockets[0].getsockname()[1],"reader_token":reader,"editor_token":editor}),flush=True)
        await server.serve_forever()


def main(argv=None):
    p=argparse.ArgumentParser(description="Governed local catalog GraphQL API")
    p.add_argument("--db",type=Path,required=True)
    p.add_argument("--role",choices=("reader","editor","denied"),default="denied")
    sub=p.add_subparsers(dest="command",required=True)
    sub.add_parser("init");sub.add_parser("query")
    ws=sub.add_parser("serve");ws.add_argument("--port",type=int,default=0);ws.add_argument("--grant-ttl",type=int,default=45)
    args=p.parse_args(argv)
    try:
        guard=Guard()
        if args.command=="init":
            if not guard.allowed("write",args.role):raise Refusal("authority_required")
            setup(args.db);print(codec({"initialized":True}))
        elif args.command=="serve":
            if not 0<=args.port<=65535 or not 8<=args.grant_ttl<=120:raise Refusal("configuration_limit")
            if not guard.allowed("read",args.role):raise Refusal("authority_required")
            asyncio.run(endpoint(Catalog(args.db,guard),args.port,args.grant_ttl))
        else:
            print(codec(Catalog(args.db,guard).query(decode(sys.stdin.buffer.read(CAP+1)),args.role)))
        return 0
    except (ValueError,Refusal,GraphQLError,sqlite3.Error,OSError,RecursionError):
        print(codec({"errors":[{"message":"Local request refused"}]}));return 2
    except KeyboardInterrupt:
        return 0


if __name__=="__main__":
    raise SystemExit(main())
