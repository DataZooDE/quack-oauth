"""A stock DuckDB 2.0.1 + stock quack client, run as its own process (one per simulated user).

Reads one JSON command per line on stdin and answers one JSON line on stdout:
  {"op": "attach", "uri": "quack:localhost:1234", "token": "...", "alias": "gw", "heartbeat": 60}
  {"op": "query", "sql": "..."}                       -> {"ok": true, "rows": [[...], ...]}
  {"op": "stream", "sql": "...", "chunk": 2048, "pause_ms": 20, "max_s": 60}
        -> {"ok": bool, "rows": n, "error": str|None, "samples": [[t, rows], ...], "t_error": float|None}
  {"op": "exit"}
Errors come back as {"ok": false, "error": "<DuckDB's message>"}. Nothing is logged.
"""

import json
import sys
import time

import duckdb


def main():
    con = duckdb.connect()
    con.sql("INSTALL quack")
    con.sql("LOAD quack")
    out = sys.stdout
    for line in sys.stdin:
        cmd = json.loads(line)
        op = cmd["op"]
        try:
            if op == "exit":
                out.write(json.dumps({"ok": True}) + "\n")
                out.flush()
                return
            if op == "attach":
                opts = ["TYPE quack"]
                if cmd.get("token") is not None:
                    opts.append("TOKEN " + sql_str(cmd["token"]))
                if cmd.get("heartbeat"):
                    opts.append("heartbeat_timeout %d" % int(cmd["heartbeat"]))
                con.sql(
                    "ATTACH %s AS %s (%s)"
                    % (sql_str(cmd["uri"]), cmd.get("alias", "gw"), ", ".join(opts))
                )
                reply = {"ok": True}
            elif op == "query":
                rows = con.execute(cmd["sql"]).fetchall()
                reply = {"ok": True, "rows": [[None if v is None else str(v) for v in r] for r in rows]}
            elif op == "flood":
                # one session, as many statements as it can push for `seconds`
                n, errors, deadline = 0, 0, time.time() + float(cmd.get("seconds", 5))
                while time.time() < deadline:
                    try:
                        con.execute(cmd["sql"]).fetchall()
                    except Exception:  # noqa: BLE001
                        errors += 1
                    n += 1
                reply = {"ok": True, "statements": n, "errors": errors}
            elif op == "stream":
                reply = stream(con, cmd)
            else:
                reply = {"ok": False, "error": "unknown op"}
        except Exception as ex:  # noqa: BLE001 - the error text is what the tests assert
            reply = {"ok": False, "error": str(ex)}
        out.write(json.dumps(reply) + "\n")
        out.flush()


def stream(con, cmd):
    chunk = int(cmd.get("chunk", 2048))
    pause = float(cmd.get("pause_ms", 0)) / 1000.0
    deadline = time.time() + float(cmd.get("max_s", 60))
    samples = []
    rows = 0
    try:
        cur = con.execute(cmd["sql"])
        while time.time() < deadline:
            batch = cur.fetchmany(chunk)
            if not batch:
                return {"ok": True, "rows": rows, "error": None, "samples": samples, "t_error": None}
            rows += len(batch)
            samples.append([time.time(), rows])
            if pause:
                time.sleep(pause)
        return {"ok": True, "rows": rows, "error": "deadline", "samples": samples, "t_error": None}
    except Exception as ex:  # noqa: BLE001
        return {"ok": False, "rows": rows, "error": str(ex), "samples": samples, "t_error": time.time()}


def sql_str(s):
    return "'" + s.replace("'", "''") + "'"


if __name__ == "__main__":
    main()
