#!/usr/bin/env python3
"""zulip-channel-selftest: exercise `zulip-mcp.py --channel` over real stdio.

T1 (ALWAYS, junk creds, no Zulip calls): the handshake declares the claude/channel capability;
    stdout is PURE JSON-RPC (GAP-2); ping + list queries answered; first stdout object IS the
    initialize response (nothing before it).
T2 (if CHANNEL_TEST_ENV=<env file of a spare test bot> is set): live wake against a REAL Zulip
    server: DM + @-mention wake with measured latency, GAP-4 self-message no-wake, and the
    GAP-1 concurrency hammer (dispatch responses + poll notifications racing one stdout ⇒ assert
    every line is complete JSON-RPC). The ambient ZBUS_ENV must be a DIFFERENT sender identity.

T2, the live part, needs the zbus command line client, a separate project:
https://github.com/mdbook/zbus (set ZBUS to its path if it is not on PATH). T0 and T1 don't use it.
T2 posts real messages to the channel named by CHANNEL_TEST_CHANNEL (default "sandbox").
ZBUS_ENV is zbus's own setting: the path of the env file of the bot it acts as.

SECRET HYGIENE: this driver never READS an env file. The channel subprocess self-sources its
creds via the same `set -a; . "$ZBUS_ENV"; set +a` wrapper an .mcp.json can use, and every
`zbus` call self-sources its own ZBUS_ENV. Only PATHS cross this process. The env file must
define ZULIP_SITE, ZULIP_BOT_EMAIL and ZULIP_BOT_API_KEY.

Run:
  ./zulip-channel-selftest.py                                        # T0 + T1, offline
  CHANNEL_TEST_ENV=./testbot.env ./zulip-channel-selftest.py         # plus T2
"""
import json
import os
import queue
import secrets
import subprocess
import sys
import threading
import time

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "zulip-mcp.py")
ZBUS = os.environ.get("ZBUS", "zbus")
CHANNEL = os.environ.get("CHANNEL_TEST_CHANNEL", "sandbox")
POLL = float(os.environ.get("ZULIP_CHANNEL_POLL", "2"))

_fails = []
def check(name, ok, detail=""):
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"; {detail}" if detail else ""))
    if not ok:
        _fails.append(name)
    return ok


def spawn_channel(env_overrides, use_wrapper):
    """Start the channel subprocess; return (proc, out_q, bad_lines, reader_thread).
    A reader thread parses every stdout line as JSON: a parse failure is a GAP-1/GAP-2
    violation and is recorded in bad_lines."""
    env = dict(os.environ, **env_overrides)
    if use_wrapper:  # exactly how .mcp.json launches it (self-sources $ZBUS_ENV)
        cmd = ["bash", "-c", f'set -a; . "$ZBUS_ENV"; set +a; exec uv run {SCRIPT} --channel']
    else:
        cmd = ["uv", "run", SCRIPT, "--channel"]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, bufsize=1, env=env)
    out_q, bad_lines = queue.Queue(), []

    def reader():
        for raw in proc.stdout:
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            try:
                out_q.put(json.loads(line))            # complete, parseable line
            except Exception:
                bad_lines.append(line)                 # corrupted / non-JSON-RPC on stdout

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    return proc, out_q, bad_lines, t


def send(proc, obj):
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()


def wait_for(out_q, pred, timeout, sink=None):
    """Return the first dequeued object matching pred within timeout, else None. Non-matching
    objects are appended to `sink` if given (so nothing is lost for later assertions)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            obj = out_q.get(timeout=0.2)
        except queue.Empty:
            continue
        if pred(obj):
            return obj
        if sink is not None:
            sink.append(obj)
    return None


def zbus(args, env_path=None):
    env = dict(os.environ)
    if env_path:
        env["ZBUS_ENV"] = env_path
    return subprocess.run([ZBUS, *args], capture_output=True, text=True, env=env)


# --------------------------------------------------------------------------- T0
# Pure unit checks for the opt-in stream-follow surface: narrow construction + kind
# classification. No Zulip, no server subprocess: imports zulip-mcp.py under uv (which resolves
# its inline deps) and calls the two pure helpers directly. Always runs (no test bot needed).
_UNIT_PROBE = '''# /// script
# requires-python = ">=3.11"
# dependencies = ["mcp[cli]==1.30.0"]
# ///
import importlib.util, json, os
spec = importlib.util.spec_from_file_location("zmcp", os.environ["ZMCP_PATH"])
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
print("UNITJSON:" + json.dumps({
    "unset": mod._wake_narrows(""),
    "one": mod._wake_narrows("demo"),
    "hash": mod._wake_narrows("#demo"),
    "multi": mod._wake_narrows("a, b ,, c"),
    "k_dm": mod._wake_kind({"type": "private", "flags": []}),
    "k_mention_stream": mod._wake_kind({"type": "stream", "flags": ["mentioned"]}),
    "k_wildcard": mod._wake_kind({"type": "stream", "flags": ["wildcard_mentioned"]}),
    "k_stream": mod._wake_kind({"type": "stream", "flags": ["read"]}),
    "k_dm_over_mention": mod._wake_kind({"type": "private", "flags": ["mentioned"]}),
    "meta_full": mod._wake_meta(
        {"id": 42, "sender_email": "a@x", "sender_full_name": "Ada X", "sender_id": 7,
         "type": "private", "subject": ""},
        "dm", "self@x"),
    "meta_sparse": mod._wake_meta(
        {"id": 43, "type": "stream", "display_recipient": "chan", "subject": "t"},
        "stream", "self@x"),
}))
'''

def t0_units():
    print("T0: opt-in stream-follow unit checks (narrows + kind; no Zulip, no server spawn)")
    import tempfile
    base = [[{"operator": "is", "operand": "mentioned"}], [{"operator": "is", "operand": "dm"}]]
    ch = lambda s: [{"operator": "channel", "operand": s}]
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(_UNIT_PROBE); probe = f.name
    try:
        r = subprocess.run(["uv", "run", probe], capture_output=True, text=True,
                           env=dict(os.environ, ZMCP_PATH=SCRIPT), timeout=180)
        line = next((l for l in r.stdout.splitlines() if l.startswith("UNITJSON:")), None)
        if not check("T0 probe imported the module under uv", bool(line), (r.stderr or "")[-300:]):
            return
        u = json.loads(line[len("UNITJSON:"):])
        check("(a) ZULIP_CHANNEL_FOLLOW unset ⇒ narrows unchanged (mentions∪dms only)",
              u["unset"] == base, str(u["unset"]))
        check("(b) follow='demo' ⇒ one channel narrow appended", u["one"] == base + [ch("demo")], str(u["one"]))
        check("(b) '#demo' ⇒ bare 'demo' operand (via _chan)", u["hash"] == base + [ch("demo")], str(u["hash"]))
        check("(b) 'a, b ,, c' ⇒ 3 clean narrows, blanks dropped",
              u["multi"] == base + [ch("a"), ch("b"), ch("c")], str(u["multi"]))
        check("kind: private ⇒ dm", u["k_dm"] == "dm", u["k_dm"])
        check("kind: stream + mentioned flag ⇒ mention (mention preferred over stream)",
              u["k_mention_stream"] == "mention", u["k_mention_stream"])
        check("kind: stream + wildcard_mentioned ⇒ mention", u["k_wildcard"] == "mention", u["k_wildcard"])
        check("kind: stream, no mention flag ⇒ stream", u["k_stream"] == "stream", u["k_stream"])
        check("kind: dm outranks mention flag ⇒ dm", u["k_dm_over_mention"] == "dm", u["k_dm_over_mention"])
        # _wake_meta ADDITIVE sender_name/sender_id, `sender` unchanged
        mf = u["meta_full"]
        check("_wake_meta: sender unchanged (still sender_email)", mf["sender"] == "a@x", mf["sender"])
        check("_wake_meta: sender_name new attr == sender_full_name", mf["sender_name"] == "Ada X", mf["sender_name"])
        check("_wake_meta: sender_id new attr, stringified", mf["sender_id"] == "7", mf["sender_id"])
        ms = u["meta_sparse"]
        check("_wake_meta: missing full_name/id ⇒ empty-string attrs (additive, never absent)",
              ms["sender_name"] == "" and ms["sender_id"] == "", str(ms))
        check("_wake_meta: sparse case keeps kind/channel/topic correct",
              ms["kind"] == "stream" and ms["channel"] == "chan" and ms["topic"] == "t", str(ms))
    finally:
        os.remove(probe)


# --------------------------------------------------------------------------- T1
def t1_handshake():
    print("T1: handshake / capability / stdout purity (junk creds, no Zulip calls)")
    proc, out_q, bad, _ = spawn_channel(
        {"ZULIP_SITE": "https://zulip.example.invalid",
         "ZULIP_BOT_EMAIL": "selftest@example.invalid", "ZULIP_BOT_API_KEY": "junk",
         "CHANNEL_DEBUG_LOG": "/tmp/zulip-channel-selftest-t1.log"},
        use_wrapper=False)
    try:
        send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"}})
        r = wait_for(out_q, lambda o: o.get("id") == 1, timeout=90)  # 90s covers a cold uv build
        ok = bool(r)
        check("initialize returns a response", ok, "" if ok else "no response (uv cold-build too slow?)")
        if ok:
            res = r.get("result", {})
            exp = (((res.get("capabilities") or {}).get("experimental")) or {})
            check("declares experimental['claude/channel']", "claude/channel" in exp, str(list(exp)))
            check("serverInfo.name == zulip-channel", (res.get("serverInfo") or {}).get("name") == "zulip-channel")
            check("instructions present", bool(res.get("instructions")))
            check("GAP-2: first stdout object IS the init response (id==1)", r.get("id") == 1)
        # NOT sending notifications/initialized here → poll never starts → zero Zulip calls.
        send(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        r2 = wait_for(out_q, lambda o: o.get("id") == 2, timeout=10)
        check("ping answered {}", bool(r2) and r2.get("result") == {})
        send(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        r3 = wait_for(out_q, lambda o: o.get("id") == 3, timeout=10)
        check("tools/list == [] (one-way channel)", bool(r3) and (r3.get("result") or {}).get("tools") == [])
        time.sleep(0.5)
        check("GAP-2: no non-JSON-RPC line on stdout", not bad, f"{len(bad)} bad line(s): {bad[:2]}")
    finally:
        proc.stdin.close(); proc.terminate()


# --------------------------------------------------------------------------- T2
def _identity(env_path):
    """(user_id, name, email) of the bot behind env_path; via zbus (self-sources), not a file read."""
    who = zbus(["whoami"], env_path).stdout.strip()          # 'name <email> (bot=..) on ..'
    name = who.split()[0] if who else ""
    email = who.split("<", 1)[1].split(">", 1)[0] if "<" in who else ""
    uid = ""
    for line in zbus(["users", email or name], env_path).stdout.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 3 and parts[2].lower() == email.lower():
            uid = parts[0]; break
    return uid, name, email


def t2_live(chan_env):
    print(f"\nT2: live wake against a real server (channel bot env: {chan_env})")
    chan_uid, chan_name, chan_email = _identity(chan_env)
    if not (chan_uid and chan_email):
        check("resolve channel-bot identity", False, f"whoami parse failed (uid={chan_uid!r} email={chan_email!r})")
        return
    print(f"  channel bot = {chan_name} <{chan_email}> id={chan_uid}")
    me_uid, me_name, _ = _identity(os.environ["ZBUS_ENV"])     # ambient sender identity
    print(f"  sender      = {me_name} id={me_uid}")
    check("sender != channel bot (distinct identities)", me_uid != chan_uid)
    zbus(["join", CHANNEL], chan_env)                          # a public channel would wake it without this
    topic = f"selftest-{secrets.token_hex(3)}"
    dbg_log = f"/tmp/zulip-channel-selftest-t2-{secrets.token_hex(3)}.log"
    fault_file = f"/tmp/zulip-channel-fault-{secrets.token_hex(3)}"
    for p in (dbg_log, fault_file):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass

    proc, out_q, bad, _ = spawn_channel(
        {"ZBUS_ENV": chan_env, "CHANNEL_DEBUG_LOG": dbg_log, "CHANNEL_FAULT_FILE": fault_file},
        use_wrapper=True)
    try:
        send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"}})
        if not wait_for(out_q, lambda o: o.get("id") == 1, timeout=90):
            check("channel handshake", False, "no init response"); return
        send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        time.sleep(POLL + 1.5)                                 # let the poll thread ARM at 'newest'

        def is_wake(nonce, kind=None):
            def pred(o):
                if o.get("method") != "notifications/claude/channel":
                    return False
                p = o.get("params", {})
                return nonce in (p.get("content") or "") and (kind is None or p.get("meta", {}).get("kind") == kind)
            return pred

        # (1) DM wake + latency
        n1 = f"WAKE-DM-{secrets.token_hex(4)}"
        t0 = time.monotonic()
        zbus(["dm", chan_uid, n1])                             # as ambient sender
        w1 = wait_for(out_q, is_wake(n1, "dm"), timeout=POLL + 8)
        check("DM wakes the channel (kind=dm)", bool(w1),
              f"{(time.monotonic()-t0):.2f}s latency" if w1 else "no wake emit")

        # (2) @-mention wake
        n2 = f"WAKE-MENTION-{secrets.token_hex(4)}"
        zbus(["say", CHANNEL, topic, f"@**{chan_name}** {n2}"])
        w2 = wait_for(out_q, is_wake(n2, "mention"), timeout=POLL + 8)
        check("@-mention wakes the channel (kind=mention)", bool(w2), "" if w2 else "no wake emit")

        # (3) GAP-4: the channel bot's OWN message must NOT wake it
        n3 = f"SELF-{secrets.token_hex(4)}"
        zbus(["dm", me_uid, n3], chan_env)                    # sent AS the channel bot itself
        w3 = wait_for(out_q, is_wake(n3), timeout=2 * POLL + 3)
        check("GAP-4: own message emits NO wake", w3 is None, "self-wake leaked!" if w3 else "")

        # (4) GAP-1: concurrency hammer: sustained notifications vs a ping storm, one stdout
        stop = threading.Event()
        nonces = []
        def dm_stream():                                       # emit notifications throughout
            while not stop.is_set():
                n = f"HAMMER-{secrets.token_hex(3)}"
                nonces.append(n)
                zbus(["dm", chan_uid, n])
                time.sleep(0.3)
        streamer = threading.Thread(target=dm_stream, daemon=True); streamer.start()
        PINGS = 120
        for i in range(PINGS):                                 # ping storm from the dispatch side
            send(proc, {"jsonrpc": "2.0", "id": 5000 + i, "method": "ping"})
        collected = []
        end = time.monotonic() + 6
        while time.monotonic() < end:                          # drain both streams together
            try:
                collected.append(out_q.get(timeout=0.2))
            except queue.Empty:
                pass
        stop.set(); streamer.join(timeout=2)
        pong = sum(1 for o in collected if 5000 <= (o.get("id") or -1) < 5000 + PINGS)
        notes = sum(1 for o in collected if o.get("method") == "notifications/claude/channel")
        check("GAP-1: every stdout line is complete JSON-RPC under concurrent load", not bad,
              f"{len(bad)} corrupt line(s): {bad[:2]}" if bad else f"{pong} pongs + {notes} notifications interleaved, 0 corrupt")
        check("GAP-1: dispatch responses survived the storm", pong == PINGS, f"{pong}/{PINGS} pongs")
        check("GAP-1: poll notifications interleaved during the storm", notes >= 1, f"{notes} notifications")

        # (5) GAP-3: a transient poll error must NOT kill the wake pipe (poll thread is a
        # daemon: proving survival requires a real wake AFTER recovery, not just a live process).
        open(fault_file, "w").close()                          # fault ON: poll loop raises each tick
        time.sleep(2 * POLL + 1)
        logged = "poll error (continuing)" in (open(dbg_log).read() if os.path.exists(dbg_log) else "")
        check("GAP-3: poll error is logged + swallowed (thread not killed)", logged,
              "" if logged else "no 'poll error (continuing)' in debug log")
        os.remove(fault_file)                                  # fault OFF: recovery
        n5 = f"RECOVER-{secrets.token_hex(4)}"
        zbus(["dm", chan_uid, n5])
        w5 = wait_for(out_q, is_wake(n5), timeout=3 * POLL + 6)
        check("GAP-3: a real DM wakes AFTER recovery (poll thread survived)", bool(w5),
              "" if w5 else "no wake after fault cleared: poll thread died")
        check("GAP-3: still no corrupt stdout through the fault cycle", not bad, f"{len(bad)} bad")

        # (6) STREAM-FOLLOW (opt-in): a SECOND channel proc launched with
        # ZULIP_CHANNEL_FOLLOW=<test channel> must (a) wake kind="stream" on a plain
        # (non-mention) message in that followed stream, and (b) still honor GAP-4: the channel
        # bot's OWN plain post to the followed stream must NOT self-wake (the whole point of the
        # opt-in: a followed stream includes its own posts). Uses the same joined subscription.
        dbg_f = f"/tmp/zulip-channel-selftest-t2f-{secrets.token_hex(3)}.log"
        procf, out_qf, badf, _ = spawn_channel(
            {"ZBUS_ENV": chan_env, "CHANNEL_DEBUG_LOG": dbg_f,
             "ZULIP_CHANNEL_FOLLOW": CHANNEL},
            use_wrapper=True)

        def is_wake_f(nonce, out_q, kind=None):
            def pred(o):
                if o.get("method") != "notifications/claude/channel":
                    return False
                p = o.get("params", {})
                return nonce in (p.get("content") or "") and (kind is None or p.get("meta", {}).get("kind") == kind)
            return pred
        try:
            send(procf, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                         "params": {"protocolVersion": "2025-06-18"}})
            if not wait_for(out_qf, lambda o: o.get("id") == 1, timeout=90):
                check("stream-follow handshake", False, "no init response")
            else:
                send(procf, {"jsonrpc": "2.0", "method": "notifications/initialized"})
                time.sleep(POLL + 1.5)                             # let the follow poll ARM
                # (a) plain (NON-mention) message in the followed stream ⇒ kind="stream" wake
                nf = f"WAKE-STREAM-{secrets.token_hex(4)}"
                zbus(["say", CHANNEL, topic, f"plain followed-stream line {nf}"])
                wf = wait_for(out_qf, is_wake_f(nf, out_qf, "stream"), timeout=POLL + 8)
                check("stream-follow: plain msg in a followed stream wakes (kind=stream)", bool(wf),
                      "" if wf else "no stream wake emit")
                # (b) GAP-4 on the stream path: the bot's OWN plain post must NOT wake it
                nfs = f"SELF-STREAM-{secrets.token_hex(4)}"
                zbus(["say", CHANNEL, topic, f"own followed-stream line {nfs}"], chan_env)
                wfs = wait_for(out_qf, is_wake_f(nfs, out_qf), timeout=2 * POLL + 3)
                check("GAP-4 (stream path): bot's OWN followed-stream post emits NO wake",
                      wfs is None, "self-wake leaked on stream-follow!" if wfs else "")
                check("stream-follow: no corrupt stdout", not badf, f"{len(badf)} bad")
        finally:
            procf.stdin.close(); procf.terminate()
            try:
                os.remove(dbg_f)
            except FileNotFoundError:
                pass
    finally:
        proc.stdin.close(); proc.terminate()
        for p in (dbg_log, fault_file):
            try:
                os.remove(p)
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    t0_units()
    t1_handshake()
    chan_env = os.environ.get("CHANNEL_TEST_ENV")
    if chan_env:
        if not os.environ.get("ZBUS_ENV"):
            print("T2 skipped: ambient ZBUS_ENV (the sender identity) is not set");
        else:
            t2_live(chan_env)
    else:
        print("\nT2 skipped: set CHANNEL_TEST_ENV=<test bot env file> to run the live tests")
    print(f"\n{'FAILED: ' + ', '.join(_fails) if _fails else 'ALL PASS'}")
    sys.exit(1 if _fails else 0)
