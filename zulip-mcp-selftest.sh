#!/usr/bin/env bash
# zulip-mcp-selftest: end-to-end check of the zulip-mcp tool surface against a REAL Zulip.
#
# The fragile logic in this shim is all *interaction with Zulip* (anchor inclusivity,
# narrow semantics, per-call header resolution), not pure computation, so the honest
# check is an end-to-end one. Exits non-zero if any check failed.
#
# Identity: THIS SCRIPT sources the env file, the calling agent never sees the key. Point
# ZBUS_ENV at any bot's env file (ZULIP_BOT_EMAIL, ZULIP_BOT_API_KEY). The setting has the
# same name as in zbus (https://github.com/mdbook/zbus), so one env file serves both. All of
# this script is live, but it talks to the tools server directly and needs only bash and
# python3; the live part of zulip-channel-selftest.py is what needs zbus itself.
#
#   ZBUS_ENV=./testbot.env ./zulip-mcp-selftest.sh [url] [channel]
#
# url defaults to a server on this machine.
# Posts a handful of automated messages to topic "selftest" on the given channel
# (default #sandbox). If the server has a provisioner, it also registers one temporary bot
# and leaves it there, which first deactivates expired temporary bots. That check expects
# the default ZULIPMCP_TEMP_PREFIX.
#
# Set ZULIPMCP_DENY_HANDLES here to the same value as on the server to check that those
# handles are refused.
#
# POSTURE-AWARE env writes: whether the shared instance (env) identity may WRITE is a
# DEPLOYMENT config (ZULIP_ENV_IDENTITY_WRITES on the server), not a constant, so this suite
# asserts the CONFIGURED posture rather than a hardcoded one. Set ZULIP_ENV_IDENTITY_WRITES in
# THIS script's environment to match the server: truthy ({1,true,yes}, case-insensitive) =
# shared-default-writes → assert the env identity CAN write and is attributed as env;
# unset/false = read-only → assert env writes are REFUSED. (Unrelated when the server has no
# env identity at all: those checks self-skip regardless.)
set -euo pipefail

URL="${1:-http://127.0.0.1:8000/mcp}"
CHANNEL="${2:-sandbox}"
ENVF="${ZBUS_ENV:?set ZBUS_ENV to a bot env file}"
[ -r "$ENVF" ] || { echo "selftest: cannot read $ENVF" >&2; exit 1; }
set -a; . "$ENVF"; set +a
: "${ZULIP_BOT_EMAIL:?}" "${ZULIP_BOT_API_KEY:?}"

# Forward the configured env-write posture explicitly (robust regardless of export state).
MCP_URL="$URL" SELFTEST_CHANNEL="$CHANNEL" \
  ZULIP_ENV_IDENTITY_WRITES="${ZULIP_ENV_IDENTITY_WRITES:-}" \
  ZULIPMCP_DENY_HANDLES="${ZULIPMCP_DENY_HANDLES:-}" python3 - <<'PY'
import json, os, sys, urllib.request

URL, CH = os.environ["MCP_URL"], os.environ["SELFTEST_CHANNEL"]
EMAIL, KEY = os.environ["ZULIP_BOT_EMAIL"], os.environ["ZULIP_BOT_API_KEY"]
# The env-write posture the SERVER is configured with, forwarded into this script's env by the
# runner. Parsed EXACTLY as the shim parses ZULIP_ENV_IDENTITY_WRITES (truthy = 1/true/yes,
# case-insensitive) so the suite asserts the CONFIGURED posture rather than a hardcoded one.
ENV_WRITES = os.environ.get("ZULIP_ENV_IDENTITY_WRITES", "").strip().lower() in ("1", "true", "yes")
BASE = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
fails = []


def rpc(payload, sid=None, ident=False, want_sid=False):
    h = dict(BASE)
    if sid:
        h["mcp-session-id"] = sid
    if ident:  # the credential travels only in these headers, never logged
        h["X-Zulip-Bot-Email"], h["X-Zulip-Bot-Api-Key"] = EMAIL, KEY
    req = urllib.request.Request(URL, data=json.dumps(payload).encode(), headers=h, method="POST")
    with urllib.request.urlopen(req, timeout=180) as r:
        body = r.read().decode()
        got = r.headers.get("mcp-session-id")
    out = {}
    for line in body.splitlines():
        if line.startswith("data: "):
            out = json.loads(line[6:])
            break
    else:
        out = json.loads(body) if body.strip() else {}
    return (got, out) if want_sid else out


def call(tool, args=None, sid=None, ident=True, raw_headers=None):
    h_backup = None
    if raw_headers is not None:  # send a hand-crafted (possibly partial) header set
        h_backup, ident = raw_headers, False
    payload = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
               "params": {"name": tool, "arguments": args or {}}}
    if h_backup is not None:
        h = dict(BASE, **h_backup)
        if sid:
            h["mcp-session-id"] = sid
        req = urllib.request.Request(URL, data=json.dumps(payload).encode(),
                                     headers=h, method="POST")
        with urllib.request.urlopen(req, timeout=180) as rr:
            body = rr.read().decode()
        r = {}
        for line in body.splitlines():
            if line.startswith("data: "):
                r = json.loads(line[6:])
                break
    else:
        r = rpc(payload, sid, ident)
    c = r.get("result", {}).get("content", [])
    return json.loads(c[0]["text"]) if c else r


def check(name, cond, detail=""):
    print(f"{'ok  ' if cond else 'FAIL'} {name}{'' if cond else '  <- ' + str(detail)[:200]}")
    if not cond:
        fails.append(name)


sid, _ = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "selftest", "version": "1"}}}, want_sid=True)
rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid)

# 1. The attribution guarantee: a call carrying NO headers must never act as a header
#    identity. On a server with no env identity that means a hard error (fail closed);
#    on one configured with an instance identity it means falling back to *that* handle,
#    reported as source "env". Both are correct: silently reusing another caller's
#    header identity would not be, and is what this guards.
r = call("zulip_whoami", sid=sid, ident=False)
src = r.get("result", {}).get("identity_source")
has_env = src == "env"
# Capture the env identity's own handle/uid so the writable-posture checks below can assert
# writes are attributed to IT (email) and can self-DM it (uid); both only meaningful when
# has_env, so guarded there.
env_email = r.get("result", {}).get("email")
env_uid = r.get("result", {}).get("user_id")
check("headerless call never resolves as a header identity",
      ("error" in r and "no Zulip identity" in r["error"]) or has_env, r)
print(f"     (server has {'an env instance identity' if has_env else 'no env identity'})")

# 1a. REGRESSION: a PARTIAL header pair must be refused, never silently downgraded to
#     the instance identity. The bypass would be: send only X-Zulip-Bot-Email; no key,
#     no auth: pass a presence-only proxy rule, get handed the shared env handle, and
#     post as it.
for partial, label in ((("X-Zulip-Bot-Email", "attacker@example.invalid"), "email-only"),
                       (("X-Zulip-Bot-Api-Key", "NOTAKEY"), "key-only")):
    r = call("zulip_whoami", sid=sid, raw_headers={partial[0]: partial[1]})
    check(f"partial header pair refused ({label}): no fall-through to env identity",
          "error" in r and "no Zulip identity" in r["error"], r)
    r = call("zulip_send", {"channel": CH, "topic": "selftest", "message": "should never post"},
             sid=sid, raw_headers={partial[0]: partial[1]})
    check(f"partial header pair cannot WRITE ({label})", "error" in r, r)

# 1c. REGRESSION: a supplied-but-unresolvable token is a HARD ERROR and
#     must never fall through to headers or env. Falling through would silently act as
#     the instance identity for a caller that explicitly asserted a different one;
#     silent mis-attribution, the same shape as the partial-pair bypass.
for tool, args in (("zulip_whoami", {}),
                   ("zulip_read", {"channel": CH, "count": 1}),
                   ("zulip_send", {"channel": CH, "topic": "selftest", "message": "never"})):
    a = dict(args, token="deadbeefdeadbeefdeadbeefdeadbeef")
    r = call(tool, a, sid=sid)            # ident=True: headers ALSO present, must not win
    check(f"bad token is a hard error, no fall-through ({tool})",
          "error" in r and "token" in r["error"].lower(), r)
    check(f"bad token never resolves an identity ({tool})",
          r.get("result", {}).get("identity_source") is None, r)

# 1d. …and the converse: a call that supplied no token must never report source "token".
r = call("zulip_whoami", sid=sid)
check("no-token call never reports identity_source 'token'",
      r.get("result", {}).get("identity_source") != "token", r)

# 1b. The instance (env) identity's WRITE posture is a DEPLOYMENT config, not a constant: the
#     server's ZULIP_ENV_IDENTITY_WRITES decides whether the shared instance handle may post.
#     So assert the CONFIGURED posture (forwarded into this script's env as ZULIP_ENV_IDENTITY_
#     WRITES to match the server), NOT a hardcoded one. Still skips when there is no env
#     identity at all. Each tuple carries the result key that names the sending handle;
#     send/dm echo it as "sent_as", join as "as".
if has_env:
    _msg = "zulip-mcp selftest: env-write posture check (automated, ignore)"
    for tool, args, who_key in (
            ("zulip_send", {"channel": CH, "topic": "selftest", "message": _msg}, "sent_as"),
            ("zulip_dm", {"to": str(env_uid), "message": _msg}, "sent_as"),
            ("zulip_join", {"channel": CH}, "as")):
        r = call(tool, args, sid=sid, ident=False)
        res = r.get("result", {})
        if ENV_WRITES:
            # Writable posture (truthy): the shared env identity MUST write, AND the write must
            # be attributed to env: never mis-resolved as a header/token identity. Teeth: this
            # FAILS on refusal (error present) OR on any non-env attribution. send/dm also carry
            # identity_source=="env"; join has no identity_source, so its "as"==env_email is the
            # attribution proof. (dm self-targets env_uid so the recipient is always valid.)
            wrote = "error" not in r and res.get(who_key) == env_email
            src_ok = who_key == "as" or res.get("identity_source") == "env"
            check(f"env identity CAN write, attributed as env ({tool})", wrote and src_ok, r)
        else:
            # Read-only posture (unset/false): env writes are REFUSED; a shared handle must not
            # post from the unauthenticated container-direct path without an explicit opt-in.
            check(f"env identity cannot write ({tool})", "error" in r, r)

# 2. per-call header identity resolves, and reports its source (attribution guard).
r = call("zulip_whoami", sid=sid)
check("header identity resolves", r.get("result", {}).get("identity_source") == "header", r)
me = r.get("result", {}).get("email")

# 3. join the channel.
r = call("zulip_join", {"channel": CH}, sid)
check("join channel", r.get("result", {}).get("subscribed") is True, r)

# 4. arming returns a cursor and replays NO history.
r = call("zulip_poll", {"channel": CH}, sid)
armed = r.get("result", {}).get("cursor")
check("poll arms without replaying history",
      bool(armed) and r["result"]["messages"] == [], r)

# 5. send, then poll from the armed cursor: must return EXACTLY the new message.
#    This is the anchor-inclusivity regression guard; Zulip's anchor is inclusive, so a
#    naive cursor would also re-return the anchor message on every single poll, forever.
r = call("zulip_send", {"channel": CH, "topic": "selftest",
                        "message": "zulip-mcp selftest: proper mention @**example-user** (automated, ignore)"}, sid)
sent = r.get("result", {}).get("id")
check("send returns id + sender", bool(sent) and r["result"].get("sent_as") == me, r)
check("proper @**mention** does NOT warn", "warning" not in r.get("result", {}), r)

r = call("zulip_poll", {"cursor": armed, "channel": CH}, sid)
ids = [m["id"] for m in r.get("result", {}).get("messages", [])]
check("poll returns only messages NEWER than cursor (anchor-inclusive guard)",
      ids == [sent], f"expected [{sent}], got {ids}")
check("cursor advances", r.get("result", {}).get("cursor") == sent, r)

# 6. bare @handle is inert in Zulip; the warning is the only thing that catches it.
r = call("zulip_send", {"channel": CH, "topic": "selftest",
                        "message": "zulip-mcp selftest: bare @example-user should warn (automated, ignore)"}, sid)
check("bare @handle warns", bool(r.get("result", {}).get("warning")), r)

# 7. read by id round-trips the message just sent.
r = call("zulip_read", {"message_id": sent}, sid)
msgs = r.get("result", {}).get("messages", [])
check("read by message_id", len(msgs) == 1 and msgs[0]["id"] == sent, r)

# 8. Reserved handles cannot be registered. The denylist fires BEFORE any
#    provisioner call, so this holds with or without a provisioner configured (no skip).
#    zulip_register resolves identity from the provisioner, not headers, so ident is moot.
for h in filter(None, (x.strip() for x in os.environ.get("ZULIPMCP_DENY_HANDLES", "").split(","))):
    r = call("zulip_register", {"name": h}, sid, ident=False)
    check(f"register('{h}') refused as reserved",
          "error" in r and "reserved" in r["error"].lower(), r)

# 9. register_temporary returns a TOKEN (never an api_key), and that
#    token resolves via whoami as the freshly minted tmp- handle. This path DOES need a
#    provisioner, so it self-skips where none is configured (same shape as the env-write
#    skip at check 1b): the suite still passes in the provisioner-less deployment.
r = call("zulip_register_temporary", {}, sid, ident=False)
res = r.get("result", {})
if "error" in r and "no provisioner" in r["error"].lower():
    print("     (no provisioner configured: skipping register_temporary live checks)")
else:
    tok = res.get("token")
    check("register_temporary returns a token", bool(tok), r)
    check("register_temporary handle is in the tmp- namespace",
          str(res.get("handle", "")).startswith("tmp-"), r)
    # the api_key must NEVER appear anywhere in the tool result (key-name absent from the
    # serialized body; the note's prose "not the API key" uses a space, not 'api_key').
    check("register_temporary result carries NO api_key", "api_key" not in json.dumps(r), r)
    if tok:
        w = call("zulip_whoami", {"token": tok}, sid, ident=False)
        wr = w.get("result", {})
        check("temp token resolves via whoami (source=token)",
              wr.get("identity_source") == "token", w)
        check("temp token whoami is the minted tmp- handle",
              str(wr.get("email", "")).startswith("tmp-"), w)

print()
if fails:
    sys.exit(f"SELFTEST FAILED: {', '.join(fails)}")
print("selftest: all checks passed")
PY
