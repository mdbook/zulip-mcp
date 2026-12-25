#!/usr/bin/env bash
# zulip-mcp-provisioner-check: prove the dedicated provisioner is correctly SCOPED.
#
# The whole blast-radius argument for giving zulip-mcp its own provisioner rests on one
# claim: Zulip's read-key is owner-scoped, so this account can re-key the handles it
# minted and NOTHING else. That claim is verified in the Zulip source
# (get_bot_api_key -> access_bot_by_id -> can_admin_user, true only for
# bot_owner_id == self.id OR a realm admin), but source-reading is the "shape" rung.
# Only a capability test is sufficient, so this checks the live account.
#
# ⚠️ The NEGATIVE case is the one that proves the bound. A run that only confirms
# "it can read keys for bots it owns" looks identical to a broken-but-permissive
# provisioner (e.g. one accidentally granted realm-admin, which can read EVERY bot's
# key). Both directions, or it proves nothing.
#
# Identity: THIS SCRIPT sources the env file, the calling agent never sees the key.
#
#   ZULIPMCP_PROV_ENV=./provisioner.env ./zulip-mcp-provisioner-check.sh [not-owned-bot-id]
#
# The env file defines ZULIPMCP_PROVISIONER_EMAIL and ZULIPMCP_PROVISIONER_API_KEY.
# ZULIP_SITE (and ZULIPMCP_BOT_DOMAIN, if your bot emails use another domain than the
# site's host name) come from the file or the environment.
#
# Creates one throwaway bot for the positive case and deactivates it afterwards.
set -euo pipefail

ENVF="${ZULIPMCP_PROV_ENV:?set ZULIPMCP_PROV_ENV to the provisioner env file}"
NOT_OURS="${1:-}"
[ -r "$ENVF" ] || { echo "provisioner-check: cannot read $ENVF" >&2; exit 1; }
set -a; . "$ENVF"; set +a
: "${ZULIPMCP_PROVISIONER_EMAIL:?missing ZULIPMCP_PROVISIONER_EMAIL}" \
  "${ZULIPMCP_PROVISIONER_API_KEY:?missing ZULIPMCP_PROVISIONER_API_KEY}"
SITE="${ZULIP_SITE:?set ZULIP_SITE to the address of your Zulip server}"
SITE="${SITE%/}"
SITE_HOST="${SITE#*://}"
SITE_HOST="${SITE_HOST%%/*}"
BOT_DOMAIN="${ZULIPMCP_BOT_DOMAIN:-${SITE_HOST%%:*}}"

# The key reaches curl through a pipe (printf is a shell builtin): anyone on the machine can read a
# command line in the process list.
api() {
  curl -sS -K <(printf 'user = "%s:%s"\n' "$ZULIPMCP_PROVISIONER_EMAIL" "$ZULIPMCP_PROVISIONER_API_KEY") "$@"
}
fails=0
ck() { if [ "$2" = "1" ]; then echo "ok   $1"; else echo "FAIL $1  <- ${3:-}"; fails=$((fails+1)); fi; }

# --- 1. identity shape: non-bot, Member, NOT admin ---------------------------------
me="$(api -G "$SITE/api/v1/users/me")"
read -r isbot role isadmin isowner uid <<<"$(printf '%s' "$me" | python3 -c 'import sys,json
u=json.load(sys.stdin)
print(u.get("is_bot"), u.get("role"), u.get("is_admin"), u.get("is_owner"), u.get("user_id"))')"
ck "authenticates (200)" "$([ -n "$uid" ] && echo 1 || echo 0)" "$(printf '%s' "$me" | head -c 120)"
ck "is NOT a bot (bot endpoints reject bot_type)" "$([ "$isbot" = "False" ] && echo 1 || echo 0)" "is_bot=$isbot"
ck "role is Member 400" "$([ "$role" = "400" ] && echo 1 || echo 0)" "role=$role"
# Load-bearing: a realm admin can read-key ANY bot, which would void the whole point.
ck "is NOT a realm admin" "$([ "$isadmin" = "False" ] && echo 1 || echo 0)" "is_admin=$isadmin"
ck "is NOT a realm owner" "$([ "$isowner" = "False" ] && echo 1 || echo 0)" "is_owner=$isowner"

# --- 2. POSITIVE: can mint, and can read-key what it owns --------------------------
# FIND-OR-CREATE, mirroring what zulip_register itself does. The first version of this
# script always created, and cleanup used DELETE /api/v1/bots/<id>, which DEACTIVATES
# rather than deletes, so the probe's email stayed taken and the *second* run failed
# with "Email is already in use." A check whose stated purpose is re-runnability has to
# survive its own second run.
probe="zulipmcpprov-probe"
probe_email="$probe-bot@$BOT_DOMAIN"
pid="$(api -G "$SITE/api/v1/users" | PROBE="$probe_email" python3 -c 'import sys,json,os
want=os.environ["PROBE"].lower()
for m in json.load(sys.stdin).get("members",[]):
    if (m.get("delivery_email") or m.get("email") or "").lower()==want:
        print(m["user_id"]); break')"

if [ -n "$pid" ]; then
  # Left over from a previous run (deactivated at cleanup). Reactivate so the positive
  # case tests a *live* owned bot; it gets deactivated again below.
  api -X POST "$SITE/api/v1/users/$pid/reactivate" >/dev/null 2>&1 || true
  ck "probe reusable across runs (found existing, id $pid)" 1
else
  created="$(api "$SITE/api/v1/bots" --data-urlencode "full_name=$probe" --data-urlencode "short_name=$probe")"
  pid="$(printf '%s' "$created" | python3 -c 'import sys,json
j=json.load(sys.stdin); print(j.get("user_id","") if j.get("result")=="success" else "")')"
  # The reply to a create holds the new bot's key, so print only the message of a refusal.
  ck "can create a bot (POST /api/v1/bots)" "$([ -n "$pid" ] && echo 1 || echo 0)" \
     "$(printf '%s' "$created" | python3 -c 'import sys,json
j=json.load(sys.stdin); print(j.get("msg") if j.get("result")=="error" else "unexpected reply, not shown")')"
fi

# ⚠️ A skipped rung must FAIL LOUDLY, never vanish from the output. Previously this test
# sat inside `if [ -n "$pid" ]`, so when create failed the positive case silently did not
# run: leaving an output that reads like a near-pass while the capability that matters
# was never exercised.
#
# ⚠️ Never print the reply of a key read, not even a part of it: it holds the key.
if [ -n "$pid" ]; then
  own="$(api -G "$SITE/api/v1/bots/$pid/api_key")"
  ok="$(printf '%s' "$own" | python3 -c 'import sys,json;print("1" if json.load(sys.stdin).get("result")=="success" else "0")')"
  ck "CAN read-key a bot it OWNS" "$ok" "the key read did not succeed (reply not shown)"
else
  ck "CAN read-key a bot it OWNS" 0 "POSITIVE CASE NOT TESTED; no probe bot available"
fi

# --- 3. NEGATIVE: must NOT read-key a bot it does not own (proves the bound) -------
if [ -z "$NOT_OURS" ]; then
  # pick any active bot that is neither the probe we just made nor another one the provisioner
  # owns: reading the key of its own bot works, and would look like a leak
  NOT_OURS="$(api -G "$SITE/api/v1/users" | NOT_PID="${pid:-0}" OWNER="$uid" python3 -c 'import sys,json,os
skip=int(os.environ["NOT_PID"] or 0)
for m in json.load(sys.stdin).get("members",[]):
    if m.get("is_bot") and m.get("is_active") and m["user_id"]!=skip and str(m.get("bot_owner_id"))!=os.environ["OWNER"]:
        print(m["user_id"]); break')"
fi
if [ -n "$NOT_OURS" ]; then
  other="$(api -G "$SITE/api/v1/bots/$NOT_OURS/api_key")"
  refused="$(printf '%s' "$other" | python3 -c 'import sys,json;print("1" if json.load(sys.stdin).get("result")!="success" else "0")')"
  ck "REFUSED read-key for a bot it does NOT own (id $NOT_OURS)" "$refused" \
     "LEAKED a key it should not reach (reply not shown)"
else
  ck "found a not-owned bot to test against" 0 "no candidate bot id"
fi

# --- cleanup: deactivate the probe -------------------------------------------------
[ -n "${pid:-}" ] && api -X DELETE "$SITE/api/v1/bots/$pid" >/dev/null 2>&1 || true

echo
[ "$fails" -eq 0 ] && echo "provisioner-check: PASS; scope is bounded to its own handles" \
  || { echo "provisioner-check: $fails FAILED"; exit 1; }
