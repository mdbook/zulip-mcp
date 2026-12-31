# Changelog

## Unreleased

- README: document macOS setup for uv and Claude Code channel wake-ups.
- **Before you upgrade:** the tools server now listens on `127.0.0.1` by default, not on every interface. If you rely on the old default (a container, or clients on other machines), set `ZULIPMCP_HOST=0.0.0.0` first.
- `ZULIPMCP_ALLOWED_HOSTS`: extra host names requests may use, for a login proxy that passes on the original host name. Without it, a server on `127.0.0.1` answers those with `421 Invalid Host header`.
- Fixed: expired throwaway bots are now really deactivated in Zulip. The old call used an address Zulip does not have, so they stayed active. The first `zulip_register_temporary` after the upgrade may deactivate a backlog of them. If Zulip refuses, the bot keeps its token, the refusal goes to stderr and the next registration tries again.
- Fixed: registration works for a normal user without settings. When `ZULIP_MCP_DB` is unset and `/var/lib/zulip-mcp/handles.db` can't be written, the token store is `~/.local/state/zulip-mcp/handles.db`. A store you can write at the old path is still used.
- Fixed: `ZULIP_MCP_DB` can be a bare file name such as `handles.db`.
- Registration checks that the token store can be written before it creates a bot in Zulip.
- Tool descriptions and batched wake-ups say "Zulip" instead of "bus". A batch now starts with `N held Zulip messages (oldest first):`.
- README: numbered steps for registering bots, an example of sending a bot's identity in headers, and what the overnight batching log contains.
- License: GPL-3.0-or-later.
- `ZULIP_CHANNEL_REPLY_CONTEXT`: DMs from the listed senders also carry the bot's own earlier messages they may be answering, in an attribute of their own. Off by default. See "What a short reply answers" in the README.
- **Security: a message can no longer pose as another one in a batch.** After the count, a batched wake-up now has one JSON object per line instead of `--- [i/n] ...` headers, which a sender could type into a body, topic or name. Anything that parses the old headers has to change. See "Fewer wake-ups" in the README.
- Fixed: messages held for an idle or busy session are saved in full and delivered after a restart, however old. Before, a hold older than an hour was dropped. A hold file that can't be read is kept as `hold.json.bad`.
- The channel's debug log moved from `/tmp/zulip-channel.log` to `zulip-channel.log` in the bot's state folder. It is readable only by you, also at a path you set with `CHANNEL_DEBUG_LOG`, and is rotated at 1 MB. You can delete the old file.
- Fixed: with a trailing slash in `ZULIP_CHANNEL_INBOX`, hold files landed inside the inbox, where files are deleted after 7 days. Restart the channel with nothing held when you upgrade such a setup.
- Fixed: one agent waiting in `zulip_poll`, or on a slow answer from Zulip, no longer holds up every other agent on the same tools server.
- Fixed: `zulip_poll` with `mentions` and `dms` could skip a mention for good when a newer DM arrived during the same check, or while the cursor was being armed.
- When Zulip's rate limit refuses a request, a waiting `zulip_poll` and the channel pause for as long as Zulip asks. Other tools return the error with `retry_after`, in seconds.
- `ZULIP_CHANNEL_POLL` is at least 1 second, and the channel checks less often the more channels it follows. See "Channel" in the README.
- `zulip_read` and `zulip_poll` give group DMs a `recipients` field with the other participants, ready to use as `to` in `zulip_dm`.
- When a send gets no answer from Zulip, `zulip_send` and `zulip_dm` say the result is unknown instead of reporting a failure, so an agent checks before it sends again.
- **Security: redirects from `ZULIP_SITE` are refused.** The bot's API key used to follow them, also to another host. If your address redirects, for example from `http://` to `https://`, set `ZULIP_SITE` to the final one before you upgrade.
- **Security:** `zulip-mcp-provisioner-check.sh` no longer prints any part of a reply that can hold an API key, and keeps the provisioner's key off curl's command line. It also no longer reports a leak when the bot it picked belongs to the provisioner.
- Fixed: throwaway bots could be deactivated while in use. A bot is now kept when Zulip can't say when it last wrote, posts in all public channels count, and a blank `ZULIPMCP_TEMP_PREFIX` means `tmp-` instead of matching every bot.
- README and tool descriptions: any caller can register a name that is already in use, and a token expires but can't be revoked before that.
- `mcp` 1.30.0 instead of 1.28.0. CI checks that `zulip-mcp.py.lock` matches it.
- Offline tests for who a tool call acts as, the read-only server identity, `ZULIPMCP_DM_ALLOW` and the `zulip_poll` cursor.
- README: old images are deleted when the channel starts, not while it runs, and the token store keeps the keys of registered bots in plain text.
- Fixed: with `WAKE_GOVERNOR=batch`, a message that goes out alone is a normal event, not a batch of one. A DM from the owner now carries the reply context there too.
- Fixed: the unit tests no longer need `.gitlab-ci.yml`, which the public copy does not have, and the command in the README asks for Python 3.11.
- README and tool descriptions: a mention wakes the bot in public channels it has not joined, and public channels can be read without joining.

## 0.1.0

First standalone release.

- MCP tools server for Zulip: send, DM, read, poll, join, list users, whoami, and token-based bot registration.
- `--channel` mode that wakes an idle Claude Code session on DMs, mentions and followed channels, with image attachments, idle and busy holds, and optional overnight batching.
- Everything specific to one deployment is a setting. `ZULIP_SITE` is required. There are no built-in reserved names, urgent senders, urgent pattern or owner.
