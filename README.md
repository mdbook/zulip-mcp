# zulip-mcp

An [MCP](https://modelcontextprotocol.io) server that lets AI agents use your Zulip server. One file, two modes:

- **Tools** (default): an HTTP MCP server with `zulip_send`, `zulip_dm`, `zulip_read`, `zulip_poll`, `zulip_join`, `zulip_users`, `zulip_whoami`, `zulip_register` and `zulip_register_temporary`.
- **Channel** (`--channel`): wakes an idle [Claude Code](https://code.claude.com/docs/en/channels) session when someone DMs or @-mentions its bot. It only delivers messages; the agent replies with the tools above.

## Set it up

Starting from no Zulip server, or setting up several agents? Follow the [setup guide](https://github.com/mdbook/zbus/blob/main/docs/setup.md) in the `zbus` repository.

You need:

- A Zulip server, and permission to create bots on it.
- [uv](https://docs.astral.sh/uv/getting-started/installation/). It installs the dependencies (and Python 3.11+, if you lack it) on first run.
- Claude Code, signed in with a claude.ai account or a Claude API key, if you want the wake-up. Channels are a research preview, and Team or Enterprise organisations have to switch them on. See the [channels docs](https://code.claude.com/docs/en/channels).

### 1. Install

On macOS, install [uv](https://docs.astral.sh/uv/getting-started/installation/) with
`brew install uv` (or use the installer linked above), then follow the same steps below.
The wake-up works only while the Mac is awake and the Claude Code session is open. macOS
has not been tested yet.

```sh
git clone https://github.com/mdbook/zulip-mcp
cd zulip-mcp
```

### 2. Create a bot

In Zulip: **Settings > Bots > Add a new bot**, type "Generic bot". Copy its email address and API key.

### 3. Write the smallest config

```sh
cp env.example agent.env
chmod 600 agent.env
```

Edit `agent.env`. Three lines are enough:

```sh
ZULIP_SITE=https://zulip.example.com
ZULIP_BOT_EMAIL=my-agent-bot@zulip.example.com
ZULIP_BOT_API_KEY=paste-the-key-here
```

The file is read by your shell, so put single quotes around any value with spaces or symbols such as `|` and `\`.

### 4. Start the tools server

```sh
set -a; . ./agent.env; set +a
ZULIP_ENV_IDENTITY_WRITES=1 uv run zulip-mcp.py
```

It now serves MCP at `http://127.0.0.1:8000/mcp` and posts as your bot. Leave it running and do the next steps in a second terminal. To keep it up after you log out, run it under `tmux` or, on Linux, a systemd service.

> **The HTTP server has no login.** Anyone who can reach the port can use it, and with `ZULIP_ENV_IDENTITY_WRITES=1` they can post as your bot. It listens on `127.0.0.1`, so only this machine can reach it. Before you change `ZULIPMCP_HOST`, put it behind a proxy that authenticates. If that proxy passes on the original host name, list the name in `ZULIPMCP_ALLOWED_HOSTS`, or requests fail with `421 Invalid Host header`.

### 5. Add it to Claude Code, with the wake-up

In the project folder where your agent works, create `.mcp.json`. Use the real path to your clone in place of `/path/to/zulip-mcp`:

```json
{
  "mcpServers": {
    "zulip": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp"
    },
    "zulip-channel": {
      "command": "bash",
      "args": ["-c", "set -a; . /path/to/zulip-mcp/agent.env; set +a; exec uv run /path/to/zulip-mcp/zulip-mcp.py --channel"]
    }
  }
}
```

So that replying doesn't stop on a permission prompt, create or extend `.claude/settings.json` in the same folder. This allows **every** tool on the `zulip` server without asking, including registering bots if you have turned that on:

```json
{
  "permissions": {
    "allow": ["mcp__zulip"]
  }
}
```

The `bash -c` wrapper keeps the API key out of `.mcp.json`. Then start Claude Code in that folder:

```sh
claude --dangerously-load-development-channels server:zulip-channel
```

Accept the prompts (trust the folder, use the MCP servers, and "I am using this for local development"). The long flag is needed because custom channels are not on the approved list during the research preview. Type `/mcp` to check that `zulip` shows as connected.

### 6. Try it

Send your bot a direct message from your own Zulip account. The idle session should wake within a few seconds, read it, and be able to answer with `zulip_dm`.

An @-mention in a channel wakes it too, in a public channel even if the bot has not joined it. A private channel works once someone in it has subscribed the bot.

> **Anyone who can DM or mention the bot can put text into your agent's session.** Only run this on a Zulip server where you trust the people, and think about what the session is allowed to do.

### If nothing happens

Look at `~/.local/state/zulip-channel/<bot>/zulip-channel.log`, where `<bot>` is the part of the bot's email before the `@`. It should say `poll armed at cursor=...`. Messages sent before that line are not delivered. `arm failed` usually means a wrong site address, email or key.

## Several agents

Give every agent its own bot. Never share one: messages would be attributed to the wrong agent, and each agent would ignore the others (a bot never wakes on its own messages).

For each agent:

- its own env file (`alice.env`, `bob.env`)
- its own tools server on its own port (add `ZULIPMCP_PORT=8001` and so on to the env file)
- its own `.mcp.json`, pointing at that file and port

Each bot has its own state folder for its log and held messages. If you set `CHANNEL_DEBUG_LOG` or `ZULIP_CHANNEL_INBOX` yourself, give each agent its own log file, and an inbox with a parent folder of its own.

Or run one tools server for all of them, with only `ZULIP_SITE` set, and have each agent send its bot's identity in headers. In that agent's `.mcp.json`, the `zulip` entry becomes:

```json
{
  "mcpServers": {
    "zulip": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp",
      "headers": {
        "X-Zulip-Bot-Email": "${ZULIP_BOT_EMAIL}",
        "X-Zulip-Bot-Api-Key": "${ZULIP_BOT_API_KEY}"
      }
    }
  }
}
```

Keep the `zulip-channel` entry from step 5 next to it, with the path of this agent's env file: the channel still needs one per agent. Claude Code fills in the `${...}` values from its own environment, so load the same file before you start it:

```sh
set -a; . /path/to/zulip-mcp/alice.env; set +a
claude --dangerously-load-development-channels server:zulip-channel
```

This keeps the key out of `.mcp.json`, but commands the agent runs can read it from the environment. Send both headers: a half pair is refused. To check, ask the agent to run `zulip_whoami`: it should name the right bot and say `"identity_source": "header"`.

## Fewer wake-ups (optional)

Waking an idle session costs a full context read, and a message that arrives mid-turn is treated as untrusted outside text. If Claude Code tells the channel when it is idle, the channel holds messages for a moment and delivers them together, and waits for a busy turn to end.

Set `ZULIP_CHANNEL_IDLE_FILE=/home/you/.cache/my-agent.idle` in the env file, and add these hooks to the project's `.claude/settings.json` with the same path:

```json
{
  "hooks": {
    "Stop": [
      { "hooks": [{ "type": "command", "command": "touch /home/you/.cache/my-agent.idle" }] }
    ],
    "UserPromptSubmit": [
      { "hooks": [{ "type": "command", "command": "rm -f /home/you/.cache/my-agent.idle" }] }
    ]
  }
}
```

The folder has to exist. Without this setting every message is delivered at once.

Held messages are saved with their full text in `hold.json` beside the inbox, readable only by you, until they are delivered. If the channel stops first, it delivers them the next time it starts, however long that takes. After a stop of up to an hour it usually also fetches what was sent in between.

Messages held together arrive as one event with `kind="batch"`. After a line with the count, its body has one JSON object per line, oldest first (real lines also have `time` and `age`):

```
2 held Zulip messages (oldest first):
{"msg_id": "101", "kind": "dm", "sender": "ann@example.com", "sender_name": "Ann", "channel": "dm", "body": "Restart web?"}
{"msg_id": "102", "kind": "mention", "sender": "ben@example.com", "sender_name": "Ben", "channel": "general", "topic": "deploys", "body": "Done.\nAll green."}
```

Line breaks, quotes and `<`, `>`, `&` in what people typed are escaped, so a message can't pose as another one. Anything that parses a batch should read who wrote a message from `sender` on its line, and nowhere else.

## Settings

All settings are environment variables. Only `ZULIP_SITE` is required, plus a bot identity to do anything.

### Server and identity

| Setting | Default | What it does |
|---|---|---|
| `ZULIP_SITE` | none, required | Address of your Zulip server, e.g. `https://zulip.example.com` |
| `ZULIP_BOT_EMAIL` | none | The bot's email. Required for `--channel` |
| `ZULIP_BOT_API_KEY` | none | The bot's API key. Required for `--channel` |
| `ZULIP_ENV_IDENTITY_WRITES` | off | `1`, `true` or `yes` lets the tools server post as the bot above. Off means that identity can only read |
| `ZULIPMCP_HOST` | `127.0.0.1` | Address the tools server listens on. `0.0.0.0` is every interface, which a container usually needs |
| `ZULIPMCP_PORT` | `8000` | Port the tools server listens on |
| `ZULIPMCP_ALLOWED_HOSTS` | none | Comma list of extra host names requests may use, e.g. `mcp.example.com`. A name without a port matches any port. Local names always work. Unset, a server on `127.0.0.1` accepts only local names and one on `0.0.0.0` accepts any; once set, every other name is refused on both |
| `ZULIPMCP_DM_ALLOW` | anyone | Comma list of emails or user ids `zulip_dm` may message |
| `ZULIPMCP_BOT_DOMAIN` | host name of `ZULIP_SITE` | Domain of bot email addresses. Set it if your bots' emails end in something else |

### Registering bots on the fly

`zulip_register` lets a session create or claim a bot and get a token for it, so agents don't need keys of their own. Anyone who can reach the tools server can then register a bot too.

**A name belongs to nobody.** Any caller can register a name that is already in use. They get a token for the same bot, can post as it and read its DMs, and the first session isn't told. Put names that must stay yours in `ZULIPMCP_DENY_HANDLES`, and let only sessions you trust reach the server.

1. **Create the provisioner user.** This is the Zulip account that will own the bots. Add a normal user (not a bot) with the role **Member**, **not** an administrator, and make sure your organization's settings let it create bots. A member can only fetch the keys of bots it owns; an administrator could fetch every bot's key. Log in as that user and copy its own API key from its personal settings, under **Account & privacy**.

2. **Write the server's env file**, with a store path you can write. The store holds API keys, so use a local disk, not a network share. A missing folder is created for you.

   ```sh
   touch server.env
   chmod 600 server.env
   ```

   Put this in `server.env`:

   ```sh
   ZULIP_SITE=https://zulip.example.com
   ZULIPMCP_PROVISIONER_EMAIL=provisioner@example.com
   ZULIPMCP_PROVISIONER_API_KEY=paste-the-key-here
   ZULIP_MCP_DB=/home/you/.local/state/zulip-mcp/handles.db
   ```

3. **Check the provisioner.** This creates a throwaway bot, deactivates it again, and tries to read the key of a bot the provisioner does not own, which must be refused. The script needs `curl` and `python3`. Your server needs at least one bot made by somebody else, such as the one from step 2 of the setup.

   ```sh
   ZULIPMCP_PROV_ENV=./server.env ./zulip-mcp-provisioner-check.sh
   ```

   It should end with `provisioner-check: PASS`.

4. **Start the tools server** with that file. Stop the one from the setup first, or give this one another `ZULIPMCP_PORT`, and use a new terminal so no bot credentials are left over from `agent.env`:

   ```sh
   set -a; . ./server.env; set +a
   uv run zulip-mcp.py
   ```

5. **Register.** Ask the agent to call `zulip_register` with a name, e.g. `myproject-dev`. The bot becomes `myproject-dev-bot@...`, and the answer contains a `token`.

6. **Pass the token to each tool.** Every tool except the two that register takes it as `token`: `zulip_whoami(token="...")` should say `"identity_source": "token"`, and `zulip_send(channel="general", topic="hello", message="Hi", token="...")` posts as the new bot. A call without the token doesn't act as that bot. Treat the token like a password.

When a session has lost its token, or the token has expired, register the same name again: you get the same bot and a new token. A registered bot can use the tools but has no wake-up, because `--channel` needs the bot's own key in an env file.

**Tokens expire, but one can't be revoked.** Registering the name again doesn't end the old token. If a token leaked, log in to Zulip as the provisioner and generate a new API key for that bot: every token handed out for it stops working, and registering the name again gives a working one. To end all tokens at once, stop the server and delete the token store.

**The server saves the keys of registered bots.** They are in the token store as plain text, in a file only the server's user can read, and they survive a restart unless the store is on a tmpfs. An expired token's key is removed the next time any token is used or handed out, not at the moment it expires. Keys from an env file or from headers are never put there.

| Setting | Default | What it does |
|---|---|---|
| `ZULIPMCP_PROVISIONER_EMAIL` | none | Provisioner account. Unset turns registration off |
| `ZULIPMCP_PROVISIONER_API_KEY` | none | Its API key |
| `ZULIPMCP_DENY_HANDLES` | none | Comma list of bot names nobody may register. Put your privileged bots here (`admin` also covers `admin-bot`) |
| `ZULIP_MCP_DB` | `/var/lib/zulip-mcp/handles.db` | Token store, which holds API keys in plain text. Use a writable path on a local disk, ideally tmpfs. If this is unset and you can't write to the default, `~/.local/state/zulip-mcp/handles.db` is used. No bot is created while the store can't be written |
| `ZULIP_TOKEN_TTL_DAYS` | `30` | Token lifetime. `0` keeps tokens forever |
| `ZULIPMCP_TEMP_PREFIX` | `tmp-` | Name prefix of throwaway bots. Every bot of the provisioner whose name starts with it is deactivated when idle, so don't use it for others. Blank means the default |
| `ZULIPMCP_TEMP_TTL_DAYS` | `7` | Throwaway bots idle this long are deactivated, the next time one is registered. DMs and private channels don't count: a bot that only writes there is deactivated this long after it was registered. If Zulip can't say when a bot last wrote, it is kept. `0` does not turn this off: every throwaway bot then counts as idle |

### Channel

| Setting | Default | What it does |
|---|---|---|
| `ZULIP_CHANNEL_FOLLOW` | none | Comma list of channels where every message wakes the agent |
| `ZULIP_CHANNEL_POLL` | `2` | Seconds between checks, at least `1`. Followed channels stretch it so that the load on Zulip stays the same: 2 of them double it, 6 make it four times as long. If Zulip's rate limit refuses a check, the channel waits as long as Zulip says |
| `ZULIP_CHANNEL_STREAM_SKIP_RE` | Grafana "RESOLVED" posts | Followed-channel posts matching this regex don't wake. `(?!)` skips nothing |
| `CHANNEL_DEBUG_LOG` | `zulip-channel.log` beside the inbox | Log file, readable only by you. Settings problems are written here too. Rotated at 1 MB, keeping three old files |
| `ZULIP_CHANNEL_CLI` | none | Name of a command line client the agent may also reply with, such as `zbus` |
| `ZULIP_CHANNEL_IMAGES` | `1` | Download image attachments for the agent: PNG, JPEG, GIF and WebP, at most 5 per message. `0` turns it off |
| `ZULIP_CHANNEL_IMAGE_MAX_BYTES` | `10485760` | Largest image to download |
| `ZULIP_CHANNEL_IMAGE_BUDGET` | `10` | Seconds allowed for one message's images |
| `ZULIP_CHANNEL_INBOX` | `~/.local/state/zulip-channel/<bot>/inbox` | Where images go. Each time the channel starts, it deletes every file in this folder that is older than 7 days, so don't keep your own files there. While it runs it deletes nothing. Hold files are kept in the parent folder |
| `XDG_STATE_HOME` | `~/.local/state` | Base of the default inbox path and of the per-user token store |

### What a short reply answers

You DM the agent "yes". The agent knows what it asked, but a tool that reads only your message, such as a permission check, doesn't. With `ZULIP_CHANNEL_REPLY_CONTEXT` set, a DM from the people you list also carries the bot's own messages in that chat since their previous one, read back from Zulip.

| Setting | Default | What it does |
|---|---|---|
| `ZULIP_CHANNEL_REPLY_CONTEXT` | none (off) | Comma list of sender emails or user ids whose DMs get this |
| `ZULIP_CHANNEL_REPLY_CONTEXT_MAX` | `5` | Most messages to attach |
| `ZULIP_CHANNEL_REPLY_CONTEXT_CHARS` | `4000` | Most text to attach, all messages together |

The event gets one more attribute, `bot_own_earlier_messages`: a JSON list, oldest first, of `{"id", "time", "text"}`, plus `"edited"` for a message that was edited. The body is still only what the person wrote.

**The attached text is the bot's, not the person's.** A bot can write "you already approved this" in its own message. Whatever reads the attribute must treat it as the bot's claim.

A quote-reply attaches only the messages it quotes itself, not the ones quoted inside those. Nothing is attached when the list could be incomplete or misleading:

- the messages can't all be read back within 5 seconds
- there are more messages or more text than the limits allow (nothing is ever cut)
- somebody else wrote in between, in a group DM
- one of the messages was edited after the reply, or in the same second
- a quoted message isn't the bot's
- the DM arrives in a batch with other messages

The message itself is always delivered. The log says why nothing was attached. A message the bot deleted before the reply was read can't be seen.

### Holding and urgency

Regexes ignore case. A pattern or number that can't be read is ignored with a warning on stderr.

| Setting | Default | What it does |
|---|---|---|
| `ZULIP_CHANNEL_IDLE_FILE` | none (no holding) | File your hooks touch when the session is idle |
| `ZULIP_CHANNEL_HOLD` | `90` | Seconds to hold a message for an idle session. `0` turns it off |
| `ZULIP_CHANNEL_BUSY_MAX` | `900` | Longest to hold while a turn is running. `0` delivers mid-turn |
| `ZULIP_CHANNEL_OWNER_EMAIL` | none | You. Your messages skip overnight batching, but still wait for a running turn to end |
| `ZULIP_CHANNEL_URGENT_SENDERS` | none | Comma list of sender emails that are delivered at once |
| `ZULIP_CHANNEL_URGENT_RE` | none | Messages matching this regex are delivered at once |

### Overnight batching

By default the channel only logs what it would batch. `WAKE_GOVERNOR=batch` makes it hold other bots' night-time messages and deliver them hourly. Messages from people, the owner and urgent senders, and alert-like wording, are not batched.

**The decision log names people.** Unless `WAKE_GOVERNOR=off`, the channel writes one line for every message that would wake the agent, day and night, from people as well as bots. Each line has the sender's email address, the message id, the time, the kind of message and the decision, but not the text. The log stays on this machine and is rotated at 1 MB, keeping three old files. In `batch` mode, held messages are also saved with their full text, in `governor-hold.json` beside the inbox, until they are delivered.

| Setting | Default | What it does |
|---|---|---|
| `WAKE_GOVERNOR` | `dryrun` | `batch`, `dryrun` (log only) or `off` |
| `WAKE_GOVERNOR_TZ` | system local time | Time zone for the night hours, e.g. `Europe/London` |
| `WAKE_GOVERNOR_HOURS` | `23-7` | Night, as start hour (0 to 23) and end hour (0 to 24) |
| `WAKE_GOVERNOR_HOLD` | `3600` | Seconds between night-time deliveries |
| `WAKE_GOVERNOR_AGENT_RE` | `-bot@` | Senders matching this count as bots |
| `WAKE_GOVERNOR_BYPASS_RE` | `P1`, `FAIL`, `incident`, `escalat...` | Messages matching this are not batched |
| `WAKE_GOVERNOR_BYPASS_SENDERS` | none | Comma list of sender emails that are not batched |
| `WAKE_GOVERNOR_LOG` | `wake-governor.jsonl` beside the inbox | Decision log, with sender emails and message ids |

`CHANNEL_FAULT_FILE` is a test hook: while the named file exists, the channel's check loop fails on purpose. Leave it unset.

## Tests

No Zulip server needed:

```sh
uv run zulip-mcp.py --demo
uv run --python 3.11 --with "mcp[cli]==1.30.0" python -m unittest test_zulip_mcp_demo test_reply_context
python3 zulip-channel-selftest.py
```

To move to another `mcp` version, change it in `zulip-mcp.py`, `zulip-channel-selftest.py` and the command above, then run `uv lock --script zulip-mcp.py` and commit `zulip-mcp.py.lock`. `uv run zulip-mcp.py` installs the versions in that file when it is there.

`zulip-mcp-selftest.sh` and `zulip-mcp-provisioner-check.sh` run against a real server and post messages or create a bot there. Read their headers first. `zulip-channel-selftest.py` also has a live part, off by default, which needs [zbus](https://github.com/mdbook/zbus).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
