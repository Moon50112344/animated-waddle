# Moon Studio Discord Explore Bot

Standalone Discord bot service for provisioning and managing **Moon Studio Virtual PC** instances over an authenticated HTTPS API.

> **Important:** This bot is designed to run on a **separate server** from Moon Studio Virtual PC. It does not touch QEMU, QCOW2 disks, ISOs, or Docker Compose directly. When this bot stops or restarts, all running virtual machines stay online untouched.

---

## 1. Requirements

- Node.js **20.0.0** or newer (`node -v`)
- npm (bundled with Node.js)
- A Discord Application & Bot Token from the [Discord Developer Portal](https://discord.com/developers/applications)
- A running **Moon Studio Virtual PC** backend reachable over **HTTPS**
- Matching `DISCORD_BOT_API_SECRET` configured on both the Moon Studio backend and this bot

---

## 2. Installation

Copy the `Discord-explore/` directory to your separate bot server, then install dependencies:

```bash
cd Discord-explore
npm install
```

Check syntax before starting:

```bash
npm run check
```

---

## 3. Environment Variables

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `DISCORD_BOT_TOKEN` | Yes | — | Bot token from Discord Developer Portal |
| `DISCORD_CLIENT_ID` | Yes | — | Application (Client) ID |
| `DISCORD_GUILD_ID` | Recommended | — | Target Discord server ID for instant guild slash command registration |
| `MOON_STUDIO_API_BASE_URL` | Yes | *(no default)* | HTTPS base URL of Moon Studio backend (e.g. `https://moon.example.com`). Do **not** use `localhost` for remote deployments. |
| `DISCORD_BOT_API_SECRET` | Yes | — | Shared secret matching `DISCORD_BOT_API_SECRET` on the Moon Studio backend |
| `OWNER_DISCORD_ID` | Yes | `1390253651574132828` | Fixed Discord User ID with Owner permissions |
| `COMMAND_CHANNEL_ID` | Yes | `1570089251264270356` | Exact Discord Channel ID where slash commands are permitted |
| `CREATE_COOLDOWN_SECONDS` | No | `600` | Per-user cooldown applied **only after** a VPS finishes provisioning successfully |
| `VM_STATUS_POLL_INTERVAL_MS` | No | `5000` | Interval (ms) between provisioning status checks |
| `VM_STATUS_TIMEOUT_MS` | No | `600000` | Max time (ms) to wait for provisioning before timing out |
| `API_REQUEST_TIMEOUT_MS` | No | `20000` | Timeout (ms) for individual backend API calls |
| `BOT_STATE_FILE` | No | `./data/bot-state.json` | File path for persistent admins, cooldowns, active locks, and recent errors |
| `REGISTER_COMMANDS_GLOBALLY` | No | `false` | Set `true` to register commands globally instead of per-guild |

---

## 4. Discord Bot Configuration

1. Open the [Discord Developer Portal](https://discord.com/developers/applications) and create an application.
2. Under **Bot**, create the bot user and copy its token to `DISCORD_BOT_TOKEN`.
3. Under **OAuth2 → URL Generator**, select scopes:
   - `bot`
   - `applications.commands`
4. Grant bot permissions:
   - `Send Messages`
   - `Embed Links`
   - `View Channel`
5. Invite the bot to your Discord server and verify it can see channel `1570089251264270356`.

---

## 5. Slash Command Registration

Commands register automatically on startup. To register commands without starting the bot:

```bash
npm run register
```

- When `DISCORD_GUILD_ID` is set (and `REGISTER_COMMANDS_GLOBALLY` is `false`), commands appear in your server immediately.
- Global registration can take up to 1 hour to propagate across Discord.

---

## 6. Moon Studio API Configuration

The bot communicates exclusively with these backend endpoints over HTTPS:

- `GET /api/v1/discord/health`
- `GET /api/v1/discord/os-list`
- `POST /api/v1/discord/vms`
- `GET /api/v1/discord/vms`
- `GET /api/v1/discord/vms/:id`
- `GET /api/v1/discord/vms/:id/progress`
- `GET /api/v1/discord/vms/:id/connection`
- `POST /api/v1/discord/vms/:id/credentials`
- `POST /api/v1/discord/vms/:id/credentials/ack`
- `POST /api/v1/discord/vms/:id/start`
- `POST /api/v1/discord/vms/:id/stop`
- `POST /api/v1/discord/vms/:id/restart`
- `POST /api/v1/discord/vms/:id/change-ip`
- `POST /api/v1/discord/vms/:id/cleanup-failed`
- `DELETE /api/v1/discord/vms/:id`

Every request sends `Authorization: Bearer <DISCORD_BOT_API_SECRET>` and `X-Discord-User-Id: <discord_user_id>`. The backend verifies ownership on every VM action.

---

## 7. Backend Secret Configuration

Generate a strong shared secret (at least 24 random characters):

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Set the exact same value as `DISCORD_BOT_API_SECRET` in:

1. Your Moon Studio backend environment (`.env` or Docker Compose env)
2. `Discord-explore/.env`

When `DISCORD_BOT_API_SECRET` is unset on the backend, `/api/v1/discord/*` returns HTTP `503` while the Moon Studio website continues operating normally.

---

## 8. Start Bot

```bash
npm start
```

For production uptime on Linux, run it under `systemd` or `pm2`:

```bash
pm2 start index.js --name moon-discord-explore
pm2 save
```

---

## 9. Stop Bot

Press `Ctrl+C` (if running in the foreground), or if using PM2:

```bash
pm2 stop moon-discord-explore
```

Stopping the bot does **not** stop or delete any running virtual machines on Moon Studio.

---

## 10. Troubleshooting

- **`ACCESS DENIED` in Discord:** Commands only run in the exact Channel ID configured in `COMMAND_CHANNEL_ID` (`1570089251264270356`). DMs and other channels are intentionally blocked.
- **`HTTP 503` (`DISCORD_API_NOT_CONFIGURED`):** Set `DISCORD_BOT_API_SECRET` on the Moon Studio backend and restart it.
- **`HTTP 401` (`UNAUTHORIZED`):** Confirm `DISCORD_BOT_API_SECRET` matches identically on both servers with no trailing spaces.
- **`Unable to reach Moon Studio backend`:** Verify `MOON_STUDIO_API_BASE_URL` uses the real HTTPS domain/IP reachable from the bot server and check firewall rules.
- **DM delivery failed:** The user has DMs disabled. Their VM remains active, credentials are never posted publicly, and the bot displays them in the private ephemeral reply if the interaction is still valid.
- **IP rotation fails with `PROXYON_DISABLED`:** The backend is running with `proxyon=false` (Direct Host Egress mode), so IP rotation is intentionally locked by server policy.

---

## 11. Permission Configuration

Permissions are enforced strictly by **Discord User ID** (never by role names) and persisted in `data/bot-state.json`:

- **Owner** (`1390253651574132828`): Full access to all commands, `/add-admin`, `/remove-admin`, `/list-admins`, and `/debug-time`.
- **Admin**: Added by the Owner via `/add-admin`. Can use `/debug-time` and standard user commands. Admins cannot add/remove admins, remove the Owner, or delete other users' VMs.
- **Users**: Can provision and manage only the VMs tied to their own Discord User ID.

---

## 12. Command List

| Command | Access | Description |
| --- | --- | --- |
| `/create-vps os:<debian-12\|windows-10\|windows-7>` | Everyone (allowed channel) | Provision a new VPS with optional `cores`, `ram_mb`, `disk_gb`, `name` |
| `/my-vps` | Everyone (allowed channel) | List your owned virtual machines |
| `/vps-info vm_id:<id>` | Owner of VM | View status, IP, port, username, and network details |
| `/start-vps vm_id:<id>` | Owner of VM | Start a stopped VM |
| `/stop-vps vm_id:<id>` | Owner of VM | Gracefully stop a running VM |
| `/restart-vps vm_id:<id>` | Owner of VM | Restart a VM |
| `/change-ip vm_id:<id>` | Owner of VM | Rotate VM IP/port (respects backend `proxyon` policy) |
| `/delete-vps vm_id:<id>` | Owner of VM | Delete a VM after button confirmation |
| `/help` | Everyone (allowed channel) | Show command list and cooldown rules |
| `/debug-time` | Owner & Admin | Live server time, uptime, API health, locks, cooldowns, and recent errors |
| `/add-admin user:@User` | Owner only | Add a Discord User ID to the persistent Admin list |
| `/remove-admin user:@User` | Owner only | Remove a Discord User ID from the Admin list |
| `/list-admins` | Owner only | View Owner and all registered Admins |

---

## 13. VM Management Workflow

1. User runs `/create-vps os:debian-12` inside channel `1570089251264270356`.
2. Bot defers the reply privately, validates the channel ID, checks for an active creation lock (`IN_PROGRESS`), and checks the 600-second cooldown.
3. Bot submits the request with a unique `Idempotency-Key` to `POST /api/v1/discord/vms`.
4. Bot displays a private `VM REQUEST ACCEPTED` embed and polls `/progress` until the backend reports `Ready` or `Failed`.
5. If **any error or failure** occurs, the lock is cleared, any `Failed` VM is cleaned up safely, and **no cooldown is applied**.
6. Once `Ready`, the bot fetches real generated credentials from `/credentials`, starts the 600-second cooldown, posts a public `MOON STUDIO – VPS PROVISIONED` embed (no password), sends the private credentials via both DM and ephemeral reply, and acknowledges delivery (`/credentials/ack`) so the backend purges the plaintext password from memory.
7. Users manage their own VMs at any time using `/my-vps`, `/vps-info`, `/start-vps`, `/stop-vps`, `/restart-vps`, `/change-ip`, and `/delete-vps`.
