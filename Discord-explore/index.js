import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import {
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  Client,
  EmbedBuilder,
  GatewayIntentBits,
  MessageFlags,
  REST,
  Routes,
  SlashCommandBuilder,
} from 'discord.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.join(__dirname, '.env') });

// ---------------------------------------------------------------------------
// Configuration & Constants
// ---------------------------------------------------------------------------

export const DEFAULT_OWNER_ID = '1390253651574132828';
export const DEFAULT_COMMAND_CHANNEL_ID = '1570089251264270356';
export const DEFAULT_COOLDOWN_SECONDS = 600;
export const DEFAULT_POLL_INTERVAL_MS = 5000;
export const DEFAULT_POLL_TIMEOUT_MS = 600000;
export const DEFAULT_API_TIMEOUT_MS = 20000;

export const SUPPORTED_OS_CHOICES = Object.freeze([
  { name: 'Debian 12 (Bookworm)', value: 'debian-12' },
  { name: 'Windows 10 Pro (x64)', value: 'windows-10' },
  { name: 'Windows 7 SP1 (x64)', value: 'windows-7' },
]);

const OS_DISPLAY_NAMES = Object.freeze({
  'debian-12': 'Debian 12',
  'windows-10': 'Windows 10',
  'windows-7': 'Windows 7',
});

const EMBED_COLORS = Object.freeze({
  primary: 0x3b82f6,
  success: 0x10b981,
  warning: 0xf59e0b,
  error: 0xef4444,
  info: 0x0ea5e9,
  neutral: 0x64748b,
});

const SNOWFLAKE_RE = /^\d{17,20}$/;
const VM_ID_RE = /^[a-zA-Z0-9_-]{3,80}$/;
const MAX_RECENT_ERRORS = 25;
const MAX_DELETE_CONFIRM_TTL_MS = 5 * 60 * 1000;

export function loadConfig(env = process.env) {
  const rawBaseUrl = (env.MOON_STUDIO_API_BASE_URL || env.MOON_API_BASE_URL || '').trim().replace(/\/+$/, '');
  const ownerId = (env.OWNER_DISCORD_ID || DEFAULT_OWNER_ID).trim();
  const commandChannelId = (env.COMMAND_CHANNEL_ID || DEFAULT_COMMAND_CHANNEL_ID).trim();
  const cooldownSeconds = clampPositiveInt(env.CREATE_COOLDOWN_SECONDS, DEFAULT_COOLDOWN_SECONDS, 1, 86400);
  const pollIntervalMs = clampPositiveInt(env.VM_STATUS_POLL_INTERVAL_MS, DEFAULT_POLL_INTERVAL_MS, 500, 60000);
  const pollTimeoutMs = clampPositiveInt(env.VM_STATUS_TIMEOUT_MS, DEFAULT_POLL_TIMEOUT_MS, 5000, 3600000);
  const apiTimeoutMs = clampPositiveInt(env.API_REQUEST_TIMEOUT_MS, DEFAULT_API_TIMEOUT_MS, 1000, 120000);
  const stateFilePath = env.BOT_STATE_FILE
    ? path.resolve(env.BOT_STATE_FILE)
    : path.join(__dirname, 'data', 'bot-state.json');

  return {
    discordToken: (env.DISCORD_BOT_TOKEN || '').trim(),
    clientId: (env.DISCORD_CLIENT_ID || '').trim(),
    guildId: (env.DISCORD_GUILD_ID || '').trim(),
    apiBaseUrl: rawBaseUrl,
    apiSecret: (env.DISCORD_BOT_API_SECRET || '').trim(),
    ownerId,
    commandChannelId,
    cooldownSeconds,
    pollIntervalMs,
    pollTimeoutMs,
    apiTimeoutMs,
    stateFilePath,
    registerGlobally: env.REGISTER_COMMANDS_GLOBALLY === 'true',
  };
}

function clampPositiveInt(raw, fallback, min, max) {
  const parsed = Number.parseInt(String(raw ?? ''), 10);
  if (!Number.isInteger(parsed) || parsed < min) return fallback;
  return Math.min(parsed, max);
}

export function validateApiBaseUrl(baseUrl) {
  if (!baseUrl) {
    return { valid: false, reason: 'MOON_STUDIO_API_BASE_URL is not configured.' };
  }
  let parsed;
  try {
    parsed = new URL(baseUrl);
  } catch {
    return { valid: false, reason: 'MOON_STUDIO_API_BASE_URL must be a valid URL (e.g., https://moon.example.com).' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, reason: 'MOON_STUDIO_API_BASE_URL must use https:// (or http:// only for isolated testing).' };
  }
  const isLoopback = ['127.0.0.1', 'localhost', '::1'].includes(parsed.hostname.toLowerCase());
  const warning =
    parsed.protocol === 'http:' && !isLoopback
      ? 'Warning: Using unencrypted HTTP for a remote backend URL. Use HTTPS in production.'
      : null;
  return { valid: true, warning, normalized: baseUrl.replace(/\/+$/, '') };
}

// ---------------------------------------------------------------------------
// Redaction & Validation Helpers
// ---------------------------------------------------------------------------

export function redactSecrets(input, extraSecrets = []) {
  let text = typeof input === 'string' ? input : input instanceof Error ? input.message : String(input ?? '');
  for (const secret of extraSecrets) {
    if (secret && typeof secret === 'string' && secret.length > 3) {
      text = text.split(secret).join('[REDACTED]');
    }
  }
  text = text.replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, '$1[REDACTED]');
  text = text.replace(/(["']?(?:password|secret|token|authorization)["']?\s*[:=]\s*["']?)([^"',\s}]+)/gi, '$1[REDACTED]');
  return text.slice(0, 900);
}

export function isValidSnowflake(value) {
  return typeof value === 'string' && SNOWFLAKE_RE.test(value.trim());
}

export function isValidVmId(value) {
  return typeof value === 'string' && VM_ID_RE.test(value.trim());
}

export function isPlaceholderPassword(value) {
  if (typeof value !== 'string') return true;
  const trimmed = value.trim();
  if (!trimmed) return true;
  return (
    trimmed === '[VAULT_PROTECTED]' ||
    trimmed === '[POLICY_MANAGED]' ||
    trimmed === '[REDACTED]'
  );
}

export function formatDurationSeconds(totalSeconds) {
  const s = Math.max(0, Math.ceil(totalSeconds));
  const hours = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  const parts = [];
  if (hours > 0) parts.push(`${hours}h`);
  if (mins > 0) parts.push(`${mins}m`);
  if (secs > 0 || parts.length === 0) parts.push(`${secs}s`);
  return parts.join(' ');
}

export function formatTimestampIso(value) {
  if (!value) return 'N/A';
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return `<t:${Math.floor(date.getTime() / 1000)}:F>`;
}

function getOsLabel(osId, fallback) {
  return OS_DISPLAY_NAMES[osId] || fallback || osId || 'Unknown';
}

// ---------------------------------------------------------------------------
// Persistent State Store (Admins, Cooldowns, Active Locks, Recent Errors)
// ---------------------------------------------------------------------------

export class BotStateStore {
  constructor(filePath, options = {}) {
    this.filePath = filePath;
    this.ownerId = options.ownerId || DEFAULT_OWNER_ID;
    this.cooldownSeconds = options.cooldownSeconds ?? DEFAULT_COOLDOWN_SECONDS;
    this.now = options.now || (() => Date.now());
    this.state = {
      admins: [],
      cooldowns: {},
      activeLocks: {},
      recentErrors: [],
      pendingConfirmations: {},
    };
    this.load();
  }

  load() {
    try {
      if (!fs.existsSync(this.filePath)) return;
      const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        this.state.admins = Array.isArray(parsed.admins)
          ? [...new Set(parsed.admins.filter((id) => isValidSnowflake(id) && id !== this.ownerId))]
          : [];
        this.state.cooldowns = parsed.cooldowns && typeof parsed.cooldowns === 'object' ? { ...parsed.cooldowns } : {};
        this.state.activeLocks = parsed.activeLocks && typeof parsed.activeLocks === 'object' ? { ...parsed.activeLocks } : {};
        this.state.recentErrors = Array.isArray(parsed.recentErrors) ? parsed.recentErrors.slice(-MAX_RECENT_ERRORS) : [];
        this.state.pendingConfirmations = {};
      }
      this.pruneExpiredCooldowns();
    } catch {
      // Keep default empty state if file is unreadable or corrupt
    }
  }

  save() {
    try {
      const dir = path.dirname(this.filePath);
      fs.mkdirSync(dir, { recursive: true });
      const payload = {
        admins: this.state.admins,
        cooldowns: this.state.cooldowns,
        activeLocks: this.state.activeLocks,
        recentErrors: this.state.recentErrors.slice(-MAX_RECENT_ERRORS),
      };
      const tmpPath = `${this.filePath}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmpPath, this.filePath);
    } catch (err) {
      console.error('[BotStateStore] Failed to persist state:', redactSecrets(err));
    }
  }

  // --- Role / Permission Helpers ---

  isOwner(userId) {
    return typeof userId === 'string' && userId === this.ownerId;
  }

  isAdmin(userId) {
    if (this.isOwner(userId)) return true;
    return this.state.admins.includes(userId);
  }

  listAdmins() {
    return [...this.state.admins];
  }

  addAdmin(actorId, targetUserId) {
    if (!this.isOwner(actorId)) {
      return { ok: false, code: 'OWNER_ONLY', error: 'Only the bot Owner can add admins.' };
    }
    if (!isValidSnowflake(targetUserId)) {
      return { ok: false, code: 'INVALID_USER_ID', error: 'Invalid Discord User ID.' };
    }
    if (targetUserId === this.ownerId) {
      return { ok: false, code: 'ALREADY_OWNER', error: 'This user is already the bot Owner and holds full permissions.' };
    }
    if (this.state.admins.includes(targetUserId)) {
      return { ok: false, code: 'ALREADY_ADMIN', error: 'This user is already registered as an Admin.' };
    }
    this.state.admins.push(targetUserId);
    this.save();
    return { ok: true, admins: this.listAdmins() };
  }

  removeAdmin(actorId, targetUserId) {
    if (!this.isOwner(actorId)) {
      return { ok: false, code: 'OWNER_ONLY', error: 'Only the bot Owner can remove admins.' };
    }
    if (targetUserId === this.ownerId) {
      return { ok: false, code: 'CANNOT_REMOVE_OWNER', error: 'Owner permissions cannot be removed.' };
    }
    const idx = this.state.admins.indexOf(targetUserId);
    if (idx === -1) {
      return { ok: false, code: 'NOT_ADMIN', error: 'This user is not currently in the Admin list.' };
    }
    this.state.admins.splice(idx, 1);
    this.save();
    return { ok: true, admins: this.listAdmins() };
  }

  // --- Creation Lock Helpers (IN_PROGRESS state, distinct from COOLDOWN) ---

  getActiveLock(userId) {
    return this.state.activeLocks[userId] || null;
  }

  acquireCreationLock(userId, meta = {}) {
    if (this.state.activeLocks[userId]) {
      return { ok: false, lock: this.state.activeLocks[userId] };
    }
    const lock = {
      userId,
      osId: meta.osId || null,
      vmId: meta.vmId || null,
      idempotencyKey: meta.idempotencyKey || null,
      startedAtMs: this.now(),
      status: meta.status || 'Submitting',
    };
    this.state.activeLocks[userId] = lock;
    this.save();
    return { ok: true, lock };
  }

  updateCreationLock(userId, patch = {}) {
    const existing = this.state.activeLocks[userId];
    if (!existing) return null;
    Object.assign(existing, patch);
    this.save();
    return existing;
  }

  releaseCreationLock(userId) {
    if (!this.state.activeLocks[userId]) return false;
    delete this.state.activeLocks[userId];
    this.save();
    return true;
  }

  listActiveLocks() {
    return Object.values(this.state.activeLocks);
  }

  // --- Cooldown Helpers (STRICTLY applied ONLY after successful provisioning) ---

  pruneExpiredCooldowns() {
    const current = this.now();
    let changed = false;
    for (const [userId, expiresAtMs] of Object.entries(this.state.cooldowns)) {
      if (typeof expiresAtMs !== 'number' || expiresAtMs <= current) {
        delete this.state.cooldowns[userId];
        changed = true;
      }
    }
    if (changed) this.save();
  }

  getCooldownRemainingSeconds(userId) {
    this.pruneExpiredCooldowns();
    const expiresAtMs = this.state.cooldowns[userId];
    if (!expiresAtMs) return 0;
    const diffMs = expiresAtMs - this.now();
    return diffMs > 0 ? Math.ceil(diffMs / 1000) : 0;
  }

  setCooldownAfterSuccess(userId, durationSeconds = this.cooldownSeconds) {
    const expiresAtMs = this.now() + durationSeconds * 1000;
    this.state.cooldowns[userId] = expiresAtMs;
    this.save();
    return expiresAtMs;
  }

  listActiveCooldowns() {
    this.pruneExpiredCooldowns();
    const current = this.now();
    return Object.entries(this.state.cooldowns)
      .filter(([, exp]) => exp > current)
      .map(([userId, expiresAtMs]) => ({
        userId,
        expiresAtMs,
        remainingSeconds: Math.ceil((expiresAtMs - current) / 1000),
      }))
      .sort((a, b) => a.remainingSeconds - b.remainingSeconds);
  }

  // --- Recent Errors ---

  recordError(context, err, secrets = []) {
    const entry = {
      timestamp: new Date(this.now()).toISOString(),
      context: String(context || 'bot').slice(0, 64),
      message: redactSecrets(err, secrets),
    };
    this.state.recentErrors.push(entry);
    if (this.state.recentErrors.length > MAX_RECENT_ERRORS) {
      this.state.recentErrors = this.state.recentErrors.slice(-MAX_RECENT_ERRORS);
    }
    this.save();
    return entry;
  }

  getRecentErrors(limit = 5) {
    return this.state.recentErrors.slice(-limit).reverse();
  }

  // --- Delete Confirmation Tokens (In-memory) ---

  createDeleteConfirmation(userId, vmId) {
    const token = crypto.randomBytes(12).toString('base64url');
    this.state.pendingConfirmations[token] = {
      userId,
      vmId,
      expiresAtMs: this.now() + MAX_DELETE_CONFIRM_TTL_MS,
    };
    // Cleanup stale entries
    const current = this.now();
    for (const [k, v] of Object.entries(this.state.pendingConfirmations)) {
      if (v.expiresAtMs <= current) delete this.state.pendingConfirmations[k];
    }
    return token;
  }

  consumeDeleteConfirmation(token, userId) {
    const entry = this.state.pendingConfirmations[token];
    if (!entry) return { ok: false, error: 'This confirmation prompt has expired. Please run `/delete-vps` again.' };
    if (entry.userId !== userId) {
      return { ok: false, error: 'Only the user who initiated this deletion can confirm or cancel it.' };
    }
    if (entry.expiresAtMs <= this.now()) {
      delete this.state.pendingConfirmations[token];
      return { ok: false, error: 'This confirmation prompt has expired. Please run `/delete-vps` again.' };
    }
    delete this.state.pendingConfirmations[token];
    return { ok: true, vmId: entry.vmId };
  }
}

// ---------------------------------------------------------------------------
// Embed Builders (100% Embed responses, English only, Moon Studio branding)
// ---------------------------------------------------------------------------

export function baseEmbed(color = EMBED_COLORS.primary) {
  return new EmbedBuilder()
    .setColor(color)
    .setTimestamp()
    .setFooter({ text: 'Moon Studio Virtual PC' });
}

export function buildErrorEmbed(title, description, fields = []) {
  const embed = baseEmbed(EMBED_COLORS.error)
    .setTitle(title)
    .setDescription(description);
  if (fields.length > 0) embed.addFields(fields);
  return embed;
}

export function buildAccessDeniedEmbed(reason = 'Please use Moon Studio commands in the designated channel.') {
  return baseEmbed(EMBED_COLORS.error)
    .setTitle('ACCESS DENIED')
    .setDescription(reason);
}

export function buildPublicProvisionedEmbed({ user, osId, osName, createdAt }) {
  const displayOs = getOsLabel(osId, osName);
  const embed = baseEmbed(EMBED_COLORS.success)
    .setTitle('MOON STUDIO – VPS PROVISIONED')
    .setDescription('Your virtual machine has been successfully provisioned.')
    .addFields(
      { name: 'User', value: `<@${user.id}> (${user.username})`, inline: true },
      { name: 'Operating System', value: displayOs, inline: true },
      { name: 'Status', value: 'Ready', inline: true },
      { name: 'Created At', value: formatTimestampIso(createdAt), inline: false }
    );
  const avatarUrl = typeof user.displayAvatarURL === 'function' ? user.displayAvatarURL({ size: 128 }) : null;
  if (avatarUrl) {
    embed.setThumbnail(avatarUrl);
  }
  return embed;
}

export function buildPrivateCredentialsEmbed(credentials, extraNotice = null) {
  const displayOs = getOsLabel(credentials.osId, credentials.osName);
  const ip = credentials.ipAddress || 'Unavailable';
  const port = credentials.port !== undefined && credentials.port !== null ? String(credentials.port) : 'N/A';
  const connection = credentials.connectionAddress || credentials.publicEndpoint || `${ip}:${port}`;

  const embed = baseEmbed(EMBED_COLORS.primary)
    .setTitle('MOON STUDIO – YOUR VPS DETAILS')
    .setDescription('Keep these credentials strictly confidential. Do not share them in public channels.')
    .addFields(
      { name: 'VM ID', value: `\`${credentials.vmId}\``, inline: false },
      { name: 'Operating System', value: displayOs, inline: true },
      { name: 'Status', value: credentials.status || 'Ready', inline: true },
      { name: 'IP Address', value: `\`${ip}\``, inline: true },
      { name: 'Port', value: `\`${port}\``, inline: true },
      { name: 'Connection (IP:PORT)', value: `\`${connection}\``, inline: false },
      { name: 'Username', value: `\`${credentials.username}\``, inline: true },
      { name: 'Password', value: `||\`${credentials.password}\`||`, inline: true },
      { name: 'Created At', value: formatTimestampIso(credentials.createdAt), inline: false }
    );

  const notes = [];
  if (credentials.networkNotice) notes.push(credentials.networkNotice);
  if (extraNotice) notes.push(extraNotice);
  if (notes.length > 0) {
    embed.addFields({ name: 'Notes', value: notes.join('\n').slice(0, 1024), inline: false });
  }
  return embed;
}

export function buildChannelAllowed(channelId, expectedChannelId) {
  return typeof channelId === 'string' && channelId === expectedChannelId;
}

// ---------------------------------------------------------------------------
// Authenticated Moon Studio Backend API Client
// ---------------------------------------------------------------------------

export class MoonStudioApiClient {
  constructor(config) {
    this.baseUrl = (config.apiBaseUrl || '').replace(/\/+$/, '');
    this.secret = config.apiSecret || '';
    this.timeoutMs = config.apiTimeoutMs || DEFAULT_API_TIMEOUT_MS;
    this.lastLatencyMs = null;
  }

  isConfigured() {
    return Boolean(this.baseUrl && this.secret);
  }

  async request(method, apiPath, options = {}) {
    if (!this.baseUrl) {
      const err = new Error('MOON_STUDIO_API_BASE_URL is not configured on the Discord bot.');
      err.code = 'CONFIG_MISSING';
      throw err;
    }
    if (!this.secret) {
      const err = new Error('DISCORD_BOT_API_SECRET is not configured on the Discord bot.');
      err.code = 'CONFIG_MISSING';
      throw err;
    }

    const url = `${this.baseUrl}${apiPath}`;
    const headers = {
      Accept: 'application/json',
      Authorization: `Bearer ${this.secret}`,
      'X-Discord-Bot-Secret': this.secret,
    };
    if (options.discordUserId) {
      headers['X-Discord-User-Id'] = options.discordUserId;
    }
    if (options.idempotencyKey) {
      headers['Idempotency-Key'] = options.idempotencyKey;
    }
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const startedAt = Date.now();
    let response;
    try {
      response = await fetch(url, {
        method,
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        signal: AbortSignal.timeout(options.timeoutMs || this.timeoutMs),
      });
    } catch (networkErr) {
      const err = new Error(`Unable to reach Moon Studio backend: ${redactSecrets(networkErr, [this.secret])}`);
      err.code = networkErr?.name === 'TimeoutError' ? 'API_TIMEOUT' : 'BACKEND_UNREACHABLE';
      throw err;
    }

    this.lastLatencyMs = Date.now() - startedAt;

    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }

    if (!response.ok) {
      const errMsg = data?.error
        ? redactSecrets(data.error, [this.secret])
        : `Moon Studio API responded with HTTP ${response.status}.`;
      const err = new Error(errMsg);
      err.status = response.status;
      err.code = data?.code || `HTTP_${response.status}`;
      err.payload = data;
      throw err;
    }

    return data;
  }

  getHealth() {
    return this.request('GET', '/api/v1/discord/health');
  }

  getOsList() {
    return this.request('GET', '/api/v1/discord/os-list');
  }

  createVm(discordUserId, payload, idempotencyKey) {
    return this.request('POST', '/api/v1/discord/vms', {
      discordUserId,
      idempotencyKey,
      body: { ...payload, discordUserId, idempotencyKey },
    });
  }

  listVms(discordUserId) {
    return this.request('GET', `/api/v1/discord/vms?discordUserId=${encodeURIComponent(discordUserId)}`, {
      discordUserId,
    });
  }

  getVm(discordUserId, vmId) {
    return this.request('GET', `/api/v1/discord/vms/${encodeURIComponent(vmId)}`, { discordUserId });
  }

  getVmProgress(discordUserId, vmId) {
    return this.request('GET', `/api/v1/discord/vms/${encodeURIComponent(vmId)}/progress`, { discordUserId });
  }

  getVmConnection(discordUserId, vmId) {
    return this.request('GET', `/api/v1/discord/vms/${encodeURIComponent(vmId)}/connection`, { discordUserId });
  }

  retrieveCredentials(discordUserId, vmId, mode = 'initial') {
    return this.request('POST', `/api/v1/discord/vms/${encodeURIComponent(vmId)}/credentials`, {
      discordUserId,
      body: { discordUserId, mode },
    });
  }

  ackCredentials(discordUserId, vmId) {
    return this.request('POST', `/api/v1/discord/vms/${encodeURIComponent(vmId)}/credentials/ack`, {
      discordUserId,
      body: { discordUserId },
    });
  }

  startVm(discordUserId, vmId) {
    return this.request('POST', `/api/v1/discord/vms/${encodeURIComponent(vmId)}/start`, {
      discordUserId,
      body: { discordUserId },
    });
  }

  stopVm(discordUserId, vmId) {
    return this.request('POST', `/api/v1/discord/vms/${encodeURIComponent(vmId)}/stop`, {
      discordUserId,
      body: { discordUserId },
    });
  }

  restartVm(discordUserId, vmId) {
    return this.request('POST', `/api/v1/discord/vms/${encodeURIComponent(vmId)}/restart`, {
      discordUserId,
      body: { discordUserId },
    });
  }

  changeVmIp(discordUserId, vmId, preferBackup = false) {
    return this.request('POST', `/api/v1/discord/vms/${encodeURIComponent(vmId)}/change-ip`, {
      discordUserId,
      body: { discordUserId, preferBackup },
      timeoutMs: Math.max(this.timeoutMs, 45000),
    });
  }

  deleteVm(discordUserId, vmId) {
    return this.request('DELETE', `/api/v1/discord/vms/${encodeURIComponent(vmId)}`, {
      discordUserId,
    });
  }

  cleanupFailedVm(discordUserId, vmId) {
    return this.request('POST', `/api/v1/discord/vms/${encodeURIComponent(vmId)}/cleanup-failed`, {
      discordUserId,
      body: { discordUserId },
    });
  }
}

// ---------------------------------------------------------------------------
// Slash Command Definitions
// ---------------------------------------------------------------------------

export function buildSlashCommands() {
  return [
    new SlashCommandBuilder()
      .setName('create-vps')
      .setDescription('Provision a new Moon Studio virtual machine')
      .addStringOption((opt) =>
        opt
          .setName('os')
          .setDescription('Operating system to provision')
          .setRequired(true)
          .addChoices(...SUPPORTED_OS_CHOICES)
      )
      .addIntegerOption((opt) =>
        opt
          .setName('cores')
          .setDescription('Optional vCPU cores (1-8)')
          .setMinValue(1)
          .setMaxValue(8)
          .setRequired(false)
      )
      .addIntegerOption((opt) =>
        opt
          .setName('ram_mb')
          .setDescription('Optional RAM in MB (1024-16384)')
          .setMinValue(1024)
          .setMaxValue(16384)
          .setRequired(false)
      )
      .addIntegerOption((opt) =>
        opt
          .setName('disk_gb')
          .setDescription('Optional disk size in GB (20-200)')
          .setMinValue(20)
          .setMaxValue(200)
          .setRequired(false)
      )
      .addStringOption((opt) =>
        opt
          .setName('name')
          .setDescription('Optional display name for your VM')
          .setMaxLength(80)
          .setRequired(false)
      ),

    new SlashCommandBuilder()
      .setName('my-vps')
      .setDescription('List all virtual machines owned by you'),

    new SlashCommandBuilder()
      .setName('vps-info')
      .setDescription('View detailed status and connection info for your VM')
      .addStringOption((opt) =>
        opt.setName('vm_id').setDescription('The VM ID to inspect').setRequired(true)
      ),

    new SlashCommandBuilder()
      .setName('start-vps')
      .setDescription('Start one of your stopped virtual machines')
      .addStringOption((opt) =>
        opt.setName('vm_id').setDescription('The VM ID to start').setRequired(true)
      ),

    new SlashCommandBuilder()
      .setName('stop-vps')
      .setDescription('Gracefully stop one of your running virtual machines')
      .addStringOption((opt) =>
        opt.setName('vm_id').setDescription('The VM ID to stop').setRequired(true)
      ),

    new SlashCommandBuilder()
      .setName('restart-vps')
      .setDescription('Restart one of your virtual machines')
      .addStringOption((opt) =>
        opt.setName('vm_id').setDescription('The VM ID to restart').setRequired(true)
      ),

    new SlashCommandBuilder()
      .setName('change-ip')
      .setDescription('Rotate the IP/endpoint of your VM (respects backend proxyon policy)')
      .addStringOption((opt) =>
        opt.setName('vm_id').setDescription('The VM ID to rotate IP/port for').setRequired(true)
      ),

    new SlashCommandBuilder()
      .setName('delete-vps')
      .setDescription('Permanently delete one of your virtual machines (requires confirmation)')
      .addStringOption((opt) =>
        opt.setName('vm_id').setDescription('The VM ID to delete').setRequired(true)
      ),

    new SlashCommandBuilder()
      .setName('add-admin')
      .setDescription('Grant bot Admin permissions to a user (Owner only)')
      .addUserOption((opt) =>
        opt.setName('user').setDescription('The Discord user to add as Admin').setRequired(true)
      ),

    new SlashCommandBuilder()
      .setName('remove-admin')
      .setDescription('Revoke bot Admin permissions from a user (Owner only)')
      .addUserOption((opt) =>
        opt.setName('user').setDescription('The Discord user to remove from Admins').setRequired(true)
      ),

    new SlashCommandBuilder()
      .setName('list-admins')
      .setDescription('Display the bot Owner and all registered Admins (Owner only)'),

    new SlashCommandBuilder()
      .setName('debug-time')
      .setDescription('View real-time bot and backend health diagnostics (Owner & Admin only)'),

    new SlashCommandBuilder()
      .setName('help')
      .setDescription('View available Moon Studio Discord commands and usage rules'),
  ].map((cmd) => cmd.toJSON());
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function safeEditEphemeral(interaction, payload) {
  try {
    await interaction.editReply(payload);
    return true;
  } catch (err) {
    // 10062 = Unknown Interaction (expired after 15 min), 40060 = Already acknowledged
    if (err?.code === 10062 || err?.code === 40060 || err?.code === 10015) {
      return false;
    }
    console.warn('[DiscordBot] Could not edit ephemeral reply:', redactSecrets(err));
    return false;
  }
}

async function safeReplyEphemeral(interaction, embed, components = []) {
  const payload = {
    embeds: [embed],
    components,
    flags: MessageFlags.Ephemeral,
  };
  try {
    if (interaction.deferred || interaction.replied) {
      await interaction.editReply({ embeds: [embed], components });
    } else {
      await interaction.reply(payload);
    }
  } catch (err) {
    console.warn('[DiscordBot] Failed to send ephemeral response:', redactSecrets(err));
  }
}

// ---------------------------------------------------------------------------
// Core Command Handlers
// ---------------------------------------------------------------------------

async function handleCreateVps(interaction, { config, store, api }) {
  const userId = interaction.user.id;
  const osId = interaction.options.getString('os', true);
  const cores = interaction.options.getInteger('cores') ?? undefined;
  const memoryMb = interaction.options.getInteger('ram_mb') ?? undefined;
  const diskGb = interaction.options.getInteger('disk_gb') ?? undefined;
  const name = interaction.options.getString('name') ?? undefined;

  await interaction.deferReply({ flags: MessageFlags.Ephemeral });

  // 1. Prevent duplicate concurrent creation requests (IN_PROGRESS state, NOT cooldown)
  const existingLock = store.getActiveLock(userId);
  if (existingLock) {
    return safeEditEphemeral(interaction, {
      embeds: [
        baseEmbed(EMBED_COLORS.warning)
          .setTitle('PROVISIONING ALREADY IN PROGRESS')
          .setDescription('You already have a VPS creation request being processed. Please wait for it to finish before creating another.')
          .addFields(
            { name: 'Active Request Status', value: existingLock.status || 'In Progress', inline: true },
            { name: 'VM ID', value: existingLock.vmId ? `\`${existingLock.vmId}\`` : 'Allocating...', inline: true }
          ),
      ],
    });
  }

  // 2. Enforce 600-second per-user cooldown (only recorded after a previous SUCCESS)
  const remainingCooldown = store.getCooldownRemainingSeconds(userId);
  if (remainingCooldown > 0) {
    return safeEditEphemeral(interaction, {
      embeds: [
        baseEmbed(EMBED_COLORS.warning)
          .setTitle('COOLDOWN ACTIVE')
          .setDescription(
            `You must wait **${formatDurationSeconds(remainingCooldown)}** before provisioning another virtual machine.`
          )
          .addFields({
            name: 'Next Available At',
            value: `<t:${Math.floor((Date.now() + remainingCooldown * 1000) / 1000)}:R>`,
            inline: true,
          }),
      ],
    });
  }

  // 3. Acquire lock with unique idempotency key
  const idempotencyKey = `discord-${userId}-${interaction.id}`;
  const lockAttempt = store.acquireCreationLock(userId, {
    osId,
    idempotencyKey,
    status: 'Submitting Request',
  });
  if (!lockAttempt.ok) {
    return safeEditEphemeral(interaction, {
      embeds: [
        baseEmbed(EMBED_COLORS.warning)
          .setTitle('PROVISIONING ALREADY IN PROGRESS')
          .setDescription('A concurrent VPS creation request was detected for your account. Please wait for it to complete.'),
      ],
    });
  }

  let createdVmId = null;

  try {
    // 4. Request VM creation on Moon Studio backend
    const createRes = await api.createVm(
      userId,
      {
        osId,
        ...(cores !== undefined ? { cores } : {}),
        ...(memoryMb !== undefined ? { memoryMb } : {}),
        ...(diskGb !== undefined ? { diskGb } : {}),
        ...(name ? { name } : {}),
      },
      idempotencyKey
    );

    const vm = createRes?.vm;
    if (!vm || !vm.id) {
      throw new Error('Backend did not return a valid VM ID.');
    }
    createdVmId = vm.id;
    store.updateCreationLock(userId, { vmId: createdVmId, status: vm.status || 'Queued' });

    await safeEditEphemeral(interaction, {
      embeds: [
        baseEmbed(EMBED_COLORS.info)
          .setTitle('VM REQUEST ACCEPTED')
          .setDescription('Your provisioning request has been queued on Moon Studio. You will receive your credentials privately as soon as the VM is ready.')
          .addFields(
            { name: 'VM ID', value: `\`${createdVmId}\``, inline: false },
            { name: 'Operating System', value: getOsLabel(osId, vm.osName), inline: true },
            { name: 'Status', value: 'Preparing', inline: true }
          ),
      ],
    });

    // 5. Poll provisioning status until Ready or Failed (never treat HTTP 201 / Queued as completed)
    const deadline = Date.now() + config.pollTimeoutMs;
    let finalProgress = null;
    let lastShownStatus = 'Preparing';

    while (Date.now() < deadline) {
      await sleep(config.pollIntervalMs);
      let progress;
      try {
        progress = await api.getVmProgress(userId, createdVmId);
      } catch (pollErr) {
        // Transient network hiccup while polling — retry until deadline unless 401/403/404
        if (pollErr?.status === 401 || pollErr?.status === 403 || pollErr?.status === 404) {
          throw pollErr;
        }
        store.recordError('poll-progress', pollErr, [config.apiSecret, config.discordToken]);
        continue;
      }

      if (progress?.failed) {
        const failureMsg = progress.failureReason || progress.statusMessage || 'Provisioning failed on the Moon Studio backend.';
        throw new Error(failureMsg);
      }

      if (progress?.ready) {
        finalProgress = progress;
        break;
      }

      const currentStatus = progress?.status || 'Preparing';
      store.updateCreationLock(userId, { status: currentStatus });
      if (currentStatus !== lastShownStatus) {
        lastShownStatus = currentStatus;
        await safeEditEphemeral(interaction, {
          embeds: [
            baseEmbed(EMBED_COLORS.info)
              .setTitle('VM REQUEST ACCEPTED')
              .setDescription(progress?.statusMessage || 'Your virtual machine is currently being provisioned...')
              .addFields(
                { name: 'VM ID', value: `\`${createdVmId}\``, inline: false },
                { name: 'Operating System', value: getOsLabel(osId, progress?.osName), inline: true },
                { name: 'Status', value: currentStatus, inline: true }
              ),
          ],
        });
      }
    }

    if (!finalProgress) {
      throw new Error(
        `Timed out waiting for VM '${createdVmId}' to finish provisioning after ${Math.round(config.pollTimeoutMs / 1000)}s. You may check its status with /my-vps.`
      );
    }

    // 6. Retrieve real credentials from backend encrypted vault
    const credRes = await api.retrieveCredentials(userId, createdVmId, 'initial');
    const credentials = credRes?.credentials;
    if (!credentials || isPlaceholderPassword(credentials.password)) {
      throw new Error('Backend did not provide valid generated credentials for this virtual machine.');
    }

    // 7. ONLY NOW (Ready + real credentials verified) apply 600s cooldown & release lock
    store.setCooldownAfterSuccess(userId, config.cooldownSeconds);
    store.releaseCreationLock(userId);

    // 8. Message 1: Public notification embed (NO credentials/passwords!)
    const publicEmbed = buildPublicProvisionedEmbed({
      user: interaction.user,
      osId: credentials.osId || osId,
      osName: credentials.osName,
      createdAt: credentials.createdAt || finalProgress.provisioningCompletedAt || new Date().toISOString(),
    });
    try {
      const channel = interaction.channel || (await interaction.client.channels.fetch(config.commandChannelId));
      if (channel && typeof channel.send === 'function') {
        await channel.send({ embeds: [publicEmbed] });
      }
    } catch (pubErr) {
      store.recordError('public-embed', pubErr, [config.apiSecret, config.discordToken, credentials.password]);
    }

    // 9. Attempt private DM delivery
    let dmDelivered = false;
    let dmFailureNote = null;
    try {
      const dmEmbed = buildPrivateCredentialsEmbed(credentials);
      await interaction.user.send({ embeds: [dmEmbed] });
      dmDelivered = true;
    } catch {
      dmDelivered = false;
      dmFailureNote = 'Direct Message could not be delivered (your DMs may be disabled). Please save these credentials from this private message right away.';
    }

    // 10. Message 2: Private ephemeral response (if interaction has not expired)
    const ephemeralEmbed = buildPrivateCredentialsEmbed(
      credentials,
      dmDelivered
        ? 'A private copy of these credentials has also been sent to your Direct Messages.'
        : dmFailureNote
    );
    const ephemeralUpdated = await safeEditEphemeral(interaction, { embeds: [ephemeralEmbed] });

    // 11. Acknowledge credential delivery so backend purges plaintext from its vault immediately
    if (dmDelivered || ephemeralUpdated) {
      try {
        await api.ackCredentials(userId, createdVmId);
      } catch (ackErr) {
        store.recordError('credentials-ack', ackErr, [config.apiSecret, config.discordToken, credentials.password]);
      }
    }
  } catch (err) {
    // STRICT RULE: NEVER apply cooldown on any failure!
    store.releaseCreationLock(userId);
    const safeReason = redactSecrets(err, [config.apiSecret, config.discordToken]);
    store.recordError('create-vps', safeReason, [config.apiSecret, config.discordToken]);

    // Safely clean up a VM that explicitly entered Failed state (never delete Ready/other VMs)
    if (createdVmId) {
      try {
        const progressCheck = await api.getVmProgress(userId, createdVmId);
        if (progressCheck?.failed) {
          await api.cleanupFailedVm(userId, createdVmId);
        }
      } catch {
        // Ignore cleanup errors if backend is unreachable or VM already removed
      }
    }

    const errorEmbed = buildErrorEmbed(
      'VPS PROVISIONING FAILED',
      'Your virtual machine could not be provisioned. **No cooldown has been applied** — you may retry once the issue is resolved.',
      [
        { name: 'Reason', value: safeReason.slice(0, 1024), inline: false },
        ...(createdVmId ? [{ name: 'VM ID', value: `\`${createdVmId}\``, inline: true }] : []),
        { name: 'Cooldown', value: 'Not applied (0s)', inline: true },
      ]
    );
    await safeEditEphemeral(interaction, { embeds: [errorEmbed] });
  }
}

async function handleMyVps(interaction, { config, store, api }) {
  await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  try {
    const res = await api.listVms(interaction.user.id);
    const vms = Array.isArray(res?.vms) ? res.vms : [];
    if (vms.length === 0) {
      return safeEditEphemeral(interaction, {
        embeds: [
          baseEmbed(EMBED_COLORS.neutral)
            .setTitle('MY VIRTUAL MACHINES')
            .setDescription('You do not currently own any Moon Studio virtual machines. Use `/create-vps` to provision one.'),
        ],
      });
    }

    const embed = baseEmbed(EMBED_COLORS.primary)
      .setTitle(`MY VIRTUAL MACHINES (${vms.length})`)
      .setDescription('Below are the virtual machines linked to your Discord account.');

    for (const vm of vms.slice(0, 15)) {
      const endpoint = vm.connectionAddress || vm.publicEndpoint || 'Pending';
      embed.addFields({
        name: `${getOsLabel(vm.osId, vm.osName)} — \`${vm.id}\``,
        value: `**Status:** ${vm.status}\n**Endpoint:** \`${endpoint}\``,
        inline: false,
      });
    }

    return safeEditEphemeral(interaction, { embeds: [embed] });
  } catch (err) {
    store.recordError('my-vps', err, [config.apiSecret, config.discordToken]);
    return safeEditEphemeral(interaction, {
      embeds: [buildErrorEmbed('UNABLE TO FETCH VMS', redactSecrets(err, [config.apiSecret, config.discordToken]))],
    });
  }
}

async function handleVpsInfo(interaction, { config, store, api }) {
  const vmId = interaction.options.getString('vm_id', true).trim();
  if (!isValidVmId(vmId)) {
    return safeReplyEphemeral(interaction, buildErrorEmbed('INVALID VM ID', 'Please provide a valid VM ID.'));
  }

  await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  try {
    const res = await api.getVmConnection(interaction.user.id, vmId);
    const c = res?.connection;
    if (!c) {
      return safeEditEphemeral(interaction, {
        embeds: [buildErrorEmbed('VM NOT FOUND', `Could not retrieve details for \`${vmId}\`.`)],
      });
    }
    const embed = baseEmbed(EMBED_COLORS.info)
      .setTitle('MOON STUDIO – VM INFORMATION')
      .addFields(
        { name: 'VM ID', value: `\`${c.vmId}\``, inline: false },
        { name: 'Operating System', value: getOsLabel(c.osId, c.osName), inline: true },
        { name: 'Status', value: c.status || 'Unknown', inline: true },
        { name: 'Username', value: `\`${c.username || 'N/A'}\``, inline: true },
        { name: 'IP Address', value: `\`${c.ipAddress || 'Unavailable'}\``, inline: true },
        { name: 'Port', value: `\`${c.port ?? 'N/A'}\``, inline: true },
        { name: 'Connection', value: `\`${c.connectionAddress || c.publicEndpoint || 'Unavailable'}\``, inline: false },
        { name: 'Proxy Mode', value: c.proxyon === 'true' ? 'Managed Pool / Relay' : 'Direct Host Egress (proxyon=false)', inline: true },
        { name: 'Tunnel Status', value: c.tunnelStatus || 'N/A', inline: true },
        { name: 'Created At', value: formatTimestampIso(c.createdAt), inline: false }
      );
    if (c.networkNotice) {
      embed.addFields({ name: 'Network Notice', value: String(c.networkNotice).slice(0, 1024), inline: false });
    }
    return safeEditEphemeral(interaction, { embeds: [embed] });
  } catch (err) {
    store.recordError('vps-info', err, [config.apiSecret, config.discordToken]);
    return safeEditEphemeral(interaction, {
      embeds: [buildErrorEmbed('UNABLE TO FETCH VM INFO', redactSecrets(err, [config.apiSecret, config.discordToken]))],
    });
  }
}

async function handleVmPowerAction(interaction, action, { config, store, api }) {
  const vmId = interaction.options.getString('vm_id', true).trim();
  if (!isValidVmId(vmId)) {
    return safeReplyEphemeral(interaction, buildErrorEmbed('INVALID VM ID', 'Please provide a valid VM ID.'));
  }

  await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  const labelMap = {
    start: { verb: 'STARTED', title: 'VM STARTED', fn: () => api.startVm(interaction.user.id, vmId) },
    stop: { verb: 'STOPPED', title: 'VM STOPPED', fn: () => api.stopVm(interaction.user.id, vmId) },
    restart: { verb: 'RESTARTED', title: 'VM RESTARTED', fn: () => api.restartVm(interaction.user.id, vmId) },
  };
  const cfg = labelMap[action];
  try {
    const res = await cfg.fn();
    const vm = res?.vm;
    const embed = baseEmbed(EMBED_COLORS.success)
      .setTitle(cfg.title)
      .setDescription(`Virtual machine \`${vmId}\` has been ${cfg.verb.toLowerCase()}.`)
      .addFields(
        { name: 'VM ID', value: `\`${vmId}\``, inline: true },
        { name: 'Status', value: vm?.status || cfg.verb, inline: true },
        { name: 'Endpoint', value: `\`${vm?.connectionAddress || vm?.publicEndpoint || 'Pending'}\``, inline: false }
      );
    return safeEditEphemeral(interaction, { embeds: [embed] });
  } catch (err) {
    store.recordError(`${action}-vps`, err, [config.apiSecret, config.discordToken]);
    return safeEditEphemeral(interaction, {
      embeds: [buildErrorEmbed(`${action.toUpperCase()} FAILED`, redactSecrets(err, [config.apiSecret, config.discordToken]))],
    });
  }
}

async function handleChangeIp(interaction, { config, store, api }) {
  const vmId = interaction.options.getString('vm_id', true).trim();
  if (!isValidVmId(vmId)) {
    return safeReplyEphemeral(interaction, buildErrorEmbed('INVALID VM ID', 'Please provide a valid VM ID.'));
  }

  await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  try {
    const res = await api.changeVmIp(interaction.user.id, vmId, false);
    const conn = res?.connection;
    const embed = baseEmbed(res?.relayAvailable === false ? EMBED_COLORS.warning : EMBED_COLORS.success)
      .setTitle('IP / ENDPOINT UPDATED')
      .setDescription(res?.relayNotice || `Updated endpoint for virtual machine \`${vmId}\`.`)
      .addFields(
        { name: 'VM ID', value: `\`${vmId}\``, inline: true },
        { name: 'Provider', value: res?.provider || 'Managed Pool', inline: true },
        { name: 'Previous Endpoint', value: `\`${res?.oldEndpoint || 'N/A'}\``, inline: false },
        { name: 'New Endpoint', value: `\`${res?.newEndpoint || conn?.connectionAddress || 'N/A'}\``, inline: false }
      );
    return safeEditEphemeral(interaction, { embeds: [embed] });
  } catch (err) {
    store.recordError('change-ip', err, [config.apiSecret, config.discordToken]);
    return safeEditEphemeral(interaction, {
      embeds: [
        buildErrorEmbed(
          'IP ROTATION FAILED',
          redactSecrets(err, [config.apiSecret, config.discordToken]),
          [{ name: 'VM ID', value: `\`${vmId}\``, inline: true }]
        ),
      ],
    });
  }
}

async function handleDeleteVpsPrompt(interaction, { config, store, api }) {
  const vmId = interaction.options.getString('vm_id', true).trim();
  if (!isValidVmId(vmId)) {
    return safeReplyEphemeral(interaction, buildErrorEmbed('INVALID VM ID', 'Please provide a valid VM ID.'));
  }

  await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  try {
    // Verify ownership BEFORE presenting the confirmation prompt
    const res = await api.getVm(interaction.user.id, vmId);
    const vm = res?.vm;
    if (!vm) {
      return safeEditEphemeral(interaction, {
        embeds: [buildErrorEmbed('VM NOT FOUND', `Virtual machine \`${vmId}\` was not found.`)],
      });
    }

    const token = store.createDeleteConfirmation(interaction.user.id, vmId);
    const confirmRow = new ActionRowBuilder().addComponents(
      new ButtonBuilder()
        .setCustomId(`confirm_delete:${token}`)
        .setLabel('Confirm Delete')
        .setStyle(ButtonStyle.Danger),
      new ButtonBuilder()
        .setCustomId(`cancel_delete:${token}`)
        .setLabel('Cancel')
        .setStyle(ButtonStyle.Secondary)
    );

    const embed = baseEmbed(EMBED_COLORS.warning)
      .setTitle('CONFIRM VM DELETION')
      .setDescription('This action will stop the virtual machine and permanently delete its data. Please confirm to continue.')
      .addFields(
        { name: 'VM ID', value: `\`${vm.id}\``, inline: true },
        { name: 'Operating System', value: getOsLabel(vm.osId, vm.osName), inline: true },
        { name: 'Current Status', value: vm.status || 'Unknown', inline: true }
      );

    return safeEditEphemeral(interaction, { embeds: [embed], components: [confirmRow] });
  } catch (err) {
    store.recordError('delete-vps-prompt', err, [config.apiSecret, config.discordToken]);
    return safeEditEphemeral(interaction, {
      embeds: [buildErrorEmbed('UNABLE TO DELETE VM', redactSecrets(err, [config.apiSecret, config.discordToken]))],
    });
  }
}

async function handleDeleteButton(interaction, { config, store, api }) {
  const customId = interaction.customId || '';
  const isConfirm = customId.startsWith('confirm_delete:');
  const token = customId.slice(customId.indexOf(':') + 1);

  const check = store.consumeDeleteConfirmation(token, interaction.user.id);
  if (!check.ok) {
    return interaction.update({
      embeds: [buildErrorEmbed('CONFIRMATION EXPIRED', check.error)],
      components: [],
    });
  }

  if (!isConfirm) {
    return interaction.update({
      embeds: [
        baseEmbed(EMBED_COLORS.neutral)
          .setTitle('DELETION CANCELLED')
          .setDescription(`Deletion of \`${check.vmId}\` was cancelled. Your virtual machine remains intact.`),
      ],
      components: [],
    });
  }

  await interaction.deferUpdate();
  try {
    await api.deleteVm(interaction.user.id, check.vmId);
    return safeEditEphemeral(interaction, {
      embeds: [
        baseEmbed(EMBED_COLORS.success)
          .setTitle('VM DELETED')
          .setDescription(`Virtual machine \`${check.vmId}\` has been stopped and permanently deleted.`),
      ],
      components: [],
    });
  } catch (err) {
    store.recordError('delete-vps-confirm', err, [config.apiSecret, config.discordToken]);
    return safeEditEphemeral(interaction, {
      embeds: [buildErrorEmbed('DELETION FAILED', redactSecrets(err, [config.apiSecret, config.discordToken]))],
      components: [],
    });
  }
}

async function handleAddAdmin(interaction, { store }) {
  if (!store.isOwner(interaction.user.id)) {
    return safeReplyEphemeral(interaction, buildAccessDeniedEmbed('Only the bot Owner can add admins.'));
  }
  const targetUser = interaction.options.getUser('user', true);
  const result = store.addAdmin(interaction.user.id, targetUser.id);
  if (!result.ok) {
    return safeReplyEphemeral(interaction, buildErrorEmbed('CANNOT ADD ADMIN', result.error));
  }
  return safeReplyEphemeral(
    interaction,
    baseEmbed(EMBED_COLORS.success)
      .setTitle('ADMIN ADDED')
      .setDescription(`<@${targetUser.id}> (\`${targetUser.id}\`) has been added to the Admin list.`)
      .addFields({ name: 'Total Admins', value: String(result.admins.length), inline: true })
  );
}

async function handleRemoveAdmin(interaction, { store }) {
  if (!store.isOwner(interaction.user.id)) {
    return safeReplyEphemeral(interaction, buildAccessDeniedEmbed('Only the bot Owner can remove admins.'));
  }
  const targetUser = interaction.options.getUser('user', true);
  const result = store.removeAdmin(interaction.user.id, targetUser.id);
  if (!result.ok) {
    return safeReplyEphemeral(interaction, buildErrorEmbed('CANNOT REMOVE ADMIN', result.error));
  }
  return safeReplyEphemeral(
    interaction,
    baseEmbed(EMBED_COLORS.success)
      .setTitle('ADMIN REMOVED')
      .setDescription(`<@${targetUser.id}> (\`${targetUser.id}\`) has been removed from the Admin list.`)
      .addFields({ name: 'Total Admins', value: String(result.admins.length), inline: true })
  );
}

async function handleListAdmins(interaction, { config, store }) {
  if (!store.isOwner(interaction.user.id)) {
    return safeReplyEphemeral(interaction, buildAccessDeniedEmbed('Only the bot Owner can view the Admin list.'));
  }
  const admins = store.listAdmins();
  const adminLines =
    admins.length > 0
      ? admins.map((id, i) => `${i + 1}. <@${id}> (\`${id}\`)`).join('\n')
      : 'No additional admins registered.';

  return safeReplyEphemeral(
    interaction,
    baseEmbed(EMBED_COLORS.primary)
      .setTitle('BOT ACCESS CONTROL LIST')
      .addFields(
        { name: 'Owner', value: `<@${config.ownerId}> (\`${config.ownerId}\`)`, inline: false },
        { name: `Admins (${admins.length})`, value: adminLines.slice(0, 1024), inline: false }
      )
  );
}

async function handleDebugTime(interaction, { config, store, api }) {
  if (!store.isAdmin(interaction.user.id)) {
    return safeReplyEphemeral(interaction, buildAccessDeniedEmbed('This diagnostic command is restricted to Owner and Admins only.'));
  }

  await interaction.deferReply({ flags: MessageFlags.Ephemeral });

  const now = new Date();
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  const botUptime = formatDurationSeconds(process.uptime());
  const wsPing = interaction.client?.ws?.ping ?? -1;
  const wsStatus = wsPing >= 0 ? `Connected (${wsPing}ms)` : 'Connected (Ping N/A)';

  let apiHealthText = 'Unreachable';
  let responseTimeText = 'N/A';
  let provisioningTasks = 'N/A';
  try {
    const start = Date.now();
    const health = await api.getHealth();
    const elapsed = Date.now() - start;
    apiHealthText = health?.status === 'ok' ? 'Healthy' : 'Degraded';
    responseTimeText = `${elapsed}ms`;
    provisioningTasks = String(health?.provisioningTasks ?? 0);
  } catch (err) {
    apiHealthText = `Error (${redactSecrets(err, [config.apiSecret, config.discordToken]).slice(0, 120)})`;
    responseTimeText = api.lastLatencyMs !== null ? `${api.lastLatencyMs}ms` : 'Timeout';
  }

  const cooldowns = store.listActiveCooldowns();
  const locks = store.listActiveLocks();
  const recentErrors = store.getRecentErrors(5);

  const cooldownSummary =
    cooldowns.length > 0
      ? `${cooldowns.length} active (soonest expires in ${formatDurationSeconds(cooldowns[0].remainingSeconds)})`
      : 'None active';

  const lockSummary =
    locks.length > 0
      ? locks
          .slice(0, 5)
          .map((l) => `<@${l.userId}>: ${l.status || 'Working'}${l.vmId ? ` (\`${l.vmId}\`)` : ''}`)
          .join('\n')
      : 'None active';

  const errorSummary =
    recentErrors.length > 0
      ? recentErrors
          .map((e) => `• [${e.context}] ${redactSecrets(e.message, [config.apiSecret, config.discordToken]).slice(0, 120)}`)
          .join('\n')
      : 'No recent errors';

  const embed = baseEmbed(EMBED_COLORS.info)
    .setTitle('MOON STUDIO – SYSTEM DIAGNOSTICS')
    .addFields(
      { name: 'Current Server Time', value: now.toISOString(), inline: false },
      { name: 'Timezone', value: timezone, inline: true },
      { name: 'Bot Uptime', value: botUptime, inline: true },
      { name: 'Discord API Connection', value: wsStatus, inline: true },
      { name: 'Moon Studio API Health', value: apiHealthText, inline: true },
      { name: 'Backend Response Time', value: responseTimeText, inline: true },
      { name: 'VM Provisioning Tasks', value: provisioningTasks, inline: true },
      { name: 'Current Cooldowns', value: cooldownSummary, inline: false },
      { name: 'Active Creation Locks', value: lockSummary.slice(0, 1024), inline: false },
      { name: 'Recent Errors', value: errorSummary.slice(0, 1024), inline: false }
    );

  return safeEditEphemeral(interaction, { embeds: [embed] });
}

async function handleHelp(interaction, { config, store }) {
  const isAdmin = store.isAdmin(interaction.user.id);
  const isOwner = store.isOwner(interaction.user.id);

  const embed = baseEmbed(EMBED_COLORS.primary)
    .setTitle('MOON STUDIO – COMMAND REFERENCE')
    .setDescription(`Commands are strictly restricted to <#${config.commandChannelId}>.`)
    .addFields(
      {
        name: 'Virtual Machine Commands',
        value: [
          '`/create-vps os:<debian-12|windows-10|windows-7>` — Provision a new VPS',
          '`/my-vps` — List your virtual machines',
          '`/vps-info vm_id:<id>` — Inspect VM status & connection info',
          '`/start-vps vm_id:<id>` — Start your VM',
          '`/stop-vps vm_id:<id>` — Gracefully stop your VM',
          '`/restart-vps vm_id:<id>` — Restart your VM',
          '`/change-ip vm_id:<id>` — Rotate IP/endpoint (when enabled)',
          '`/delete-vps vm_id:<id>` — Delete your VM (requires confirmation)',
        ].join('\n'),
        inline: false,
      },
      {
        name: 'Cooldown Policy',
        value: `A **${config.cooldownSeconds}-second** cooldown applies **only after** a VPS finishes provisioning successfully. Failures never trigger a cooldown.`,
        inline: false,
      }
    );

  if (isAdmin) {
    const adminLines = ['`/debug-time` — View live bot & backend health diagnostics'];
    if (isOwner) {
      adminLines.push('`/add-admin user:@User` — Grant Admin access');
      adminLines.push('`/remove-admin user:@User` — Revoke Admin access');
      adminLines.push('`/list-admins` — View Owner and Admins');
    }
    embed.addFields({ name: 'Staff Commands', value: adminLines.join('\n'), inline: false });
  }

  return safeReplyEphemeral(interaction, embed);
}

// ---------------------------------------------------------------------------
// Interaction Router (Channel Gate + Command Dispatch)
// ---------------------------------------------------------------------------

export async function handleInteraction(interaction, ctx) {
  const { config } = ctx;

  // STRICT CHANNEL RESTRICTION: Exact Channel ID check before ANY action or API call
  if (!buildChannelAllowed(interaction.channelId, config.commandChannelId)) {
    if (interaction.isRepliable()) {
      return safeReplyEphemeral(interaction, buildAccessDeniedEmbed());
    }
    return;
  }

  if (interaction.isButton()) {
    if (
      interaction.customId.startsWith('confirm_delete:') ||
      interaction.customId.startsWith('cancel_delete:')
    ) {
      return handleDeleteButton(interaction, ctx);
    }
    return;
  }

  if (!interaction.isChatInputCommand()) return;

  switch (interaction.commandName) {
    case 'create-vps':
      return handleCreateVps(interaction, ctx);
    case 'my-vps':
      return handleMyVps(interaction, ctx);
    case 'vps-info':
      return handleVpsInfo(interaction, ctx);
    case 'start-vps':
      return handleVmPowerAction(interaction, 'start', ctx);
    case 'stop-vps':
      return handleVmPowerAction(interaction, 'stop', ctx);
    case 'restart-vps':
      return handleVmPowerAction(interaction, 'restart', ctx);
    case 'change-ip':
      return handleChangeIp(interaction, ctx);
    case 'delete-vps':
      return handleDeleteVpsPrompt(interaction, ctx);
    case 'add-admin':
      return handleAddAdmin(interaction, ctx);
    case 'remove-admin':
      return handleRemoveAdmin(interaction, ctx);
    case 'list-admins':
      return handleListAdmins(interaction, ctx);
    case 'debug-time':
      return handleDebugTime(interaction, ctx);
    case 'help':
      return handleHelp(interaction, ctx);
    default:
      return safeReplyEphemeral(interaction, buildErrorEmbed('UNKNOWN COMMAND', 'This command is not supported.'));
  }
}

// ---------------------------------------------------------------------------
// Slash Command Registration & Startup
// ---------------------------------------------------------------------------

async function registerCommands(config) {
  const rest = new REST({ version: '10' }).setToken(config.discordToken);
  const commands = buildSlashCommands();

  if (config.guildId && !config.registerGlobally) {
    await rest.put(Routes.applicationGuildCommands(config.clientId, config.guildId), { body: commands });
    console.log(`[DiscordBot] Registered ${commands.length} slash commands for guild ${config.guildId}.`);
  } else {
    await rest.put(Routes.applicationCommands(config.clientId), { body: commands });
    console.log(`[DiscordBot] Registered ${commands.length} global slash commands.`);
  }
}

async function main() {
  const config = loadConfig(process.env);
  const registerOnly = process.argv.includes('--register-only');

  if (!config.discordToken || !config.clientId) {
    console.error('[DiscordBot] Missing required environment variables: DISCORD_BOT_TOKEN and DISCORD_CLIENT_ID.');
    process.exit(1);
  }

  const urlCheck = validateApiBaseUrl(config.apiBaseUrl);
  if (!registerOnly) {
    if (!urlCheck.valid) {
      console.error(`[DiscordBot] ${urlCheck.reason}`);
      process.exit(1);
    }
    if (urlCheck.warning) {
      console.warn(`[DiscordBot] ${urlCheck.warning}`);
    }
    if (!config.apiSecret) {
      console.error('[DiscordBot] Missing required environment variable: DISCORD_BOT_API_SECRET.');
      process.exit(1);
    }
  }

  await registerCommands(config);
  if (registerOnly) {
    process.exit(0);
  }

  const store = new BotStateStore(config.stateFilePath, {
    ownerId: config.ownerId,
    cooldownSeconds: config.cooldownSeconds,
  });
  const api = new MoonStudioApiClient(config);

  const client = new Client({
    intents: [GatewayIntentBits.Guilds],
  });

  client.once('ready', () => {
    console.log(`[DiscordBot] Logged in as ${client.user.tag} | Allowed Channel: ${config.commandChannelId} | Owner: ${config.ownerId}`);
  });

  client.on('error', (err) => {
    store.recordError('discord-client', err, [config.discordToken, config.apiSecret]);
    console.error('[DiscordBot] Client error:', redactSecrets(err, [config.discordToken, config.apiSecret]));
  });

  client.on('shardReconnecting', () => {
    console.log('[DiscordBot] Reconnecting to Discord gateway...');
  });

  client.on('interactionCreate', async (interaction) => {
    try {
      await handleInteraction(interaction, { config, store, api });
    } catch (err) {
      store.recordError('interaction', err, [config.discordToken, config.apiSecret]);
      console.error('[DiscordBot] Unhandled interaction error:', redactSecrets(err, [config.discordToken, config.apiSecret]));
      if (interaction.isRepliable()) {
        await safeReplyEphemeral(
          interaction,
          buildErrorEmbed('INTERNAL ERROR', 'An unexpected error occurred while processing your request.')
        );
      }
    }
  });

  const shutdown = () => {
    console.log('[DiscordBot] Shutting down gracefully...');
    store.save();
    client.destroy();
    process.exit(0);
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);

  await client.login(config.discordToken);
}

const isMainModule =
  Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isMainModule) {
  main().catch((err) => {
    console.error('[DiscordBot] Fatal startup error:', redactSecrets(err));
    process.exit(1);
  });
}
