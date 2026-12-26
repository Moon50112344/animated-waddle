import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
// @ts-ignore standalone ESM module in Discord-explore/
import {
  BotStateStore,
  DEFAULT_OWNER_ID,
  DEFAULT_COMMAND_CHANNEL_ID,
  buildSlashCommands,
  buildPublicProvisionedEmbed,
  buildPrivateCredentialsEmbed,
  handleInteraction,
  redactSecrets,
  validateApiBaseUrl,
} from '../../Discord-explore/index.js';

const OWNER_ID = DEFAULT_OWNER_ID;
const ADMIN_ID = '333333333333333333';
const USER_A = '111111111111111111';
const USER_B = '222222222222222222';
const CHANNEL_ID = DEFAULT_COMMAND_CHANNEL_ID;

function createMockInteraction(opts: {
  commandName: string;
  userId?: string;
  username?: string;
  channelId?: string | null;
  strings?: Record<string, string>;
  integers?: Record<string, number>;
  users?: Record<string, { id: string; username: string }>;
  dmShouldFail?: boolean;
}) {
  const replies: unknown[] = [];
  const edits: unknown[] = [];
  const dms: unknown[] = [];
  const channelMessages: unknown[] = [];

  const interaction = {
    id: String(Math.floor(Math.random() * 1e17) + 1e17),
    commandName: opts.commandName,
    channelId: opts.channelId === undefined ? CHANNEL_ID : opts.channelId,
    deferred: false,
    replied: false,
    user: {
      id: opts.userId || USER_A,
      username: opts.username || 'alice',
      displayAvatarURL: () => 'https://cdn.discordapp.com/embed/avatars/0.png',
      send: async (payload: unknown) => {
        if (opts.dmShouldFail) {
          const err = new Error('Cannot send messages to this user') as Error & { code: number };
          err.code = 50007;
          throw err;
        }
        dms.push(payload);
      },
    },
    channel: {
      send: async (payload: unknown) => {
        channelMessages.push(payload);
      },
    },
    options: {
      getString: (name: string, required?: boolean) => {
        const val = opts.strings?.[name];
        if (required && val === undefined) throw new Error(`Missing string option ${name}`);
        return val ?? null;
      },
      getInteger: (name: string) => opts.integers?.[name] ?? null,
      getUser: (name: string, required?: boolean) => {
        const val = opts.users?.[name];
        if (required && !val) throw new Error(`Missing user option ${name}`);
        return val ?? null;
      },
    },
    isRepliable: () => true,
    isButton: () => false,
    isChatInputCommand: () => true,
    deferReply: async () => {
      interaction.deferred = true;
    },
    reply: async (payload: unknown) => {
      interaction.replied = true;
      replies.push(payload);
    },
    editReply: async (payload: unknown) => {
      interaction.replied = true;
      edits.push(payload);
    },
  };

  return { interaction, replies, edits, dms, channelMessages };
}

function makeConfig(stateFilePath: string) {
  return {
    discordToken: 'super-secret-discord-bot-token',
    clientId: '123456789012345678',
    guildId: '987654321098765432',
    apiBaseUrl: 'https://moon.example.com',
    apiSecret: 'super-secret-backend-api-token',
    ownerId: OWNER_ID,
    commandChannelId: CHANNEL_ID,
    cooldownSeconds: 600,
    pollIntervalMs: 5,
    pollTimeoutMs: 500,
    apiTimeoutMs: 5000,
    stateFilePath,
  };
}

test('validateApiBaseUrl rejects missing URL, warns on remote HTTP, and allows HTTPS', () => {
  assert.equal(validateApiBaseUrl('').valid, false);
  assert.equal(validateApiBaseUrl('ftp://moon.example.com').valid, false);
  const remoteHttp = validateApiBaseUrl('http://moon.example.com');
  assert.equal(remoteHttp.valid, true);
  assert.ok(remoteHttp.warning);
  const remoteHttps = validateApiBaseUrl('https://moon.example.com/');
  assert.equal(remoteHttps.valid, true);
  assert.equal(remoteHttps.warning, null);
  assert.equal(remoteHttps.normalized, 'https://moon.example.com');
});

test('redactSecrets scrubs bot token, API secret, Bearer headers, and JSON password fields', () => {
  const raw = 'Authorization: Bearer my-secret-token {"password":"RealPassword123!"} apiSecret=abc123456';
  const clean = redactSecrets(raw, ['abc123456']);
  assert.equal(clean.includes('my-secret-token'), false);
  assert.equal(clean.includes('RealPassword123!'), false);
  assert.equal(clean.includes('abc123456'), false);
});

test('buildSlashCommands registers all required commands and supported OS choices', () => {
  const cmds = buildSlashCommands();
  const names = cmds.map((c: { name: string }) => c.name);
  for (const required of [
    'create-vps',
    'my-vps',
    'vps-info',
    'start-vps',
    'stop-vps',
    'restart-vps',
    'change-ip',
    'delete-vps',
    'add-admin',
    'remove-admin',
    'list-admins',
    'debug-time',
    'help',
  ]) {
    assert.ok(names.includes(required), `Missing slash command /${required}`);
  }
  const createCmd = cmds.find((c: { name: string }) => c.name === 'create-vps');
  assert.ok(createCmd?.options);
  const osOpt = createCmd.options.find((o: { name: string }) => o.name === 'os') as
    | { choices?: Array<{ value: string }> }
    | undefined;
  assert.ok(osOpt?.choices);
  assert.deepEqual(
    osOpt.choices.map((ch) => ch.value),
    ['debian-12', 'windows-10', 'windows-7']
  );
});

test('Channel restriction blocks wrong channels and DMs with private Embed and zero API calls', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'moon-bot-chan-'));
  try {
    const config = makeConfig(path.join(tmpDir, 'state.json'));
    const store = new BotStateStore(config.stateFilePath, { ownerId: OWNER_ID, cooldownSeconds: 600 });
    let apiCalls = 0;
    const api = {
      listVms: async () => {
        apiCalls += 1;
        return { vms: [] };
      },
    };

    for (const badChannel of ['999999999999999999', null]) {
      const mock = createMockInteraction({ commandName: 'my-vps', channelId: badChannel });
      await handleInteraction(mock.interaction, { config, store, api });
      assert.equal(apiCalls, 0);
      assert.equal(mock.replies.length, 1);
      const replyPayload = mock.replies[0] as { embeds: Array<{ data: { title: string } }>; flags: number };
      assert.equal(replyPayload.embeds[0].data.title, 'ACCESS DENIED');
      assert.ok(replyPayload.flags > 0);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Owner & Admin RBAC persists across restarts and restricts /add-admin, /remove-admin, /debug-time', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'moon-bot-rbac-'));
  const statePath = path.join(tmpDir, 'state.json');
  try {
    const config = makeConfig(statePath);
    const store1 = new BotStateStore(statePath, { ownerId: OWNER_ID, cooldownSeconds: 600 });
    const api = {
      lastLatencyMs: 12,
      getHealth: async () => ({ status: 'ok', provisioningTasks: 0 }),
    };

    // Normal user denied /debug-time
    const userDebug = createMockInteraction({ commandName: 'debug-time', userId: USER_A });
    await handleInteraction(userDebug.interaction, { config, store: store1, api });
    assert.equal((userDebug.replies[0] as { embeds: Array<{ data: { title: string } }> }).embeds[0].data.title, 'ACCESS DENIED');

    // Non-owner cannot add admin
    const userAdd = createMockInteraction({
      commandName: 'add-admin',
      userId: USER_A,
      users: { user: { id: ADMIN_ID, username: 'mod' } },
    });
    await handleInteraction(userAdd.interaction, { config, store: store1, api });
    assert.equal(store1.isAdmin(ADMIN_ID), false);

    // Owner adds admin
    const ownerAdd = createMockInteraction({
      commandName: 'add-admin',
      userId: OWNER_ID,
      users: { user: { id: ADMIN_ID, username: 'mod' } },
    });
    await handleInteraction(ownerAdd.interaction, { config, store: store1, api });
    assert.equal(store1.isAdmin(ADMIN_ID), true);

    // Restart store and verify admin persisted
    const store2 = new BotStateStore(statePath, { ownerId: OWNER_ID, cooldownSeconds: 600 });
    assert.equal(store2.isAdmin(ADMIN_ID), true);

    // Admin cannot add another admin or remove owner
    const adminAddOther = createMockInteraction({
      commandName: 'add-admin',
      userId: ADMIN_ID,
      users: { user: { id: USER_B, username: 'bob' } },
    });
    await handleInteraction(adminAddOther.interaction, { config, store: store2, api });
    assert.equal(store2.isAdmin(USER_B), false);

    const ownerRemoveSelf = createMockInteraction({
      commandName: 'remove-admin',
      userId: OWNER_ID,
      users: { user: { id: OWNER_ID, username: 'owner' } },
    });
    await handleInteraction(ownerRemoveSelf.interaction, { config, store: store2, api });
    assert.equal(store2.isOwner(OWNER_ID), true);

    // Admin CAN use /debug-time and secrets are NOT present in embed JSON
    const adminDebug = createMockInteraction({ commandName: 'debug-time', userId: ADMIN_ID });
    await handleInteraction(adminDebug.interaction, { config, store: store2, api });
    const debugJson = JSON.stringify(adminDebug.edits[0]);
    assert.ok(debugJson.includes('SYSTEM DIAGNOSTICS'));
    assert.equal(debugJson.includes(config.apiSecret), false);
    assert.equal(debugJson.includes(config.discordToken), false);

    // Owner removes admin
    const ownerRemoveAdmin = createMockInteraction({
      commandName: 'remove-admin',
      userId: OWNER_ID,
      users: { user: { id: ADMIN_ID, username: 'mod' } },
    });
    await handleInteraction(ownerRemoveAdmin.interaction, { config, store: store2, api });
    assert.equal(store2.isAdmin(ADMIN_ID), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('create-vps applies 600s cooldown ONLY on success, never leaks password publicly, handles closed DMs, and isolates users', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'moon-bot-create-'));
  const statePath = path.join(tmpDir, 'state.json');
  try {
    const config = makeConfig(statePath);
    const store = new BotStateStore(statePath, { ownerId: OWNER_ID, cooldownSeconds: 600 });
    const cleanedUp: string[] = [];
    const acked: string[] = [];

    // 1. Provisioning failure MUST NOT trigger cooldown & cleans up failed VM
    const failApi = {
      createVm: async () => ({ vm: { id: 'vm-debian-12-fail1', status: 'Queued', osName: 'Debian 12' } }),
      getVmProgress: async () => ({ failed: true, ready: false, failureReason: 'Insufficient RAM' }),
      cleanupFailedVm: async (_u: string, id: string) => {
        cleanedUp.push(id);
      },
    };
    const failMock = createMockInteraction({ commandName: 'create-vps', userId: USER_A, strings: { os: 'debian-12' } });
    await handleInteraction(failMock.interaction, { config, store, api: failApi });
    assert.equal(store.getCooldownRemainingSeconds(USER_A), 0);
    assert.equal(store.getActiveLock(USER_A), null);
    assert.deepEqual(cleanedUp, ['vm-debian-12-fail1']);

    // 2. Placeholder password [VAULT_PROTECTED] MUST be treated as failure with NO cooldown
    const placeholderApi = {
      createVm: async () => ({ vm: { id: 'vm-debian-12-ph1', status: 'Queued', osName: 'Debian 12' } }),
      getVmProgress: async () => ({ failed: false, ready: true, osName: 'Debian 12' }),
      retrieveCredentials: async () => ({
        credentials: {
          vmId: 'vm-debian-12-ph1',
          osId: 'debian-12',
          osName: 'Debian 12',
          password: '[VAULT_PROTECTED]',
          username: 'moon_ph1',
        },
      }),
    };
    const phMock = createMockInteraction({ commandName: 'create-vps', userId: USER_A, strings: { os: 'debian-12' } });
    await handleInteraction(phMock.interaction, { config, store, api: placeholderApi });
    assert.equal(store.getCooldownRemainingSeconds(USER_A), 0);
    assert.equal(store.getActiveLock(USER_A), null);

    // 3. Successful creation with closed DMs still succeeds, posts NO password publicly, sends ephemeral details, starts 600s cooldown
    const okApi = {
      createVm: async () => ({ vm: { id: 'vm-debian-12-ok1', status: 'Queued', osName: 'Debian 12' } }),
      getVmProgress: async () => ({ failed: false, ready: true, osName: 'Debian 12', provisioningCompletedAt: new Date().toISOString() }),
      retrieveCredentials: async () => ({
        credentials: {
          vmId: 'vm-debian-12-ok1',
          osId: 'debian-12',
          osName: 'Debian 12',
          status: 'Ready',
          ipAddress: '203.0.113.77',
          port: 3390,
          connectionAddress: '203.0.113.77:3390',
          username: 'moon_ok1',
          password: 'UltraRealPassword!98',
          createdAt: new Date().toISOString(),
        },
      }),
      ackCredentials: async (_u: string, id: string) => {
        acked.push(id);
      },
    };
    const okMock = createMockInteraction({
      commandName: 'create-vps',
      userId: USER_A,
      strings: { os: 'debian-12' },
      dmShouldFail: true,
    });
    await handleInteraction(okMock.interaction, { config, store, api: okApi });

    assert.equal(okMock.channelMessages.length, 1);
    const pubJson = JSON.stringify(okMock.channelMessages[0]);
    assert.ok(pubJson.includes('VPS PROVISIONED'));
    assert.equal(pubJson.includes('UltraRealPassword!98'), false);
    assert.equal(pubJson.includes('moon_ok1'), false);

    const lastEphemeral = JSON.stringify(okMock.edits[okMock.edits.length - 1]);
    assert.ok(lastEphemeral.includes('UltraRealPassword!98'));
    assert.ok(lastEphemeral.includes('203.0.113.77:3390'));
    assert.ok(lastEphemeral.includes('Direct Message could not be delivered'));
    assert.deepEqual(acked, ['vm-debian-12-ok1']);
    assert.ok(store.getCooldownRemainingSeconds(USER_A) > 500);
    assert.equal(store.getCooldownRemainingSeconds(USER_B), 0);

    // 4. Cooldown persists across store restart
    const restartedStore = new BotStateStore(statePath, { ownerId: OWNER_ID, cooldownSeconds: 600 });
    assert.ok(restartedStore.getCooldownRemainingSeconds(USER_A) > 500);

    // 5. Concurrent lock is distinct from cooldown
    restartedStore.acquireCreationLock(USER_B, { osId: 'windows-10', status: 'Installing', vmId: 'vm-win10-b' });
    let dupCalls = 0;
    const dupMock = createMockInteraction({ commandName: 'create-vps', userId: USER_B, strings: { os: 'windows-10' } });
    await handleInteraction(dupMock.interaction, {
      config,
      store: restartedStore,
      api: {
        createVm: async () => {
          dupCalls += 1;
          return {};
        },
      },
    });
    assert.equal(dupCalls, 0);
    assert.ok(JSON.stringify(dupMock.edits[0]).includes('PROVISIONING ALREADY IN PROGRESS'));

    // Also verify embed helper purity
    const pEmbed = buildPublicProvisionedEmbed({
      user: { id: USER_A, username: 'alice', displayAvatarURL: () => 'https://example.com/a.png' },
      osId: 'windows-10',
      osName: 'Windows 10',
      createdAt: new Date().toISOString(),
    });
    assert.equal(pEmbed.data.thumbnail?.url, 'https://example.com/a.png');

    const cEmbed = buildPrivateCredentialsEmbed({
      vmId: 'vm-win10-x',
      osId: 'windows-10',
      ipAddress: '198.51.100.1',
      port: 3391,
      username: 'Administrator',
      password: 'SecretValue!12',
      createdAt: new Date().toISOString(),
    });
    assert.ok(JSON.stringify(cEmbed.data).includes('SecretValue!12'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
