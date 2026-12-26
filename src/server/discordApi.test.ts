import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import {
  createDiscordApiRouter,
  constantTimeTokenEqual,
  isValidDiscordUserId,
  isValidIdempotencyKey,
  isPlaceholderPassword,
  IdempotencyStore,
} from './discordApi';
import { vmManager, VmRecord } from './vmManager';
import { credentialVault } from './credentialPolicy';
import { ipPoolService } from './ipPoolService';
import { checkIpMachineQuota, getOwnedVmForIp, isVmOwnedByIp } from './ipQuota';

const SECRET = 'unit-test-discord-secret-998877665544332211';
const USER_A = '111111111111111111';
const USER_B = '222222222222222222';

function makeTestApp(idempotencyFilePath: string) {
  const app = express();
  app.use(express.json());
  app.use('/api/v1/discord', createDiscordApiRouter({ idempotencyFilePath }));
  app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));
  return app;
}

async function withServer<T>(app: express.Express, fn: (baseUrl: string) => Promise<T>): Promise<T> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    return await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

function makeFakeVm(overrides: Partial<VmRecord>): VmRecord {
  const now = new Date().toISOString();
  return {
    id: 'vm-test-1',
    name: 'Test VM',
    osId: 'debian-12',
    osName: 'Debian 12',
    version: '12',
    imageId: 'debian-12-standard.iso',
    cores: 2,
    memoryMb: 2048,
    diskGb: 20,
    username: 'moon_test1',
    password: '[VAULT_PROTECTED]',
    localPort: 3395,
    ipAddress: '10.200.0.5',
    publicEndpoint: '10.200.0.5:3395',
    hypervisorId: 'container-native-linux',
    networkConfig: {
      interfaceType: 'VirtIO-net',
      localPort: 3395,
      guestPort: 3389,
      natForwarding: true,
    },
    status: 'Ready',
    createdAt: now,
    updatedAt: now,
    provisioningCompletedAt: now,
    isApiManaged: true,
    ...overrides,
  };
}

test('helper validators enforce strict snowflakes, idempotency keys, constant-time compare, and placeholder rejection', () => {
  assert.equal(isValidDiscordUserId(USER_A), true);
  assert.equal(isValidDiscordUserId('1390253651574132828'), true);
  assert.equal(isValidDiscordUserId('not-an-id'), false);
  assert.equal(isValidDiscordUserId('12345'), false);

  assert.equal(isValidIdempotencyKey('discord-111111111111111111-999999999999999999'), true);
  assert.equal(isValidIdempotencyKey('bad key with spaces'), false);

  assert.equal(constantTimeTokenEqual(SECRET, SECRET), true);
  assert.equal(constantTimeTokenEqual('wrong', SECRET), false);
  assert.equal(constantTimeTokenEqual(SECRET + 'x', SECRET), false);

  assert.equal(isPlaceholderPassword(''), true);
  assert.equal(isPlaceholderPassword('[VAULT_PROTECTED]'), true);
  assert.equal(isPlaceholderPassword('[POLICY_MANAGED]'), true);
  assert.equal(isPlaceholderPassword('[REDACTED]'), true);
  assert.equal(isPlaceholderPassword('Str0ng!Pass#2026'), false);
});

test('ipQuota excludes Discord-owned VMs from website IP ownership and quotas (no fake IPs)', () => {
  const discordVm = {
    id: 'vm-debian-12-disc1',
    name: 'Discord VM',
    osId: 'debian-12',
    status: 'Ready',
    discordOwnerId: USER_A,
  };
  const webVm = {
    id: 'vm-debian-12-web1',
    name: 'Web VM',
    osId: 'debian-12',
    status: 'Ready',
    ownerIp: '203.0.113.10',
  };

  assert.equal(isVmOwnedByIp(discordVm, '127.0.0.1'), false);
  assert.equal(isVmOwnedByIp(discordVm, '203.0.113.10'), false);
  assert.equal(isVmOwnedByIp(webVm, '203.0.113.10'), true);
  assert.equal(getOwnedVmForIp([discordVm], '127.0.0.1'), undefined);
  assert.equal(checkIpMachineQuota([discordVm], '127.0.0.1', 1).allowed, true);
  assert.equal(checkIpMachineQuota([webVm], '203.0.113.10', 1).allowed, false);
});

test('IdempotencyStore persists across restarts', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'moon-idem-'));
  const filePath = path.join(tmpDir, 'idem.json');
  try {
    const store1 = new IdempotencyStore(filePath);
    store1.set({
      key: 'discord-key-123456',
      discordUserId: USER_A,
      vmId: 'vm-debian-12-abc',
      osId: 'debian-12',
      createdAt: new Date().toISOString(),
    });

    const store2 = new IdempotencyStore(filePath);
    const loaded = store2.get('discord-key-123456');
    assert.ok(loaded);
    assert.equal(loaded.vmId, 'vm-debian-12-abc');
    assert.equal(loaded.discordUserId, USER_A);

    store2.deleteByVmId('vm-debian-12-abc');
    const store3 = new IdempotencyStore(filePath);
    assert.equal(store3.get('discord-key-123456'), undefined);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Discord API enforces secret auth, returns 503 when unset without breaking /api/health', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'moon-api-auth-'));
  const prevSecret = process.env.DISCORD_BOT_API_SECRET;
  const app = makeTestApp(path.join(tmpDir, 'idem.json'));

  try {
    await withServer(app, async (baseUrl) => {
      // Unset secret => 503 on Discord API, 200 on normal website health
      delete process.env.DISCORD_BOT_API_SECRET;
      const healthRes = await fetch(`${baseUrl}/api/health`);
      assert.equal(healthRes.status, 200);

      const unconfRes = await fetch(`${baseUrl}/api/v1/discord/health`);
      assert.equal(unconfRes.status, 503);

      // Configured secret => reject missing/wrong, accept valid Bearer and X-Discord-Bot-Secret
      process.env.DISCORD_BOT_API_SECRET = SECRET;

      const noTokenRes = await fetch(`${baseUrl}/api/v1/discord/health`);
      assert.equal(noTokenRes.status, 401);

      const badTokenRes = await fetch(`${baseUrl}/api/v1/discord/health`, {
        headers: { Authorization: 'Bearer totally-wrong-secret' },
      });
      assert.equal(badTokenRes.status, 401);

      const okBearer = await fetch(`${baseUrl}/api/v1/discord/health`, {
        headers: { Authorization: `Bearer ${SECRET}` },
      });
      assert.equal(okBearer.status, 200);
      const body = (await okBearer.json()) as { success: boolean; supportedOsIds: string[] };
      assert.equal(body.success, true);
      assert.deepEqual(body.supportedOsIds, ['debian-12', 'windows-10', 'windows-7']);

      const okHeader = await fetch(`${baseUrl}/api/v1/discord/os-list`, {
        headers: { 'X-Discord-Bot-Secret': SECRET },
      });
      assert.equal(okHeader.status, 200);

      // Invalid OS ID rejected
      const badOs = await fetch(`${baseUrl}/api/v1/discord/vms`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${SECRET}`,
          'Content-Type': 'application/json',
          'X-Discord-User-Id': USER_A,
        },
        body: JSON.stringify({ osId: 'fake-os-99' }),
      });
      assert.equal(badOs.status, 400);

      // Invalid Discord User ID rejected
      const badUser = await fetch(`${baseUrl}/api/v1/discord/vms`, {
        headers: {
          Authorization: `Bearer ${SECRET}`,
          'X-Discord-User-Id': 'invalid',
        },
      });
      assert.equal(badUser.status, 400);
    });
  } finally {
    if (prevSecret === undefined) delete process.env.DISCORD_BOT_API_SECRET;
    else process.env.DISCORD_BOT_API_SECRET = prevSecret;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Discord API blocks IDOR across users, delivers real vault credentials once, respects proxyon, and safely cleans up only Failed VMs', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'moon-api-idor-'));
  const prevSecret = process.env.DISCORD_BOT_API_SECRET;
  process.env.DISCORD_BOT_API_SECRET = SECRET;

  const vmStore = new Map<string, VmRecord>();
  const vmA = makeTestApp(path.join(tmpDir, 'idem.json'));

  const userAVm = makeFakeVm({ id: 'vm-debian-12-ownerA', discordOwnerId: USER_A, status: 'Ready' });
  const webVm = makeFakeVm({ id: 'vm-debian-12-webonly', ownerIp: '203.0.113.5', discordOwnerId: undefined, status: 'Ready' });
  const failedVm = makeFakeVm({ id: 'vm-debian-12-failA', discordOwnerId: USER_A, status: 'Failed', failureReason: 'Simulated failure' });
  vmStore.set(userAVm.id, userAVm);
  vmStore.set(webVm.id, webVm);
  vmStore.set(failedVm.id, failedVm);

  credentialVault.store(USER_A, {
    vps_id: userAVm.id,
    os_id: userAVm.osId,
    os_name: userAVm.osName,
    public_ip: '203.0.113.42',
    public_endpoint: '203.0.113.42:3395',
    username: userAVm.username,
    password: 'RealGenerated!Pwd99',
    created_at: userAVm.createdAt,
  });

  const origGetVm = vmManager.getVm.bind(vmManager);
  const origGetAllVms = vmManager.getAllVms.bind(vmManager);
  const origDeleteVm = vmManager.deleteVm.bind(vmManager);
  const origGetProxyon = ipPoolService.getProxyon.bind(ipPoolService);

  const deletedIds: string[] = [];
  vmManager.getVm = (id: string) => vmStore.get(id);
  vmManager.getAllVms = () => Array.from(vmStore.values());
  vmManager.deleteVm = async (id: string) => {
    deletedIds.push(id);
    return vmStore.delete(id);
  };
  ipPoolService.getProxyon = () => 'false';

  try {
    await withServer(vmA, async (baseUrl) => {
      // User B cannot read User A's VM, credentials, or delete it
      const bRead = await fetch(`${baseUrl}/api/v1/discord/vms/${userAVm.id}`, {
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_B },
      });
      assert.equal(bRead.status, 403);

      const bCreds = await fetch(`${baseUrl}/api/v1/discord/vms/${userAVm.id}/credentials`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_B },
      });
      assert.equal(bCreds.status, 403);

      const bDel = await fetch(`${baseUrl}/api/v1/discord/vms/${userAVm.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_B },
      });
      assert.equal(bDel.status, 403);

      // Discord user cannot access website-owned VM
      const webAccess = await fetch(`${baseUrl}/api/v1/discord/vms/${webVm.id}`, {
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_A },
      });
      assert.equal(webAccess.status, 403);

      // User A lists only their own VMs
      const listA = await fetch(`${baseUrl}/api/v1/discord/vms`, {
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_A },
      });
      assert.equal(listA.status, 200);
      const listBody = (await listA.json()) as { vms: Array<{ id: string; password?: string }> };
      assert.equal(listBody.vms.length, 2);
      assert.equal(listBody.vms[0].password, undefined);

      // User A retrieves real credentials (never [VAULT_PROTECTED])
      const credsRes = await fetch(`${baseUrl}/api/v1/discord/vms/${userAVm.id}/credentials`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_A },
      });
      assert.equal(credsRes.status, 200);
      const credsBody = (await credsRes.json()) as { credentials: { password: string; username: string } };
      assert.equal(credsBody.credentials.password, 'RealGenerated!Pwd99');
      assert.equal(credsBody.credentials.username, userAVm.username);

      // Ack purges vault entry immediately
      const ackRes = await fetch(`${baseUrl}/api/v1/discord/vms/${userAVm.id}/credentials/ack`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_A },
      });
      assert.equal(ackRes.status, 200);
      const afterAck = await fetch(`${baseUrl}/api/v1/discord/vms/${userAVm.id}/credentials`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_A },
      });
      assert.equal(afterAck.status, 404);

      // Change IP respects proxyon=false honestly
      const changeIpRes = await fetch(`${baseUrl}/api/v1/discord/vms/${userAVm.id}/change-ip`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_A },
      });
      assert.equal(changeIpRes.status, 403);
      const changeBody = (await changeIpRes.json()) as { code: string };
      assert.equal(changeBody.code, 'PROXYON_DISABLED');

      // cleanup-failed refuses to delete Ready VM, allows deleting Failed VM
      const cleanupReady = await fetch(`${baseUrl}/api/v1/discord/vms/${userAVm.id}/cleanup-failed`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_A },
      });
      assert.equal(cleanupReady.status, 409);

      const cleanupFailed = await fetch(`${baseUrl}/api/v1/discord/vms/${failedVm.id}/cleanup-failed`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${SECRET}`, 'X-Discord-User-Id': USER_A },
      });
      assert.equal(cleanupFailed.status, 200);
      assert.deepEqual(deletedIds, [failedVm.id]);
    });
  } finally {
    vmManager.getVm = origGetVm;
    vmManager.getAllVms = origGetAllVms;
    vmManager.deleteVm = origDeleteVm;
    ipPoolService.getProxyon = origGetProxyon;
    credentialVault.purge(userAVm.id);
    if (prevSecret === undefined) delete process.env.DISCORD_BOT_API_SECRET;
    else process.env.DISCORD_BOT_API_SECRET = prevSecret;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
