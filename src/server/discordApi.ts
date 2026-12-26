import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Router, Request, Response, NextFunction } from 'express';
import { vmManager, VmRecord } from './vmManager';
import { imageManager, isSupportedOsId, SupportedOsId } from './imageManager';
import { ipPoolService, IpPoolError, normalizeAndApplyNetworkDefaults } from './ipPoolService';
import { tunnelManager } from './tunnel';
import { serverLogger } from './logger';
import { maskIpAddress } from '../utils/ipMask';
import {
  credentialVault,
  CredentialVaultError,
  sanitizePublicRecord,
} from './credentialPolicy';

const SNOWFLAKE_RE = /^\d{17,20}$/;
const VM_ID_RE = /^[a-zA-Z0-9_-]{3,80}$/;
const IDEMPOTENCY_KEY_RE = /^[a-zA-Z0-9._:-]{8,128}$/;

const PROVISIONING_ACTIVE_STATUSES = new Set([
  'Queued',
  'Preparing',
  'Downloading Image',
  'Creating Disk',
  'Installing',
  'Booting',
]);

interface IdempotencyEntry {
  key: string;
  discordUserId: string;
  vmId: string;
  osId: SupportedOsId;
  createdAt: string;
}

class SlidingWindowRateLimiter {
  private buckets: Map<string, number[]> = new Map();

  public allow(key: string, maxRequests: number, windowMs: number, now = Date.now()): boolean {
    const cutoff = now - windowMs;
    const prev = this.buckets.get(key) || [];
    const active = prev.filter((ts) => ts > cutoff);
    if (active.length >= maxRequests) {
      this.buckets.set(key, active);
      return false;
    }
    active.push(now);
    this.buckets.set(key, active);
    if (this.buckets.size > 5000) {
      for (const [k, list] of this.buckets.entries()) {
        if (!list.length || list[list.length - 1] <= cutoff) {
          this.buckets.delete(k);
        }
      }
    }
    return true;
  }
}

export class IdempotencyStore {
  private filePath: string;
  private entries: Map<string, IdempotencyEntry> = new Map();

  constructor(filePath?: string) {
    const dataDir = path.resolve(process.cwd(), 'data');
    try {
      fs.mkdirSync(dataDir, { recursive: true });
    } catch {
      // ignore
    }
    this.filePath = filePath || path.join(dataDir, 'discord-idempotency.json');
    this.load();
  }

  private load(): void {
    try {
      if (!fs.existsSync(this.filePath)) return;
      const raw = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
      if (!Array.isArray(raw)) return;
      for (const item of raw) {
        if (
          item &&
          typeof item.key === 'string' &&
          typeof item.discordUserId === 'string' &&
          typeof item.vmId === 'string' &&
          isSupportedOsId(item.osId)
        ) {
          this.entries.set(item.key, item);
        }
      }
    } catch {
      // ignore corrupt file
    }
  }

  private save(): void {
    try {
      const list = Array.from(this.entries.values()).slice(-1000);
      fs.writeFileSync(this.filePath, JSON.stringify(list, null, 2), {
        encoding: 'utf8',
        mode: 0o600,
      });
    } catch {
      // ignore write error
    }
  }

  public get(key: string): IdempotencyEntry | undefined {
    return this.entries.get(key);
  }

  public set(entry: IdempotencyEntry): void {
    this.entries.set(entry.key, entry);
    this.save();
  }

  public deleteByVmId(vmId: string): void {
    let changed = false;
    for (const [key, entry] of this.entries.entries()) {
      if (entry.vmId === vmId) {
        this.entries.delete(key);
        changed = true;
      }
    }
    if (changed) this.save();
  }
}

export function isValidDiscordUserId(value: unknown): value is string {
  return typeof value === 'string' && SNOWFLAKE_RE.test(value.trim());
}

export function isValidIdempotencyKey(value: unknown): value is string {
  return typeof value === 'string' && IDEMPOTENCY_KEY_RE.test(value.trim());
}

export function isPlaceholderPassword(value: unknown): boolean {
  if (typeof value !== 'string') return true;
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (trimmed === '[VAULT_PROTECTED]' || trimmed === '[POLICY_MANAGED]' || trimmed === '[REDACTED]') {
    return true;
  }
  return false;
}

export function constantTimeTokenEqual(candidate: string, expected: string): boolean {
  const candidateBuf = Buffer.from(candidate, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (candidateBuf.length !== expectedBuf.length) {
    crypto.timingSafeEqual(expectedBuf, expectedBuf);
    return false;
  }
  return crypto.timingSafeEqual(candidateBuf, expectedBuf);
}

function extractPresentedSecret(req: Request): string {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token) return token;
  }
  const customHeader = req.headers['x-discord-bot-secret'];
  if (typeof customHeader === 'string' && customHeader.trim()) {
    return customHeader.trim();
  }
  return '';
}

function extractDiscordUserId(req: Request): string | null {
  const headerVal = req.headers['x-discord-user-id'];
  if (typeof headerVal === 'string' && isValidDiscordUserId(headerVal)) {
    return headerVal.trim();
  }
  const bodyVal = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>).discordUserId : undefined;
  if (isValidDiscordUserId(bodyVal)) {
    return bodyVal.trim();
  }
  const queryVal = req.query?.discordUserId;
  if (isValidDiscordUserId(queryVal)) {
    return queryVal.trim();
  }
  return null;
}

function buildConnectionDetailsForVm(vm: VmRecord) {
  const proxyon = ipPoolService.getProxyon();
  const isProxyLocked = proxyon !== 'true';
  const tunnel = tunnelManager.getStatus(vm.id);
  const isStoppedOrFailed = vm.status === 'Stopped' || vm.status === 'Failed';
  const isTunnelActive =
    !isStoppedOrFailed && tunnel.active && Boolean(tunnel.publicPort) && Boolean(tunnel.publicHost);

  const sensitiveIps = new Set(serverLogger.getSensitiveHostIps());
  const safeStoredIp =
    vm.ipAddress && !vm.ipAddress.includes('...') && !sensitiveIps.has(vm.ipAddress)
      ? vm.ipAddress
      : null;
  const maskedHost =
    vm.networkAssignment?.hostEgressMasked ||
    ipPoolService.getRegistrySummary().hostEgress.ip ||
    (vm.networkAssignment?.hostEgressIp ? maskIpAddress(vm.networkAssignment.hostEgressIp) : null);

  const fallbackIp = isProxyLocked
    ? maskedHost || safeStoredIp || vm.networkAssignment?.privateIp || '10.200.0.2'
    : vm.networkAssignment?.assignedPublicIp ||
      safeStoredIp ||
      vm.networkAssignment?.privateIp ||
      '10.200.0.2';

  const connectionHost = isTunnelActive ? tunnel.publicHost : fallbackIp;
  const port = isTunnelActive ? tunnel.publicPort || vm.localPort : vm.localPort;
  const publicEndpoint =
    vm.status === 'Stopped'
      ? 'Stopped'
      : vm.status === 'Failed'
      ? 'Unavailable'
      : `${connectionHost}:${port}`;

  return {
    vmId: vm.id,
    name: vm.name,
    osId: vm.osId,
    osName: vm.osName,
    status: vm.status,
    lifecycleState: vm.lifecycleState || 'PENDING',
    lifecycleLabel: vm.lifecycleLabel || vm.status,
    ipAddress: serverLogger.maskSensitiveText(connectionHost),
    port,
    publicEndpoint: serverLogger.maskSensitiveText(publicEndpoint),
    connectionAddress: serverLogger.maskSensitiveText(publicEndpoint),
    username: vm.username,
    isVerified: Boolean(vm.isExternalVerified && vm.status === 'Ready'),
    directTcpBlocked: !isTunnelActive,
    tunnelStatus: tunnel.status,
    proxyon,
    createdAt: vm.createdAt,
    updatedAt: vm.updatedAt,
    provisioningCompletedAt: vm.provisioningCompletedAt || null,
    credentialsAvailable: credentialVault.hasActiveEntry(vm.id),
    networkNotice: isProxyLocked
      ? 'IP Mode: Direct Host Egress (proxyon=false).'
      : isTunnelActive
      ? `Active TCP relay endpoint via ${tunnel.providerId || 'TCP relay'}.`
      : 'No public TCP relay active yet; VM is reachable via Moon Studio console/local RDP.',
  };
}

function sanitizeVmForDiscord(vm: VmRecord) {
  const safe = sanitizePublicRecord(vm as unknown as Record<string, unknown>);
  const conn = buildConnectionDetailsForVm(vm);
  return {
    ...safe,
    connectionAddress: conn.connectionAddress,
    port: conn.port,
    ipAddress: conn.ipAddress,
    publicEndpoint: conn.publicEndpoint,
    isVerified: conn.isVerified,
    directTcpBlocked: conn.directTcpBlocked,
    tunnelStatus: conn.tunnelStatus,
    credentialsAvailable: conn.credentialsAvailable,
  };
}

function requireDiscordOwnerVm(req: Request, res: Response): { vm: VmRecord; discordUserId: string } | null {
  const discordUserId = extractDiscordUserId(req);
  if (!discordUserId) {
    res.status(400).json({
      success: false,
      code: 'INVALID_DISCORD_USER_ID',
      error: 'A valid Discord User ID (17-20 digit snowflake) is required.',
    });
    return null;
  }

  const vmId = (req.params.id || '').trim();
  if (!VM_ID_RE.test(vmId)) {
    res.status(400).json({
      success: false,
      code: 'INVALID_VM_ID',
      error: 'Invalid VM ID format.',
    });
    return null;
  }

  const vm = vmManager.getVm(vmId);
  if (!vm) {
    res.status(404).json({
      success: false,
      code: 'VM_NOT_FOUND',
      error: `Virtual machine '${vmId}' was not found.`,
    });
    return null;
  }

  if (!vm.discordOwnerId || vm.discordOwnerId !== discordUserId) {
    res.status(403).json({
      success: false,
      code: 'DISCORD_OWNERSHIP_FORBIDDEN',
      error: 'You do not have permission to manage this virtual machine.',
    });
    return null;
  }

  return { vm, discordUserId };
}

export function createDiscordApiRouter(options?: { idempotencyFilePath?: string }): Router {
  const router = Router();
  const idempotencyStore = new IdempotencyStore(options?.idempotencyFilePath);
  const globalLimiter = new SlidingWindowRateLimiter();
  const createLimiter = new SlidingWindowRateLimiter();

  // Strictly authenticate every /api/v1/discord/* route with constant-time shared secret verification
  router.use((req: Request, res: Response, next: NextFunction) => {
    const expectedSecret = process.env.DISCORD_BOT_API_SECRET?.trim() || '';
    if (!expectedSecret) {
      return res.status(503).json({
        success: false,
        code: 'DISCORD_API_NOT_CONFIGURED',
        error: 'Discord bot API is disabled because DISCORD_BOT_API_SECRET is not configured on the backend.',
      });
    }
    serverLogger.registerSecret(expectedSecret);

    const rateKey = req.socket?.remoteAddress || 'discord-bot';
    if (!globalLimiter.allow(rateKey, 180, 60_000)) {
      return res.status(429).json({
        success: false,
        code: 'RATE_LIMITED',
        error: 'Too many requests to the Discord API. Please wait briefly and try again.',
      });
    }

    const presentedSecret = extractPresentedSecret(req);
    if (!presentedSecret || !constantTimeTokenEqual(presentedSecret, expectedSecret)) {
      return res.status(401).json({
        success: false,
        code: 'UNAUTHORIZED',
        error: 'Invalid or missing Discord bot API credentials.',
      });
    }

    return next();
  });

  // 1. Health check (zero secrets exposed)
  router.get('/health', (_req: Request, res: Response) => {
    const allVms = vmManager.getAllVms();
    const discordVms = allVms.filter((vm) => Boolean(vm.discordOwnerId));
    const provisioningTasks = discordVms.filter((vm) => PROVISIONING_ACTIVE_STATUSES.has(vm.status)).length;
    const totalMemMb = Math.round(os.totalmem() / 1024 / 1024);
    const freeMemMb = Math.round(os.freemem() / 1024 / 1024);

    return res.json({
      success: true,
      status: 'ok',
      service: 'Moon Studio Discord API',
      timestamp: new Date().toISOString(),
      uptimeSeconds: Math.round(process.uptime()),
      proxyon: ipPoolService.getProxyon(),
      totalDiscordVms: discordVms.length,
      provisioningTasks,
      supportedOsIds: imageManager.getOsCatalog().map((osItem) => osItem.id),
      host: {
        cores: os.cpus().length,
        totalRamMb: totalMemMb,
        freeRamMb: freeMemMb,
      },
    });
  });

  // 2. Supported OS catalog
  router.get('/os-list', (_req: Request, res: Response) => {
    const osList = imageManager.getOsCatalog().map((item) => ({
      id: item.id,
      name: item.name,
      version: item.version,
      family: item.family,
      supportStatus: item.supportStatus,
      minRamMb: item.minRamMb,
      minDiskGb: item.minDiskGb,
      recommendedRamMb: item.recommendedRamMb,
      recommendedCores: item.recommendedCores,
    }));
    return res.json({ success: true, osList });
  });

  // 3. Create VM (reuses existing VM Manager, Image Manager, IP Pool, and Hypervisor)
  router.post('/vms', async (req: Request, res: Response) => {
    const discordUserId = extractDiscordUserId(req);
    if (!discordUserId) {
      return res.status(400).json({
        success: false,
        code: 'INVALID_DISCORD_USER_ID',
        error: 'A valid Discord User ID (17-20 digit snowflake) is required.',
      });
    }

    if (!createLimiter.allow(`create:${discordUserId}`, 10, 60_000)) {
      return res.status(429).json({
        success: false,
        code: 'RATE_LIMITED',
        error: 'Too many VPS creation attempts. Please wait a moment and try again.',
      });
    }

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const osId = body.osId;
    if (!isSupportedOsId(osId)) {
      return res.status(400).json({
        success: false,
        code: 'INVALID_OS_ID',
        error: `Unsupported OS '${String(osId ?? '')}'. Supported options are 'debian-12', 'windows-10', and 'windows-7'.`,
      });
    }

    const idempotencyKeyRaw =
      typeof req.headers['idempotency-key'] === 'string'
        ? req.headers['idempotency-key'].trim()
        : typeof body.idempotencyKey === 'string'
        ? body.idempotencyKey.trim()
        : '';

    if (idempotencyKeyRaw && !isValidIdempotencyKey(idempotencyKeyRaw)) {
      return res.status(400).json({
        success: false,
        code: 'INVALID_IDEMPOTENCY_KEY',
        error: 'Invalid Idempotency-Key format.',
      });
    }

    if (idempotencyKeyRaw) {
      const existingEntry = idempotencyStore.get(idempotencyKeyRaw);
      if (existingEntry) {
        if (existingEntry.discordUserId !== discordUserId) {
          return res.status(409).json({
            success: false,
            code: 'IDEMPOTENCY_CONFLICT',
            error: 'This idempotency key is already associated with another request.',
          });
        }
        const existingVm = vmManager.getVm(existingEntry.vmId);
        if (existingVm && existingVm.discordOwnerId === discordUserId) {
          return res.status(200).json({
            success: true,
            deduplicated: true,
            vm: sanitizeVmForDiscord(existingVm),
          });
        }
      }
    }

    // Prevent concurrent in-flight provisioning requests for the same Discord User ID
    const inFlightVm = vmManager
      .getAllVms()
      .find(
        (vm) =>
          vm.discordOwnerId === discordUserId &&
          PROVISIONING_ACTIVE_STATUSES.has(vm.status)
      );
    if (inFlightVm) {
      return res.status(409).json({
        success: false,
        code: 'CREATION_IN_PROGRESS',
        vmId: inFlightVm.id,
        status: inFlightVm.status,
        error: `You already have a VM provisioning in progress (${inFlightVm.id}, status: ${inFlightVm.status}).`,
      });
    }

    const parsedCores = body.cores !== undefined && body.cores !== null ? Number(body.cores) : undefined;
    const parsedMemoryMb = body.memoryMb !== undefined && body.memoryMb !== null ? Number(body.memoryMb) : undefined;
    const parsedDiskGb = body.diskGb !== undefined && body.diskGb !== null ? Number(body.diskGb) : undefined;

    if (
      (parsedCores !== undefined && (!Number.isInteger(parsedCores) || parsedCores < 1 || parsedCores > 8)) ||
      (parsedMemoryMb !== undefined && (!Number.isInteger(parsedMemoryMb) || parsedMemoryMb < 512 || parsedMemoryMb > 16384)) ||
      (parsedDiskGb !== undefined && (!Number.isInteger(parsedDiskGb) || parsedDiskGb < 10 || parsedDiskGb > 200))
    ) {
      return res.status(400).json({
        success: false,
        code: 'INVALID_SPECS',
        error: 'Invalid hardware specs (Cores: 1-8, RAM: 512-16384 MB, Disk: 10-200 GB).',
      });
    }

    const osDef = imageManager.getOsDefinition(osId);
    if (osDef) {
      if (parsedMemoryMb !== undefined && parsedMemoryMb < osDef.minRamMb) {
        return res.status(400).json({
          success: false,
          code: 'INVALID_SPECS',
          error: `${osDef.name} requires at least ${osDef.minRamMb} MB of RAM.`,
        });
      }
      if (parsedDiskGb !== undefined && parsedDiskGb < osDef.minDiskGb) {
        return res.status(400).json({
          success: false,
          code: 'INVALID_SPECS',
          error: `${osDef.name} requires at least ${osDef.minDiskGb} GB of disk.`,
        });
      }
    }

    const preflight = vmManager.checkProvisioningPreflight(osId, parsedMemoryMb);
    if (!preflight.ready) {
      return res.status(422).json({
        success: false,
        code: preflight.code || 'PREFLIGHT_FAILED',
        error: preflight.error || 'Server does not currently have enough resources for this OS.',
        remediation: preflight.remediation,
      });
    }

    const proxyon = ipPoolService.getProxyon();
    const networkIpConfig =
      proxyon !== 'true'
        ? { mode: 'direct_host_egress' as const }
        : normalizeAndApplyNetworkDefaults({});

    const safeName =
      typeof body.name === 'string' && body.name.trim()
        ? body.name.trim().replace(/[\r\n\t]+/g, ' ').slice(0, 80)
        : undefined;

    try {
      const vm = await vmManager.createVm({
        osId,
        name: safeName,
        cores: parsedCores,
        memoryMb: parsedMemoryMb,
        diskGb: parsedDiskGb,
        discordOwnerId: discordUserId,
        idempotencyKey: idempotencyKeyRaw || undefined,
        networkIpConfig,
        generateUniqueCredentials: true,
        onProvisioned: (provisionedVm, actualPassword) => {
          if (isPlaceholderPassword(actualPassword)) {
            serverLogger.error('DiscordAPI', `Refused to store placeholder password for VM ${provisionedVm.id}`, provisionedVm.id);
            return;
          }
          const conn = buildConnectionDetailsForVm(provisionedVm);
          credentialVault.store(discordUserId, {
            vps_id: provisionedVm.id,
            os_id: provisionedVm.osId,
            os_name: provisionedVm.osName,
            public_ip: conn.ipAddress,
            public_endpoint: conn.publicEndpoint,
            username: provisionedVm.username,
            password: actualPassword,
            created_at: provisionedVm.provisioningCompletedAt || provisionedVm.createdAt,
          });
          serverLogger.info('DiscordAPI', `Stored encrypted credentials in vault for Discord VM ${provisionedVm.id}`, provisionedVm.id);
        },
        onProvisionFailed: (failedVm) => {
          credentialVault.purge(failedVm.id);
        },
      });

      if (idempotencyKeyRaw) {
        idempotencyStore.set({
          key: idempotencyKeyRaw,
          discordUserId,
          vmId: vm.id,
          osId: vm.osId,
          createdAt: vm.createdAt,
        });
      }

      return res.status(201).json({
        success: true,
        deduplicated: false,
        vm: sanitizeVmForDiscord(vm),
      });
    } catch (err: unknown) {
      if (err instanceof IpPoolError) {
        return res.status(err.statusCode).json({
          success: false,
          code: err.code,
          error: serverLogger.maskSensitiveText(err.message),
        });
      }
      const msg = serverLogger.maskSensitiveText(err instanceof Error ? err.message : String(err));
      serverLogger.error('DiscordAPI', `Failed to create VM for Discord user ${discordUserId}: ${msg}`);
      return res.status(500).json({
        success: false,
        code: 'VM_CREATE_FAILED',
        error: msg,
      });
    }
  });

  // 4. List VMs owned by Discord User ID
  router.get('/vms', (req: Request, res: Response) => {
    const discordUserId = extractDiscordUserId(req);
    if (!discordUserId) {
      return res.status(400).json({
        success: false,
        code: 'INVALID_DISCORD_USER_ID',
        error: 'A valid Discord User ID (17-20 digit snowflake) is required.',
      });
    }

    const vms = vmManager
      .getAllVms()
      .filter((vm) => vm.discordOwnerId === discordUserId)
      .map((vm) => sanitizeVmForDiscord(vm));

    return res.json({ success: true, vms });
  });

  // 5. Get detailed VM status (owner-only)
  router.get('/vms/:id', (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    return res.json({ success: true, vm: sanitizeVmForDiscord(owned.vm) });
  });

  // 6. Get provisioning progress (owner-only)
  router.get('/vms/:id/progress', (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    const { vm } = owned;
    const ready = vm.status === 'Ready' || vm.status === 'Running';
    const failed = vm.status === 'Failed';
    const inProgress = PROVISIONING_ACTIVE_STATUSES.has(vm.status);

    return res.json({
      success: true,
      vmId: vm.id,
      osId: vm.osId,
      osName: vm.osName,
      status: vm.status,
      lifecycleState: vm.lifecycleState || 'PENDING',
      lifecycleLabel: vm.lifecycleLabel || vm.status,
      statusMessage: vm.statusMessage ? serverLogger.maskSensitiveText(vm.statusMessage) : undefined,
      failureReason: vm.failureReason ? serverLogger.maskSensitiveText(vm.failureReason) : undefined,
      remediation: vm.remediation,
      oomDetected: Boolean(vm.oomDetected),
      ready,
      failed,
      inProgress,
      credentialsAvailable: credentialVault.hasActiveEntry(vm.id),
      createdAt: vm.createdAt,
      updatedAt: vm.updatedAt,
      provisioningCompletedAt: vm.provisioningCompletedAt || null,
    });
  });

  // 7. Get connection info (owner-only, never leaks password)
  router.get('/vms/:id/connection', (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    return res.json({
      success: true,
      connection: buildConnectionDetailsForVm(owned.vm),
    });
  });

  // 8. Retrieve real decrypted credentials from vault (owner-only, never returns placeholders)
  router.post('/vms/:id/credentials', (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    const { vm, discordUserId } = owned;

    if (vm.status !== 'Ready' && vm.status !== 'Running') {
      return res.status(409).json({
        success: false,
        code: 'VM_NOT_READY',
        status: vm.status,
        error: `VM '${vm.id}' is not ready yet (current status: ${vm.status}).`,
      });
    }

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const mode = body.mode === 'recovery' ? 'recovery' : 'initial';

    try {
      const payload = credentialVault.retrieve({
        vpsId: vm.id,
        actorUserId: discordUserId,
        isAuthorizedAdmin: false,
        mode,
      });

      if (isPlaceholderPassword(payload.password)) {
        return res.status(502).json({
          success: false,
          code: 'INVALID_CREDENTIAL_PAYLOAD',
          error: 'Real generated credentials are not available for this VM.',
        });
      }

      const liveConn = buildConnectionDetailsForVm(vm);
      res.setHeader('Cache-Control', 'no-store');
      return res.json({
        success: true,
        credentials: {
          vmId: vm.id,
          osId: vm.osId,
          osName: vm.osName,
          status: vm.status,
          ipAddress: liveConn.ipAddress,
          port: liveConn.port,
          publicEndpoint: liveConn.publicEndpoint,
          connectionAddress: liveConn.connectionAddress,
          username: payload.username,
          password: payload.password,
          createdAt: payload.created_at || vm.provisioningCompletedAt || vm.createdAt,
          networkNotice: liveConn.networkNotice,
        },
      });
    } catch (err: unknown) {
      if (err instanceof CredentialVaultError) {
        return res.status(err.statusCode).json({
          success: false,
          code: err.code,
          error: err.message,
        });
      }
      return res.status(500).json({
        success: false,
        code: 'CREDENTIALS_RETRIEVAL_ERROR',
        error: 'Failed to retrieve credentials securely.',
      });
    }
  });

  // 9. Acknowledge private credential delivery and immediately purge vault entry
  router.post('/vms/:id/credentials/ack', (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    const purged = credentialVault.purge(owned.vm.id);
    return res.json({ success: true, purged });
  });

  // 10. Start VM (owner-only)
  router.post('/vms/:id/start', async (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    const ok = await vmManager.startVm(owned.vm.id);
    const updated = vmManager.getVm(owned.vm.id);
    return res.status(ok ? 200 : 409).json({
      success: ok,
      vm: updated ? sanitizeVmForDiscord(updated) : null,
      error: ok ? undefined : updated?.failureReason || 'Unable to start VM right now (it may be busy or failed to boot).',
    });
  });

  // 11. Stop VM (owner-only)
  router.post('/vms/:id/stop', async (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    const ok = await vmManager.stopVm(owned.vm.id);
    const updated = vmManager.getVm(owned.vm.id);
    return res.status(ok ? 200 : 409).json({
      success: ok,
      vm: updated ? sanitizeVmForDiscord(updated) : null,
      error: ok ? undefined : 'Unable to stop VM right now (another operation may be in progress).',
    });
  });

  // 12. Restart VM (owner-only)
  router.post('/vms/:id/restart', async (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    const ok = await vmManager.restartVm(owned.vm.id);
    const updated = vmManager.getVm(owned.vm.id);
    return res.status(ok ? 200 : 409).json({
      success: ok,
      vm: updated ? sanitizeVmForDiscord(updated) : null,
      error: ok ? undefined : updated?.failureReason || 'Unable to restart VM right now.',
    });
  });

  // 13. Change IP / Port (owner-only, strictly obeys proxyon and IP Pool rules)
  router.post('/vms/:id/change-ip', async (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;

    if (ipPoolService.getProxyon() !== 'true') {
      return res.status(403).json({
        success: false,
        code: 'PROXYON_DISABLED',
        proxyon: 'false',
        error: 'IP rotation is currently disabled by server configuration (proxyon=false / Direct Host Egress mode).',
      });
    }

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const preferBackup = Boolean(body.preferBackup);
    const mode = body.mode === 'pool' ? 'pool' : 'relay';

    try {
      if (mode === 'pool') {
        const result = await vmManager.changeVmIpNonDestructive(
          owned.vm.id,
          `discord:${owned.discordUserId}`,
          { mode: 'random' }
        );
        return res.json({
          success: true,
          mode: 'pool',
          previousIp: result.previousPublicIp,
          vm: sanitizeVmForDiscord(result.vm),
          connection: buildConnectionDetailsForVm(result.vm),
        });
      }

      const result = await vmManager.reloadIp(owned.vm.id, { preferBackup });
      return res.json({
        success: true,
        mode: result.mode,
        provider: result.provider,
        backupUsed: result.backupUsed,
        relayAvailable: result.relayAvailable,
        relayNotice: result.relayNotice,
        oldEndpoint: result.oldEndpoint,
        newEndpoint: result.newEndpoint,
        port: result.port,
        vm: sanitizeVmForDiscord(result.vm),
        connection: buildConnectionDetailsForVm(result.vm),
      });
    } catch (err: unknown) {
      if (err instanceof IpPoolError) {
        return res.status(err.statusCode).json({
          success: false,
          code: err.code,
          error: serverLogger.maskSensitiveText(err.message),
        });
      }
      const msg = serverLogger.maskSensitiveText(err instanceof Error ? err.message : String(err));
      return res.status(409).json({
        success: false,
        code: 'CHANGE_IP_FAILED',
        error: msg,
      });
    }
  });

  // 14. Safely clean up a FAILED VM left behind by a failed creation attempt
  router.post('/vms/:id/cleanup-failed', async (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    if (owned.vm.status !== 'Failed') {
      return res.status(409).json({
        success: false,
        code: 'VM_NOT_FAILED',
        error: 'Only VMs in Failed state can be removed by automated failure cleanup.',
      });
    }
    credentialVault.purge(owned.vm.id);
    const ok = await vmManager.deleteVm(owned.vm.id);
    if (ok) {
      idempotencyStore.deleteByVmId(owned.vm.id);
    }
    return res.json({ success: ok, deletedVmId: owned.vm.id });
  });

  // 15. Delete VM (owner-only)
  const handleDelete = async (req: Request, res: Response) => {
    const owned = requireDiscordOwnerVm(req, res);
    if (!owned) return;
    credentialVault.purge(owned.vm.id);
    const ok = await vmManager.deleteVm(owned.vm.id);
    if (ok) {
      idempotencyStore.deleteByVmId(owned.vm.id);
    }
    return res.status(ok ? 200 : 409).json({
      success: ok,
      deletedVmId: ok ? owned.vm.id : undefined,
      error: ok ? undefined : 'Unable to delete VM right now (another operation may be in progress).',
    });
  };

  router.delete('/vms/:id', handleDelete);
  router.post('/vms/:id/delete', handleDelete);

  return router;
}

export const discordApiRouter = createDiscordApiRouter();
