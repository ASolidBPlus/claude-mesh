import { describe, it, expect, beforeEach, afterEach, spyOn, mock } from 'bun:test';
import type { Config } from '../server.ts';

// Helper to call loadConfig with injected env vars, intercepting process.exit
async function callLoadConfig(env: Record<string, string | undefined>): Promise<{ config?: Config; exitCode?: number }> {
  // Save original env
  const saved: Record<string, string | undefined> = {};
  const keys = ['MESH_ADMIN_TOKEN', 'MESH_DB_PATH', 'MESH_WS_PORT', 'MESH_MAX_FILE_BYTES', 'MESH_PRESENCE_DEBOUNCE_MS', 'MESH_HTTP_TTL_MS', 'MESH_MCP_MODE', 'MESH_RETENTION_MS', 'MESH_PLAINTEXT_PEER_CIDRS', 'MESH_METRICS_CLASSES', 'MESH_TLS_CERT', 'MESH_TLS_KEY', 'MESH_TLS_CA', 'MESH_METRICS_TOKEN', 'MESH_ADMIN_PORT', 'MESH_WS_TLS_PORT', 'MESH_ADMIN_TLS_PORT', 'MESH_ADMIN_TOKEN_PREV', 'MESH_PREAUTH_MAX', 'MESH_PREAUTH_PER_IP', 'MESH_DOWNLOAD_MAX', 'MESH_DOWNLOAD_PER_AGENT', 'MESH_REDELIVERY_WINDOW_MS', 'MESH_OIDC_ISSUER', 'MESH_OIDC_AUDIENCE', 'MESH_OIDC_CA_FILE', 'MESH_OIDC_ID_CLAIM', 'MESH_OIDC_JWKS_FILE', 'MESH_STATIC_TOKENS', 'MESH_OIDC_ADMIN_AUDIENCE', 'MESH_ADMIN_STATIC_TOKEN', 'MESH_METRICS_STATIC_TOKEN', 'MESH_OIDC_KEYS_URL'];
  for (const key of keys) {
    saved[key] = process.env[key];
    if (env[key] !== undefined) {
      process.env[key] = env[key];
    } else {
      delete process.env[key];
    }
  }

  let exitCode: number | undefined;
  const origExit = process.exit.bind(process);
  const exitSpy = spyOn(process, 'exit').mockImplementation((code?: number) => {
    exitCode = code as number;
    throw new Error(`process.exit(${code})`);
  });

  let config: Config | undefined;
  try {
    // Dynamic import with cache busting is complex in bun — use direct require
    const mod = await import('../server.ts');
    config = mod.loadConfig();
  } catch (err: unknown) {
    if (!(err instanceof Error && err.message.startsWith('process.exit'))) {
      throw err;
    }
  } finally {
    exitSpy.mockRestore();
    // Restore env
    for (const key of keys) {
      if (saved[key] !== undefined) {
        process.env[key] = saved[key];
      } else {
        delete process.env[key];
      }
    }
  }

  return { config, exitCode };
}

describe('loadConfig', () => {
  // Clear relevant env vars before each test
  beforeEach(() => {
    delete process.env.MESH_ADMIN_TOKEN;
    delete process.env.MESH_DB_PATH;
    delete process.env.MESH_WS_PORT;
    delete process.env.MESH_MAX_FILE_BYTES;
  });

  afterEach(() => {
    delete process.env.MESH_ADMIN_TOKEN;
    delete process.env.MESH_DB_PATH;
    delete process.env.MESH_WS_PORT;
    delete process.env.MESH_MAX_FILE_BYTES;
  });

  it('returns defaults when only MESH_ADMIN_TOKEN is set', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok' });
    expect(exitCode).toBeUndefined();
    expect(config).toEqual({ dbPath: '/data/mesh.db', wsPort: 7384, adminPort: 7385, wsTlsPort: null, adminTlsPort: null, adminToken: 'tok', adminTokenPrev: null, cleanupIntervalMs: 60000, maxFileBytes: 10_485_760, filesDir: '/data/files', reminderIntervalMs: 10000, presenceDebounceMs: 12000, httpTtlMs: 3_600_000, mcpMode: false, retentionMs: null, plaintextPeerCidrs: [], trafficClasses: [], tls: null, tlsCa: null, metricsToken: null, preAuth: { global: 64, perIp: 8 }, downloads: { global: 64, perAgent: 4 }, redeliveryWindowMs: 3_600_000, tokenAuth: { oidc: null, staticTokens: true, adminStaticToken: true, metricsStaticToken: true } });
  });

  it('returns correct values when all valid env vars are set', async () => {
    const { config, exitCode } = await callLoadConfig({
      MESH_ADMIN_TOKEN: 'secret',
      MESH_DB_PATH: '/tmp/test.db',
      MESH_WS_PORT: '8080',
    });
    expect(exitCode).toBeUndefined();
    expect(config).toEqual({ dbPath: '/tmp/test.db', wsPort: 8080, adminPort: 7385, wsTlsPort: null, adminTlsPort: null, adminToken: 'secret', adminTokenPrev: null, cleanupIntervalMs: 60000, maxFileBytes: 10_485_760, filesDir: '/data/files', reminderIntervalMs: 10000, presenceDebounceMs: 12000, httpTtlMs: 3_600_000, mcpMode: false, retentionMs: null, plaintextPeerCidrs: [], trafficClasses: [], tls: null, tlsCa: null, metricsToken: null, preAuth: { global: 64, perIp: 8 }, downloads: { global: 64, perAgent: 4 }, redeliveryWindowMs: 3_600_000, tokenAuth: { oidc: null, staticTokens: true, adminStaticToken: true, metricsStaticToken: true } });
  });

  it('MESH_HTTP_TTL_MS: one hour by default, 1 ms to 7 days, and nothing else', async () => {
    expect((await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_HTTP_TTL_MS: '60000' })).config?.httpTtlMs).toBe(60_000);
    for (const bad of ['0', '-1', '604800001', '1h', '']) {
      expect((await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_HTTP_TTL_MS: bad })).exitCode).toBe(1);
    }
  });

  it('MESH_MAX_FILE_BYTES: defaults to 10 MB when not set', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok' });
    expect(exitCode).toBeUndefined();
    expect(config?.maxFileBytes).toBe(10_485_760);
  });

  it('MESH_MAX_FILE_BYTES: reads custom value correctly', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_MAX_FILE_BYTES: '1048576' });
    expect(exitCode).toBeUndefined();
    expect(config?.maxFileBytes).toBe(1048576);
  });

  it('MESH_MAX_FILE_BYTES: exits with 1 when set to non-integer', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_MAX_FILE_BYTES: 'abc' });
    expect(exitCode).toBe(1);
  });

  it('MESH_MAX_FILE_BYTES: exits with 1 when set to 0', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_MAX_FILE_BYTES: '0' });
    expect(exitCode).toBe(1);
  });

  it('MESH_MAX_FILE_BYTES: exits with 1 when set to negative', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_MAX_FILE_BYTES: '-1' });
    expect(exitCode).toBe(1);
  });

  it('P1-f: MESH_PRESENCE_DEBOUNCE_MS defaults to 12000', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok' });
    expect(exitCode).toBeUndefined();
    expect(config?.presenceDebounceMs).toBe(12000);
  });

  it('P1-f: MESH_PRESENCE_DEBOUNCE_MS reads custom value', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_PRESENCE_DEBOUNCE_MS: '5000' });
    expect(exitCode).toBeUndefined();
    expect(config?.presenceDebounceMs).toBe(5000);
  });

  it('P1-f: MESH_PRESENCE_DEBOUNCE_MS allows 0 (disable debounce)', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_PRESENCE_DEBOUNCE_MS: '0' });
    expect(exitCode).toBeUndefined();
    expect(config?.presenceDebounceMs).toBe(0);
  });

  it('P1-f: MESH_PRESENCE_DEBOUNCE_MS exits with 1 on non-integer', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_PRESENCE_DEBOUNCE_MS: 'abc' });
    expect(exitCode).toBe(1);
  });

  it('P1-f: MESH_PRESENCE_DEBOUNCE_MS exits with 1 above max', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_PRESENCE_DEBOUNCE_MS: '600001' });
    expect(exitCode).toBe(1);
  });

  it('MESH_MCP_MODE: defaults to false (standalone daemon; stdin EOF must not shut down)', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok' });
    expect(exitCode).toBeUndefined();
    expect(config?.mcpMode).toBe(false);
  });

  it('MESH_MCP_MODE=1 enables MCP stdio mode', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_MCP_MODE: '1' });
    expect(exitCode).toBeUndefined();
    expect(config?.mcpMode).toBe(true);
  });

  it('MESH_MCP_MODE: any value other than "1" is false', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_MCP_MODE: 'true' });
    expect(exitCode).toBeUndefined();
    expect(config?.mcpMode).toBe(false);
  });

  it('MESH_RETENTION_MS: defaults to null (keep forever)', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok' });
    expect(exitCode).toBeUndefined();
    expect(config?.retentionMs).toBeNull();
  });

  it('MESH_RETENTION_MS: reads a positive integer', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_RETENTION_MS: '604800000' });
    expect(exitCode).toBeUndefined();
    expect(config?.retentionMs).toBe(604800000);
  });

  it('MESH_RETENTION_MS: exits with 1 when set to 0', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_RETENTION_MS: '0' });
    expect(exitCode).toBe(1);
  });

  it('MESH_PLAINTEXT_PEER_CIDRS: parsed at boot into its NORMALISED form', async () => {
    const { config, exitCode } = await callLoadConfig({
      MESH_ADMIN_TOKEN: 'tok', MESH_PLAINTEXT_PEER_CIDRS: ' 10.20.0.0/16 , FD00::/8,::ffff:192.168.0.0/120',
    });
    expect(exitCode).toBeUndefined();
    expect(config?.plaintextPeerCidrs.map(c => c.text)).toEqual(['10.20.0.0/16', 'fd00::/8', '192.168.0.0/24']);
  });

  it('MESH_PLAINTEXT_PEER_CIDRS: an unreadable entry REFUSES TO START and names the entry', async () => {
    // Each of these is a typo that would otherwise have shrunk or widened the
    // set of networks the peering token crosses in cleartext.
    for (const bad of ['10.20.0.0/16,10.30.0.0', '10.20.0.0/16,', 'lab.example/24', '10.20.0.5/16', '10.0.0.0/33', '0.0.0.0/0', '::/0', '10.20.0.0/16,10.0.0.0/0']) {
      const writes: string[] = [];
      const realWrite = process.stderr.write.bind(process.stderr);
      process.stderr.write = ((chunk: string) => { writes.push(String(chunk)); return true; }) as typeof process.stderr.write;
      let exitCode: number | undefined;
      try {
        ({ exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_PLAINTEXT_PEER_CIDRS: bad }));
      } finally { process.stderr.write = realWrite; }
      expect(exitCode).toBe(1);
      const said = writes.join('');
      expect(said).toContain('MESH_PLAINTEXT_PEER_CIDRS');
      const offending = bad.split(',').map(e => e.trim()).find(e => !/^(10\.20\.0\.0\/16)$/.test(e))!;
      expect(said).toContain(JSON.stringify(offending));
    }
  });

  // R-311
  it('MESH_METRICS_CLASSES: unset or empty is no rules; inline rules are kept as written', async () => {
    for (const [raw, want] of [
      [undefined, []],
      ['', []],
      ['[{"class":"system","topic":"sys.*"}]', [{ class: 'system', topic: 'sys.*' }]],
    ] as const) {
      const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_METRICS_CLASSES: raw });
      expect(exitCode).toBeUndefined();
      expect(config?.trafficClasses).toEqual([...want]);
    }
  });

  it('MESH_METRICS_CLASSES: an invalid rule REFUSES TO START and names the rule', async () => {
    for (const [bad, said] of [
      ['[{"class":"system","topic":"sys.*"},{"class":"Bad"}]', 'rule 2 '],
      ['[{"class":"system","topic":"sys.*","glob":"x"}]', 'unknown field "glob"'],
      ['[{"class":"system"', 'not valid JSON'],
      ['/no/such/classes.json', '"/no/such/classes.json"'],
    ] as const) {
      const writes: string[] = [];
      const realWrite = process.stderr.write.bind(process.stderr);
      process.stderr.write = ((chunk: string) => { writes.push(String(chunk)); return true; }) as typeof process.stderr.write;
      let exitCode: number | undefined;
      try {
        ({ exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_METRICS_CLASSES: bad }));
      } finally { process.stderr.write = realWrite; }
      expect(exitCode).toBe(1);
      expect(writes.join('')).toContain('MESH_METRICS_CLASSES: ');
      expect(writes.join('')).toContain(said);
    }
  });

  // R-335
  it('MESH_REDELIVERY_WINDOW_MS: defaults to 1 h, reads a positive integer, refuses anything else', async () => {
    expect((await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok' })).config?.redeliveryWindowMs).toBe(3_600_000);
    expect((await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_REDELIVERY_WINDOW_MS: '600000' })).config?.redeliveryWindowMs).toBe(600_000);
    for (const bad of ['0', '-1', '1h', '', '1.5']) {
      const realWrite = process.stderr.write.bind(process.stderr);
      process.stderr.write = (() => true) as typeof process.stderr.write;
      try {
        expect((await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_REDELIVERY_WINDOW_MS: bad })).exitCode).toBe(1);
      } finally { process.stderr.write = realWrite; }
    }
  });

  // R-406: R-18's rule holds whenever the metrics token is switched on; with
  // it off the token is accepted nowhere, so it is neither checked nor kept.
  it('MESH_METRICS_STATIC_TOKEN=off: MESH_METRICS_TOKEN is not checked or kept; on, an empty one still refuses', async () => {
    const { mkdtempSync, writeFileSync } = await import('fs');
    const { join } = await import('path');
    const { tmpdir } = await import('os');
    const ca = join(mkdtempSync(join(tmpdir(), 'r406-boot-')), 'ca.pem');
    writeFileSync(ca, 'not checked here');
    const oidc = { MESH_ADMIN_TOKEN: 'tok', MESH_OIDC_ISSUER: 'https://id.example', MESH_OIDC_AUDIENCE: 'mesh', MESH_OIDC_CA_FILE: ca, MESH_OIDC_ADMIN_AUDIENCE: 'mesh-admin', MESH_STATIC_TOKENS: 'on', MESH_ADMIN_STATIC_TOKEN: 'on' };
    const off = await callLoadConfig({ ...oidc, MESH_METRICS_STATIC_TOKEN: 'off', MESH_METRICS_TOKEN: '' });
    expect(off.exitCode).toBeUndefined();
    expect(off.config?.metricsToken).toBeNull();
    expect(off.config?.tokenAuth.metricsStaticToken).toBe(false);
    expect((await callLoadConfig({ ...oidc, MESH_METRICS_STATIC_TOKEN: 'off', MESH_METRICS_TOKEN: 'met' })).config?.metricsToken).toBeNull();
    const realWrite = process.stderr.write.bind(process.stderr);
    const writes: string[] = [];
    process.stderr.write = ((c: string) => { writes.push(String(c)); return true; }) as typeof process.stderr.write;
    try {
      expect((await callLoadConfig({ ...oidc, MESH_METRICS_STATIC_TOKEN: 'on', MESH_METRICS_TOKEN: '' })).exitCode).toBe(1);
    } finally { process.stderr.write = realWrite; }
    expect(writes.join('')).toContain('MESH_METRICS_TOKEN is set but empty');
  });

  // R-406
  it('MESH_OIDC_* / MESH_STATIC_TOKENS: unset is today; a whole config loads; half a config REFUSES TO START', async () => {
    const { mkdtempSync, writeFileSync } = await import('fs');
    const { join } = await import('path');
    const { tmpdir } = await import('os');
    const ca = join(mkdtempSync(join(tmpdir(), 'r406-boot-')), 'ca.pem');
    writeFileSync(ca, 'not checked here');
    expect((await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok' })).config?.tokenAuth).toEqual({ oidc: null, staticTokens: true, adminStaticToken: true, metricsStaticToken: true });
    expect((await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_OIDC_ISSUER: 'https://id.example', MESH_OIDC_AUDIENCE: 'mesh', MESH_OIDC_CA_FILE: ca, MESH_STATIC_TOKENS: 'off', MESH_ADMIN_STATIC_TOKEN: 'on', MESH_METRICS_STATIC_TOKEN: 'on' })).config?.tokenAuth)
      .toEqual({ oidc: { issuer: 'https://id.example', audience: 'mesh', idClaim: 'preferred_username', caFile: ca, jwksFile: null, keysUrl: null, adminAudience: null }, staticTokens: false, adminStaticToken: true, metricsStaticToken: true });
    for (const bad of [{ MESH_OIDC_ISSUER: 'https://id.example' }, { MESH_STATIC_TOKENS: 'off' }, { MESH_OIDC_ISSUER: 'https://id.example', MESH_OIDC_AUDIENCE: 'mesh', MESH_OIDC_CA_FILE: '/no/such.pem' }]) {
      const realWrite = process.stderr.write.bind(process.stderr);
      const writes: string[] = [];
      process.stderr.write = ((c: string) => { writes.push(String(c)); return true; }) as typeof process.stderr.write;
      let exitCode: number | undefined;
      try { ({ exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', ...bad })); } finally { process.stderr.write = realWrite; }
      expect(exitCode).toBe(1);
      expect(writes.join('')).toContain('token auth: ');
    }
  });

  it('MESH_TLS_CERT without MESH_TLS_KEY REFUSES TO START — no silent fallback to plain HTTP', async () => {
    const writes: string[] = [];
    const realWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string) => { writes.push(String(chunk)); return true; }) as typeof process.stderr.write;
    let exitCode: number | undefined;
    try {
      ({ exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_TLS_CERT: '/nonexistent/cert.pem' }));
    } finally { process.stderr.write = realWrite; }
    expect(exitCode).toBe(1);
    expect(writes.join('')).toContain('MESH_TLS_CERT is set but MESH_TLS_KEY is not');
  });

  it('MESH_METRICS_TOKEN: unset = null (/metrics open); a clean value is read as-is', async () => {
    expect((await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok' })).config?.metricsToken).toBeNull();
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_METRICS_TOKEN: 'm-3f9a.Token_x' });
    expect(exitCode).toBeUndefined();
    expect(config?.metricsToken).toBe('m-3f9a.Token_x');
  });

  it('MESH_METRICS_TOKEN: empty, whitespace or control characters REFUSE to start — never trimmed, value never shown', async () => {
    const secret = 'S3CRETvalue';
    for (const bad of ['', ` ${secret}`, `${secret}\n`, `${secret} x`, `${secret}\t`, `${secret}\u0007`]) {
      const writes: string[] = [];
      const realWrite = process.stderr.write.bind(process.stderr);
      process.stderr.write = ((chunk: string) => { writes.push(String(chunk)); return true; }) as typeof process.stderr.write;
      let exitCode: number | undefined;
      try {
        ({ exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_METRICS_TOKEN: bad }));
      } finally { process.stderr.write = realWrite; }
      const said = writes.join('');
      expect({ bad, exitCode }).toEqual({ bad, exitCode: 1 });
      expect(said).toContain('MESH_METRICS_TOKEN');
      expect(said).not.toContain(secret);
      expect(said).not.toContain(String(bad.length));
    }
  });

  // R-65 — the port rules. Each refusal names what to do, and exits 1.
  async function refused(env: Record<string, string>): Promise<{ exitCode: number | undefined; said: string }> {
    const writes: string[] = [];
    const realWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string) => { writes.push(String(chunk)); return true; }) as typeof process.stderr.write;
    try {
      const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', ...env });
      return { exitCode, said: writes.join('') };
    } finally { process.stderr.write = realWrite; }
  }

  it('R-65: a TLS port with its plaintext sibling ABSENT refuses — no silent plaintext default', async () => {
    for (const [tlsVar, plainVar] of [['MESH_WS_TLS_PORT', 'MESH_WS_PORT'], ['MESH_ADMIN_TLS_PORT', 'MESH_ADMIN_PORT']]) {
      const r = await refused({ [tlsVar!]: '7432' });
      expect({ tlsVar, exitCode: r.exitCode }).toEqual({ tlsVar, exitCode: 1 });
      expect(r.said).toContain(`say ${plainVar}=off or give it a port`);
    }
  });

  it("R-65: 'off' without its TLS sibling refuses", async () => {
    for (const [plainVar, tlsVar] of [['MESH_WS_PORT', 'MESH_WS_TLS_PORT'], ['MESH_ADMIN_PORT', 'MESH_ADMIN_TLS_PORT']]) {
      const r = await refused({ [plainVar!]: 'off' });
      expect({ plainVar, exitCode: r.exitCode }).toEqual({ plainVar, exitCode: 1 });
      expect(r.said).toContain(`${plainVar}=off needs ${tlsVar}`);
    }
  });

  it('R-65: a TLS port without MESH_TLS_CERT/KEY refuses', async () => {
    const r = await refused({ MESH_WS_PORT: 'off', MESH_WS_TLS_PORT: '7432' });
    expect(r.exitCode).toBe(1);
    expect(r.said).toContain('MESH_WS_TLS_PORT is set but MESH_TLS_CERT/MESH_TLS_KEY are not');
  });

  it('R-65: the same port for a plaintext/TLS pair refuses', async () => {
    const r = await refused({ MESH_WS_PORT: '7432', MESH_WS_TLS_PORT: '7432' });
    expect(r.exitCode).toBe(1);
    expect(r.said).toContain('must differ');
  });

  it('R-65: any two listeners on one port refuse — defaults included', async () => {
    // MESH_WS_TLS_PORT on the DEFAULTED admin port 7385.
    const r = await refused({ MESH_WS_PORT: 'off', MESH_WS_TLS_PORT: '7385' });
    expect(r.exitCode).toBe(1);
    expect(r.said).toContain('MESH_WS_TLS_PORT and MESH_ADMIN_PORT are both 7385');
    const r2 = await refused({ MESH_WS_PORT: '9000', MESH_WS_TLS_PORT: '9001', MESH_ADMIN_PORT: '9002', MESH_ADMIN_TLS_PORT: '9001' });
    expect(r2.exitCode).toBe(1);
    expect(r2.said).toContain('every listener needs its own port');
  });

  it('R-65: MESH_ADMIN_TOKEN_PREV set but empty refuses; set is read as-is', async () => {
    expect((await refused({ MESH_ADMIN_TOKEN_PREV: '' })).exitCode).toBe(1);
    expect((await refused({ MESH_ADMIN_TOKEN_PREV: '   ' })).exitCode).toBe(1);
    const { config } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_ADMIN_TOKEN_PREV: 'old' });
    expect(config?.adminTokenPrev).toBe('old');
  });

  it('R-69: MESH_PREAUTH_MAX / MESH_PREAUTH_PER_IP — positive integers, defaults 64 and 8; anything else refuses', async () => {
    const { config } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_PREAUTH_MAX: '20', MESH_PREAUTH_PER_IP: '3' });
    expect(config?.preAuth).toEqual({ global: 20, perIp: 3 });
    for (const [name, bad] of [['MESH_PREAUTH_MAX', '0'], ['MESH_PREAUTH_MAX', '-1'], ['MESH_PREAUTH_PER_IP', '2.5'], ['MESH_PREAUTH_PER_IP', 'eight'], ['MESH_PREAUTH_MAX', '']]) {
      const r = await refused({ [name!]: bad! });
      expect({ name, bad, exitCode: r.exitCode }).toEqual({ name, bad, exitCode: 1 });
      expect(r.said).toContain(`${name} must be a positive integer`);
    }
  });

  it('R-271: MESH_DOWNLOAD_MAX / MESH_DOWNLOAD_PER_AGENT — positive integers, defaults 64 and 4; anything else refuses', async () => {
    const { config } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_DOWNLOAD_MAX: '10', MESH_DOWNLOAD_PER_AGENT: '2' });
    expect(config?.downloads).toEqual({ global: 10, perAgent: 2 });
    for (const [name, bad] of [['MESH_DOWNLOAD_MAX', '0'], ['MESH_DOWNLOAD_PER_AGENT', 'two'], ['MESH_DOWNLOAD_PER_AGENT', '-3']]) {
      const r = await refused({ [name!]: bad! });
      expect({ name, bad, exitCode: r.exitCode }).toEqual({ name, bad, exitCode: 1 });
      expect(r.said).toContain(`${name} must be a positive integer`);
    }
  });

  it('MESH_RETENTION_MS: exits with 1 when non-integer', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_RETENTION_MS: 'abc' });
    expect(exitCode).toBe(1);
  });

  it('exits with code 1 when MESH_WS_PORT is not a number', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_WS_PORT: 'abc' });
    expect(exitCode).toBe(1);
  });

  it('exits with code 1 when MESH_WS_PORT is 0', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_WS_PORT: '0' });
    expect(exitCode).toBe(1);
  });

  it('exits with code 1 when MESH_WS_PORT is 65536', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_WS_PORT: '65536' });
    expect(exitCode).toBe(1);
  });

  it('does not exit when MESH_WS_PORT is 65535 (valid upper bound)', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_WS_PORT: '65535' });
    expect(exitCode).toBeUndefined();
    expect(config?.wsPort).toBe(65535);
  });

  it('does not exit when MESH_WS_PORT is 1 (valid lower bound)', async () => {
    const { config, exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: 'tok', MESH_WS_PORT: '1' });
    expect(exitCode).toBeUndefined();
    expect(config?.wsPort).toBe(1);
  });

  it('exits with code 1 when MESH_ADMIN_TOKEN is absent', async () => {
    const { exitCode } = await callLoadConfig({});
    expect(exitCode).toBe(1);
  });

  it('exits with code 1 when MESH_ADMIN_TOKEN is empty string', async () => {
    const { exitCode } = await callLoadConfig({ MESH_ADMIN_TOKEN: '' });
    expect(exitCode).toBe(1);
  });
});
