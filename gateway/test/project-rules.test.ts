import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import Fastify from 'fastify';

// The project file's rules end to end on the in-memory DB, with a fake host pipe
// standing in for the host agent's `project.file` op.
let sqliteAvailable = true;
try {
  const mod = await import('better-sqlite3');
  new mod.default(':memory:').close();
} catch (e) {
  sqliteAvailable = false;
  console.warn(`[project-rules.test] SKIPPED — better-sqlite3 not usable: ${(e as Error).message}`);
}

let dbMod: typeof import('../src/db');
let pr: typeof import('../src/project-rules');
let HostPipeError: typeof import('../src/host-pipe').HostPipeError;

const C = 'dc-shop';
const DIR = '/home/u/shop';
let text: string | null;
const pipe = {
  call: async (op: string, args: any): Promise<any> => {
    expect([op, args.cwd]).toEqual(['project.file', DIR]);
    return { text, git: null };
  },
} as any;
const setFile = (rules: unknown[]) => { text = JSON.stringify({ version: 1, firewall: { rules } }); };
const rule = (domain: string, path: string | null = null) =>
  dbMod.db.prepare(`SELECT status, source, path_mode FROM rules WHERE domain = ? AND container_id = ? AND COALESCE(path_pattern, '') = ?`)
    .get(domain, C, path ?? '') as { status: string; source: string; path_mode: number } | undefined;
const check = async () => (await pr.checkProjectRules(C, [DIR], pipe))[0];
const decide = async (decisions: Record<string, string>) => {
  const f = await check();
  return pr.decideProjectRules(C, [{ folder: DIR, hash: f.hash, decisions }], pipe);
};

beforeAll(async () => {
  if (!sqliteAvailable) return;
  dbMod = await import('../src/db');
  pr = await import('../src/project-rules');
  HostPipeError = (await import('../src/host-pipe')).HostPipeError;
  dbMod.initDb();
});

beforeEach(() => {
  if (!sqliteAvailable) return;
  dbMod.db.exec('DELETE FROM rules; DELETE FROM project_rule_decisions;');
});

describe.runIf(sqliteAvailable)('project rules', () => {
  it('applies only what was chosen; the rest waits', async () => {
    setFile([{ host: 'a.com', action: 'allow' }, { host: 'b.com', action: 'allow', paths: ['/x'] }, { host: 'c.com', action: 'deny' }]);
    expect((await check()).pending.map((c) => c.id)).toEqual(['add:a.com:allow', 'add:b.com:path-only', 'add:b.com/x:allow', 'add:c.com:deny']);
    expect(await decide({ 'add:a.com:allow': 'apply', 'add:b.com/x:allow': 'apply', 'add:c.com:deny': 'decline' }))
      .toEqual({ applied: 2, declined: 1, later: 1 });
    expect(rule('a.com')).toMatchObject({ status: 'allow', source: 'project-file' });
    expect(rule('b.com/x'.split('/')[0], '/x')).toMatchObject({ status: 'allow' });
    expect(rule('b.com')).toMatchObject({ path_mode: 1 }); // a path rule brings its host's path mode
    expect(rule('c.com')).toBeUndefined();
    const after = await check();
    expect(after.pending).toEqual([]); // b.com's path mode came with its path
    expect(after.declined.map((c) => c.id)).toEqual(['add:c.com:deny']);
    expect(after.applied.map((d) => d.item_key).sort()).toEqual(['a.com', 'b.com/x']);
    // A declined rule can still be applied later on.
    expect(await decide({ 'add:c.com:deny': 'apply' })).toMatchObject({ applied: 1 });
    expect(rule('c.com')).toMatchObject({ status: 'deny' });
  });

  it('offers removing what the file dropped, and does it on Apply', async () => {
    setFile([{ host: 'a.com', action: 'allow' }]);
    await decide({ 'add:a.com:allow': 'apply' });
    setFile([]);
    expect((await check()).pending.map((c) => c.id)).toEqual(['remove:a.com:allow']);
    await decide({ 'remove:a.com:allow': 'apply' });
    expect(rule('a.com')).toBeUndefined();
    expect((await check()).pending).toEqual([]);
  });

  it('changes a rule the user had', async () => {
    dbMod.db.prepare(`INSERT INTO rules (domain, container_id, status) VALUES ('a.com', ?, 'deny')`).run(C);
    setFile([{ host: 'a.com', action: 'allow', tlsInspection: false }]);
    await decide({ 'change:a.com:allow,no-tls': 'apply' });
    expect(rule('a.com')).toMatchObject({ status: 'allow', source: 'project-file' });
  });

  it('refuses a decision on a file that changed since the check', async () => {
    setFile([{ host: 'a.com', action: 'allow' }]);
    const { hash } = await check();
    setFile([{ host: 'a.com', action: 'deny' }]);
    await expect(pr.decideProjectRules(C, [{ folder: DIR, hash: hash!, decisions: {} }], pipe)).rejects.toMatchObject({ status: 409, code: 'file_changed' });
  });

  it('reports a bad file and a missing agent without failing', async () => {
    text = '{ "version": 1, "firewall": { "rules": [ { "host": "a.com" } ] } }';
    expect(await check()).toMatchObject({ status: 'invalid', error: expect.stringMatching(/action/), pending: [] });
    const offline = { call: async () => { throw new HostPipeError('unknown_op'); } } as any;
    expect((await pr.checkProjectRules(C, [DIR], offline))[0]).toMatchObject({ status: 'unavailable', error: expect.stringMatching(/update/) });
  });

  it('validates input over HTTP', async () => {
    const app = Fastify();
    pr.registerProjectRulesRoutes(app, pipe);
    const res = await app.inject({ method: 'POST', url: '/api/project-rules/check', payload: { container: '../x', folders: [DIR] } });
    expect(res.statusCode).toBe(400);
    const bad = await app.inject({ method: 'POST', url: '/api/project-rules/check', payload: { container: C, folders: ['relative'] } });
    expect(bad.statusCode).toBe(400);
    setFile([]);
    const ok = await app.inject({ method: 'POST', url: '/api/project-rules/check', payload: { container: C, folders: [DIR] } });
    expect(ok.json().files[0]).toMatchObject({ folder: DIR, status: 'ok', pending: [] });
  });
});
