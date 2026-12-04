// The project file: `huddle.json` in a project's root, in git, shared by the
// team (docs/project-file.md). Pure: parses and validates the text fail-closed
// and turns its firewall rules into items, one per (host, path), that compare
// 1:1 with rows of the `rules` table. Nothing here touches the DB or the host.

export type RuleAction = 'allow' | 'deny';

/** One rule of the file as Huddle compares it: a host, or one allowed path on a host. */
export interface ProjectItem {
  /** host + path (host lowercase): the same identity as a rules row. */
  key: string;
  host: string;
  path: string | null;
  action: RuleAction;
  noIntercept: boolean;
  /** Host item of a rule with `paths`: only the listed paths are allowed. */
  pathOnly: boolean;
  reason?: string;
  /** The file's lines (1-based) that make up this rule: what git blame is asked about. */
  lines: number[];
}

export class ProjectFileError extends Error {}

export const MAX_RULES = 500;
const MAX_PATHS = 50;
const TOP_LEVEL = new Set(['$schema', 'version', 'firewall']);
const RULE_FIELDS = new Set(['host', 'action', 'paths', 'tlsInspection', 'reason']);
// An exact host or a `*.` wildcard of one; no bare `*`, scheme, port or path.
const HOST_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
// eslint-disable-next-line no-control-regex
const PATH_RE = /^\/[^\s\u0000-\u001f\u007f]{0,511}$/;

/** What a rule's settings come down to; equal fingerprints = the same rule. */
export function fingerprint(r: Pick<ProjectItem, 'path' | 'action' | 'noIntercept' | 'pathOnly'>): string {
  if (r.path === null && r.pathOnly) return 'path-only';
  return r.action + (r.noIntercept ? ',no-tls' : '');
}

const isObject = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

function unknownField(obj: Record<string, unknown>, allowed: Set<string>, where: string): void {
  const extra = Object.keys(obj).find((k) => !allowed.has(k));
  if (extra !== undefined) throw new ProjectFileError(`${where}: unknown field "${extra}"`);
}

/**
 * The lines of each object in the `rules` array, in order, keeping only lines
 * with content (a `"`), so a moved brace doesn't make a rule look changed.
 */
function ruleLines(text: string): number[][] {
  const m = /(?<!\\)"rules"\s*:\s*\[/.exec(text);
  if (!m) return [];
  const out: number[][] = [];
  const all = text.split('\n');
  let line = text.slice(0, m.index + m[0].length).split('\n').length;
  let depth = 0;
  let start = 0;
  for (let i = m.index + m[0].length; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\n') line++;
    else if (ch === '"') for (i++; i < text.length && text[i] !== '"'; i++) { if (text[i] === '\\') i++; }
    else if (ch === '{' && depth++ === 0) start = line;
    else if (ch === '}' && --depth === 0) {
      const lines: number[] = [];
      for (let l = start; l <= line; l++) if (all[l - 1].includes('"')) lines.push(l);
      out.push(lines);
    } else if (ch === ']' && depth === 0) break;
  }
  return out;
}

function parseRule(raw: unknown, where: string, lines: number[]): ProjectItem[] {
  if (!isObject(raw)) throw new ProjectFileError(`${where}: must be an object`);
  unknownField(raw, RULE_FIELDS, where);
  const host = typeof raw.host === 'string' ? raw.host.toLowerCase() : '';
  if (host.length > 253 || !HOST_RE.test(host)) {
    throw new ProjectFileError(`${where}: host must be a host name or *.domain, without scheme, port or path`);
  }
  const { action, paths, tlsInspection, reason } = raw;
  if (action !== 'allow' && action !== 'deny') throw new ProjectFileError(`${where}: action must be "allow" or "deny"`);
  if (tlsInspection !== undefined && typeof tlsInspection !== 'boolean') throw new ProjectFileError(`${where}: tlsInspection must be true or false`);
  if (reason !== undefined && (typeof reason !== 'string' || reason.length > 200)) {
    throw new ProjectFileError(`${where}: reason must be text of at most 200 characters`);
  }
  if (paths !== undefined) {
    if (action !== 'allow') throw new ProjectFileError(`${where}: paths only go with "allow"`);
    if (!Array.isArray(paths) || !paths.length || paths.length > MAX_PATHS || !paths.every((p) => typeof p === 'string' && PATH_RE.test(p))) {
      throw new ProjectFileError(`${where}: paths must be 1 to ${MAX_PATHS} paths that start with "/"`);
    }
    if (tlsInspection === false) throw new ProjectFileError(`${where}: tlsInspection can't be off with paths (paths need inspection)`);
  }
  const base = { host, action: action as RuleAction, reason: reason as string | undefined, lines, noIntercept: false, pathOnly: false };
  if (!paths) return [{ ...base, key: host, path: null, noIntercept: tlsInspection === false }];
  return [
    { ...base, key: host, path: null, pathOnly: true },
    ...[...new Set(paths as string[])].map((p) => ({ ...base, key: host + p, path: p, action: 'allow' as const })),
  ];
}

/** Parses huddle.json. Throws ProjectFileError naming what is wrong; nothing of a bad file is used. */
export function parseProjectFile(text: string): { items: ProjectItem[]; skipped: string[] } {
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch (err: any) {
    throw new ProjectFileError(`not valid JSON: ${err.message}`);
  }
  if (!isObject(root)) throw new ProjectFileError('must be a JSON object');
  if (typeof root.version === 'number' && root.version > 1) {
    throw new ProjectFileError(`made for a newer Huddle (version ${root.version}); update Huddle to use it`);
  }
  if (root.version !== 1) throw new ProjectFileError('version must be 1');
  const skipped = Object.keys(root).filter((k) => !TOP_LEVEL.has(k));
  const firewall = root.firewall ?? { rules: [] };
  if (!isObject(firewall)) throw new ProjectFileError('firewall must be an object');
  unknownField(firewall, new Set(['rules']), 'firewall');
  const rules = firewall.rules ?? [];
  if (!Array.isArray(rules) || rules.length > MAX_RULES) throw new ProjectFileError(`firewall.rules must be a list of at most ${MAX_RULES} rules`);

  const lines = ruleLines(text);
  const hosts = new Set<string>();
  const items = rules.flatMap((raw, i) => {
    const where = `firewall.rules[${i}]`;
    const parsed = parseRule(raw, where, lines[i] ?? []);
    if (hosts.has(parsed[0].host)) throw new ProjectFileError(`${where}: host ${parsed[0].host} is listed more than once`);
    hosts.add(parsed[0].host);
    return parsed;
  });
  return { items, skipped };
}
