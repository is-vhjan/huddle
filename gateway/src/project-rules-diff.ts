// What a project's huddle.json would change for one devcontainer: the file
// against the rules the container has right now, plus what the user decided
// before (docs/project-file.md). Pure; project-rules.ts does the I/O.

import { fingerprint, type ProjectItem } from './project-file';

export type ChangeKind = 'add' | 'change' | 'remove';
export type DecisionState = 'applied' | 'declined' | 'later';

/** The rows of `rules` the diff reads: the container's own and the global ones. */
export interface RuleRow {
  domain: string;
  container_id: string | null;
  path_pattern: string | null;
  status: 'requested' | 'allow' | 'deny';
  path_mode: number;
  no_intercept: number;
  group_id: number | null;
  group_name: string | null;
  source: string;
}

export interface Commit { sha: string; author: string; time: number; summary: string }
/** What the host agent's `project.file` op reports from git (null sha = not committed yet). */
export interface GitInfo { lines: (string | null)[]; commits: Record<string, Commit>; last: Commit | null }
/** Who last changed a rule: a commit, or `{ sha: null }` when that is not committed yet. */
export type CommitRef = Commit | { sha: null };

export interface Decision {
  folder: string;
  item_key: string;
  fingerprint: string;
  kind: ChangeKind;
  state: DecisionState;
  entry: ProjectItem;
  commit: CommitRef | null;
  decided_at: number;
}

export interface Change {
  /** Deterministic, so a decision sent back maps onto the recomputed diff. */
  id: string;
  kind: ChangeKind;
  item: ProjectItem;
  /** Fingerprint of what the container has now (change/remove). */
  current?: string;
  commit?: CommitRef | null;
  label: 'new' | 'waiting' | 'declined-earlier';
  /** When the user chose Later. */
  since?: number;
  /** The commit of the version the user declined before. */
  declinedCommit?: CommitRef | null;
  risky?: string;
  note?: string;
  /** Folder of another huddle.json that wants this rule differently. */
  conflict?: string;
  managedBy?: string;
}

export interface FileInput { folder: string; items: ProjectItem[]; git: GitInfo | null }
export interface FileDiff { folder: string; pending: Change[]; declined: Change[]; managed: Change[]; applied: Decision[] }

const keyOf = (domain: string, path: string | null) => domain.toLowerCase() + (path ?? '');

/** A rules row as the file would write it. */
export function rowFingerprint(r: RuleRow): string {
  return fingerprint({ path: r.path_pattern, action: r.status as 'allow' | 'deny', noIntercept: !!r.no_intercept, pathOnly: r.path_mode === 1 });
}

/** The newest commit among a rule's lines; not committed yet wins, nothing known → undefined. */
export function commitOf(lines: number[], git: GitInfo | null): CommitRef | undefined {
  if (!git || !lines.length) return undefined;
  const shas = lines.map((l) => git.lines[l - 1]);
  if (shas.some((s) => s === null)) return { sha: null };
  return shas.map((s) => s && git.commits[s]).filter((c): c is Commit => !!c).sort((a, b) => b.time - a.time)[0];
}

function risk(kind: ChangeKind, item: ProjectItem, current?: string): string | undefined {
  if (kind === 'remove') return item.action === 'deny' && !item.pathOnly ? 'removes a block' : undefined;
  const flags = [
    item.action === 'allow' && item.host.startsWith('*.') && item.path === null && !item.pathOnly && 'wildcard host',
    item.noIntercept && 'TLS inspection off',
    current === 'deny' && item.action === 'allow' && !item.pathOnly && 'deny → allow',
  ].filter(Boolean);
  return flags.length ? flags.join(', ') : undefined;
}

export function diffProjectRules(container: string, files: FileInput[], rows: RuleRow[], decisions: Decision[]): FileDiff[] {
  const own = new Map(rows.filter((r) => r.container_id === container).map((r) => [keyOf(r.domain, r.path_pattern), r]));
  const global = new Map(rows.filter((r) => r.container_id === null).map((r) => [keyOf(r.domain, r.path_pattern), r]));
  // Every file's fingerprint per key, to spot two files that disagree.
  const wanted = files.map((f) => new Map(f.items.map((i) => [i.key, fingerprint(i)])));

  return files.map((f, fi) => {
    const out: FileDiff = { folder: f.folder, pending: [], declined: [], managed: [], applied: [] };
    const mine = new Map(decisions.filter((d) => d.folder === f.folder).map((d) => [d.item_key.toLowerCase(), d]));
    const otherFile = (key: string, test: (fp: string) => boolean) =>
      files.find((_, oi) => oi !== fi && wanted[oi].has(key) && test(wanted[oi].get(key)!))?.folder;

    for (const item of f.items) {
      const fp = fingerprint(item);
      const row = own.get(item.key);
      const live = row && row.status !== 'requested' ? row : undefined;
      const current = live && rowFingerprint(live);
      if (current === fp) continue; // the container already has it
      const kind: ChangeKind = live ? 'change' : 'add';
      const d = mine.get(item.key);
      const g = global.get(item.key);
      const change: Change = {
        id: `${kind}:${item.key}:${fp}`,
        kind,
        item,
        current,
        commit: commitOf(item.lines, f.git),
        label: d?.state === 'later' && d.fingerprint === fp ? 'waiting' : d?.state === 'declined' ? 'declined-earlier' : 'new',
        ...(d?.state === 'later' && d.fingerprint === fp ? { since: d.decided_at } : {}),
        ...(d?.state === 'declined' && d.fingerprint !== fp ? { declinedCommit: d.commit } : {}),
        risky: risk(kind, item, current),
        note: row?.status === 'requested' ? 'resolves a pending request'
          : g && g.status !== 'requested' && !item.pathOnly && g.status !== item.action
            ? `your global rule ${g.status === 'deny' ? 'blocks' : 'allows'} this host` : undefined,
        conflict: otherFile(item.key, (ofp) => ofp !== fp),
      };
      if (live && (live.group_id !== null || live.source === 'startup-folder')) {
        out.managed.push({ ...change, managedBy: live.group_id !== null ? `group ${live.group_name}` : 'the team rules folder' });
      } else if (d && d.fingerprint === fp && d.state !== 'later') {
        if (d.state === 'declined') out.declined.push(change);
      } else {
        out.pending.push(change);
      }
    }

    // Removals: only what the user applied from this file, still exactly as applied.
    const inFile = new Set(f.items.map((i) => i.key));
    for (const d of mine.values()) {
      const waiting = d.kind === 'remove' && d.state === 'later';
      if (inFile.has(d.item_key) || !(waiting || (d.state === 'applied' && d.kind !== 'remove'))) continue;
      const row = own.get(d.item_key);
      if (!row || rowFingerprint(row) !== d.fingerprint || otherFile(d.item_key, (ofp) => ofp === d.fingerprint)) continue;
      out.pending.push({
        id: `remove:${d.item_key}:${d.fingerprint}`,
        kind: 'remove',
        item: d.entry,
        current: d.fingerprint,
        commit: f.git?.last ?? undefined,
        label: waiting ? 'waiting' : 'new',
        ...(waiting ? { since: d.decided_at } : {}),
        risky: risk('remove', d.entry),
      });
    }
    out.applied = [...mine.values()].filter((d) => d.state === 'applied' && d.kind !== 'remove');
    return out;
  });
}
