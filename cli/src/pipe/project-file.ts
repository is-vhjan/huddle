// `project.file`: a project folder's huddle.json (its shared firewall rules) and
// who changed which line, for the gateway to show the changes before the user
// applies them (docs/project-file.md). Only that one file; git runs here with
// fixed arguments, never with anything from the request but the checked folder.

import { readFolderFile, resolveBin, execTool, checkToolCwd } from './tools';
import { CONFIG_DIR } from '../config';

export const PROJECT_FILE = 'huddle.json';
export const MAX_PROJECT_FILE_BYTES = 64 * 1024;
const GIT_TIMEOUT_MS = 5_000;
const ZERO_SHA = /^0{40}$/;

export interface Commit { sha: string; author: string; time: number; summary: string }
export interface GitInfo {
  /** Per line of the file (index 0 = line 1): the commit that last changed it, null = not committed yet. */
  lines: (string | null)[];
  commits: Record<string, Commit>;
  /** The last commit that touched the file, null when it was never committed. */
  last: Commit | null;
}

/** `git blame --porcelain` output → per-line commit shas and the commits they name. */
export function parseBlame(out: string): Pick<GitInfo, 'lines' | 'commits'> {
  const lines: (string | null)[] = [];
  const commits: Record<string, Commit> = {};
  let sha = '';
  let line = 0;
  for (const l of out.split('\n')) {
    const head = /^([0-9a-f]{40}) \d+ (\d+)/.exec(l);
    if (head) {
      [, sha] = head;
      line = Number(head[2]);
      if (!ZERO_SHA.test(sha)) commits[sha] ??= { sha, author: '', time: 0, summary: '' };
    } else if (l.startsWith('\t')) {
      lines[line - 1] = ZERO_SHA.test(sha) ? null : sha;
    } else if (commits[sha]) {
      if (l.startsWith('author ')) commits[sha].author = l.slice(7);
      else if (l.startsWith('author-time ')) commits[sha].time = Number(l.slice(12));
      else if (l.startsWith('summary ')) commits[sha].summary = l.slice(8);
    }
  }
  return { lines, commits };
}

async function gitInfo(dir: string, lineCount: number): Promise<GitInfo | null> {
  const git = resolveBin('git', { bins: ['git', 'git.exe'], env: 'HUDDLE_GIT_BIN' });
  if ('error' in git) return null;
  const run = (args: string[]) => execTool(git.path, args, GIT_TIMEOUT_MS, undefined, dir).catch(() => null);
  if ((await run(['rev-parse', '--is-inside-work-tree']))?.code !== 0) return null; // no git repo here
  const log = await run(['log', '-1', '--format=%H%x00%an%x00%at%x00%s', '--', PROJECT_FILE]);
  const [sha, author, time, summary] = log?.code === 0 ? log.stdout.trim().split('\0') : [];
  const last = sha ? { sha, author, time: Number(time), summary } : null;
  if (!last) return { lines: Array(lineCount).fill(null), commits: {}, last };
  const blame = await run(['blame', '--porcelain', '--', PROJECT_FILE]);
  return blame?.code === 0 ? { ...parseBlame(blame.stdout), last } : null;
}

export async function projectFile(
  args: Record<string, unknown>,
  huddleHome: string = CONFIG_DIR,
): Promise<{ text: string | null; git?: GitInfo | null }> {
  const text = readFolderFile(args.cwd, PROJECT_FILE, MAX_PROJECT_FILE_BYTES, huddleHome);
  if (text === null) return { text };
  const lineCount = text.split('\n').length - (text.endsWith('\n') ? 1 : 0);
  return { text, git: await gitInfo(checkToolCwd(args.cwd, huddleHome), lineCount) };
}
