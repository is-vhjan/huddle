import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { projectFile, parseBlame, MAX_PROJECT_FILE_BYTES } from '../src/pipe/project-file';

// project.file reads huddle.json from a project folder, plus who changed which line (git).
describe('project.file', () => {
  function tmp() {
    const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'huddle-projfile-')));
    const home = path.join(root, '.huddle');
    const proj = path.join(root, 'proj');
    fs.mkdirSync(home); fs.mkdirSync(proj);
    return { home, proj, done: () => fs.rmSync(root, { recursive: true, force: true }) };
  }
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=Pieter', '-c', 'user.email=p@x', ...args], { cwd, stdio: 'pipe' });

  it('returns null without a huddle.json, and no git info outside a repo', async () => {
    const t = tmp();
    try {
      expect(await projectFile({ cwd: t.proj }, t.home)).toEqual({ text: null });
      fs.writeFileSync(path.join(t.proj, 'huddle.json'), '{}\n');
      expect(await projectFile({ cwd: t.proj }, t.home)).toEqual({ text: '{}\n', git: null });
    } finally { t.done(); }
  });

  it('refuses a huge file and a folder in ~/.huddle', async () => {
    const t = tmp();
    try {
      fs.writeFileSync(path.join(t.proj, 'huddle.json'), 'x'.repeat(MAX_PROJECT_FILE_BYTES + 1));
      await expect(projectFile({ cwd: t.proj }, t.home)).rejects.toThrow(/larger than/);
      await expect(projectFile({ cwd: t.home }, t.home)).rejects.toThrow(/Huddle's own folder/);
    } finally { t.done(); }
  });

  it('names the commit of each line, and null for lines not committed yet', async () => {
    const t = tmp();
    try {
      git(t.proj, 'init', '-q');
      fs.writeFileSync(path.join(t.proj, 'huddle.json'), 'a\nb\n');
      git(t.proj, 'add', 'huddle.json');
      git(t.proj, 'commit', '-q', '-m', 'allow npm');
      fs.writeFileSync(path.join(t.proj, 'huddle.json'), 'a\nc\n');
      const r = await projectFile({ cwd: t.proj }, t.home);
      const sha = r.git!.last!.sha;
      expect(r.git!.last).toMatchObject({ author: 'Pieter', summary: 'allow npm' });
      expect(r.git!.lines).toEqual([sha, null]);
      expect(r.git!.commits[sha]).toMatchObject({ author: 'Pieter', summary: 'allow npm' });
    } finally { t.done(); }
  });

  it('treats a file that was never committed as not committed yet', async () => {
    const t = tmp();
    try {
      git(t.proj, 'init', '-q');
      fs.writeFileSync(path.join(t.proj, 'huddle.json'), 'a\nb\n');
      const r = await projectFile({ cwd: t.proj }, t.home);
      expect(r.git).toEqual({ lines: [null, null], commits: {}, last: null });
    } finally { t.done(); }
  });

  it('parses porcelain blame', () => {
    const sha = 'a'.repeat(40);
    const zero = '0'.repeat(40);
    const out = [
      `${sha} 1 1 1`, 'author An', 'author-time 100', 'summary first', '\tx',
      `${zero} 2 2 1`, 'author Not Committed Yet', 'author-time 200', 'summary Version of huddle.json', '\ty',
      `${sha} 3 3`, '\tz',
    ].join('\n');
    expect(parseBlame(out)).toEqual({
      lines: [sha, null, sha],
      commits: { [sha]: { sha, author: 'An', time: 100, summary: 'first' } },
    });
  });
});
