import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type SkillInstallTarget = 'agents' | 'claude' | 'antigravity' | 'codex' | 'all';

const SKILL_DIR_NAME = 'agenthack-council';

export function resolvePackageSkillPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  // Works both from src/skill/index.ts and dist/src/skill/index.js
  const candidates = [
    path.resolve(here, '..', '..', 'SKILL.md'),
    path.resolve(here, '..', '..', '..', 'SKILL.md'),
  ];
  return candidates[0];
}

export async function getSkillMarkdown(): Promise<string> {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '..', '..', 'SKILL.md'),
    path.resolve(here, '..', '..', '..', 'SKILL.md'),
  ];
  for (const candidate of candidates) {
    try {
      return await fs.readFile(candidate, 'utf8');
    } catch {
      // try next candidate
    }
  }
  throw new Error('Could not locate packaged SKILL.md');
}

export function getSkillInstallDirectories(
  target: SkillInstallTarget = 'all',
  homeDir = os.homedir(),
): string[] {
  const map: Record<Exclude<SkillInstallTarget, 'all'>, string> = {
    agents: path.join(homeDir, '.agents', 'skills', SKILL_DIR_NAME),
    claude: path.join(homeDir, '.claude', 'skills', SKILL_DIR_NAME),
    antigravity: path.join(homeDir, '.gemini', 'config', 'skills', SKILL_DIR_NAME),
    codex: path.join(homeDir, '.codex', 'skills', SKILL_DIR_NAME),
  };

  if (target === 'all') {
    return [map.agents, map.claude, map.antigravity, map.codex];
  }
  return [map[target]];
}

export async function installSkill(options?: {
  target?: SkillInstallTarget;
  customDir?: string;
  homeDir?: string;
}): Promise<{ installedPaths: string[] }> {
  const content = await getSkillMarkdown();
  const dirs = options?.customDir
    ? [path.join(path.resolve(options.customDir), SKILL_DIR_NAME)]
    : getSkillInstallDirectories(options?.target ?? 'all', options?.homeDir);

  const installedPaths: string[] = [];
  for (const dir of dirs) {
    await fs.mkdir(dir, { recursive: true });
    const dest = path.join(dir, 'SKILL.md');
    await fs.writeFile(dest, content, 'utf8');
    installedPaths.push(dest);
  }
  return { installedPaths };
}
