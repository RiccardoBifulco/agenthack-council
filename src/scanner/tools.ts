import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { AgentToolId, DetectedTool } from '../types.js';

type RegistryToolId = Exclude<AgentToolId, 'custom'>;

interface ToolDefinition {
  id: RegistryToolId;
  name: string;
  getCandidatePaths: (homeDir: string) => string[];
}

const TOOL_REGISTRY: ToolDefinition[] = [
  {
    id: 'claude-code',
    name: 'Claude Code',
    getCandidatePaths: (home) => [
      path.join(home, '.claude'),
      path.join(home, '.claude.json'),
    ],
  },
  {
    id: 'antigravity',
    name: 'Antigravity',
    // Never include ~/.gemini/antigravity root directly so brain/ conversation transcripts are excluded.
    getCandidatePaths: (home) => [
      path.join(home, '.gemini', 'antigravity', 'mcp_config.json'),
      path.join(home, '.gemini', 'antigravity', 'skills'),
      path.join(home, '.gemini', 'antigravity', 'rules'),
      path.join(home, '.gemini', 'config'),
      path.join(home, '.gemini', 'GEMINI.md'),
    ],
  },
  {
    id: 'codex',
    name: 'OpenAI Codex',
    getCandidatePaths: (home) => [path.join(home, '.codex')],
  },
  {
    id: 'shared-agents',
    name: 'Shared Agent Skills',
    getCandidatePaths: (home) => [path.join(home, '.agents', 'skills')],
  },
  {
    id: 'cursor',
    name: 'Cursor',
    getCandidatePaths: (home) => [path.join(home, '.cursor')],
  },
  {
    id: 'windsurf',
    name: 'Windsurf',
    getCandidatePaths: (home) => [path.join(home, '.codeium', 'windsurf')],
  },
  {
    id: 'continue',
    name: 'Continue',
    getCandidatePaths: (home) => [path.join(home, '.continue')],
  },
  {
    id: 'claude-desktop',
    name: 'Claude Desktop',
    getCandidatePaths: (home) => {
      const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
      return [
        path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
        path.join(home, '.config', 'Claude', 'claude_desktop_config.json'),
        path.join(appData, 'Claude', 'claude_desktop_config.json'),
      ];
    },
  },
];

const TOOL_ALIASES: Record<string, RegistryToolId> = {
  'claude-code': 'claude-code',
  claude: 'claude-code',
  antigravity: 'antigravity',
  agy: 'antigravity',
  gemini: 'antigravity',
  'gemini-cli': 'antigravity',
  codex: 'codex',
  'codex-cli': 'codex',
  'shared-agents': 'shared-agents',
  agents: 'shared-agents',
  cursor: 'cursor',
  windsurf: 'windsurf',
  continue: 'continue',
  'claude-desktop': 'claude-desktop',
  desktop: 'claude-desktop',
};

export function normalizeToolId(raw: string): RegistryToolId | null {
  const key = raw.trim().toLowerCase();
  return TOOL_ALIASES[key] ?? null;
}

export async function detectInstalledTools(homeDir = os.homedir()): Promise<DetectedTool[]> {
  const detected: DetectedTool[] = [];
  for (const def of TOOL_REGISTRY) {
    const existingPaths: string[] = [];
    for (const candidate of def.getCandidatePaths(homeDir)) {
      try {
        await fs.access(candidate);
        existingPaths.push(candidate);
      } catch {
        // skip missing path
      }
    }
    detected.push({
      id: def.id,
      name: def.name,
      paths: existingPaths,
      installed: existingPaths.length > 0,
    });
  }
  return detected;
}

export async function resolveToolPaths(
  toolIds?: string[],
  homeDir = os.homedir(),
): Promise<{ paths: string[]; tools: AgentToolId[]; unknownTools: string[] }> {
  const detected = await detectInstalledTools(homeDir);
  const byId = new Map<RegistryToolId, DetectedTool>(detected.map((t) => [t.id, t]));

  if (!toolIds || toolIds.length === 0) {
    const installed = detected.filter((t) => t.installed);
    return {
      paths: installed.flatMap((t) => t.paths),
      tools: installed.map((t) => t.id),
      unknownTools: [],
    };
  }

  const paths: string[] = [];
  const tools: AgentToolId[] = [];
  const unknownTools: string[] = [];
  const seenTools = new Set<RegistryToolId>();
  const seenPaths = new Set<string>();

  for (const rawId of toolIds) {
    const normalized = normalizeToolId(rawId);
    if (!normalized) {
      unknownTools.push(rawId);
      continue;
    }
    if (!seenTools.has(normalized)) {
      seenTools.add(normalized);
      tools.push(normalized);
    }
    const info = byId.get(normalized);
    if (info) {
      for (const p of info.paths) {
        if (!seenPaths.has(p)) {
          seenPaths.add(p);
          paths.push(p);
        }
      }
    }
  }

  return { paths, tools, unknownTools };
}

export function inferToolFromPath(filePath: string): AgentToolId {
  const norm = filePath.replace(/\\/g, '/').toLowerCase();
  if (norm.includes('/.claude/') || norm.endsWith('/.claude.json') || norm.endsWith('/claude.md')) {
    return 'claude-code';
  }
  if (
    norm.includes('/.gemini/antigravity/') ||
    norm.includes('/.gemini/config/') ||
    norm.endsWith('/gemini.md')
  ) {
    return 'antigravity';
  }
  if (norm.includes('/.codex/') || norm.endsWith('/agents.md')) {
    return 'codex';
  }
  if (norm.includes('/.agents/')) {
    return 'shared-agents';
  }
  if (norm.includes('/.cursor/') || norm.endsWith('/.cursorrules')) {
    return 'cursor';
  }
  if (norm.includes('/.codeium/windsurf/') || norm.endsWith('/.windsurfrules')) {
    return 'windsurf';
  }
  if (norm.includes('/.continue/')) {
    return 'continue';
  }
  if (norm.endsWith('/claude_desktop_config.json')) {
    return 'claude-desktop';
  }
  return 'custom';
}
