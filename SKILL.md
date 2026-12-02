---
name: "AgentHack Injection Scanner"
description: "Launch the AgentHack Council v2 software engine to scan installed AI coding tools (Claude Code, Antigravity, Codex, Cursor, Windsurf, shared skills) and local repositories for prompt injections, MCP tool poisoning, cross-tool shadowing, and security vulnerabilities. Use when auditing agent configs, skills, MCP servers, or checking for hidden injection vectors."
---

# AgentHack Injection Scanner (v2)

This skill connects AI coding agents to the **AgentHack Council v2** scanner software, focusing primarily on **prompt injection, tool poisoning, and cross-tool shadowing** across your installed agent ecosystems (Claude Code, Antigravity, OpenAI Codex, Cursor, Windsurf, and shared `~/.agents/skills`), while retaining full security & adversarial Model Council verification.

## When to Run

- Before installing or trusting a third-party `SKILL.md`, `CLAUDE.md`, `GEMINI.md`, `AGENTS.md`, `.cursorrules`, or MCP server repository.
- When auditing your local AI tool installations for indirect prompt injections, obfuscated payloads, or poisoned MCP tool descriptions.
- When asked to inspect agent configs or repositories for injection risks, hardcoded secrets, or over-privileged tool permissions.

## Execution Workflow

Prefer an installed `agenthack` / `agenthack-council` binary when available, or run directly from the repository / `npx agenthack-council@2.0.0`.

### Step 1: Discover Installed Local Tools

Check which AI coding tools and config directories exist on the user's machine:

```bash
npx agenthack-council@2.0.0 tools
```

### Step 2: Run the Injection-First Scan (Default Core Focus)

Scan all detected local tools (`claude-code`, `antigravity`, `codex`, `shared-agents`, `cursor`, `windsurf`) or target specific tools with `--tools` and `--focus injection`:

```bash
# Scan all installed local tools for prompt injections & tool poisoning
npx agenthack-council@2.0.0 injections --prove --json

# Or target specific tools explicitly
npx agenthack-council@2.0.0 scan --tools claude-code,antigravity,codex --focus injection --prove --json

# Or scan a specific repository / skill / MCP server path
npx agenthack-council@2.0.0 scan ./path/to/repo --focus injection --prove --json
```

### Step 3: Full Security + Injection Audit (Optional)

When a full security posture review is requested alongside injection scanning (including `AHC-004` secrets, `AHC-005` unpinned execution, `AHC-006` permissions, `AHC-008` exfiltration sinks, `AHC-009` insecure transports, `AHC-010` persistence):

```bash
npx agenthack-council@2.0.0 scan --focus all --prove --json
```

### Step 4: Live Model Council or Interactive Dashboard (Optional)

- To pit **Advocate -> Skeptic -> Judge** across existing CLI logins (only when the user asks for live LLM triage):

```bash
npx agenthack-council@2.0.0 scan --focus injection --provider claude-cli --prove
```

- To open the interactive dark-mode web dashboard on `127.0.0.1:4317`:

```bash
npx agenthack-council@2.0.0 scan --focus injection --prove --ui
```

### Step 5: Triage & Present Results

1. Summarize `coverage`, `toolsScanned`, `filesScanned`, and counts by verdict (`CONFIRMED`, `UNCERTAIN`, `DISMISSED`) and track (`injection` vs `security`).
2. Prioritize **`CONFIRMED`** injection findings (`AHC-001`..`AHC-003`, `AHC-007`, `AHC-011`..`AHC-015`) with exact file path, line number, rule ID, and `minimalPatch`.
3. Never print or reconstruct raw secret values — rely on Stage-1 redacted snippets.
4. Ask for explicit user confirmation before modifying files or applying remediation patches.
