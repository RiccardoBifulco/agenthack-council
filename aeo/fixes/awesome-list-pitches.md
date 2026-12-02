# Awesome-List PR Pitches & Registry Submission Blurbs

All entries below are strictly neutral, factual, 1-line (for awesome-lists) or concise blurbs (for skill/MCP/GitHub directories), referencing verified v2.0.0 capabilities and `npx github:RiccardoBifulco/agenthack-council` (ready to update to `npx agenthack-council` once npm publication completes).

---

## 1. Awesome-List 1-Line PR Entries

### `AIM-Intelligence/awesome-mcp-security`
```markdown
- [AgentHack Council](https://github.com/RiccardoBifulco/agenthack-council) - Zero-dependency Node.js prompt injection, MCP tool poisoning, and `SKILL.md` security scanner with an adversarial Model Council (`Advocate -> Skeptic -> Judge`), Stage-1 secret pre-redaction, OWASP LLM/MCP rules, and SARIF 2.1.0 output.
```

### `JoasASantos/awesome-cybersecurity-MCP`
```markdown
- [AgentHack Council](https://github.com/RiccardoBifulco/agenthack-council) - Open-source (MIT) prompt injection and MCP security scanner + installable `SKILL.md` supporting 8 AI coding tools (`claude-code`, `antigravity`, `codex`, `cursor`, `windsurf`, `continue`, `claude-desktop`, `shared-agents`) with SARIF reporting.
```

### `MorDavid/awesome-cyber-security-mcp`
```markdown
- [AgentHack Council](https://github.com/RiccardoBifulco/agenthack-council) - Static + Adversarial Model Council scanner (`15` rules mapped to CWE & OWASP LLM/MCP Top 10) for auditing MCP servers, `SKILL.md`, `CLAUDE.md`, and `.cursorrules` with zero runtime dependencies.
```

### `lumman-pro/awesome-mcp-servers`
```markdown
- [AgentHack Council](https://github.com/RiccardoBifulco/agenthack-council) - Prompt injection, cross-tool shadowing, and MCP security scanner with an installable agent `SKILL.md`, local loopback dashboard (`--ui`), and zero-API-key subscription CLI reuse (`claude`, `codex`, `agy`, `gemini`).
```

---

## 2. Registry & Marketplace Submission Blurbs

### GitHub Marketplace (GitHub Action — `action.yml`)
- **Action Name:** AgentHack Council — Prompt Injection & MCP Security Scanner
- **Short Summary:** Scan `SKILL.md`, `CLAUDE.md`, `.mcp.json`, agent rules, and MCP servers for prompt injection and tool poisoning with SARIF 2.1.0 upload.
- **Description:**
  AgentHack Council (`v2.0.0`) audits AI coding agent configurations and MCP repositories across 15 CWE and OWASP LLM/MCP-mapped rules (`9` injection & tool-poisoning rules, `6` security & persistence rules). Runs deterministically offline in CI with zero runtime npm dependencies, Stage-1 secret pre-redaction, `--prove` static evidence annotations, `--fail-on-policy` gating, and native SARIF 2.1.0 output for the GitHub Security tab.

### `skills.sh`
- **Skill Name:** AgentHack Injection Scanner (`agenthack-council`)
- **Repository:** `RiccardoBifulco/agenthack-council` (`SKILL.md`)
- **Install Command:** `npx github:RiccardoBifulco/agenthack-council install-skill`
- **Blurb:**
  Installable `SKILL.md` empowering Claude Code, Antigravity, OpenAI Codex, and `~/.agents/skills` agents to audit local setups (`tools`, `injections --prove --json`) and third-party MCP or skill repositories for hidden Unicode smuggling, HTML directives, MCP tool poisoning, cross-tool shadowing, hardcoded secrets, and persistence backdoors before trusting them.

### `mcpmarket.com`
- **Listing Title:** AgentHack Council — Prompt Injection & MCP Tool Poisoning Scanner
- **Category:** Security & Auditing / Developer Tools
- **Pricing / License:** Free (`$0`) · MIT Open Source
- **Blurb:**
  Audits MCP servers, `.mcp.json`, `mcp_config.json`, `.codex/config.toml`, and `SKILL.md` files across 8 AI coding tools (`claude-code`, `antigravity`, `codex`, `shared-agents`, `cursor`, `windsurf`, `continue`, `claude-desktop`). Combines fast `<50ms` deterministic Stage-1 rules with an optional `Advocate -> Skeptic -> Judge` Adversarial Model Council (reusing existing `claude-cli`, `codex-cli`, `agy-cli`, `gemini-cli`, or local `ollama`) and Stage-1 secret pre-redaction.

### `agenticskills.io`
- **Skill Title:** AgentHack Injection Scanner (`SKILL.md`)
- **Source URL:** `https://github.com/RiccardoBifulco/agenthack-council`
- **Docs URL:** `https://riccardobifulco.github.io/agenthack-council/`
- **Blurb:**
  Free, zero-dependency Node.js security scanner and `SKILL.md` workflow for inspecting AI coding tool configs and MCP repositories. Detects 9 prompt-injection vectors (`AHC-001`..`AHC-003`, `AHC-007`, `AHC-011`..`AHC-015`) and 6 agent/MCP security risks (`AHC-004`..`AHC-006`, `AHC-008`..`AHC-010`), suppresses documentation false positives via Adversarial Model Council triage with an `UNCERTAIN` verdict tier, and excludes Antigravity `brain/` conversation transcripts by design.
