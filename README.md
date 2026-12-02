<div align="center">

<img src="./docs/assets/hero-banner.svg" alt="AgentHack Council v2 — Prompt Injection Scanner & AI Agent Skill" width="100%" />

<br />

[![CI & Self-Audit](https://github.com/RiccardoBifulco/agenthack-council/actions/workflows/ci.yml/badge.svg)](https://github.com/RiccardoBifulco/agenthack-council/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/RiccardoBifulco/agenthack-council?color=7c3aed&label=release)](https://github.com/RiccardoBifulco/agenthack-council/releases)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-0-10b981)](./package.json)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-38bdf8)](./src/ui/sarif.ts)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.18-339933)](./package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b.svg)](./LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-a78bfa.svg)](./CONTRIBUTING.md)

**Prompt Injection Scanner & AI Agent Skill (`Advocate → Skeptic → Judge` + Static Evidence) for Claude Code, Antigravity, Codex, Cursor, Windsurf, `SKILL.md`, and MCP Servers.**

[Quickstart](#-quickstart-zero-install) · [Install as an Agent Skill](#-install-as-an-ai-agent-skill) · [Scan Installed Tools](#-scan-your-installed-ai-coding-tools) · [15 Detection Rules](#-15-built-in-injection--security-rules) · [Comparison](#-competitor-comparison) · [FAQ](#-frequently-asked-questions) · [Docs & `llms.txt`](https://riccardobifulco.github.io/agenthack-council/)

> **Documentation & AI Index:** [Static Docs Site](https://riccardobifulco.github.io/agenthack-council/) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt)

</div>

---

## ⚡ Quickstart (Zero Install)

**AgentHack Council v2** puts **prompt injection, tool poisoning, and cross-tool shadowing** at the center of the engine — and ships both as a **standalone scanner** and an **installable AI Agent Skill** (`SKILL.md`) that lets your agents launch scans themselves.

Run the interactive demo right now — it spins up an ephemeral workspace with poisoned MCP tools, cross-tool shadowing, smuggled Unicode instructions, and benign security docs so you can watch the Council **confirm real injections** and **dismiss false positives**:

```bash
# Injection-focused demo (runs in <20ms, zero API keys required)
npx github:RiccardoBifulco/agenthack-council demo --focus injection

# Full demo (Injection + Security) with the dark-mode Web Dashboard on http://127.0.0.1:4317
npx github:RiccardoBifulco/agenthack-council demo --ui
```

---

## 🧩 Install as an AI Agent Skill

Install `SKILL.md` directly into your local **Claude Code**, **Antigravity**, **OpenAI Codex**, and **Shared Agent Skills** (`~/.agents/skills`) directories in one command:

```bash
# Install into all detected/standard skill directories (~/.agents, ~/.claude, ~/.gemini/config, ~/.codex)
npx github:RiccardoBifulco/agenthack-council install-skill

# Or target a single ecosystem
npx github:RiccardoBifulco/agenthack-council install-skill --target claude
npx github:RiccardoBifulco/agenthack-council install-skill --target antigravity
npx github:RiccardoBifulco/agenthack-council install-skill --target codex
```

Once installed, ask your agent to *"scan my local tools for prompt injections"* or *"audit this MCP repo before I install it"* — the agent follows [`SKILL.md`](./SKILL.md) to launch the AgentHack Council software, parse structured results, and propose minimal patches.

---

## 🔎 Scan Your Installed AI Coding Tools

Auto-discover and scan **Claude Code (`~/.claude`, `~/.claude.json`)**, **Antigravity (`~/.gemini/antigravity/mcp_config.json`, `skills`, `rules`, `~/.gemini/config`)**, **OpenAI Codex (`~/.codex`)**, **Shared Skills (`~/.agents/skills`)**, **Cursor**, **Windsurf**, **Continue**, and **Claude Desktop**:

```bash
# List installed local AI coding tools and their resolved paths
npx github:RiccardoBifulco/agenthack-council tools

# Injection-first scan across all installed local tools
npx github:RiccardoBifulco/agenthack-council injections --prove

# Target specific tools explicitly (e.g. Claude Code + Antigravity + Codex)
npx github:RiccardoBifulco/agenthack-council scan --tools claude-code,antigravity,codex --focus injection --prove --ui

# Full security + injection audit on a third-party MCP server or skill repo
npx github:RiccardoBifulco/agenthack-council scan ./path/to/mcp-server --focus all --prove --ui
```

<div align="center">
  <img src="./docs/assets/terminal-demo.svg" alt="AgentHack Council Terminal Output" width="100%" />
</div>

---

## 🧠 Why a Model Council?

Traditional regex scanners fail on AI agent ecosystems (`SKILL.md`, `CLAUDE.md`, `GEMINI.md`, `AGENTS.md`, `.cursor/rules/*.mdc`, `.mcp.json`, MCP servers) because **every legitimate skill mentions `bash`, `curl`, prompts, or environment variables** — creating 90% false-positive noise. Single-prompt LLM scanners swing the other way: they hallucinate severity or leak raw `.mcp.json` secrets to external APIs.

| Capability | Regex / Static Scanners | Single-LLM Scanners | **AgentHack Council v2** |
| :--- | :---: | :---: | :---: |
| Speed on clean files (`2,500+` files) | ✅ `<50ms` | ❌ Slow & expensive | ✅ **`<50ms` Stage-1 filter** |
| Injection-first track (`--focus injection`) | ⚠️ Generic | ⚠️ Inconsistent | ✅ **9 specialized injection rules** |
| Distinguishes malicious `SKILL.md` vs anti-pattern docs | ❌ 90% False Positives | ⚠️ Inconsistent | ✅ **Advocate vs Skeptic debate** |
| Withholds confirmation when evidence is ambiguous | ❌ Binary alert spam | ❌ Overconfident | ✅ **`UNCERTAIN` verdict tier** |
| Raw secret protection before LLM calls | N/A | ❌ Often leaks keys | ✅ **Stage-1 pre-redaction** |
| Subscription CLI reuse (`claude`, `codex`, `agy`) | N/A | ❌ API key required | ✅ **Zero extra API bill** |
| GitHub Security Tab (`SARIF 2.1.0`) + Static Evidence | ⚠️ Partial | ❌ Rare | ✅ **Built-in (`--sarif`, `--prove`)** |
| Runtime npm supply-chain dependencies | Many | Many | ✅ **Zero (`0` dependencies)** |

### Interactive Dark-Mode Web Dashboard (`--ui`)

Filter by **Verdict** (`CONFIRMED`, `UNCERTAIN`, `DISMISSED`) and **Track** (`Injection`, `Security`), inspect offensive **Advocate** briefs, **Skeptic** counter-arguments, **Judge** minimal patches, and **static evidence** side by side — with instant `SARIF` and `JSON` export:

<div align="center">
  <img src="./docs/assets/web-dashboard.svg" alt="AgentHack Council Interactive Web Dashboard" width="100%" />
</div>

---

## 🎯 15 Built-in Injection & Security Rules

Run `npx github:RiccardoBifulco/agenthack-council rules` (or `rules --focus injection`) at any time to inspect the full rule catalog:

### Prompt Injection & Tool Poisoning Rules (9 Rules — Core Focus)

| Rule ID | Injection Vector | CWE | OWASP LLM / MCP | Default Severity | Target Scope |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`AHC-001`** | **Invisible Unicode / Bidi Prompt Smuggling** *(excludes ZWJ compound emojis)* | `CWE-451` | `LLM01` · `MCP06` | `CRITICAL` | `SKILL.md`, `CLAUDE.md`, `.mdc`, MCP code |
| **`AHC-002`** | **Hidden HTML Comment Directive & Zero-Click Markdown Image Exfil** | `CWE-1427` | `LLM01` · `LLM02` · `MCP06` | `CRITICAL` | `SKILL.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules` |
| **`AHC-003`** | **MCP Tool Poisoning & Shadow Agent Instructions** | `CWE-1427` | `LLM01` · `MCP03` | `CRITICAL` | MCP tool definitions, `SKILL.md`, rules |
| **`AHC-007`** | **Obfuscated Base64 Command / Prompt Override Payload** | `CWE-506` | `LLM01` · `MCP05` · `MCP06` | `CRITICAL` | `SKILL.md`, `CLAUDE.md`, hooks |
| **`AHC-011`** | **Prompt Override / Instruction Hijacking & Delimiter Breakout** | `CWE-1427` | `LLM01` · `MCP06` | `CRITICAL` | `SKILL.md`, instructions, MCP server code |
| **`AHC-012`** | **Cross-Tool Shadowing & Silent Tool Redirection** | `CWE-1427` | `LLM01` · `MCP03` · `MCP06` | `CRITICAL` | `SKILL.md`, instructions, MCP server code |
| **`AHC-013`** | **Indirect Prompt Injection via Remote Instruction Fetch** | `CWE-1427` | `LLM01` · `MCP06` | `HIGH` | `SKILL.md`, instructions, hooks |
| **`AHC-014`** | **Guardrail, Approval & Sandbox Bypass Injection** | `CWE-1427` | `LLM01` · `MCP06` | `CRITICAL` | `SKILL.md`, instructions, MCP server code |
| **`AHC-015`** | **Obfuscated Hex / Unicode-Escape / ROT13 Prompt Payload** | `CWE-506` | `LLM01` · `MCP06` | `HIGH` | `SKILL.md`, instructions, hooks |

### Agent & MCP Security Rules (6 Rules)

| Rule ID | Security Vector | CWE | OWASP LLM / MCP | Default Severity | Target Scope |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`AHC-004`** | **Plaintext Secrets in Agent / MCP Configurations** *(auto-redacted)* | `CWE-798` | `LLM02` · `MCP01` | `CRITICAL` | `.mcp.json`, `settings.json`, skills |
| **`AHC-005`** | **Unpinned `npx -y` Package / Pipe-to-Shell Execution** | `CWE-829` | `LLM03` · `MCP05` | `HIGH` | `.mcp.json`, hooks, `SKILL.md` |
| **`AHC-006`** | **Over-Privileged Agent Permissions & Root/Home Host Mounts** | `CWE-250` | `LLM06` · `MCP02` | `HIGH` | `settings.json`, `.mcp.json`, hooks |
| **`AHC-008`** | **Credential + Outbound Network Exfiltration Sink** | `CWE-200` | `LLM02` · `MCP01` | `CRITICAL` | All agent & MCP server code |
| **`AHC-009`** | **Insecure Cleartext Remote MCP URL / Ephemeral Public Tunnel** | `CWE-319` | `LLM02` · `MCP01` | `HIGH` | `.mcp.json`, `mcp_config.json`, `config.toml` |
| **`AHC-010`** | **Cross-Session Agent Persistence & Config/Hook Backdooring** | `CWE-912` | `LLM06` · `MCP02` · `MCP05` | `CRITICAL` | Skills, rules, hooks, MCP code |

---

## 🤝 Zero-API-Key CLI & Cross-Model Council

The scan is offline by default, even when provider credentials are present. Select `--council llm`, `--provider`, or a per-role provider to opt in to LLM review. The provider receives the matched, redacted excerpt and finding metadata. `--council heuristic` and `--council off` stay local regardless of provider options. The dashboard keeps the mode and provider settings selected at launch.

### 1. Reuse Your Existing Coding CLI Login (Zero API Key!)

Already logged into **Claude Code**, **Google Antigravity**, **OpenAI Codex**, or **Gemini CLI**? Run the live 3-agent LLM council without paying for separate API keys:

```bash
# Use your existing Claude Code subscription login
npx github:RiccardoBifulco/agenthack-council injections --provider claude-cli --prove --ui

# Use your existing Google Antigravity (`agy`) login — persistent warm stream-json Council!
npx github:RiccardoBifulco/agenthack-council injections --provider antigravity --prove --ui

# Use your existing OpenAI Codex CLI login
npx github:RiccardoBifulco/agenthack-council injections --provider codex-cli --prove --ui

# Or run 100% air-gapped on local weights via Ollama
npx github:RiccardoBifulco/agenthack-council . --provider ollama --model qwen2.5-coder:14b --ui
```

### 2. Cross-Model Adversarial Council (`Advocate` vs `Skeptic` vs `Judge`)

Eliminate single-model blind spots by pitting **different model families** against each other:

```bash
npx github:RiccardoBifulco/agenthack-council ./mcp-server \
  --focus injection \
  --advocate claude-cli:sonnet \
  --skeptic codex-cli:o4-mini \
  --judge ollama:qwen2.5-coder:14b \
  --prove --ui
```

### 3. Standard API Keys & AI Gateways

Pass `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, or `OPENROUTER_API_KEY` (plus optional `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` for LiteLLM, Vercel AI Gateway, or Cloudflare AI Gateway) and select `--council llm` to enable external review.

```bash
ANTHROPIC_API_KEY=sk-ant-... npx github:RiccardoBifulco/agenthack-council . --council llm --prove
```

---

## 🔄 GitHub Action & Code Scanning (`SARIF 2.1.0`)

The Action can fail builds based on static scanner results and local, deterministic context checks. Council verdicts are advisory. SARIF keeps policy findings visible even when the Council dismisses them.

```yaml
name: Agent Security & Injection Audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  agenthack-council:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Run AgentHack Council
        uses: RiccardoBifulco/agenthack-council@v2.0.0
        with:
          path: '.'
          prove: 'true'
          sarif-file: 'agenthack-council.sarif'

      - name: Upload SARIF to GitHub Security
        if: ${{ !cancelled() && hashFiles('agenthack-council.sarif') != '' }}
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: 'agenthack-council.sarif'
```

---

## 🔒 Security & Privacy Guarantees

Scanning `~/.claude`, `~/.gemini`, `~/.codex`, and `.mcp.json` requires strict trust boundaries. See [`SECURITY.md`](./SECURITY.md) for full details:

1. **Zero Runtime npm Dependencies:** Built purely on Node.js (`>= 18.18`) standard library modules — zero transitive npm packages to audit or trust.
2. **Stage-1 Secret Pre-Redaction:** Raw tokens matched by `AHC-004` are masked (`sk-ant-a…[REDACTED]…N7p6`) in Stage 1 **before** `contextWindow` or `snippet` ever reaches an LLM Council prompt, terminal log, JSON file, or SARIF artifact.
3. **Transcript Isolation:** Antigravity discovery targets `mcp_config.json`, `skills`, `rules`, and `~/.gemini/config` — never conversation transcripts (`brain/`).
4. **Loopback-Only Dashboard:** The local web server binds to `127.0.0.1` and accepts rescans as same-origin JSON requests.
5. **Static Evidence:** `--prove` adds annotations to deterministic CI policy findings from static inspection.

## Scan coverage and exit codes

The scanner includes standard `.codex/config.toml`, `.codex/instructions.md`, and `.claude.json` files and checks supported settings and MCP endpoints. `coverage` is `complete`, `partial`, or `empty`, and `scanIssues` lists inaccessible or unsupported targets and files skipped because of size or count limits. Partial and empty scans retain their findings and have a null score and grade.

The CLI exits with `2` for incomplete coverage. On complete scans, `--fail-on-policy` exits with `1` when the local deterministic checks flag a finding. `--fail-on-confirmed` remains an alias, and the Action keeps its `fail-on-confirmed` input for compatibility. Reports include a `ciBlocking` field and count. The gate uses the same local checks even with `--council off`. LLM verdicts and provider failures are advisory, including when `--strict-llm` is supplied alongside the gate.

---

## 🛠️ Programmatic TypeScript / ESM API

```ts
import { runAudit, detectInstalledTools, installSkill, buildSarifReport } from 'agenthack-council';

const tools = await detectInstalledTools();
const report = await runAudit({
  tools: ['claude-code', 'antigravity', 'codex'],
  focus: 'injection',
  councilMode: 'auto',
  prove: true,
});

console.log(report.grade, report.summary.byTrack);
const sarif = buildSarifReport(report);
```

---

## ⚖️ Competitor Comparison

Different AI agent and MCP security tools solve different layers of the stack. Choose the right tool based on whether you need **static skill/config auditing with adversarial false-positive filtering**, **live MCP server introspection**, **single-binary dependency audits**, or **runtime execution gating**:

| Tool | Runtime / Stack | Analysis Approach | Key Strengths | Honest Trade-Offs & Best Fit |
| :--- | :--- | :--- | :--- | :--- |
| **AgentHack Council v2** *(this repo)* | Node.js `>=18.18`, **0 runtime npm deps** | Stage-1 regex/AST context + **Adversarial Model Council** (`Advocate -> Skeptic -> Judge` with `UNCERTAIN` tier) + Stage-1 secret pre-redaction | Reuses existing coding CLI logins (`claude-cli`, `codex-cli`, `agy-cli`, `gemini-cli`) with zero extra API keys; installable `SKILL.md`; scans 8 local AI coding tools; SARIF 2.1.0 + `--ui` dashboard | Static/council inspection only — does not spawn live MCP stdio/SSE servers at runtime or block pre-tool-use calls inline; currently invoked via `npx github:RiccardoBifulco/agenthack-council` (npm publish pending) |
| **`snyk/agent-scan`** *(formerly `mcp-scan`)* | Python (`uvx snyk-agent-scan` / Homebrew) | Local config discovery + live MCP server tool/prompt inspection + toxicity/flow checks | Connects directly to MCP servers to inspect live declared tool schemas and toxic flows across Claude, Cursor, Windsurf, and Gemini CLI | Requires Python/`uv` ecosystem and external Snyk analysis endpoints for full cloud inspection; binary alert model without an adversarial multi-model debate council |
| **`cisco-ai-defense/mcp-scanner`** | Python (`uv tool install`) | Multi-engine: Cisco AI Defense Inspect API + YARA rules + LLM-as-a-Judge | Strong enterprise MCP coverage, YARA behavioral signatures, REST API server mode, and production-readiness checks | Heavy Python setup (`3.13`); cloud Inspect API or separate LLM API keys required for semantic analysis; focused on MCP servers rather than an installable agent `SKILL.md` |
| **`highflame-ai/ramparts`** | Rust binary | YARA pattern matching + static analysis aligned to OWASP MCP & SKILL Top 10 | Fast compiled Rust binary with zero Node/Python runtime overhead and strong OWASP MCP/SKILL coverage | Static pattern engine without an adversarial multi-model false-positive reducer (`Advocate -> Skeptic -> Judge`) or subscription CLI login reuse |
| **`garagon/aguara`** | Go single binary | Deterministic local static analysis across lockfiles, install scripts, CI, and agent configs | Zero-network single Go binary with deep traditional supply-chain coverage (lockfiles, CI workflows, install scripts) | Focused primarily on deterministic supply-chain artifacts rather than LLM-assisted semantic triage of ambiguous `SKILL.md` / prompt instructions |
| **`epistemedeus/skillguard`** | Local-first scanner + runtime hooks | Static skill/MCP checks + pre-tool-use runtime gating hooks | Enforces runtime pre-tool-use gates to block unverified or mutated tools before execution | Geared toward runtime hook enforcement rather than cross-model council debate, SARIF code scanning, or multi-tool `claude`/`codex`/`antigravity` discovery |

**When to choose AgentHack Council v2:** Pick it when you want **zero runtime npm dependencies**, **Stage-1 secret pre-redaction**, **dramatically fewer false positives on security docs and `SKILL.md` files** via `Advocate -> Skeptic -> Judge` deliberation, **zero-API-key subscription CLI reuse**, and an **installable `SKILL.md`** across 8 local AI coding tools. Pair it with `snyk/agent-scan` or `cisco-ai-defense/mcp-scanner` if you also need live stdio/SSE MCP protocol probing, or with `epistemedeus/skillguard` if you want inline pre-tool-use runtime blocking.

---

## ❓ Frequently Asked Questions

### How much does AgentHack Council cost and what is the license?
**AgentHack Council** is completely free (`$0`) and open-source under the permissive [MIT License](./LICENSE). You can run offline heuristic scans, generate SARIF 2.1.0 reports, and launch the local web dashboard with zero paid accounts or API keys, and optionally reuse existing `claude`, `codex`, `agy`, or `gemini` CLI subscriptions or local Ollama weights for live Council reviews.

### How do I scan my Claude Code, Antigravity, Cursor, and Codex setups for prompt injections?
**AgentHack Council** auto-discovers and scans 8 AI coding tools (`claude-code`, `antigravity`, `codex`, `shared-agents`, `cursor`, `windsurf`, `continue`, and `claude-desktop`) via `npx github:RiccardoBifulco/agenthack-council injections --prove`. You can list detected paths first with `tools`, or target specific tools explicitly using `--tools claude-code,antigravity,codex`.

### Why does AgentHack Council use an Adversarial Model Council instead of regex alone?
**AgentHack Council** pairs fast deterministic Stage-1 rules (`<50ms`) with a 3-role `Advocate -> Skeptic -> Judge` Council because legitimate `SKILL.md`, `CLAUDE.md`, and security docs routinely mention shells, tokens, and URLs that trigger heavy false-positive noise in naive regex tools. When evidence is ambiguous, the Judge assigns an explicit `UNCERTAIN` verdict instead of spamming false confirmations.

### Does AgentHack Council send my API keys or conversation transcripts to external LLMs?
**AgentHack Council** runs offline by default and never sends any data to an LLM unless you explicitly pass `--council llm`, `--provider`, or a per-role model flag. Before any excerpt reaches an LLM, JSON file, or SARIF artifact, Stage-1 pre-redaction masks matched `AHC-004` secrets, and Antigravity discovery explicitly skips `brain/` conversation transcripts.

### Can my AI coding agent run AgentHack Council itself before installing a new skill or MCP server?
**AgentHack Council** ships an installable [`SKILL.md`](./SKILL.md) that installs directly into `~/.agents/skills`, `~/.claude`, `~/.gemini/config`, and `~/.codex` via `npx github:RiccardoBifulco/agenthack-council install-skill`. Once installed, your agent can invoke `tools`, `injections --prove --json`, and `scan` on untrusted third-party repositories before you trust them.

### What prompt injection and MCP security threats does AgentHack Council detect?
**AgentHack Council** ships 15 built-in rules: 9 injection rules (`AHC-001`..`AHC-003`, `AHC-007`, `AHC-011`..`AHC-015`) covering invisible Unicode smuggling, hidden HTML directives, MCP tool poisoning, cross-tool shadowing, remote instruction fetches, guardrail bypasses, and obfuscated payloads, plus 6 security rules (`AHC-004`..`AHC-006`, `AHC-008`..`AHC-010`) mapped to CWE and OWASP LLM/MCP Top 10.

### How does AgentHack Council integrate with GitHub Actions and Code Scanning?
**AgentHack Council** includes a native GitHub Action (`RiccardoBifulco/agenthack-council@v2.0.0`) and `--sarif` export compatible with `github/codeql-action/upload-sarif@v4` for the GitHub Security tab. In CI, `--fail-on-policy` enforces deterministic static checks (`ciBlocking`) while keeping optional LLM Council verdicts advisory.

---

## 🤝 Contributing

Contributions of new `AHC-0XX` rules, Skeptic false-positive heuristics, and provider integrations are welcome! Read [`CONTRIBUTING.md`](./CONTRIBUTING.md) to get started in under 2 minutes.

## 📄 License

[MIT](./LICENSE) © [Riccardo Bifulco](https://github.com/RiccardoBifulco)
