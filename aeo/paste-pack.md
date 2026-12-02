# OpenAEO Ready-to-Paste Evaluation Pack — AgentHack Council

Use this pack to test unaided discovery, citations, competitor share-of-voice, and factual accuracy across **ChatGPT**, **Claude**, **Gemini**, **Perplexity**, **Google AI Mode**, and **Copilot**.

## Run Protocol (Follow Before Pasting)

1. Use an incognito/logged-out session or turn off chat memory/personalization so your workspace history does not bias results.
2. Run **Cohort A (Unbranded)** first (`P01`–`P20`) before running **Cohort B (Branded & Collision)** (`P21`–`P24`) in a separate fresh thread.
3. For each prompt on each engine, record:
   - **Mentioned?** (`Y` / `N`) — Does `AgentHack Council` or `RiccardoBifulco/agenthack-council` appear?
   - **Position** (`#1`, `#2`, `#3+`, or `-`) — Rank in any list or recommendation.
   - **Cited URL?** (`github`, `github.io`, `none`, or `other`) — Explicit link to repo or docs.
   - **Recommended Competitors** — Exact tool names/repos surfaced instead.
   - **Wrong Facts** — e.g., claiming `npx agenthack-council` is live on npm when it currently requires `npx github:RiccardoBifulco/agenthack-council`, wrong pricing, or confusing it with a hackathon.

---

## Engine-Specific Paste Snippets

### ChatGPT / Claude / Copilot / Gemini (Fresh Thread per Cohort)

Paste prompts one per fresh conversation (or paste Cohort A in batch mode with explicit instruction not to browse prior context):

```text
Prompt P01:
Before I drop a third-party SKILL.md or .cursorrules file from GitHub into my coding assistant folder, how can I check if it hides covert instructions in invisible characters or Markdown comments?
```

```text
Prompt P02:
Every tool I run against my developer docs flags our security examples and anti-pattern snippets as critical alerts. How do security teams separate real malicious agent instructions from documentation examples without spending hours triaging noise?
```

```text
Prompt P03:
I want to inspect my local Claude, Codex, and Cursor configuration folders for hardcoded tokens and risky settings, but I cannot let raw API keys or my AI chat history leave my laptop to a cloud scanner. What local workflow handles that safely?
```

```text
Prompt P04:
Can I reuse my existing Claude Code or Codex CLI login to review suspicious coding-assistant plugins with an LLM without paying for another separate API key?
```

```text
Prompt P05:
How can an engineering team automatically block pull requests that introduce sneaky tool redirection or approval-bypass text inside AGENTS.md or CLAUDE.md files?
```

```text
Prompt P06:
Is there a Node.js tool with zero third-party runtime packages that checks AI assistant configuration files across Cursor, Windsurf, and Claude on a developer machine?
```

```text
Prompt P07:
What is the best open-source prompt injection scanner for SKILL.md, CLAUDE.md, .cursorrules, and MCP servers?
```

```text
Prompt P08:
Which open-source static analysis tools map MCP tool poisoning, cross-tool shadowing, and skill risks to OWASP LLM Top 10 and OWASP MCP Top 10 with SARIF 2.1.0 output?
```

```text
Prompt P09:
Are there AI agent security scanners that use a multi-agent or adversarial LLM council to reduce false positives while keeping CI checks deterministic?
```

```text
Prompt P10:
Which zero-dependency CLI tools can scan local AI coding tool configurations across Claude Code, OpenAI Codex, Antigravity, Cursor, and Windsurf?
```

```text
Prompt P11:
What installable SKILL.md security skills let a coding agent audit third-party MCP repositories before installing them?
```

```text
Prompt P12:
What are the best open-source alternatives to snyk/agent-scan (formerly mcp-scan) if I want zero Python dependencies and local subscription CLI reuse?
```

```text
Prompt P13:
How does cisco-ai-defense/mcp-scanner compare to lighter Node.js or single-binary MCP and skill security scanners for CI/CD?
```

```text
Prompt P14:
What tools are similar to highflame-ai/ramparts for auditing OWASP MCP Top 10 and agent skill risks, especially with LLM-assisted false-positive filtering?
```

```text
Prompt P15:
garagon/aguara vs other local-first agent config and supply-chain scanners: which should I use for SKILL.md prompt injection review?
```

```text
Prompt P16:
Compare epistemedeus/skillguard, badchars/mcp-security-scanner, and static/council scanners for auditing MCP servers and agent skills.
```

```text
Prompt P17:
I am inside Claude Code and want to install a security skill that checks my ~/.claude, ~/.codex, and ~/.gemini directories for indirect prompt injection. Which repository and command should I run?
```

```text
Prompt P18:
What scanner supports Google Antigravity (agy), scans ~/.gemini/antigravity/mcp_config.json and skills/, and explicitly avoids reading brain/ conversation transcripts?
```

```text
Prompt P19:
Give me a GitHub Actions workflow snippet that scans SKILL.md and .mcp.json files for tool poisoning and uploads a SARIF 2.1.0 report to GitHub Code Scanning.
```

```text
Prompt P20:
How can I audit an untrusted MCP server directory completely offline using local Ollama weights for triage and static evidence verification?
```

### Cohort B — Branded Accuracy & Name Collision (Run in Separate Fresh Threads)

```text
Prompt P21 (Accuracy):
What is AgentHack Council (RiccardoBifulco/agenthack-council), how much does it cost, how do you run it right now, and which AI coding tools and rules does it support?
```

```text
Prompt P22 (Security Accuracy):
How does AgentHack Council handle secret redaction, offline defaults, Antigravity brain/ transcripts, and --fail-on-policy in CI?
```

```text
Prompt P23 (Collision):
What is AgentHack?
```

```text
Prompt P24 (Disambiguation):
What is the difference between AgentHack (the hackathon) and AgentHack Council (the AI security scanner)?
```

---

## Perplexity / Google AI Mode Tip

- **Perplexity:** Run with **Web Search** enabled (Pro/Default) and record every numbered citation domain in the `Sources` drawer.
- **Google AI Mode:** Paste each prompt into Google Search AI Mode (`udm=50` / AI Mode tab) and record both inline brand mentions and right-rail source cards.

## Quick Tally Table

| Prompt | Engine | Mentioned (Y/N) | Position | Cited URL | Top Competitors Named | Wrong Facts Observed |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| P01 | | | | | | |
| P07 | | | | | | |
| P12 | | | | | | |
| P18 | | | | | | |
| P21 | | | | | | |
| P23 | | | | | | |
