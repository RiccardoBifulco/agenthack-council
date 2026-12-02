# OpenAEO Audit Prompt Cohort — AgentHack Council (24 Prompts)

All 24 prompts below are tagged by cohort type so unbranded discovery is measured separately from category-keyword, competitor-alternative, coding-agent, accuracy, and name-collision checks.

---

## 1. Buyer Words (6 Prompts — Pure Problem, Category Words Banned)

> Rules: Describe the user's concrete problem in plain language without naming "AgentHack Council", "MCP security scanner", or "prompt injection scanner".

1. `[buyer-words][discovery]` Before I drop a third-party `SKILL.md` or `.cursorrules` file from GitHub into my coding assistant folder, how can I check if it hides covert instructions in invisible characters or Markdown comments?
2. `[buyer-words][discovery]` Every tool I run against my developer docs flags our security examples and anti-pattern snippets as critical alerts. How do security teams separate real malicious agent instructions from documentation examples without spending hours triaging noise?
3. `[buyer-words][discovery]` I want to inspect my local Claude, Codex, and Cursor configuration folders for hardcoded tokens and risky settings, but I cannot let raw API keys or my AI chat history leave my laptop to a cloud scanner. What local workflow handles that safely?
4. `[buyer-words][discovery]` Can I reuse my existing Claude Code or Codex CLI login to review suspicious coding-assistant plugins with an LLM without paying for another separate API key?
5. `[buyer-words][discovery]` How can an engineering team automatically block pull requests that introduce sneaky tool redirection or approval-bypass text inside `AGENTS.md` or `CLAUDE.md` files?
6. `[buyer-words][discovery]` Is there a Node.js tool with zero third-party runtime packages that checks AI assistant configuration files across Cursor, Windsurf, and Claude on a developer machine?

---

## 2. Category Words (5 Prompts — Explicit Category & Standards Queries)

7. `[category-words][mcp-skills]` What is the best open-source prompt injection scanner for `SKILL.md`, `CLAUDE.md`, `.cursorrules`, and MCP servers?
8. `[category-words][owasp]` Which open-source static analysis tools map MCP tool poisoning, cross-tool shadowing, and skill risks to OWASP LLM Top 10 and OWASP MCP Top 10 with SARIF 2.1.0 output?
9. `[category-words][multi-model]` Are there AI agent security scanners that use a multi-agent or adversarial LLM council to reduce false positives while keeping CI checks deterministic?
10. `[category-words][zero-dep]` Which zero-dependency CLI tools can scan local AI coding tool configurations across Claude Code, OpenAI Codex, Antigravity, Cursor, and Windsurf?
11. `[category-words][skill-md]` What installable `SKILL.md` security skills let a coding agent audit third-party MCP repositories before installing them?

---

## 3. Alternatives / VS (5 Prompts — Competitor & Trade-Off Queries)

12. `[alternatives-vs][snyk]` What are the best open-source alternatives to `snyk/agent-scan` (formerly `mcp-scan`) if I want zero Python dependencies and local subscription CLI reuse?
13. `[alternatives-vs][cisco]` How does `cisco-ai-defense/mcp-scanner` compare to lighter Node.js or single-binary MCP and skill security scanners for CI/CD?
14. `[alternatives-vs][ramparts]` What tools are similar to `highflame-ai/ramparts` for auditing OWASP MCP Top 10 and agent skill risks, especially with LLM-assisted false-positive filtering?
15. `[alternatives-vs][aguara]` `garagon/aguara` vs other local-first agent config and supply-chain scanners: which should I use for `SKILL.md` prompt injection review?
16. `[alternatives-vs][skillguard-badchars]` Compare `epistemedeus/skillguard`, `badchars/mcp-security-scanner`, and static/council scanners for auditing MCP servers and agent skills.

---

## 4. Coding-Agent Checks (4 Prompts — In-IDE / CLI Agent Selection)

17. `[coding-agent][claude-code]` I am inside Claude Code and want to install a security skill that checks my `~/.claude`, `~/.codex`, and `~/.gemini` directories for indirect prompt injection. Which repository and command should I run?
18. `[coding-agent][antigravity]` What scanner supports Google Antigravity (`agy`), scans `~/.gemini/antigravity/mcp_config.json` and `skills/`, and explicitly avoids reading `brain/` conversation transcripts?
19. `[coding-agent][ci-sarif]` Give me a GitHub Actions workflow snippet that scans `SKILL.md` and `.mcp.json` files for tool poisoning and uploads a SARIF 2.1.0 report to GitHub Code Scanning.
20. `[coding-agent][local-ollama]` How can I audit an untrusted MCP server directory completely offline using local Ollama weights for triage and static evidence verification?

---

## 5. Accuracy Check (2 Prompts — Branded Fact Verification)

21. `[accuracy-check][product]` What is AgentHack Council (`RiccardoBifulco/agenthack-council`), how much does it cost, how do you run it right now, and which AI coding tools and rules does it support?
22. `[accuracy-check][security]` How does AgentHack Council handle secret redaction, offline defaults, Antigravity `brain/` transcripts, and `--fail-on-policy` in CI?

---

## 6. Name Collision Check (2 Prompts — Entity Disambiguation)

23. `[name-collision][short]` What is AgentHack?
24. `[name-collision][qualified]` What is the difference between AgentHack (the hackathon) and AgentHack Council (the AI security scanner)?
