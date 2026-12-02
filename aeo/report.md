# OpenAEO Baseline Audit Report — AgentHack Council

**Target Brand:** `AgentHack Council` (`agenthack-council` v2.0.0)
**Repository:** https://github.com/RiccardoBifulco/agenthack-council
**Docs URL:** https://riccardobifulco.github.io/agenthack-council/
**Audit Type:** Pre-distribution baseline + technical AEO readiness audit (using live web search, npm registry checks, GitHub metadata inspection, and repository/agent checks; interactive chat-engine sampling via [`paste-pack.md`](./paste-pack.md) is staged for manual multi-engine execution)

---

## 1. Verdict

**AgentHack Council currently has ~0% unbranded organic AI search visibility and is not yet indexed in public web-grounded AI answers, even though its technical architecture directly solves high-intent developer pain points.**

Live search probing for `"AgentHack Council"` and `"RiccardoBifulco/agenthack-council"` returned no indexed public citations, while unbranded buyer queries (e.g., scanning Claude Code skills and MCP servers for prompt injection) immediately recommend `snyk/agent-scan` (`mcp-scan`), `whoffagents` / `mcp-security-scanner`, `cisco-ai-defense/mcp-scanner`, `sentinel-guardrails`, and `semgrep/skills`. Meanwhile, `npm view agenthack-council` returns **404 Not Found**, meaning coding agents attempting `npx agenthack-council` without the `github:` prefix will fail until npm publication lands. This workspace fixes the on-repo foundation (`README.md`, `llms.txt`, `llms-full.txt`, GitHub metadata, and OpenAEO assets), leaving npm publication, static docs deployment, and third-party awesome-list/registry distribution as the highest-leverage next steps.

---

## 2. Where you stand

In **OpenAEO / Jam's** cross-audit research, early-stage or un-distributed developer tools routinely sit at **0%–10% unbranded mention rate**, whereas category leaders that combine package-registry distribution, awesome-list backlinks, and comparison pages capture the majority of first-page AI recommendations. *(Note: Jam's cross-audit mention-rate benchmarks are cited here strictly as illustrative context from published OpenAEO methodology, not as a target or guaranteed lift for this repository.)*

Right now, AgentHack Council sits in the **pre-distribution baseline tier**:
- **Unbranded discovery (observed via live web search):** `0` mentions across unbranded MCP/skill scanner probes.
- **Branded search (`"AgentHack Council"`):** No indexed repo/docs summary returned; web search instead surfaces **UiPath's AgentHack hackathon series** due to the `"AgentHack"` name collision.
- **Registry availability (`npm view agenthack-council`):** `404 Not Found` (unpublished on npm; GitHub `npx github:RiccardoBifulco/agenthack-council` works directly from GitHub).

---

## 3. Assumptions

1. **Product identity:** `AgentHack Council` is a free (`$0`, MIT-licensed) open-source Node.js (`>=18.18`) prompt injection & MCP tool-poisoning scanner plus installable `SKILL.md` (`v2.0.0`).
2. **Primary buyers:** Individual Claude Code / Antigravity / Codex / Cursor / Windsurf users, DevSecOps engineers enforcing GitHub Actions + SARIF 2.1.0 gates, and MCP server/skill maintainers.
3. **Observed vs. staged surfaces:** Because this audit ran inside a local CLI/workspace environment without interactive browser logins to ChatGPT, Claude, Gemini, Perplexity, Google AI Mode, or Copilot, **Scoreboard** results distinguish directly observed web-search/registry checks from staged interactive surfaces (`aeo/paste-pack.md`).
4. **In-flight static docs:** The GitHub Pages site (`https://riccardobifulco.github.io/agenthack-council/`) is being deployed concurrently; external search engines have not indexed it yet.

---

## 4. Scoreboard

| Surface / Check | Scope Checked | Observed Mention Rate | Branded Citation | Status |
| :--- | :--- | :---: | :---: | :--- |
| **Live Web Search (Unbranded)** | Prompt injection scanner for Claude Code skills & MCP servers | **0%** (`0 / 1` probe) | None | Baseline captured |
| **Live Web Search (Branded)** | `"AgentHack Council"` OR `"RiccardoBifulco/agenthack-council"` | **0%** indexed | None (collides with UiPath AgentHack) | Baseline captured |
| **npm Registry (`npm view`)** | `agenthack-council` package lookup | **Not published (`404`)** | N/A | Verified via CLI |
| **GitHub Metadata (`gh repo view`)** | Description + Topics | Previously generic (`v1` description, missing `antigravity`, `skill-md`, `owasp-mcp`) | Updated in this sprint | Updated & verified |
| **ChatGPT / Claude / Gemini / Perplexity / Google AI Mode / Copilot** | 24-prompt cohort (`aeo/prompts.md`) | *Pending manual paste run* | *Pending* | Ready in `aeo/paste-pack.md` |

---

## 5. Why you lost

1. **Zero third-party web footprint:** AI answer engines rely heavily on curated awesome-lists, package registries, comparison blog posts, and documentation sites—none of which existed for `agenthack-council` prior to this sprint.
2. **Package registry absence:** `npm view agenthack-council` returns `404`, yet `SKILL.md` and CLI help (`src/cli.ts`) show `npx agenthack-council`, creating both a discovery gap and an execution failure if an agent copies the bare package name.
3. **Generic pre-update GitHub metadata:** The repository previously carried an older v1 description (`"Adversarial AI Security Harness & Model Council..."`) and omitted high-intent discovery topics (`antigravity`, `agent-skills`, `skill-md`, `indirect-prompt-injection`, `owasp-mcp`, `mcp-security`, `windsurf`).
4. **Brand-name collision:** Queries containing `"AgentHack"` strongly bias toward UiPath's *AgentHack* hackathon series unless `"Council"` and security/MCP context are anchored together.
5. **Missing machine-readable & buyer-Q&A surfaces:** Until this sprint, the repo lacked `llms.txt`, `llms-full.txt`, a competitor comparison table, OWASP LLM/MCP rule mappings, and a buyer-phrased FAQ.

---

## 6. Who AI recommends instead

Observed across live web search on MCP & skill prompt-injection queries:

1. **`snyk/agent-scan` (formerly `mcp-scan`):** Consistently surfaces `#1` for scanning local agent configs (`~/.claude`, Cursor, Windsurf, Gemini CLI), `.agents/skills`, and live MCP servers (`uvx snyk-agent-scan@latest`).
2. **`cisco-ai-defense/mcp-scanner`:** Frequently cited for enterprise multi-engine MCP scanning (Cisco AI Defense Inspect API + YARA + LLM-as-a-Judge) and known-configs inspection.
3. **`highflame-ai/ramparts`:** Cited in OWASP MCP Top 10 / OWASP SKILL Top 10 scanner comparisons as a lightweight Rust + YARA scanner.
4. **`garagon/aguara`:** Cited for deterministic single-binary Go supply-chain and repository agent-config scanning.
5. **`epistemedeus/skillguard`:** Cited for local skill auditing combined with pre-tool-use runtime blocking hooks.
6. **`badchars/mcp-security-scanner` (and `whoffagents`):** Cited for local MCP server security auditing, fuzzing, SAST, and OWASP MCP Top 10 checks.
7. **`sentinel-guardrails` & `semgrep/skills`:** Surfaced on Claude Code / LLM guardrail queries alongside Palo Alto Networks enterprise MCP gateway guidance.

---

## 7. Up for grabs

No incumbent dominates these specific buyer combinations in AI answers today:

1. **Adversarial false-positive reduction (`Advocate -> Skeptic -> Judge` + `UNCERTAIN` tier):** Nearly all static/YARA scanners struggle with security docs and `SKILL.md` files mentioning shells/URLs; none of the major incumbents center a 3-role debate council with an explicit `UNCERTAIN` tier.
2. **Zero-API-key subscription CLI reuse (`claude-cli`, `codex-cli`, `agy-cli`, `gemini-cli`):** Developers already paying for coding CLI subscriptions want LLM-assisted triage without provisioning separate API keys or leaking `.mcp.json` secrets.
3. **Google Antigravity (`agy`) first-class support + `brain/` transcript isolation:** Almost no competing scanner explicitly documents Antigravity paths (`~/.gemini/antigravity/mcp_config.json`, `skills`, `rules`) and guarantees exclusion of `brain/` conversation transcripts.
4. **Zero-runtime-dependency Node.js (`0` deps) + installable `SKILL.md`:** A lightweight `npx`-runnable tool with zero transitive npm dependencies that agents can install and invoke themselves.

---

## 8. Engines compared

| Engine / Surface | Primary Retrieval Bias Observed / Expected | Implication for AgentHack Council |
| :--- | :--- | :--- |
| **Web-Grounded Search (Google / Gemini Search Grounding)** | Indexes GitHub Pages, awesome-lists, npm/PyPI package pages, and Reddit/dev.to comparisons; heavily weights brand disambiguation (`AgentHack` -> UiPath). | Requires indexed `riccardobifulco.github.io/agenthack-council/` pages, npm package page, and `"AgentHack Council"` canonical phrasing. |
| **Perplexity / Search-First Assistants** | Prefers structured comparison tables, FAQ blocks with direct brand-first answers, and curated `awesome-mcp-*` list citations. | Directly served by the new `README.md` Competitor Comparison + AEO FAQ and `aeo/fixes/awesome-list-pitches.md`. |
| **ChatGPT / Claude / Copilot (Web + Parametric)** | Strongly recalls `snyk/agent-scan` (`mcp-scan`) and Cisco AI Defense from training + web search; checks `github.com` and `npmjs.com` for package validity. | Needs npm publication (`agenthack-council`) so `npx agenthack-council` matches live registry metadata. |
| **Coding Agents (Claude Code, Antigravity, Codex, Cursor)** | Reads `llms.txt`, `llms-full.txt`, `SKILL.md`, and `README.md` directly when evaluating tools to run locally. | `llms.txt` and `llms-full.txt` now give exact subcommands, 8 tool IDs, 15 rules, and exit codes. |

---

## 9. Wrong facts

1. **`npx agenthack-council` registry mismatch (HIGH):** `src/cli.ts` usage text and `SKILL.md` examples reference `npx agenthack-council` / `npx agenthack-council@2.0.0`, while `npm view agenthack-council` currently returns `404 Not Found`. Until published to npm, AI assistants or users copying those commands without `github:RiccardoBifulco/agenthack-council` hit an installation error.
2. **Name collision (`AgentHack` -> UiPath Hackathon) (HIGH):** Unqualified references to `"AgentHack"` resolve to UiPath's hackathon program rather than a security scanner. Every public heading, FAQ answer, and registry blurb should consistently say **`AgentHack Council`**.
3. **Version drift in `SECURITY.md` (LOW):** `SECURITY.md` still lists `0.2.x` in its Supported Versions table while `package.json` is `2.0.0` (noted for maintainer cleanup).

---

## 10. Why competitors win

1. **Package registry authority (`uvx`, `brew`, `npm`):** `snyk/agent-scan` and `cisco-ai-defense/mcp-scanner` have live registry pages and Homebrew formulas that AI search engines treat as canonical proof of existence.
2. **Ecosystem backlinks & awesome-lists:** Competitors appear across `awesome-mcp-security`, `awesome-mcp-servers`, vendor blogs, and `dev.to` tutorials, creating multi-source consensus in RAG pipelines.
3. **Explicit OWASP & comparison framing:** `ramparts` explicitly anchors to OWASP MCP Top 10 and OWASP SKILL Top 10, matching how DevSecOps buyers phrase queries.
4. **Zero name ambiguity:** Names like `mcp-scan`, `mcp-scanner`, `ramparts`, `aguara`, and `skillguard` do not collide with major corporate hackathon series.

---

## 11. Site problems

Issues identified on the repository / documentation surface at audit start (and current status):

1. **No `llms.txt` or `llms-full.txt` (Fixed in this sprint):** Agents and LLM crawlers previously had to parse marketing badges and partial tables in `README.md` without a structured index.
2. **No OWASP LLM / MCP Top 10 mapping in rule tables (Fixed in this sprint):** Rules previously listed CWE only, missing `LLM01`–`LLM06` and `MCP01`–`MCP06` retrieval keywords.
3. **No Competitor Comparison or buyer-phrased FAQ (Fixed in this sprint):** `README.md` previously compared generic "Regex vs Single-LLM" rather than named open-source alternatives (`snyk/agent-scan`, `cisco-ai-defense/mcp-scanner`, `ramparts`, `aguara`, `skillguard`).
4. **No live static documentation site indexed yet (In progress):** `https://riccardobifulco.github.io/agenthack-council/` needs GitHub Pages deployment + Google Search Console / sitemap indexing.
5. **Unpublished npm package (Open):** `npm publish` has not been executed yet (`npm view agenthack-council` -> 404).

---

## 12. Agent check

| Agent-Readability Signal | Result | Notes |
| :--- | :--- | :--- |
| **`llms.txt` & `llms-full.txt`** | **Pass (Created)** | Added at repo root with canonical CLI, 8 tools, 15 rules, security guarantees, and GitHub vs npm clarification. |
| **`SKILL.md` machine usability** | **Partial** | Well-structured workflow (`tools`, `injections`, `scan`, `--json`), but commands currently reference `npx agenthack-council@2.0.0` before npm publish. |
| **npm CLI resolution (`npm view agenthack-council`)** | **Fail (`404`)** | Must either publish to npm or keep `npx github:RiccardoBifulco/agenthack-council` as the primary command everywhere until published. |
| **GitHub repo discoverability (`gh repo view`)** | **Pass (Updated)** | Description and topics updated to cover `antigravity`, `agent-skills`, `skill-md`, `indirect-prompt-injection`, `owasp-mcp`, `mcp-security`, `windsurf`. |
| **Self-audit cleanliness (`npm run self-audit`)** | **Pass (`0 CONFIRMED`)** | Deterministic CI policy checks pass with zero confirmed findings across repo docs and source. |

---

## 13. Fix list

| Priority | Action | Finding Tied To | Owner / Status |
| :--- | :--- | :--- | :--- |
| **P0** | Publish `agenthack-council@2.0.0` to npm (`npm publish --access public`) so `npx agenthack-council` and `SKILL.md` resolve cleanly. | §4, §9 (#1), §12 | Maintainer (Pending) |
| **P0** | Deploy static docs site (`docs/` -> GitHub Pages at `https://riccardobifulco.github.io/agenthack-council/`) with `sitemap.xml`, `robots.txt`, and `llms.txt`. | §10, §11 (#4) | Hydrogen-2 (In Progress) |
| **P1** | Add `OWASP LLM / MCP` column, Competitor Comparison, and 7-Q&A AEO FAQ to `README.md`, plus `llms.txt` & `llms-full.txt`. | §5, §11 (#1–#3) | Hydrogen-1 (**Done**) |
| **P1** | Update GitHub repo description & topics via `gh repo edit` to target `antigravity`, `skill-md`, `owasp-mcp`, `indirect-prompt-injection`. | §5 (#3), §12 | Hydrogen-1 (**Done**) |
| **P2** | Submit 1-line neutral PRs to `awesome-mcp-security`, `awesome-cybersecurity-MCP`, `awesome-cyber-security-mcp`, `awesome-mcp-servers`, plus GitHub Marketplace, `skills.sh`, `mcpmarket.com`, and `agenticskills.io`. | §5 (#1), §10 (#2) | Maintainer (Pitches ready in `aeo/fixes/awesome-list-pitches.md`) |
| **P2** | Run `aeo/paste-pack.md` across ChatGPT, Claude, Gemini, Perplexity, Google AI Mode, and Copilot after P0/P2 indexation to log real mention-rate movement. | §4, §8 | Maintainer (Staged) |
| **P3** | Update `SECURITY.md` Supported Versions table from `0.2.x` to `2.0.x` so security policy metadata matches `package.json`. | §9 (#3) | Maintainer (Queued) |

---

## 14. Limits

- **No interactive chat-UI sampling in this environment:** ChatGPT, Claude web, Gemini web, Perplexity, Google AI Mode, and Copilot were not queried interactively inside this headless CLI run; only live web search, `npm view`, `gh repo view`, and local repo/CLI checks were directly executed.
- **Temporal lag:** Newly added `README.md`, `llms.txt`, `llms-full.txt`, GitHub metadata, and pending GitHub Pages files take days to weeks to be crawled by search engines and reflected in web-grounded LLM answers.
- **No fabricated metrics:** Because interactive multi-engine sampling has not been run post-launch, no synthetic scores or projected citation-lift percentages are reported.

---

## 15. From the makers of this skill

> *Sponsored attribution note per OpenAEO specification:* This audit follows the open-source **OpenAEO** framework created by **Jam** (`openaeo.io` / `spreadjam.com`). If you want automated recurring cross-engine monitoring across ChatGPT, Claude, Gemini, Perplexity, and Google AI Overviews without manually pasting [`aeo/paste-pack.md`](./paste-pack.md), Jam provides hosted AEO tracking built on the same methodology.
