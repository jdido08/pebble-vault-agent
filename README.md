# Voice note → agent → notes: vault-mcp + a Pebble Index 01 ring agent

A personal agent system I built and run every day, written with Claude Code.

Obsidian is where all my notes live, including my personal knowledge wiki: a [Karpathy-style LLM wiki](https://gist.github.com/karpathy/442a6bf555914893e9891c11519de94f) that an agent maintains and that compounds over time. Every night it runs a [**dreaming**](https://www.anthropic.com/research/components-of-agent-memory) pass that reads what changed that day (notes, calendar, email, docs, chats), keeps what's worth remembering, files each fact on its one home page with a source, drops what's stale, and holds anything uncertain as a question for my weekly review. The wiki is a compiled layer on top: the raw sources are never edited.

All my agents (Claude, Muse, Pebble Ring) reach that vault through **vault-mcp**, an MCP server I built that gives each agent its own scoped, audited access. One of those agents listens to my ring: I talk to my [Pebble Index 01 smart ring](https://repebble.com/index), a webhook reaches a small server on my always-on home Linux machine, and that server saves the transcript and runs Claude Code on it headless. Claude Code reads the wiki for context about me, then acts. A single voice note can become a to-do, a research write-up with sources, a calendar event, or a Gmail draft, and I get a one-line summary of what it did as a phone alert via [ntfy](https://ntfy.sh).

```mermaid
flowchart TD
  RING["Pebble Index 01 ring<br/>(voice note)"] --> APP["Pebble app"]
  APP -->|"signed webhook<br/>(HTTPS, private network)"| RX

  subgraph HOME["Always-on home Linux machine"]
    RX["pebble/receiver.py<br/>verifies HMAC, saves transcript"] -->|"claude -p<br/>CLAUDE.md + allow/deny list"| CC["Claude Code<br/>(ring agent)"]
    CC -->|MCP| VM["vault-mcp<br/>scoped, audited, rate-limited"]
    VM --> VAULT[("Obsidian vault<br/>notes, to-dos, LLM wiki<br/>one git commit per write")]
  end

  CC --> TOOLS["Web search · Google Calendar<br/>Gmail (drafts only, never sends)"]

  CLAUDE["Claude<br/>(incl. nightly dreaming)"] -->|MCP| VM
  MUSE["Muse"] -->|MCP| VM
  RX -.->|"one-line result"| NTFY["Phone alert<br/>(ntfy)"]
```

## What's here

| Folder | What |
|---|---|
| `src/vault_mcp/` | The MCP server (Python, FastMCP): ~4,600 lines |
| `tests/` | 600+ tests (`uv run pytest`) |
| `deploy/` | systemd units and example configs (no real values) |
| `pebble/` | The ring agent: webhook receiver, the agent's instructions (`CLAUDE.md`) and its tool allow/deny list (`.claude/settings.json`) |

## Design choices I care about

- **Each agent gets the least access it needs.** Profiles define which folders an agent may read and write. Deny always wins, and a note outside an agent's scope looks exactly like a missing one. The ring agent can write only to-dos, notes and its own inbox.
- **Every change can be undone.** Each write, delete or move is its own git commit, authored by the agent and carrying a reason. Deletes and moves have per-call and per-day limits, and agents can't touch notes I wrote myself. The vault itself is backed up to GitHub every night.
- **Guardrails live in config, not just prompts.** The ring agent's Claude Code settings deny Bash, file edits, sending email and deleting calendar events. It can only draft emails, and it never sends anything.
- **Identity per agent.** Local agents connect with their own hashed, revocable token; Claude projects on claude.ai connect over OAuth (one allowed GitHub account, exact redirect-URI mapping); a few connect by private-network address. Every call is logged and rate-limited per agent.
- **Each agent gets a guide written for it.** The MCP instructions an agent sees on connect are generated from its own profile, so it always knows its current permissions.
- **Ops.** Health checks with phone alerts via [ntfy](https://ntfy.sh), a one-command lockdown that cuts all public access, and profile changes that reload without a restart.

## Built with Claude Code

I wrote this with Claude Code as my pair: specs and decisions in my notes, implementation, tests and runbooks in Claude Code sessions, and review by me. This public copy has a fresh history, and hostnames, addresses and account details are replaced with placeholders.

John Michael DiDonato
