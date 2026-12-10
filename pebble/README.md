# pebble-agent


Turns voice notes from John's [Pebble Index 01 smart ring](https://repebble.com/index) into vault notes, to-dos and calendar events.

## Flow
ring → Pebble app → `tailscale serve` HTTPS :8443 (tailnet only) → `receiver.py` on 127.0.0.1:8790
→ verifies HMAC signature, timestamp, delivery id → saves transcript to `~/vault/agents/inbox/pebble/<ts>.md`
→ replies 200 → in the background (2 at a time, 20 min limit) runs `claude -p` in this folder (rules: `CLAUDE.md`; tool allow/deny
list: `.claude/settings.json`) → appends Claude's one-line result under the note → optional ntfy push.

## Install (ThinkPad)
1. systemd user unit: `cp pebble-receiver.service ~/.config/systemd/user/ && systemctl --user daemon-reload && systemctl --user enable --now pebble-receiver` (needs linger on).
2. Webhook secret: 32 random bytes hex in `~/.config/pebble-agent/secret` (dir 700, file 600). Same value goes in the Pebble app.
3. Optional ntfy: `PEBBLE_NTFY_URL=https://ntfy.sh/<topic>` in `~/.config/pebble-agent/ntfy.env` (600), loaded by the unit.
4. vault-mcp: profile `pebble` in `/etc/vault-mcp/profiles.yaml` (write: `TODOs/`, `Notes/`, `agents/inbox/pebble/`; read adds `wiki/`),
   token via `vault-mcp token issue pebble` into `~/.config/vault-mcp/tokens/pebble.token` (600), and
   `~/workspace/pebble-agent: pebble` in `~/.config/vault-mcp/folders.yaml`.
5. `~/.claude.json`: under `projects["/home/user/workspace/pebble-agent"]` set `hasTrustDialogAccepted: true`
   (else the allow list is ignored) and add a `vault` mcpServers override whose headersHelper is
   `cd /home/user/workspace/pebble-agent && exec ~/.config/vault-mcp/claude-code-headers.sh`.
6. `sudo tailscale serve --bg --https=8443 http://127.0.0.1:8790` (serve only, never funnel).
7. Test: `python3 send_test.py` (signed test event → 200 "test ok"; `--bad-sig` → 401).

## Secrets
None live in this repo: the webhook secret, ntfy topic and vault token are all under `~/.config/`.
