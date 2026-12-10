#!/bin/sh
# Claude Code `headersHelper` for the `vault` MCP server. It prints the Authorization header as JSON, with
# the vault-mcp token of the project it runs in.
#
# How Claude Code runs it. For a user-wide entry, Claude Code runs the helper from ~/.claude, not from the
# session's folder, and doesn't say which project the session is in. So the project comes from where the
# helper command itself `cd`s:
#   - The user-wide `vault` entry, the default for every folder:
#         headersHelper: /home/user/.config/vault-mcp/claude-code-headers.sh
#     It runs in ~/.claude, which isn't a listed project, so it uses the default claude-code token.
#   - One local-scope `vault` entry per project repo, added with `claude mcp add-json --scope local` in the
#     repo's main folder:
#         headersHelper: cd /home/user/workspace/sports_trading && exec /home/user/.config/vault-mcp/claude-code-headers.sh
#     Claude Code keys local entries by repository, so the repo's worktrees (st-pause and the rest) use the
#     same entry, including worktrees added later.
#   (Steps: RUNBOOK-phase7.md, "Add a project".)
#
# The project is the main checkout of the git repo the helper runs in, so subfolders and worktrees count
# as their project. ~/.config/vault-mcp/folders.yaml maps projects to profiles, one per line:
#     ~/workspace/TheShapesOfStories: claude-code-tsos
# A folder that isn't listed (including ~/workspace itself) uses the default claude-code profile, with its
# token in ~/.config/vault-mcp/claude-code.token. A listed project's token is
# ~/.config/vault-mcp/tokens/<profile>.token. Token files must be yours and mode 600.
#
# If a listed project's token is missing or unsafe, this fails (the vault connection fails) rather than
# falling back to the broader default profile.
#
#   VAULT_MCP_CONF_DIR   config folder (default ~/.config/vault-mcp)
set -eu
conf="${VAULT_MCP_CONF_DIR:-$HOME/.config/vault-mcp}"
map="$conf/folders.yaml"
here=$(pwd -P)

common=$(git -C "$here" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)
case "$common" in
  */.git) project=${common%/.git} ;;
  *) project=$here ;;
esac

profile=""
if [ -f "$map" ]; then
  profile=$(awk -v want="$project" -v home="$HOME" '
    /^[[:space:]]*(#|$)/ { next }
    {
      line = $0; sub(/[[:space:]]+#.*$/, "", line)
      i = index(line, ":"); if (i == 0) next
      key = substr(line, 1, i - 1); val = substr(line, i + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", key); gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
      if (substr(key, 1, 2) == "~/") key = home substr(key, 2)
      sub(/\/+$/, "", key)
      if (key == want) { print val; exit }
    }' "$map")
fi

if [ -n "$profile" ]; then
  case "$profile" in
    *[!A-Za-z0-9._-]*) echo "vault headers: bad profile name '$profile' in $map" >&2; exit 1 ;;
  esac
  file="$conf/tokens/$profile.token"
else
  file="$conf/claude-code.token"
fi

[ -f "$file" ] || { echo "vault headers: no token file $file (project $project)" >&2; exit 1; }
[ "$(stat -c %u "$file")" = "$(id -u)" ] || { echo "vault headers: $file is not owned by you" >&2; exit 1; }
case "$(stat -c %a "$file")" in
  600|400) ;;
  *) echo "vault headers: $file must be mode 600 (chmod 600 $file)" >&2; exit 1 ;;
esac
token=$(tr -d '\r\n' < "$file")
case "$token" in
  vmcp_*) ;;
  *) echo "vault headers: $file does not hold a vault-mcp token" >&2; exit 1 ;;
esac
printf '{"Authorization": "Bearer %s"}\n' "$token"
