#!/bin/sh
# Claude Code `headersHelper` for vault-mcp: reads Claude Code's token from 1Password and prints
# the Authorization header as JSON. Claude Code runs this on every connection, so the token is
# only ever in memory: it's in no config file and no environment variable.
#
#   VAULT_MCP_OP_REF   1Password secret reference (default below)
#   OP_SERVICE_ACCOUNT_TOKEN, or the file ~/.config/op/vault-mcp-service-account (mode 600):
#                      a 1Password service account that can read only the vault-mcp vault, so
#                      this works when nobody is at the ThinkPad. Without one, `op` asks the
#                      1Password app, which needs you there to approve.
set -eu
ref="${VAULT_MCP_OP_REF:-op://vault-mcp/claude-code/credential}"
sa_file="$HOME/.config/op/vault-mcp-service-account"
if [ -z "${OP_SERVICE_ACCOUNT_TOKEN:-}" ] && [ -r "$sa_file" ]; then
  OP_SERVICE_ACCOUNT_TOKEN=$(cat "$sa_file")
  export OP_SERVICE_ACCOUNT_TOKEN
fi
token=$(op read --no-newline "$ref")
case "$token" in
  vmcp_*) ;;
  *) echo "vault-mcp-headers: $ref did not return a vault-mcp token" >&2; exit 1 ;;
esac
printf '{"Authorization": "Bearer %s"}\n' "$token"
