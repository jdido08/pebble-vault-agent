#!/usr/bin/env bash
# Phase 2: run vault-mcp as its own low-privilege user. Safe to re-run (e.g. after `git pull`
# to install a new version, or to re-apply vault permissions).
#
#   sudo deploy/setup-service-user.sh [--owner user] [--vault /home/user/vault]
#                                     [--host 100.64.0.10] [--ts-name myhost.example-tailnet.ts.net]
#
# It does not start, stop or restart anything; the runbook says when to.
#
#  1. creates the system user `vault-mcp` (no login, no home)
#  2. installs vault-mcp into /opt/vault-mcp (its own Python and venv, pinned by uv.lock), because
#     the service can't see anything in your home folder
#  3. sets up /etc/vault-mcp (owner you, group vault-mcp, the service can read but not write) and
#     copies profiles.yaml there from ~/.config/vault-mcp if it isn't there yet
#  4. grants vault-mcp read-write on the vault and its .git with ACLs (default ACLs too, so new notes
#     from Obsidian Sync are covered), so it can write notes and commit them (phase 6). Which notes an
#     agent may write is decided by vault-mcp from profiles.yaml (write_allow). global_deny folders,
#     .obsidian/ and .trash/ stay read-only to it at the file-permission level as well.
#  5. installs /etc/systemd/system/vault-mcp.service and reloads systemd
set -euo pipefail

OWNER=user
HOST=100.64.0.10
TS_NAME=myhost.example-tailnet.ts.net
VAULT=
while [ $# -gt 0 ]; do
  case "$1" in
    --owner) OWNER=$2; shift 2 ;;
    --vault) VAULT=$2; shift 2 ;;
    --host) HOST=$2; shift 2 ;;
    --ts-name) TS_NAME=$2; shift 2 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
OWNER_HOME=$(getent passwd "$OWNER" | cut -d: -f6)
[ -n "$OWNER_HOME" ] || { echo "No user $OWNER." >&2; exit 1; }
VAULT=${VAULT:-$OWNER_HOME/vault}
REPO=$(cd "$(dirname "$0")/.." && pwd)
UV=${UV:-$OWNER_HOME/.local/bin/uv}
SVC=vault-mcp

[ -d "$VAULT" ] || { echo "No vault at $VAULT." >&2; exit 1; }
[ -x "$UV" ] || { echo "uv not found at $UV (set UV=/path/to/uv)." >&2; exit 1; }
command -v setfacl >/dev/null || { echo "setfacl missing: sudo apt install acl" >&2; exit 1; }

echo "== 1. user $SVC"
if ! id "$SVC" >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$SVC"
fi
# Lets $OWNER read the audit log in /var/lib/vault-mcp (group-readable).
usermod -aG "$SVC" "$OWNER"

echo "== 2. code in /opt/vault-mcp"
install -d -o root -g root -m 0755 /opt/vault-mcp
export UV_PYTHON_INSTALL_DIR=/opt/vault-mcp/python UV_CACHE_DIR=/opt/vault-mcp/.uv-cache
"$UV" python install --no-bin 3.13
"$UV" venv --allow-existing --python 3.13 --managed-python /opt/vault-mcp/venv
reqs=$(mktemp)
(cd "$REPO" && "$UV" export --frozen --no-dev --no-emit-project --no-hashes -q -o "$reqs")
"$UV" pip install --python /opt/vault-mcp/venv/bin/python -q -r "$reqs"
"$UV" pip install --python /opt/vault-mcp/venv/bin/python -q --no-deps --reinstall-package vault-mcp "$REPO"
rm -f "$reqs"
rm -rf /opt/vault-mcp/.uv-cache
chmod -R go-w /opt/vault-mcp

echo "== 3. config in /etc/vault-mcp"
install -d -o "$OWNER" -g "$SVC" -m 2750 /etc/vault-mcp
# setgid (the 2): files created here, e.g. when `vault-mcp token issue` rewrites tokens.yaml,
# inherit group vault-mcp, so the service can always read them.
chmod 2750 /etc/vault-mcp
for f in profiles.yaml tokens.yaml; do
  dest=/etc/vault-mcp/$f
  if [ ! -e "$dest" ]; then
    if [ -f "$OWNER_HOME/.config/vault-mcp/$f" ]; then
      cp "$OWNER_HOME/.config/vault-mcp/$f" "$dest"
      echo "   copied ~/.config/vault-mcp/$f"
    elif [ "$f" = tokens.yaml ]; then
      printf 'tokens: []\n' > "$dest"
    else
      echo "   no profiles.yaml found: copy deploy/profiles.example.yaml to $dest and edit it" >&2
      continue
    fi
  fi
  chown "$OWNER:$SVC" "$dest"
  chmod 0640 "$dest"
done

echo "== 4. vault permissions (ACLs)"
mkdir -p "$VAULT/agents"
chown "$OWNER": "$VAULT/agents"
# Phase 6: read-write on the whole vault, .git included (agents' writes are committed), with default
# ACLs so new files and folders inherit it. Files either user writes stay editable by the other
# (Obsidian Sync and the hourly backup run as $OWNER; agent writes and commits as $SVC).
find "$VAULT" -exec setfacl -m "u:$SVC:rwX,u:$OWNER:rwX" {} +
find "$VAULT" -type d -exec setfacl -d -m "u:$SVC:rwX,u:$OWNER:rwX" {} +
# ...except what no agent may ever write: global_deny folders (e.g. Personal/), .obsidian/ and .trash/
# stay read-only to $SVC here too, matched exactly as vault-mcp matches them.
/opt/vault-mcp/venv/bin/vault-mcp read-only-paths --vault "$VAULT" --config /etc/vault-mcp/profiles.yaml |
while IFS= read -r rel; do
  [ -n "$rel" ] || continue
  setfacl -R -m "u:$SVC:rX" "$VAULT/$rel"
  if [ -d "$VAULT/$rel" ]; then find "$VAULT/$rel" -type d -exec setfacl -d -m "u:$SVC:rX,u:$OWNER:rwX" {} +; fi
  echo "   read-only to $SVC: $rel"
done
# The service reaches the vault through a bind mount (see the unit), so it gets no access to the
# rest of the home folder: inside the service /home is empty apart from the vault.

echo "== 5. systemd units"
for unit in vault-mcp.service vault-mcp-health.service vault-mcp-health.timer; do
  sed -e "s#@VAULT@#$VAULT#g" -e "s#@OWNER@#$OWNER#g" -e "s#@HOST@#$HOST#g" -e "s#@TS_NAME@#$TS_NAME#g" \
    "$REPO/deploy/$unit" > "/etc/systemd/system/$unit"
  chmod 0644 "/etc/systemd/system/$unit"
done
# The health timer is installed but not enabled here; RUNBOOK-health.md says how to turn it on.
systemctl daemon-reload

echo "Done. Nothing was started or restarted; see RUNBOOK-phase2.md for the next step."
