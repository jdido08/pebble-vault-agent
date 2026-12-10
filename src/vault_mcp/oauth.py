"""OAuth for cloud agents (phase 3): FastMCP's OAuth proxy in front of GitHub.

Cloud agents such as Claude Duet can't hold a vault-mcp token or reach the tailnet, so they sign in
with OAuth instead. vault-mcp acts as the OAuth authorization server those clients expect (dynamic
client registration, PKCE, refresh) and hands the actual sign-in to GitHub, using the standalone
``fastmcp`` package's ``GitHubProvider`` (an ``OAuthProxy``) with a GitHub OAuth app. Nothing here
implements OAuth itself; it narrows what the proxy accepts:

* **One GitHub account, by numeric user ID.** Only the account whose ID is in
  ``VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID`` can finish a sign-in. The ID never changes, unlike the
  username (which can be renamed, and then taken by someone else) or the email (which can be hidden
  or changed). It is checked when the authorization code is exchanged (another account never gets a
  token) and again on every request, against GitHub's own ``/user``, so a token stops working as soon
  as the authorization is revoked on GitHub.
* **No GitHub scopes.** GitHub is asked for none: the token can read the account's public profile
  and nothing else. Scopes a client asks for are dropped, never forwarded, and a code whose GitHub
  token carries any scope is refused.
* **Clients are mapped to profiles by redirect URI.** A profile lists the exact OAuth redirect URIs
  that sign in as it (``oauth_redirect_uris`` in profiles.yaml; claude.ai's is
  ``https://claude.ai/api/mcp/auth_callback``). Registration and authorization refuse any other
  redirect URI, compared as exact strings (no wildcards, no extra query or path). A client is bound
  to the agent of the URIs it registered: authorization, the code exchange and every refresh refuse
  another agent's URI, so a client registered with Muse's callback can never become Duet. The redirect URI
  is sealed into the signed token, and the profile is looked up from it on every request, so
  removing the mapping from profiles.yaml cuts the client off after a restart.
* The proxy's consent screen stays on, so a sign-in started by someone else's link can't complete
  in John's browser (FastMCP binds the flow to the browser that approved it).

Token lifetimes follow GitHub's "Expire user access tokens" setting on the OAuth app (on by
default, and what the runbook uses). With it on, GitHub's access token lasts 8 hours and comes with a
refresh token; vault-mcp's access token lasts as long, and its refresh tokens rotate on every use and
last 90 days from the latest refresh (GitHub's own last 6 months), so a client in use renews quietly
and stays signed in; only one left unused for 90 days signs in again. Revoking the app on GitHub, or
replacing the signing key, still cuts it off at once. With it off, GitHub's token never expires and has no
refresh token, so vault-mcp's access token lasts 30 days and the client then signs in again.

Configuration comes from the environment (see RUNBOOK-phase3.md). OAuth is off unless both
``VAULT_MCP_PUBLIC_URL`` and ``VAULT_MCP_GITHUB_CLIENT_ID`` are set; half a configuration is an error.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx2
from cryptography.fernet import Fernet
from fastmcp.server.auth import TokenVerifier
from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.auth.jwt_issuer import derive_jwt_key
from fastmcp.server.auth.oauth_proxy.models import ProxyDCRClient
from fastmcp.server.auth.oauth_proxy.upstream import AsyncOAuth2Client
from fastmcp.server.auth.providers.github import GitHubProvider
from key_value.aio.stores.filetree import (
    FileTreeStore,
    FileTreeV1CollectionSanitizationStrategy,
    FileTreeV1KeySanitizationStrategy,
)
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper
from mcp.server.auth.provider import AuthorizeError, RegistrationError, TokenError
from mcp.shared.auth import InvalidRedirectUriError
from pydantic import AnyUrl, Field

log = logging.getLogger("vault_mcp.oauth")

ENV_PUBLIC_URL = "VAULT_MCP_PUBLIC_URL"
ENV_CLIENT_ID = "VAULT_MCP_GITHUB_CLIENT_ID"
ENV_CLIENT_SECRET = "VAULT_MCP_GITHUB_CLIENT_SECRET"
ENV_ALLOWED_ID = "VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID"
ENV_SIGNING_KEY = "VAULT_MCP_OAUTH_SIGNING_KEY"
ENV_STATE_DIR = "VAULT_MCP_OAUTH_STATE_DIR"

# GitHub scopes asked for: none. With no scope a GitHub token reads public information only, and
# GET /user (which says which account it is) works.
GITHUB_SCOPES: list[str] = []

# vault-mcp's refresh tokens: at most this long from the latest refresh (GitHub's are ~6 months).
REFRESH_TOKEN_DAYS = 90
# With "Expire user access tokens" off, GitHub tokens never expire and have no refresh token; vault-mcp's own access token then
# lasts this long, and the client signs in again.
ACCESS_TOKEN_DAYS_WITHOUT_REFRESH = 30

# Claims vault-mcp seals into the tokens it issues (under FastMCP's "upstream_claims").
CLAIM_REDIRECT = "vault_redirect_uri"
CLAIM_CLIENT = "vault_client_id"
# "cimd" for a CIMD client (mapped by client ID only), "dcr" for a registered one (mapped by callback).
# Tokens from before this claim existed are all from registered clients.
CLAIM_KIND = "vault_client_kind"

_pending_claims: ContextVar[dict[str, Any] | None] = ContextVar("vault_mcp_pending_claims", default=None)


class OAuthConfigError(Exception):
    pass


def _secret(env: Mapping[str, str], name: str) -> str | None:
    """A secret from NAME, or from the file named by NAME_FILE (systemd credentials, 1Password exports)."""
    if env.get(name):
        return env[name].strip()
    path = env.get(name + "_FILE")
    if path:
        try:
            return Path(path).expanduser().read_text().strip() or None
        except OSError as e:
            raise OAuthConfigError(f"{name}_FILE: can't read {path}: {e.strerror}") from e
    return None


def _is_loopback(host: str | None) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def canonical_redirect(uri: str | AnyUrl) -> str:
    """The form redirect URIs are compared in: how the MCP SDK itself parses and stores them."""
    return str(AnyUrl(str(uri)))


@dataclass(frozen=True)
class OAuthSettings:
    public_url: str          # where vault-mcp is reachable from the internet, e.g. https://vault.example.com
    github_client_id: str
    github_client_secret: str
    allowed_github_id: str   # the numeric user ID of the one GitHub account that may sign in
    state_dir: Path          # encrypted client registrations and upstream tokens
    signing_key: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, default_state_dir: Path | None = None) -> OAuthSettings | None:
        env = os.environ if env is None else env
        public_url = (env.get(ENV_PUBLIC_URL) or "").strip().rstrip("/")
        client_id = (env.get(ENV_CLIENT_ID) or "").strip()
        if not public_url and not client_id:
            return None  # OAuth is off; tokens and tailnet addresses work as before
        missing = [n for n, v in ((ENV_PUBLIC_URL, public_url), (ENV_CLIENT_ID, client_id)) if not v]
        secret = _secret(env, ENV_CLIENT_SECRET)
        if not secret:
            missing.append(ENV_CLIENT_SECRET)
        account = (env.get(ENV_ALLOWED_ID) or "").strip()
        if not account:
            missing.append(ENV_ALLOWED_ID)
        if missing:
            raise OAuthConfigError("OAuth is half configured; set " + ", ".join(missing))
        if not (account.isascii() and account.isdigit()) or account.startswith("0"):
            raise OAuthConfigError(
                f"{ENV_ALLOWED_ID} must be one numeric GitHub user ID (from https://api.github.com/users/<username>), "
                f"not a username or email (got {account!r})")
        parsed = urlparse(public_url)
        if parsed.scheme != "https" and not (parsed.scheme == "http" and _is_loopback(parsed.hostname)):
            raise OAuthConfigError(f"{ENV_PUBLIC_URL} must be an https:// URL (got {public_url!r})")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise OAuthConfigError(f"{ENV_PUBLIC_URL} must be just scheme and host, e.g. https://vault.example.com")
        state_dir = env.get(ENV_STATE_DIR)
        state = Path(state_dir).expanduser() if state_dir else (default_state_dir or Path("~/.local/state/vault-mcp/oauth").expanduser())
        return cls(public_url, client_id, secret, account, state, _secret(env, ENV_SIGNING_KEY))


class _ExactRedirectClient(ProxyDCRClient):
    """A registered client that also requires its redirect URI to be one of the mapped ones, exactly.

    The SDK validates the redirect URI on the client before anything else, and refuses a bad one
    with a plain 400 instead of redirecting there, so an unmapped URI never receives even an error."""

    exact_redirect_uris: frozenset[str] = Field(default_factory=frozenset, exclude=True)

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        resolved = super().validate_redirect_uri(redirect_uri)
        if canonical_redirect(resolved) not in self.exact_redirect_uris:
            raise InvalidRedirectUriError(f"Redirect URI '{resolved}' is not allowed.")
        return resolved

    def validate_scope(self, requested_scope: str | None) -> list[str] | None:
        # Whatever a client asks for, vault-mcp grants no scopes and asks GitHub for none.
        return []


class AllowedAccountVerifier(TokenVerifier):
    """Wraps GitHub's token verifier: a GitHub token counts only for the one allowed user ID."""

    def __init__(self, inner: TokenVerifier, allowed_github_id: str):
        super().__init__(required_scopes=inner.required_scopes)
        self.inner = inner
        self.allowed = str(allowed_github_id)

    def allows(self, claims: Mapping[str, Any] | None) -> bool:
        """By numeric ID only: GitHub's ``sub`` and the ``id`` in its /user answer must both be it.
        The login and email are never compared."""
        claims = claims or {}
        user = claims.get("github_user_data")
        user_id = user.get("id") if isinstance(user, Mapping) else None
        return (claims.get("sub") == self.allowed
                and isinstance(user_id, int) and not isinstance(user_id, bool) and str(user_id) == self.allowed)

    async def verify_token(self, token: str) -> AccessToken | None:
        result = await self.inner.verify_token(token)
        if result is None:
            return None
        if not self.allows(result.claims):
            log.warning("refused a GitHub token for an account other than the allowed one")
            return None
        return result


def _github_token_lifetimes(token: dict[str, Any]) -> dict[str, Any]:
    """GitHub reports its refresh token's lifetime as ``refresh_token_expires_in``; FastMCP reads
    ``refresh_expires_in``. Pass it on, capped at 90 days, so vault-mcp's refresh token gets a fresh
    90 days on every refresh instead of a fixed window from the first sign-in."""
    github = token.get("refresh_token_expires_in")
    if token.get("refresh_token") and github is not None:
        try:
            token["refresh_expires_in"] = max(1, min(int(github), REFRESH_TOKEN_DAYS * 86400))
        except (TypeError, ValueError):
            pass
    return token


def _granted_scopes(idp_tokens: Mapping[str, Any]) -> list[str]:
    """The scopes GitHub says it granted ("scope" in its token response, comma separated)."""
    raw = idp_tokens.get("scope") or ""
    if isinstance(raw, (list, tuple)):
        raw = ",".join(map(str, raw))
    return [s for s in re.split(r"[,\s]+", str(raw)) if s]


def _encrypted_store(state_dir: Path, key_material: str) -> FernetEncryptionWrapper:
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = derive_jwt_key(high_entropy_material=key_material, salt="vault-mcp-oauth-storage")
    store = FileTreeStore(
        data_directory=state_dir,
        key_sanitization_strategy=FileTreeV1KeySanitizationStrategy(state_dir),
        collection_sanitization_strategy=FileTreeV1CollectionSanitizationStrategy(state_dir),
    )
    # A key change makes old entries unreadable; treat that as "not found" so clients just sign in again.
    return FernetEncryptionWrapper(key_value=store, fernet=Fernet(key=key), raise_on_decryption_error=False)


class VaultOAuthProvider(GitHubProvider):
    """FastMCP's GitHub OAuth proxy, limited to one GitHub user ID, no scopes and mapped redirect URIs."""

    def __init__(self, settings: OAuthSettings, redirect_map: Mapping[str, str], *,
                 http_transport: httpx2.AsyncBaseTransport | None = None,
                 client_id_map: Mapping[str, str] | None = None):
        """redirect_map: exact redirect URI -> agent name. http_transport replaces the network (tests only)."""
        self._redirect_map = self._checked_map(redirect_map)
        self._client_id_map: dict[str, str] = dict(client_id_map or {})
        # Callbacks from the documents of listed CIMD clients, recorded when each is resolved (get_client).
        self._cimd_callbacks: dict[str, frozenset[str]] = {}
        self._http_transport = http_transport
        key_material = settings.signing_key or settings.github_client_secret
        super().__init__(
            client_id=settings.github_client_id,
            client_secret=settings.github_client_secret,
            base_url=settings.public_url,
            required_scopes=GITHUB_SCOPES,  # [] (the default would be "user", which can write the profile)
            # Exact URIs only; an empty list allows none. vault-mcp also compares them exactly below,
            # since FastMCP's patterns ignore the query string.
            allowed_client_redirect_uris=list(redirect_map),
            client_storage=_encrypted_store(settings.state_dir, key_material),
            jwt_signing_key=settings.signing_key,
            require_authorization_consent=True,
            # Used only if GitHub sends a refresh token without its lifetime; otherwise
            # _github_token_lifetimes passes GitHub's on, capped at 90 days.
            fallback_refresh_token_expiry_seconds=REFRESH_TOKEN_DAYS * 86400,
            http_client=httpx2.AsyncClient(transport=http_transport) if http_transport else None,
        )
        # With "Expire user access tokens" off, GitHub's token carries no expires_in and no refresh
        # token. Without this, FastMCP's default would then be a year.
        self._fallback_access_token_expiry_seconds = ACCESS_TOKEN_DAYS_WITHOUT_REFRESH * 86400
        # Registration accepts a client that asks for scopes (some do by habit) and drops them, rather
        # than refusing it; nothing a client asks for is ever forwarded to GitHub.
        if self.client_registration_options is not None:
            self.client_registration_options.valid_scopes = None
            self.client_registration_options.default_scopes = None
        self.account = AllowedAccountVerifier(self._token_validator, settings.allowed_github_id)
        self._token_validator = self.account

    # ---- mapping --------------------------------------------------------------------

    @staticmethod
    def _checked_map(redirect_map: Mapping[str, str]) -> dict[str, str]:
        for uri in redirect_map:
            if any(c in uri for c in "*?[]"):
                raise OAuthConfigError(f"OAuth redirect URI {uri!r} has a wildcard; list exact URIs only")
        return {canonical_redirect(u): agent for u, agent in redirect_map.items()}

    def set_redirect_map(self, redirect_map: Mapping[str, str]) -> None:
        """Replace the callback -> agent map (profiles.yaml reloaded). Takes effect for the next request:
        vault-mcp's own checks read it each time, and FastMCP copies the allowed list onto each client as
        it loads it. A callback that is no longer listed stops working at once."""
        self._redirect_map = self._checked_map(redirect_map)
        self._refresh_shared_allowlist()

    def set_client_id_map(self, client_id_map: Mapping[str, str]) -> None:
        """Replace the CIMD client ID -> agent map (profiles.yaml reloaded); applies from the next request."""
        self._client_id_map = dict(client_id_map)
        self._refresh_shared_allowlist()

    def _refresh_shared_allowlist(self) -> None:
        """FastMCP's shared list of allowed callbacks, which it checks once more after the GitHub sign-in
        (and on a consent denial) without knowing the client: the profiles' callback mappings, plus the
        exact callbacks in the documents of CIMD clients that are still listed. Callbacks of clients no
        longer listed are dropped.

        Adding a CIMD client's callbacks here lets nobody else use them: every client is still limited to
        its own callbacks when it starts a sign-in (get_client / validate_redirect_uri), and registration
        is checked against the profiles' callback mappings only."""
        self._cimd_callbacks = {cid: cbs for cid, cbs in self._cimd_callbacks.items() if cid in self._client_id_map}
        extra = sorted(set().union(*self._cimd_callbacks.values())) if self._cimd_callbacks else []
        allowed = list(dict.fromkeys([*self._redirect_map, *extra]))
        self._allowed_client_redirect_uris = allowed
        if getattr(self, "_cimd_manager", None) is not None:
            self._cimd_manager.allowed_redirect_uri_patterns = list(allowed)

    def _record_cimd_callbacks(self, client, own: frozenset[str]) -> None:
        """A listed CIMD client was resolved: remember its document's exact callbacks (as written and in
        canonical form) for the shared list, so the rest of its sign-in passes FastMCP's final check."""
        doc = self._cimd(client)
        if doc is None or not own:
            return
        raw = {str(u) for u in doc.redirect_uris if not any(c in str(u) for c in "*?[]")}
        exact = frozenset(own | {u for u in raw if self._canonical_or_none(u) in own})
        cid = str(getattr(client, "client_id", ""))
        if self._cimd_callbacks.get(cid) != exact:
            self._cimd_callbacks[cid] = exact
            self._refresh_shared_allowlist()

    @staticmethod
    def _canonical_or_none(uri) -> str | None:
        try:
            return canonical_redirect(uri)
        except ValueError:
            return None

    def agent_for(self, redirect_uri: str | AnyUrl | None) -> str | None:
        if not redirect_uri:
            return None
        try:
            return self._redirect_map.get(canonical_redirect(redirect_uri))
        except ValueError:
            return None

    @staticmethod
    def _cimd(client):
        """The client's CIMD document, if it's a CIMD client (its client ID is a URL to that document)."""
        return getattr(client, "cimd_document", None)

    def client_agent(self, client) -> str | None:
        """The one agent a client belongs to, for good.
        - A CIMD client: the profile that lists its client ID (oauth_client_ids); unlisted ones get nothing.
        - A registered (DCR) client: the agent of the redirect URIs it registered, which must all be one agent.
        Either way it can never sign in as another agent."""
        if self._cimd(client) is not None:
            return self._client_id_map.get(str(getattr(client, "client_id", "")))
        agents = {self.agent_for(u) for u in (getattr(client, "redirect_uris", None) or [])}
        return agents.pop() if len(agents) == 1 and None not in agents else None

    def client_redirects(self, client) -> frozenset[str]:
        """The exact callbacks this client may use, in canonical form: a CIMD client's document entries
        (exact ones; wildcard entries are ignored), or a registered client's own URIs that are still mapped.
        Empty if the client belongs to no agent."""
        if self.client_agent(client) is None:
            return frozenset()
        doc = self._cimd(client)
        uris = doc.redirect_uris if doc is not None else (getattr(client, "redirect_uris", None) or [])
        own = set()
        for uri in uris:
            if doc is not None and any(c in str(uri) for c in "*?[]"):
                continue
            if doc is None and self.agent_for(uri) is None:
                continue
            try:
                own.add(canonical_redirect(uri))
            except ValueError:
                continue
        return frozenset(own)

    def _same_agent_or_refuse(self, client, redirect_uri, error) -> None:
        """The client belongs to an agent, and redirect_uri is one of the client's own callbacks."""
        try:
            redirect = canonical_redirect(redirect_uri) if redirect_uri else None
        except ValueError:
            redirect = None
        if self.client_agent(client) is None or redirect not in self.client_redirects(client):
            raise error

    def _mapped_or_refuse(self, uris) -> None:
        if not uris:
            raise RegistrationError("invalid_redirect_uri", "A redirect URI is required.")
        agents = set()
        for uri in uris:
            agent = self.agent_for(uri)
            if agent is None:
                raise RegistrationError("invalid_redirect_uri", f"Redirect URI '{uri}' is not allowed.")
            agents.add(agent)
        if len(agents) > 1:
            raise RegistrationError("invalid_redirect_uri", "Redirect URIs must all belong to one agent.")

    # ---- OAuth steps, narrowed --------------------------------------------------------

    async def get_client(self, client_id: str):
        client = await super().get_client(client_id)
        if client is None:
            return None
        if not isinstance(client, ProxyDCRClient):  # every client the proxy hands out is one; refuse otherwise
            return None
        fields = {name: getattr(client, name) for name in type(client).model_fields}
        # Only this client's own callbacks: a client registered with Muse's callback can't name Duet's (or any
        # other agent's) at /authorize, and an unlisted CIMD client can't name any. FastMCP's own pattern
        # check gets the same exact list.
        own = self.client_redirects(client)
        self._record_cimd_callbacks(client, own)
        fields["exact_redirect_uris"] = own
        fields["allowed_redirect_uri_patterns"] = sorted(own)
        return _ExactRedirectClient.model_construct(**fields)

    async def register_client(self, client_info) -> None:
        self._mapped_or_refuse(client_info.redirect_uris)
        # Scopes a client registers with are dropped: vault-mcp grants none (the profile decides access).
        client_info.scope = None
        await super().register_client(client_info)

    async def authorize(self, client, params) -> str:
        self._same_agent_or_refuse(client, params.redirect_uri,
                                   AuthorizeError("unauthorized_client", "This redirect URI is not allowed."))
        # Never forward a client's scopes to GitHub; with none, GitHub's authorize URL has no scope.
        params = params.model_copy(update={"scopes": []})
        return await super().authorize(client, params)

    async def exchange_authorization_code(self, client, authorization_code):
        redirect = canonical_redirect(authorization_code.redirect_uri)
        self._same_agent_or_refuse(client, redirect,
                                   TokenError("unauthorized_client", "This client is not mapped to an agent."))
        code = await self._code_store.get(key=authorization_code.code)
        if code is None:
            raise TokenError("invalid_grant", "Authorization code not found")
        # A GitHub token with any scope is more than vault-mcp asked for; refuse it (the code is spent).
        granted = _granted_scopes(code.idp_tokens)
        if granted:
            await self._code_store.delete(key=authorization_code.code)
            log.warning("refused a GitHub token that carries scopes: %s", ", ".join(granted))
            raise TokenError("invalid_grant", "GitHub granted scopes this server doesn't ask for. "
                             "Revoke the app's access in GitHub settings and sign in again.")
        # Ask GitHub which account this is before issuing anything. Another account's code is spent here.
        account = await self._token_validator.verify_token(code.idp_tokens.get("access_token", ""))
        if account is None:
            await self._code_store.delete(key=authorization_code.code)
            raise TokenError("invalid_grant", "This GitHub account can't use this server.")
        kind = "cimd" if self._cimd(client) is not None else "dcr"
        reset = _pending_claims.set({CLAIM_REDIRECT: redirect, CLAIM_CLIENT: client.client_id, CLAIM_KIND: kind})
        try:
            return await super().exchange_authorization_code(client, authorization_code)
        finally:
            _pending_claims.reset(reset)

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        try:
            payload = self.jwt_issuer.verify_token(refresh_token.token, expected_token_use="refresh")
        except Exception as e:
            raise TokenError("invalid_grant", "Invalid refresh token") from e
        claims = payload.get("upstream_claims") or {}
        if claims.get(CLAIM_CLIENT) != client.client_id:
            raise TokenError("invalid_grant", "This client is no longer mapped to an agent.")
        self._same_agent_or_refuse(client, claims.get(CLAIM_REDIRECT),
                                   TokenError("invalid_grant", "This client is no longer mapped to an agent."))
        kind = claims.get(CLAIM_KIND) or ("cimd" if self._cimd(client) is not None else "dcr")
        reset = _pending_claims.set({CLAIM_REDIRECT: claims[CLAIM_REDIRECT], CLAIM_CLIENT: client.client_id, CLAIM_KIND: kind})
        try:
            return await super().exchange_refresh_token(client, refresh_token, scopes)
        finally:
            _pending_claims.reset(reset)

    async def _extract_upstream_claims(self, idp_tokens: dict[str, Any]) -> dict[str, Any] | None:
        claims = _pending_claims.get()
        if claims is None:  # every token vault-mcp issues goes through the two exchanges above
            raise TokenError("invalid_grant", "Unexpected token exchange")
        if _granted_scopes(idp_tokens):  # a refreshed GitHub token must still carry no scopes
            raise TokenError("invalid_grant", "GitHub granted scopes this server doesn't ask for.")
        return dict(claims)

    def _create_upstream_oauth_client(self) -> AsyncOAuth2Client:
        client = super()._create_upstream_oauth_client()
        if self._http_transport is not None:
            client._client = httpx2.AsyncClient(transport=self._http_transport)
        request = client._request_token  # every code exchange and refresh with GitHub goes through it

        async def request_token(url: str, data: dict[str, Any]) -> dict[str, Any]:
            return _github_token_lifetimes(await request(url, data))

        client._request_token = request_token
        return client

    # ---- per request -------------------------------------------------------------------

    async def resolve(self, token: str) -> tuple[str, str] | str:
        """(agent, client id) for a vault-mcp OAuth access token, or a refusal reason."""
        access = await self.load_access_token(token)  # signature, expiry, then GitHub (allowed account only)
        if access is None:
            return "oauth_invalid"
        if not self.account.allows(access.claims):  # defence in depth; the verifier already checked
            return "oauth_account"
        sealed = (access.claims or {}).get("upstream_claims") or {}
        # A CIMD client is mapped by its client ID only, never by its callback (claude.ai's connector shares
        # Duet's callback, and must not become Duet if it's unlisted); a registered client by its callback.
        if sealed.get(CLAIM_KIND) == "cimd":
            agent = self._client_id_map.get(str(sealed.get(CLAIM_CLIENT) or ""))
        else:
            agent = self.agent_for(sealed.get(CLAIM_REDIRECT))
        if agent is None:
            return "oauth_unmapped"
        return agent, str(sealed.get(CLAIM_CLIENT) or "")

    def resource_metadata_url(self) -> str:
        return f"{str(self.base_url).rstrip('/')}/.well-known/oauth-protected-resource/mcp"


def looks_like_jwt(token: str) -> bool:
    """vault-mcp tokens are `vmcp_…` with no dots; OAuth access tokens are JWTs (three dot-separated parts)."""
    parts = token.split(".")
    return len(parts) == 3 and token.startswith("eyJ") and all(parts)


def check_no_loopback_addresses(profiles) -> None:
    """With OAuth on, vault-mcp is meant to sit behind a public tunnel, and a tunnel (Tailscale Funnel,
    cloudflared) connects from localhost. A loopback address in tailnet_ips would then let anyone on the internet
    in as that agent with no credentials at all, so it's refused."""
    for p in profiles:
        for ip in p.tailnet_ips:
            if _is_loopback(ip):
                raise OAuthConfigError(
                    f"{p.name}: tailnet_ips lists {ip}. With OAuth on, requests through a public tunnel "
                    "arrive from localhost, so a loopback address can't identify an agent. Remove it.")


def client_id_map(profiles) -> dict[str, str]:
    """Exact CIMD client ID URL -> agent, from each profile's oauth_client_ids. One client, one agent.

    A CIMD client (Client ID Metadata Document, e.g. claude.ai's connector) has a URL as its client ID and
    lists its callbacks in the document at that URL. Several clients can share a callback (claude.ai's
    connector and a registered Duet client both use claude.ai's), so CIMD clients are mapped by client ID."""
    out: dict[str, str] = {}
    for p in profiles:
        for cid in p.oauth_client_ids:
            parsed = urlparse(cid)
            if parsed.scheme != "https" or not parsed.netloc or not parsed.path.strip("/") or any(c in cid for c in "*?[]"):
                raise OAuthConfigError(f"{p.name}: oauth_client_ids has {cid!r}; list exact https client ID URLs only")
            if cid in out and out[cid] != p.name:
                raise OAuthConfigError(f"OAuth client {cid!r} is listed for both {out[cid]} and {p.name}")
            out[cid] = p.name
    return out


def redirect_map(profiles) -> dict[str, str]:
    """Exact redirect URI -> agent, from each profile's oauth_redirect_uris. One URI, one agent.

    URIs are compared in the form they are matched in (canonical_redirect), so two spellings of one URI
    (``HTTPS://Agent.Meta.AI/...`` and ``https://agent.meta.ai/...``, or an explicit ``:443``) can't be
    listed for two agents: that would otherwise load without error and quietly map the URI to whichever
    profile came last."""
    out: dict[str, str] = {}
    for p in profiles:
        for uri in p.oauth_redirect_uris:
            try:
                key = canonical_redirect(uri)
            except ValueError:
                raise OAuthConfigError(f"{p.name}: oauth_redirect_uris has {uri!r}, which isn't a valid URL") from None
            if key in out and out[key] != p.name:
                raise OAuthConfigError(f"Redirect URI {uri!r} is listed for both {out[key]} and {p.name}")
            out[key] = p.name
    return out
