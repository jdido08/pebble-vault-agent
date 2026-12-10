"""Who is calling: a bearer token (tokens.yaml, or a legacy token_sha256 in profiles.yaml), an
OAuth access token issued by vault-mcp's OAuth proxy (phase 3, cloud agents), or, with no token at
all, a fixed tailnet address.

vault-mcp tokens (`vmcp_…`) and OAuth access tokens (JWTs) look nothing alike, so each presented
token goes down exactly one path: a JWT is only ever checked as OAuth, anything else only against
tokens.yaml. OAuth tokens are checked with GitHub on each request, so that path is async
(`identify_request`); `identify` covers tokens and addresses without OAuth.

A presented token always decides. A wrong, unknown or revoked token is refused even from a listed
tailnet address, and a token only ever maps to the one agent it was issued for: there is no way
for a caller to pick a profile.
"""

from __future__ import annotations

from dataclasses import dataclass

from typing import TYPE_CHECKING

from .profiles import Profile, Profiles
from .tokens import TokenStore

if TYPE_CHECKING:
    from .oauth import VaultOAuthProvider


@dataclass(frozen=True)
class Identity:
    profile: Profile
    how: str                     # "token", "oauth" or "tailnet_address"
    token_id: str | None = None  # tokens.yaml id, "legacy" for profiles.yaml hashes, "oauth:<client id>", None for addresses


@dataclass(frozen=True)
class Refusal:
    reason: str                  # "no_credentials", "unknown", "revoked", "unknown_agent", "token_file_error",
                                 # "oauth_off", "oauth_invalid", "oauth_account", "oauth_unmapped",
                                 # "not_public" (a vault-mcp token on the public listener)
    token_id: str | None = None


class Auth:
    def __init__(self, profiles: Profiles, tokens: TokenStore | None = None, oauth: VaultOAuthProvider | None = None):
        self.profiles = profiles
        self.tokens = tokens or TokenStore(None)
        self.oauth = oauth

    async def identify_request(self, token: str | None, ip: str | None, *, oauth_only: bool = False) -> Identity | Refusal:
        """identify, plus OAuth access tokens. With oauth_only (the public listener), nothing but an
        OAuth access token counts: vault-mcp tokens are refused and the address is never looked at."""
        from .oauth import looks_like_jwt

        if oauth_only and not (token and looks_like_jwt(token)):
            return Refusal("not_public" if token else "no_credentials")
        if token and looks_like_jwt(token):
            if self.oauth is None:
                return Refusal("oauth_off")
            found = await self.oauth.resolve(token)
            if isinstance(found, str):
                return Refusal(found)
            agent, client_id = found
            profile = self.profiles.get(agent)
            if profile is None:
                return Refusal("unknown_agent")
            return Identity(profile, "oauth", f"oauth:{client_id}" if client_id else "oauth")
        return self.identify(token, ip)

    def identify(self, token: str | None, ip: str | None) -> Identity | Refusal:
        if token:
            m = self.tokens.lookup(token, self.profiles.legacy_hashes())
            if m.agent is None:
                return Refusal(m.reason, m.token_id)
            profile = self.profiles.get(m.agent)
            if profile is None:  # issued for an agent that has no profile (removed, or a typo)
                return Refusal("unknown_agent", m.token_id)
            return Identity(profile, "token", m.token_id)
        profile = self.profiles.for_ip(ip)
        if profile is None:
            return Refusal("no_credentials")
        return Identity(profile, "tailnet_address")
