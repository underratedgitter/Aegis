# Single sign-on (OIDC)

Aegis can sign people in to the control room through any OpenID Connect identity provider (Okta, Microsoft Entra ID / Azure AD, Keycloak, Google, Auth0 and others). It is **off by default**: with no `AEGIS_OIDC_*` setting the control room, the API and the audit log behave exactly as before, and the `/auth/*` routes answer `404`.

What you get:

- The authorization code flow with PKCE (`S256`), a per-login `state` pinned to the browser and a `nonce`. The issuer is discovered from `/.well-known/openid-configuration`.
- The ID token is accepted only when its signature (against the IdP's JWKS, asymmetric algorithms only), `iss`, `aud` (and `azp` when there are several audiences), `exp`, `iat`, `sub` and `nonce` all check out.
- The user's IdP groups map to an Aegis [role](../aegis/rbac.py). **Default deny:** a user in no mapped group is refused a session (a `403` page, audited as `oidc_login_failed`) unless you set `AEGIS_OIDC_DEFAULT_ROLE`.
- A session cookie (`__Host-` prefixed, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, no `Domain`) maps to a named principal `oidc:<name>`. Approvals, executions and resolutions made through it record that name with `actor_verified: true`, and the name typed in the UI is ignored, exactly as for a principal's API token.
- Bearer tokens keep working for automation: the shared `AEGIS_API_KEY` and named principal tokens are unchanged, and a request that sends a bearer token is never authenticated by a cookie.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `AEGIS_OIDC_ISSUER` | empty (off) | The issuer URL. Setting it turns single sign-on on. Must be `https` (`http` only for `localhost`) |
| `AEGIS_OIDC_CLIENT_ID` | empty | Client ID registered at the IdP. Required when the issuer is set |
| `AEGIS_OIDC_CLIENT_SECRET` | empty | Client secret for a confidential client. Leave empty for a public client (PKCE protects the code) |
| `AEGIS_OIDC_REDIRECT_URI` | empty | The absolute callback URL the browser reaches, `https://aegis.example.com/auth/callback`. Register exactly this with the IdP. Required |
| `AEGIS_OIDC_SCOPES` | `openid profile email` | Scopes requested. Add the one your IdP needs to release groups, if any |
| `AEGIS_OIDC_GROUPS_CLAIM` | `groups` | ID token claim holding the user's groups (a list, or a single string) |
| `AEGIS_OIDC_NAME_CLAIM` | `preferred_username` | Claim shown as the user's name in audit entries; falls back to `sub` |
| `AEGIS_OIDC_ROLE_MAPPING` | empty | `group=role,group=role` with roles `auditor`, `viewer`, `responder`, `approver`, `admin`. Empty maps nobody, so nobody can sign in unless a default role is set |
| `AEGIS_OIDC_DEFAULT_ROLE` | empty (deny) | Role for a user in no mapped group. Leave it empty so only mapped groups get in; set it (for example `viewer`) only when every account your IdP lets through should have that access |
| `AEGIS_OIDC_SESSION_TTL_SECONDS` | `28800` | Session lifetime (8 hours); sign in again afterwards |
| `AEGIS_OIDC_ALLOW_CROSS_HOST_ENDPOINTS` | `false` | By default the `token_endpoint` (which receives the client secret) and `jwks_uri` from discovery must use the issuer's scheme (https) and sit on the issuer's host or a subdomain of it, so a tampered discovery document cannot point Aegis at another server. Set `true` for an IdP that serves them from other hosts, such as Google |

`AEGIS_API_KEY` must also be set: single sign-on sits beside it, never instead of it. A malformed value stops startup with an error naming the variable.

Example:

```bash
AEGIS_OIDC_ISSUER=https://idp.example.com/realms/aegis
AEGIS_OIDC_CLIENT_ID=aegis
AEGIS_OIDC_CLIENT_SECRET=...        # from your secret store
AEGIS_OIDC_REDIRECT_URI=https://aegis.example.com/auth/callback
AEGIS_OIDC_ROLE_MAPPING="aegis-admins=admin,sre=approver,oncall=responder"
```

## Set it up at the IdP

Create an OIDC web application (a confidential client is best) with:

1. Grant type **authorization code**; sign-in redirect URI equal to `AEGIS_OIDC_REDIRECT_URI`.
2. A **groups claim in the ID token** (not only in the access token or userinfo), so Aegis can map roles.
3. The client ID and secret in `AEGIS_OIDC_CLIENT_ID` / `AEGIS_OIDC_CLIENT_SECRET`.

| IdP | `AEGIS_OIDC_ISSUER` | Groups in the ID token |
|---|---|---|
| Okta | `https://<org>.okta.com` or, for a custom authorization server, `https://<org>.okta.com/oauth2/<server-id>` | Add a **Groups claim** named `groups` to the application (filter e.g. `Starts with aegis-`) |
| Microsoft Entra ID (Azure AD) | `https://login.microsoftonline.com/<tenant-id>/v2.0` | Token configuration, **Add groups claim**. Groups arrive as object IDs, so map those: `<object-id>=approver`. Beyond about 200 groups Entra sends an overage marker instead of a list, and the user is refused (or gets the default role); assign app roles and set `AEGIS_OIDC_GROUPS_CLAIM=roles` for large directories |
| Keycloak | `https://<host>/realms/<realm>` | Add a **Group Membership** mapper to the client scope, claim name `groups`, token claim added to the ID token. Turn off *Full group path* to map plain names |

**Google** (`https://accounts.google.com`) sends no groups claim, so with no default role every user is refused; setting `AEGIS_OIDC_DEFAULT_ROLE` then lets **any Google account** in, so restrict who can reach the client first: make the OAuth consent screen *Internal* to your Workspace organisation, or check the `hd` (hosted domain) claim at your gateway. Do not pair a default role with an unrestricted Google client. Google's token and key endpoints are on `googleapis.com`, not `accounts.google.com`, so it also needs `AEGIS_OIDC_ALLOW_CROSS_HOST_ENDPOINTS=true`.

Other providers work the same way: use their issuer URL (the one in their discovery document) and make sure the ID token carries the groups claim.

## Roles and names

Roles come from the groups in the ID token **at sign-in**; a change at the IdP applies after the user signs in again. A group name must match exactly; a user matching none is refused unless a default role is set. If any matched group maps to `auditor`, the session is read-only even if another group maps to `admin`. Otherwise the most privileged mapped role wins. A default role applies only when no group matches. Mapping a group to `admin` lets its members manage principals and settings, so keep that group small.

The name in the audit log is `oidc:<name claim>` when the claim is already made of letters, digits and `. _ @ + -` and fits in 80 characters. Otherwise (a character replaced or trimmed, the name cut short, or the `sub` used because the claim is missing) it ends in `~` and eight hex digits of a hash of the `sub`, so two accounts cannot end up with the same cleaned name. Use a claim that your IdP keeps unique and users cannot edit: two accounts with the same clean claim still share a name. Every sign-in is audited (`oidc_login`) with the immutable `sub`, and so are the audit entries and approval, batch approval and resolution records made through a session, so a name can always be traced back to one account. Failed sign-ins are audited as `oidc_login_failed` with a reason that never contains a token. `/auth/callback` is reachable by anyone, so each client address may write at most `AEGIS_AUTH_FAIL_MAX` such entries per `AEGIS_AUTH_FAIL_WINDOW` seconds; further failures from it are only written to the application log.

## Behaviour to know

- **CSRF.** A cookie is sent by the browser on its own, so every state-changing request made with the session cookie must also send the session's token in an `X-CSRF-Token` header (the control room reads it from `GET /api/me` and does this for you). Without it the request is refused with `403`. Requests with a bearer token need no such header.
- **Sessions are in memory.** The control plane is one process (see [Operations](operations.md)): restarting it signs everyone out, and they simply sign in again. Sign out (`POST /auth/logout`, with the CSRF header) ends the Aegis session only; the IdP's own session continues.
- **Behind a proxy or ingress** terminate TLS in front of Aegis and set `AEGIS_ALLOWED_HOSTS` to the public host name. The cookies are `Secure`, so the browser must reach Aegis over https. Chrome and Firefox are expected to accept them on `http://localhost` for development (not verified for the `__Host-` names); Safari does not. The flood limits above and the sign-in failure audit budget are per client address, so also set `AEGIS_FORWARDED_ALLOW_IPS` to your proxy; without it every user shares the proxy's address.
- **The access log** (uvicorn's) shows `/auth/callback?[redacted]`: the authorization code and state in the query string are never written to it. If a reverse proxy in front of Aegis logs request URLs, make it drop the query string of `/auth/callback` too.
- **Rate limits.** Sessions share the per-address request budget described in [Configuration](configuration.md#http-hardening); named principal tokens still have their own.
- **The sign-in link** in Settings appears only after a request is refused with `401` by a control plane that has single sign-on configured (it sends `X-Aegis-SSO: /auth/login`); without it the control room looks exactly as before.
- **If the IdP is down or hangs**, `/auth/login` answers `502` (a failed discovery is not retried for 30 seconds, and a sign-in waits at most 15 seconds); the IdP calls run on their own small thread pool, so existing sessions and every API token keep answering at normal speed.
- **Flood limits.** Each client address may have 8 sign-ins waiting at the IdP (a new one past that drops its own oldest), and 1024 can wait in all; beyond that `/auth/login` answers `503` until some finish or expire (10 minutes). One person keeps at most 5 live sessions: signing in again past that ends their oldest.

## Routes

| Route | Purpose |
|---|---|
| `GET /auth/login` | Redirects to the IdP (also sets a short-lived cookie that ties the login to this browser) |
| `GET /auth/callback` | The redirect URI; validates the response and opens the session, then redirects to `/` |
| `POST /auth/logout` | Ends the session; needs the CSRF header |

None of them is in the OpenAPI schema, and all answer `404` while single sign-on is off.
