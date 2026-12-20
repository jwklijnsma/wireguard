# Single sign-on

The web GUI can sign users in with any OpenID Connect provider (authentik, Keycloak, ...).
Local username + password + 2FA keeps working next to it.

## Provider side

Create an OAuth2/OIDC client with

- redirect URI: `https://<your-gui>/auth/callback` (exact match)
- scopes: `openid profile email` (the `profile` scope has to carry the `groups` claim)
- client type: confidential (client secret)

## Server side

```ini
WG2FA_PUBLIC_URL=https://wireguard.example.com
WG2FA_OIDC_ISSUER=https://auth.example.com/application/o/wireguard/
WG2FA_OIDC_CLIENT_ID=wireguard
WG2FA_OIDC_CLIENT_SECRET=...        # or WG2FA_OIDC_CLIENT_SECRET_FILE
WG2FA_OIDC_ALLOWED_GROUPS=vpn-admins
```

All of issuer, client id, secret and public URL are required together; the GUI then shows
*Sign in with single sign-on* on the login page. See [Configuration](../install/configuration.md).

## How accounts work

- The first sign-in creates the account (username = `preferred_username`, else the email) with
  the first VPN profile. Later sign-ins are matched on the provider's `sub` claim.
- A local account is **never** linked by name: if a local user with the same name exists, the
  SSO sign-in is refused. Local and SSO accounts stay separate.
- Admin rights come from the provider on every sign-in: members of `WG2FA_OIDC_ADMIN_GROUPS`
  (default: the allowed groups) are admin, everybody else is a normal user.
- The provider is the second factor, so SSO users are not asked to enrol local TOTP in the GUI.

!!! note
    The desktop clients sign in to the VPN with a password and a TOTP code. SSO covers the web
    GUI only; an SSO user who needs a client login sets a password and TOTP on the account page.
