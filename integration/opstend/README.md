# OpsTend adapter

`adapter.yaml` describes authentik as an application for
[OpsTend](https://github.com/grethel-labs/opstend) that fills the slot **identity**: the
sign-in of published names (OpsTend's contract C2), people and groups from the Directory
(contract C3, scope read) and pages in OpsTend's web app (panel v1, contract C4).

What was checked: the tests of this repository hold the file to those contracts
(`tests/test_adapter.py`, `tests/test_panel.py`, `tests/contracts/panel-v1.schema.json`);
CI loads it with OpsTend's own model from OpsTend's main branch
(`scripts/opstend_check.py`) and runs the services and every action against a real
authentik (`scripts/integration_test.py`) with the hardening OpsTend applies. Parts that
OpsTend's main branch does not know yet (`forward_auth`, `panel`, `uses: directory`, the
fields `read`, `role`, `preview`, `secret` and `input` of actions) are left out of that
load with a notice, and `opstend panel check` is skipped until OpsTend has it. It has not
run on a fleet yet.

## What it sets up

| | |
| --- | --- |
| Slot | `provides: [identity]`; `uses: directory` (optional, for the service `glue`) |
| Images | `ghcr.io/goauthentik/server:2026.11.0` and `docker.io/library/postgres:16-alpine`, both by digest; the glue built from this repository (below) |
| Services | `server` (authentik's web and the embedded outpost, port 9000), `worker`, `db` (PostgreSQL 16), `glue` |
| Port | 9000, plain HTTP, `exposure: lan`; 9443 stays closed. The public entry speaks HTTPS |
| Volumes | `data` at `/data` of the server (uploaded icons) and `db` of PostgreSQL, both in backups |
| Outbound | none (`egress: none`): no update check, no error reports, no outpost discovery |
| Resources | 2 CPUs, 2,432 MB memory, 5 GB disk |
| Health and tests | `/-/health/live/` (server), `/-/health/ready/` (worker); the tests ask `/-/health/ready/` (200) and the embedded outpost's `/outpost.goauthentik.io/ping` (204) |

### The glue's image

Until a release, OpsTend builds the glue from this repository at the commit in `build:`
(`glue/Containerfile`; Python packages checked against the hashes in
`glue/requirements.txt`; outbound to `pypi.org` and `files.pythonhosted.org` during the
build only). `tests/test_release.py` checks that `glue/` at that commit is the `glue/`
of the tree. A release builds the image for amd64 and arm64, signs it, attests its SBOM
and provenance, and publishes an `opstend-adapter.yaml` that names
`ghcr.io/grethel-labs/identity-glue` by digest instead of `build:`.

## Settings

| Setting | |
| --- | --- |
| `base_url` (required) | the address people sign in at, with `https://` and without a path, such as `https://auth.example.org`. Publish the service under this name, port 9000, without sign-in in front. authentik needs it for an automatic install; it is also the issuer of the OpenID Connect clients |
| `email` | e-mail address of the emergency account `akadmin`; read at the first start only |
| `secret_key`, `db_password`, `bootstrap_password`, `bootstrap_token` | made by OpsTend. `bootstrap_password` is the password of `akadmin` (read at the first start only), `bootstrap_token` the glue's key for authentik's API |

## The Directory

With OpsTend's `directory` slot filled, the glue gets `OPSTEND_DIRECTORY_URL`,
`OPSTEND_DIRECTORY_CA_FILE`, `OPSTEND_DIRECTORY_TOKEN` (the bind password),
`OPSTEND_DIRECTORY_BIND_DN` and `OPSTEND_DIRECTORY_BASE_DN`. Every 10 minutes (every
minute after a failure) it keeps an LDAP source `opstend-directory` in authentik as set:

- the Directory's authority as a certificate of authentik (`opstend-directory-ca`),
  replaced when its fingerprint changes; LDAPS, or StartTLS for `ldap://`;
- FreeIPA's layout: people `(objectClass=inetOrgPerson)` under `cn=users,cn=accounts`,
  groups `(objectClass=groupOfNames)` under `cn=groups,cn=accounts`, membership by
  `member`, `ipaUniqueID` as the unique attribute;
- people and groups are synced; passwords are not copied: authentik checks them against
  the Directory at sign-in. Nothing is deleted in authentik when it is gone from the
  Directory.

Without the slot, or when it is emptied, the source is switched off and authentik keeps
its own accounts. `source-status` says whether authentik reaches the Directory and, for a
refused bind, a refused read or a certificate of another authority, what that means.

## Actions

| Action | Who | What it does |
| --- | --- | --- |
| `guard-add NAME [GROUPS]` | OpsTend | requires sign-in for a published name; `GROUPS` separated by commas, empty for anyone who can sign in; repeating it replaces the groups; unknown groups are refused by name |
| `guard-remove NAME` | OpsTend | stops requiring sign-in; an unknown name is not an error |
| `guard-list` | read | the protected names and their groups |
| `client-key-add NAME [REDIRECT ...]` | OpsTend | a confidential OpenID Connect client signed with an asymmetric key; prints `client_id`, `client_secret` (once) and `issuer`. Without redirect addresses it accepts `https://<any host>/api/auth/oidc/callback`. An existing name is refused |
| `client-key-revoke NAME` | OpsTend | removes the client; an unknown name is not an error |
| `status`, `people`, `groups-list`, `source-status` | read | the panel's data |
| `guest-add`, `guest-remove` | operator, preview | an account outside the Directory with a password shown once; removing refuses people of the Directory, administrators and service accounts |
| `mfa-reset` | admin, preview | removes a person's second factors |
| `admin-password` | admin | the password of `akadmin` from the first start |

Every action prints one envelope: `{"format": 1, "data": ...}`, `{"format": 1,
"effect": "..."}` or `{"format": 1, "error": "..."}`; exit code 2 for wrong arguments, 1
for other errors. Secret values never appear in errors or logs. Actions that change
something can be repeated: one that stopped half-way finishes what it left.

## Forward auth

```yaml
forward_auth:
  service: server
  port: 9000
  path: /outpost.goauthentik.io/auth/caddy
  prefix: /outpost.goauthentik.io/
  copy_headers: [X-Authentik-Username, X-Authentik-Groups, X-Authentik-Email, X-Authentik-Name, X-Authentik-Uid]
```

OpsTend's entry sends every request for a guarded name to `path` with
`X-Forwarded-Host`, `X-Forwarded-Proto` and `X-Forwarded-Uri`, passes `prefix` through to
the server, and copies the headers to the application. authentik believes proxy headers
from private ranges and from `100.64.0.0/10`.

## Open points

- The server and the worker, not the glue, connect to the Directory. With `egress: none`
  OpsTend's wiring of the `directory` slot has to let them reach its LDAPS port.
- The bind account must be allowed to read `member`, `ipaUniqueID` and `mail`; not yet
  tried with FreeIPA.
- `/dev/shm` (authentik's temporary directory) is the container runtime's default size.
- The server, the worker and PostgreSQL need a writable root file system.

## What the first run on a fleet must show

- A guarded name lets a person of the Directory in, and refuses one outside the groups.
- The entry answers 503 for a guarded name while this service is down (OpsTend's side).
- OpsTend signs in with the client of `client-key-add`.
- The panel shows its pages; a guest signs in with the password shown once.
