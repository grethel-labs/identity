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

Every 15 seconds (`IDENTITY_SYNC_WATCH_SECONDS`, 0 switches it off) the glue also looks
at the Directory with the same read account: one search for `uid` and
`krbLastPwdChange` of every person, page by page (over LDAPS, or StartTLS before the bind
for `ldap://`). When the answer differs from the last one (someone
was added, or got a new password), it saves the source, which starts authentik's sync at
once; nobody waits for the sync of the schedule. Only a digest of the answer is kept.

Without the slot, or when it is emptied, the source is switched off and authentik keeps
its own accounts. `source-status` says whether authentik reaches the Directory and, for a
refused bind, a refused read or a certificate of another authority, what that means.

## Sign-in rules

- Everyone has a second factor; who has none sets one up at the next sign-in.
- Three wrong passwords within five minutes pause the **address** (an IPv6 address counts
  as its /64) for five minutes. Tries of others under your name do not stop you. The
  setting *Also pause a user name* counts by name too, but not at addresses you signed in
  from before.
- **Administrators without a second factor are refused** (setting `admin_needs_factor`,
  on by default): otherwise whoever knows such a password would bind their own factor.

### The first sign-in of `akadmin`, and after its second factor was removed

1. In OpsTend, open the application *Sign-in*, page *People*, and run
   **Set up its second factor** (`emergency-enrol`, admin).
2. Within 15 minutes, sign in at the address of the service as `akadmin` with the password
   of *Show the password of the emergency account*, and set up a passkey or an app.
3. From then on `akadmin` signs in with password and second factor. A lost factor is
   removed with *Reset the second factor*; then open the window again.

## First password and setup link

FreeIPA marks a password that an administrator set as expired and still lets the person
bind with it. The glue puts a step into authentik's authentication flow, between the
password and the second factor, so that such a password never gives access without a
change (setting `force_password_change`, on by default):

- **Start password.** For everyone from the Directory whose `krbPasswordExpiration` has
  passed (a Directory that cannot be read counts as expired; people outside the
  Directory are not asked), the step *Choose a new password* asks for the current
  password and twice the new one. The change is the person's own: authentik binds as the
  person over the source's connection (LDAPS, or StartTLS before the bind for
  `ldap://`) and sends the password modify operation with
  the old password. FreeIPA applies its password policy (its reason is shown) and does not
  mark the new password as expired. Then the second factor follows.
- **Setup link.** `https://<sign-in address>/if/flow/opstend-set-password/?uid=<name>&code=<start password>`
  opens a flow without sign-in that only asks for the new password; the link carries the
  name and the start password. It makes the same change, so it is used up with it, and
  a new start password (a reset in the Directory panel) ends the old link. It changes
  only a password the Directory marks as expired: a current password alone (without the
  second factor) is refused like a wrong one. The person then signs in as usual, with the
  second factor.
- **How long.** When the Directory panel hands out a start password it writes the deadline
  into the person's entry (`userClass`: `opstend-until=<UTC>;issued=<UTC>`). After the
  deadline the start password and the link are refused with a message; the marker counts
  only while the password is still the one that was handed out.
- **Wrong passwords** at this step count as failed sign-ins (`login_failed` events), so
  three of them within five minutes pause the address like at the password.
- Passwords exist only in the request of the step. They are never put into an event, a
  log line or a message. The link carries the start password in its address (the query
  of the request): it is valid once and for a limited time, but a web server in front
  may log the address.

## Actions

| Action | Who | What it does |
| --- | --- | --- |
| `guard-add NAME [GROUPS]` | OpsTend | requires sign-in for a published name; `GROUPS` separated by commas, empty for anyone who can sign in; repeating it replaces the groups; unknown groups are refused by name |
| `guard-remove NAME` | OpsTend | stops requiring sign-in; an unknown name is not an error |
| `guard-list` | read | the protected names and their groups |
| `client-key-add` (input `name`, `group`, `redirects`) | admin, preview | the same client from the panel; answers `{"who_may_sign_in", "group", "client_id", "issuer", "secret"}`, `secret` shown once |
| `client-key-remove` (input `name`) | admin, preview | removes it |
| `client-key-add NAME [REDIRECT ...]` | OpsTend | a confidential OpenID Connect client signed with an asymmetric key, for the members of one group; prints who can sign in, `group`, `client_id`, `client_secret` (once) and `issuer`. The group is `<NAME>-users` unless the input `group` names another (`*`: every account); a missing one is made in authentik and stays when the client is removed. Clients made before are unchanged. A group made here is filled in authentik; a group of the Directory with the same name is not read in afterwards, so to manage the members in the Directory, name a group that is there. Without redirect addresses it accepts `https://<any host>/api/auth/oidc/callback`. An existing name is refused |
| `client-key-revoke NAME` | OpsTend | removes the client; an unknown name is not an error |
| `status`, `people`, `groups-list`, `source-status` | read | the panel's data |
| `source-sync` | operator, preview | reads the Directory now and waits for the sync (at most 45 seconds); `{"people", "groups", "seconds"}` |
| `person-known` | read, input `username` | `{"known", "second_factor", "setup_pending"}`; `setup_pending`: a person of the Directory whose password there has expired (start password or setup link not used yet); a Directory that cannot be read is an error |
| `guest-add`, `guest-remove` | operator, preview | an account outside the Directory with a password shown once; removing refuses people of the Directory, administrators and service accounts |
| `mfa-reset` | admin, preview | removes a person's second factors |
| `emergency-enrol` | admin, preview | 15 minutes in which `akadmin`, without a second factor, can sign in with its password and set one up |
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
