<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
    <img src="assets/brand/logo-light.svg" alt="identity by Grethel Labs" width="296">
  </picture>
</p>

<p align="center"><b>One sign-in for the web applications of a fleet run by OpsTend, with authentik.</b></p>

authentik is the sign-in service of a fleet run by [OpsTend](https://github.com/grethel-labs/opstend):
it protects published names of web applications, gives OpsTend (and other applications) an
OpenID Connect sign-in, and keeps a few accounts of its own for guests. It does not replace
the directory: people and groups come from FreeIPA, the purpose of
[directory](https://github.com/grethel-labs/directory), when OpsTend has one. This
repository holds the OpsTend adapter, a small companion service (the *glue*) that sets
authentik up through its API, and their tests.

**Status: release candidate.** The adapter and the glue are tested in CI against a real
authentik 2026.11.0; they have not run on a fleet yet. No release is published.

[OpsTend adapter](integration/opstend/README.md) · [Service contract](docs/contract.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## What it is for

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/purpose-dark.svg">
  <img src="docs/diagrams/purpose-light.svg" alt="A person opens a published name; OpsTend's entry asks authentik whether the person is signed in; OpsTend signs people in with OpenID Connect through authentik; authentik takes people and groups from the Directory (FreeIPA) over LDAPS">
</picture>

- **Sign-in for published names.** When a publication in OpsTend asks for sign-in, OpsTend
  runs the action `guard-add` with the host name and the groups allowed. The glue makes a
  proxy provider (forward auth, single application) and an application for that name,
  binds the groups and adds it to authentik's embedded outpost. OpsTend's public entry
  then asks `/outpost.goauthentik.io/auth/caddy` before every request (`forward_auth` in
  the adapter).
- **OpenID Connect for OpsTend.** `client-key-add NAME` makes a confidential client signed
  with an asymmetric key and prints its id, secret and issuer once. Only the members of
  its group may sign in (`<NAME>-users` unless another is given; `*`: every account).
- **People and groups from the Directory.** With OpsTend's `directory` slot filled, the
  glue makes an LDAP source of FreeIPA (LDAPS, the Directory's own authority, a read-only
  bind account) and keeps it as set; authentik syncs people and groups from it. Passwords
  stay in FreeIPA: authentik checks them there at sign-in.
- **A start password that must be changed.** FreeIPA marks a password set by an
  administrator as expired; whoever signs in with one chooses a new password first (the
  person's own change, checked by FreeIPA's policy), then sets up the second factor. A
  setup link does the same without typing the start password.
- **A second factor for everyone.** Whoever signs in without one sets one up first: a
  passkey (Face ID, Touch ID, Windows Hello, a security key) or an authenticator app.
- **A pause after three wrong passwords.** The third wrong password in a row ends the
  attempt; that name and that address then wait five minutes before the next one. No
  administrator has to unlock anything.
- **Guests and second factors.** Accounts outside the Directory, with a password shown
  once, and a reset of a person's second factors.
- **A panel in OpsTend.** Pages for the sign-in state, the people, the groups and the
  Directory, in English, German, French, Spanish and Italian.

## What exists

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/repository-dark.svg">
  <img src="docs/diagrams/repository-light.svg" alt="integration/opstend/adapter.yaml runs authentik's server and worker, PostgreSQL and the glue; the glue in glue/ speaks to authentik's API; the tests check the glue against a fake authentik that follows authentik's API schema, and CI runs it against a real authentik">
</picture>

| Path | What it is |
| --- | --- |
| [`integration/opstend/adapter.yaml`](integration/opstend/adapter.yaml) | the OpsTend adapter: authentik server and worker, PostgreSQL, the glue; settings, actions, `forward_auth`, panel |
| [`glue/`](glue/) | `identity-glue`, Python 3.13 with httpx only: a service that keeps the Directory's source and the sign-in rules as set, and one command per action |
| [`tests/`](tests/) | the glue against a fake authentik whose requests are checked against authentik's API schema; the adapter against OpsTend's contracts |
| [`scripts/integration_test.py`](scripts/integration_test.py) | runs the services as OpsTend would and every action against a real authentik |
| `bin/service`, `config/`, `examples/` | the local service contract of the Grethel Labs repositories |

## In an OpsTend fleet

OpsTend calls this the **identity** slot (*Users and sign-in*). Without this adapter,
OpsTend fills it with its own accounts.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/fleet-dark.svg">
  <img src="docs/diagrams/fleet-light.svg" alt="The identity adapter fills OpsTend's identity slot and uses the directory slot when one is filled; OpsTend's entry checks sign-in with it">
</picture>

## Run it

**With OpsTend:** add the application from `integration/opstend/adapter.yaml` and set
`base_url`, the address people sign in at (`https://auth.example.org`); publish the
service under that name without sign-in in front. OpsTend makes every secret. Until a
release names a signed image, OpsTend builds the glue from this repository at the commit
in `build:`. Details, settings and actions: [integration/opstend/README.md](integration/opstend/README.md).

**The glue by hand** (needs authentik and its API token):

```sh
uv sync --locked
AUTHENTIK_TOKEN=... IDENTITY_GLUE_URL=http://127.0.0.1:9000 uv run identity-glue status
```

Every action prints one JSON envelope (`{"format": 1, "data": ...}`, `effect` or `error`).

**The local contract** (Python 3.10+, no dependencies, no network access):

```sh
./bin/service validate --config examples/config.json --format json
./bin/service status --config examples/config.json --format json
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/service-contract-dark.svg">
  <img src="docs/diagrams/service-contract-light.svg" alt="validate and status answer with exit code 0, every other operation with not_implemented and exit code 3, an invalid configuration with exit code 2">
</picture>

| Operation | Result | Exit code |
| --- | --- | --- |
| `validate` | `valid` – the example configuration only | 0 |
| `status` | `release_candidate` – observes no deployment | 0 |
| `plan`, `apply`, `health`, `backup`, `restore`, `upgrade`, `destroy` | `not_implemented`: OpsTend does these with the adapter | 3 |
| any, with a missing or different configuration | `invalid_config` | 2 |

## Security

- Every secret (authentik's key, the database password, the emergency account's password,
  the glue's API token) is made by OpsTend and reaches the containers as a secret; none is
  in Git, an image or a log. The glue hides secret values in its errors and logs; actions
  that print a secret say so (`secret:` in the adapter), and OpsTend shows them once.
- The Directory is reached over LDAPS (or StartTLS) with its own authority; certificate
  checks are never switched off. The bind account only reads.
- authentik asks nothing outside (`egress: none`): no update check, no error reports.
- The glue runs as user 65532 on a read-only root file system. authentik and PostgreSQL
  run as their images do.
- Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Tests

| Check | What it proves |
| --- | --- |
| `tests/test_*.py` of the glue | every action, the Directory's source, guards, clients, people, the envelope and its redaction, against a fake authentik that refuses requests outside authentik's API schema |
| `tests/test_adapter.py`, `tests/test_panel.py` | the adapter keeps OpsTend's contracts (forward auth, directory slot, panel v1) |
| `scripts/opstend_check.py` (CI) | OpsTend's own adapter check accepts the file |
| `scripts/integration_test.py` (CI) | the services and every action against a real authentik |
| `tests/test_scaffold.py`, `tests/test_diagrams.py` | the local contract; the diagrams match their sources |

```sh
uv sync --locked
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

CI runs them on every push and pull request, builds the glue image for amd64 and arm64,
and runs the integration test.

## Diagrams

PlantUML in [`docs/diagrams/`](docs/diagrams/), drawn with
[excaliplant](https://github.com/grethel-labs/excaliplant) in the Grethel Labs light and
dark themes. After changing a source, run `scripts/render-diagrams.sh` (Node.js 20+) and
commit the result.

## Related

[directory](https://github.com/grethel-labs/directory) (FreeIPA, the people and groups) ·
[gateway](https://github.com/grethel-labs/gateway) ·
[OpsTend](https://github.com/grethel-labs/opstend) ·
[authentik](https://goauthentik.io/) (upstream, its own licence).

## License

Own code: [Apache-2.0](LICENSE) ([decision](docs/adr/0001-license.md)); upstream licences
and brand rights stay separate. Logo: [docs/branding.md](docs/branding.md).

> **AI assistance notice:** created with substantial AI assistance. Review it before
> relying on it; it has not run on a fleet yet.
