<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
    <img src="assets/brand/logo-light.svg" alt="identity by Grethel Labs" width="300">
  </picture>
</p>

<p align="center"><b>One sign-in for the web applications and the VPN of a fleet run by OpsTend, with authentik.</b></p>

authentik is the OIDC login service for web applications and VPN access. It does not
replace the directory: users and groups come from FreeIPA, which is the purpose of
[directory](https://github.com/grethel-labs/directory). This repository is the place for
the configuration, the [OpsTend](https://github.com/grethel-labs/opstend) adapter and the
tests of that service. Today it holds a scaffold of the service contract.

**Status: scaffold.** Nothing is deployed by this repository. No service and no OpsTend
adapter exist; no upstream software is bundled or pinned.

[Service contract](docs/contract.md) · [OpsTend integration](integration/opstend/README.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## What it is for

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/purpose-dark.svg">
  <img src="docs/diagrams/purpose-light.svg" alt="Web applications and VPN access sign people in through authentik with OIDC; authentik takes users and groups from FreeIPA. None of it is implemented here.">
</picture>

This repository contains no authentik configuration and no OIDC client.

## What exists

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/repository-dark.svg">
  <img src="docs/diagrams/repository-light.svg" alt="bin/service reads examples/config.json, which config/schema.json describes; the tests run every operation; integration/opstend has no adapter">
</picture>

## In an OpsTend fleet

OpsTend calls this the **identity** slot (*Users and sign-in*). Today OpsTend fills it
with its own accounts. This repository has no adapter, so it changes nothing there.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/fleet-dark.svg">
  <img src="docs/diagrams/fleet-light.svg" alt="OpsTend's own accounts fill the identity slot; this repository is not connected to it">
</picture>

## Run it

**With OpsTend:** not possible; there is no adapter.

**By hand** (Python 3.10+, no dependencies, no network access):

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
| `status` | `scaffold` – observes no deployment | 0 |
| `plan`, `apply`, `health`, `backup`, `restore`, `upgrade`, `destroy` | `not_implemented` | 3 |
| any, with a missing or different configuration | `invalid_config` | 2 |

The only accepted configuration is the [example](examples/config.json)
(`{"service": "identity", "environment": "example"}`, described by
[config/schema.json](config/schema.json)); it holds no secrets.

## Security

- `bin/service` reads one local file, opens no connection and prints no configuration
  content.
- Rules for this repository ([AGENTS.md](AGENTS.md)): secrets only from protected
  references at runtime, never in Git, logs, cloud-init, images or IaC state; no service
  published without explicit approval; certificate verification is never switched off as
  a normal setting.
- No firewall or network policy is configured by this scaffold. Report vulnerabilities as
  described in [SECURITY.md](SECURITY.md).

## Tests

| Check | What it proves |
| --- | --- |
| `tests/test_scaffold.py` | the service contract and its exit codes |
| `tests/test_diagrams.py` | the diagrams match their sources |

```sh
python3 -m unittest discover -s tests
```

CI runs it on every push and pull request.

## Diagrams

PlantUML in [`docs/diagrams/`](docs/diagrams/), drawn with
[excaliplant](https://github.com/grethel-labs/excaliplant) in the Grethel Labs light and
dark themes. After changing a source, run `scripts/render-diagrams.sh` (Node.js 20+) and
commit the result.

## Related

[directory](https://github.com/grethel-labs/directory) · [gateway](https://github.com/grethel-labs/gateway) · [OpsTend](https://github.com/grethel-labs/opstend). No integration with them is implemented here.

## License

Own code: [Apache-2.0](LICENSE) ([decision](docs/adr/0001-license.md)); upstream licences
and brand rights stay separate. Logo: [docs/branding.md](docs/branding.md).

> **AI assistance notice:** created with substantial AI assistance. Review it before
> relying on it; it is not production-ready.
