<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
  <img src="assets/brand/logo-light.svg" alt="Proposed identity logo" width="180">
</picture>

# identity

This repository is the place for the configuration, the [OpsTend](https://github.com/grethel-labs/opstend) adapter and the tests for running authentik as the login service of a fleet: OIDC sign-in for web applications and VPN access. Today it contains only a scaffold: a service contract and a validator for an example configuration.

[Quickstart](#quickstart) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

**Status: initial scaffold.** Nothing is deployed by this repository. No service and no OpsTend adapter is implemented or tested.

## Purpose and boundaries

authentik is the OIDC login service for web applications and VPN access. It does not replace the directory: users and groups come from FreeIPA, which is the purpose of [directory](https://github.com/grethel-labs/directory). No upstream software is bundled or pinned here.

## What exists

`./bin/service` implements `validate` and `status` for the example configuration. `plan`, `apply`, `health`, `backup`, `restore`, `upgrade` and `destroy` answer `not_implemented` (exit code 3). No deployment target is supported or tested.

## Quickstart

Requires Python 3.10 or later and a local checkout; no server, credentials, dependencies or network access are needed. From the repository root:

```sh
./bin/service validate --config examples/config.json --format json
./bin/service status --config examples/config.json --format json
python3 -m unittest discover -s tests
```

The example configuration is [examples/config.json](examples/config.json); it contains no secrets. Validation checks the narrow example shape only and does not establish deployment readiness.

## Security model

Secret values must be resolved from protected references at runtime, never stored in Git, logs, cloud-init, images or IaC state. Publishing services requires explicit approval. No firewall or network policy is configured by this scaffold. See [security reporting](SECURITY.md).

## Documentation and related projects

[Service contract](docs/contract.md) · [Deployment](deploy/README.md) · [Operations](docs/operations/README.md) · [OpsTend integration](integration/opstend/README.md) · [Branding](docs/branding.md)

Related: [directory](https://github.com/grethel-labs/directory) · [gateway](https://github.com/grethel-labs/gateway) · [OpsTend](https://github.com/grethel-labs/opstend). No integration with them is implemented here.

## Development and license

Follow [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md). Own project code is [Apache-2.0](LICENSE), a [new project decision](docs/adr/0001-license.md); upstream licenses and brand rights remain separate.

> **AI assistance notice:** this initial scaffold was created with substantial AI assistance. Review it before relying on it; it is not production-ready.
