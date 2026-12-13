# Changelog

Releases are published by `.github/workflows/release.yml` on every merge to `main` that
calls for one; the notes of each [GitHub release](https://github.com/grethel-labs/identity/releases) are the changelog from
then on, written from the Conventional Commit titles of the merged pull requests
([rules](https://github.com/grethel-labs/.github/blob/main/actions/README.md)). This file
keeps the history before that.

## Unreleased

- The adapter has no YAML anchors: OpsTend's import refuses them. `scripts/opstend_check.py` and a test now refuse them too.
- authentik 2026.11.0 as an OpsTend application (`integration/opstend/adapter.yaml`): server, worker, PostgreSQL 16 and the glue `identity-glue` (`glue/`), which sets authentik up through its API. Sign-in for published names (forward auth through the embedded outpost, actions `guard-add`, `guard-remove`, `guard-list`), OpenID Connect clients for OpsTend (`client-key-add`, `client-key-revoke`), the Directory as an LDAP source (FreeIPA over LDAPS, read only), guests and second-factor resets, and panel pages in five languages. Status: release candidate.
- New logo in the family of OpsTend's mark (`assets/brand/`, [branding](docs/branding.md)). The README is rewritten with diagrams drawn by excaliplant from `docs/diagrams/*.puml`; `scripts/render-diagrams.sh` renders them, and `tests/test_diagrams.py` checks that the drawings match their sources.
- Initial documentation and local validation scaffold; deployment is not implemented.
- Documentation states what exists, without plans. `capabilities.planned` in `service.yaml` is renamed to `not_implemented`. The shared architecture diagram is removed.
