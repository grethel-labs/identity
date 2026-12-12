# Working in identity

- Inspect and preserve existing work before edits. Keep claims aligned with tested behavior.
- Use reproducible dependencies, official images and declarative settings; limit code to orchestration, validation and adapters.
- Resolve secrets only at runtime from protected references; never put them in Git, logs, cloud-init, images or IaC state. Redact plans and commands.
- Never publish a service without explicit approval, flush firewalls, bypass branch protection or disable certificate verification as a normal setting.
- Run `python3 -m unittest discover -s tests` and update documentation with behavior changes. The pull request title is a Conventional Commit (`feat:`, `fix:`, `docs:` ...): squash-merged, it is the changelog entry and decides the release (see CHANGELOG.md).
