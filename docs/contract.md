# Service contract

The service is run by OpsTend from [integration/opstend/adapter.yaml](../integration/opstend/adapter.yaml):
its settings, actions, `forward_auth` (OpsTend's contract C2), `uses: directory` (contract
C3, scope read) and `panel` (contract C4) are described in
[integration/opstend/README.md](../integration/opstend/README.md). Every action of the glue
prints one JSON envelope with `format: 1` and one of `data`, `effect` or `error`; exit
code 0 for success, 1 for an error, 2 for wrong arguments. Secret values never appear in
errors or logs.

The local contract of the Grethel Labs repositories stays:
`./bin/service OPERATION --config PATH --format human|json` accepts the example JSON
file. `validate` validates only that example; `status` answers `release_candidate`
without observing a deployment. The other operations (`plan`, `apply`, `health`,
`backup`, `restore`, `upgrade`, `destroy`) return `not_implemented` and exit 3: OpsTend
does them with the adapter. Invalid configuration exits 2; success exits 0. Exit code 4
is reserved for `unsupported`; no operation returns it. No operation logs configuration
content.
