# Proposed service contract

`./bin/service OPERATION --config PATH --format human|json` accepts an example JSON file. `validate` validates only the scaffold example; `status` reports the scaffold without observing a deployment. Other listed operations return `not_implemented` and exit 3. Invalid configuration exits 2; success exits 0. `unsupported` is reserved for a capability unavailable in a selected profile and will exit 4 when implemented. These codes are the proposed common contract; no OpsTend API compatibility is claimed. No operation logs configuration content.
