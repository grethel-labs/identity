# Operations

OpsTend runs the service; the volumes `data` (uploaded icons) and `db` (PostgreSQL) are marked for its backups. The actions of the adapter ([integration/opstend/README.md](../../integration/opstend/README.md#actions)) cover the daily work: sign-in for published names, guests, second factors and the Directory's state. authentik's own interface is reachable on port 9000 of the server, with the emergency account `akadmin` whose password the action `admin-password` shows.
