# Architecture

![Target architecture](architecture.svg)

The [editable PlantUML source](architecture.puml) is rendered with excaliplant. This is a target design, not an inventory of deployed services. The connector initiates the static infrastructure tunnel independently of login and proxies only declared local web services; it is not a general LAN router. NetBird is a separate user VPN; VPN rules explicitly permit streaming. Workstation LAN modes are enforced by host/router rules and do not export a LAN route to VPN clients.
