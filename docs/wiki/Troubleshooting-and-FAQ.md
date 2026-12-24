# Troubleshooting and FAQ

## OPNsense API Connection Fails With TLS Error

OPNsense uses a self-signed web GUI certificate by default. Gateview verifies TLS certificates strictly unless you opt in.

- **Recommended:** Trust your internal CA on your workstation or issue a valid certificate for your firewall's management FQDN.
- **Lab / quick test:** Check **Allow self-signed / insecure TLS** in the Connect dialog or target settings.

## OPNsense API Returns 401 or 403

Ensure the OPNsense API user belongs to a group with read access to:

- Firewall filter rules and aliases (`/api/firewall/filter/*`, `/api/firewall/alias/*`)
- Diagnostics firewall log (`/api/diagnostics/firewall/log`) for **Geo-IP Live**
- Write access to firewall aliases and filter rules only if you plan to push `Gateview_GeoIP_Block`

Also verify your key file in `~/.config/gateview/` uses the exact `key=...` and `secret=...` format with no surrounding quotes.

## Geo-IP Shows `UNKNOWN` for Public IPs

Gateview never queries external Geo-IP web services. Download MaxMind's free `GeoLite2-Country.mmdb`, place it at `~/.config/gateview/GeoLite2-Country.mmdb` (or point `GATEVIEW_GEOIP_MMDB` to it), and restart Gateview.

## Port `8787` Is Already in Use

If another Gateview process is running, launching Gateview again opens a browser tab to the existing instance. If another local service owns port `8787`, launch Gateview on another port:

```bash
GATEVIEW_BIND=127.0.0.1:8899 ./gateview
```

## Audit Reports "Unresolved External Alias"

URL Table aliases (such as Spamhaus DROP feeds or dynamic Geo-IP lists) are fetched dynamically by OPNsense and are not embedded inside offline `config.xml` backups. Gateview flags these explicitly as `LOW` informational findings rather than pretending to expand unknown CIDR lists.

## Known Limits

- **IPv4-primary evaluation:** Core CIDR containment and matrix verdicts focus on IPv4 subnets and aliases; complex IPv6 link-local or dynamic prefix delegations may appear simplified.
- **Stateful vs. stateless edge cases:** Gateview models rule-match evaluation and inbound NAT/RDR rewrites; runtime state-table entries (`pfctl -ss`) and asymmetric routing outside the firewall are not simulated offline.
- **pfSense live REST API:** pfSense support is full-featured via `config.xml` upload and lossless XML write-back; live REST API sync targets OPNsense's official API.
