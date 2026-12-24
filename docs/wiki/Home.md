# Gateview Wiki

Gateview is a local-first Rust firewall analyzer, visual topology studio, and compliance workspace for **OPNsense** and **pfSense**. It runs as a single portable binary on macOS, Windows, and Linux with bundled SQLite, pure-Rust TLS (`rustls`), and an embedded zero-dependency web console bound to `127.0.0.1:8787`.

![Gateview Visual Topology Studio](../screenshots/topology-dark.png)

## What You Can Do With Gateview

1. **Visualize complex rulebases:** Turn flat OPNsense and pfSense tables into routed zone topologies with collapsible semantic tiers, Trust Violations, Blast Radius projections, and native `.drawio` export.
2. **Verify reachability with FreeBSD `pf` semantics:** Compute source-to-destination zone verdicts and trace synthetic packets across NAT/RDR, floating `quick` rules, and per-interface rules.
3. **Audit and safely modify policy:** Score configs against four compliance profiles, accept documented risks with expiry dates, simulate edits in the What-If Sandbox, and export lossless patched `config.xml` files.
4. **Monitor live traffic and multi-client fleets:** Stream live OPNsense filter logs onto an offline 2D World Map or 3D Globe, stage `Gateview_GeoIP_Block` aliases, poll MSP fleets on a schedule, and diff snapshots over time.

## Start Here

- New to Gateview? Read [Installation](Installation) and [Getting Started](Getting-Started).
- Working with large enterprise configs? See [Topology Studio](Topology-Studio) and [Zone Matrix and Packet Tester](Zone-Matrix-and-Packet-Tester).
- Planning firewall rule changes? Read [Compliance and What-If](Compliance-and-What-If) and [Lossless XML Writeback](Lossless-XML-Writeback).
- Connecting live OPNsense firewalls? See [Geo-IP and Live Traffic](Geo-IP-and-Live-Traffic), [MSP Fleet and Alerts](MSP-Fleet-and-Alerts), and [Security Architecture](Security-Architecture).
