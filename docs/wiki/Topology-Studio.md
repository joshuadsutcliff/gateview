# Topology Studio

The Topology view transforms OPNsense and pfSense firewall rules into an interactive architectural graph with zero external runtime dependencies.

![Topology Studio in Light Theme](../screenshots/topology-light.png)

## Layouts

Gateview supports multiple layout modes from the floating canvas toolbar, including:

- **Layered Spine (default):** Places untrusted/edge zones on the left, trusted/core zones on the right, and the `PF CORE` spine between them.
- **Concentric Trust Rings:** Groups zones radially by trust posture.
- **Bus, Ring, Star, Tree, Hybrid, Sankey, Chord, and Force:** Alternative projections for flat networks, hub-and-spoke VPNs, or traffic weight comparisons.

## Scale-Proof Routing for Dense Firewalls

Enterprise configs with 15+ VLANs and 100+ rules quickly turn naive graph renderers into unreadable tangles. Gateview prevents congestion with deterministic geometry rules in `web/topology.js`:

- **Collapsible semantic tiers (`Tiers: On`):** Configs with 12 or more zones automatically collapse into semantic tier containers (`WAN / Edge`, `VPN`, `DMZ / Untrusted`, `User VLANs`, `App / Data Tier`, `Mgmt`). Click any dashed tier card to expand it in place, or click **Expand All**.
- **Boundary port spreading (`edgeports`):** Incoming and outgoing edges distribute evenly along node borders instead of converging onto a single center point.
- **Sugiyama barycenter ordering:** Reorders zones within columns to minimize edge crossings.
- **Interval-packed outer hairpin corridors:** Same-side flows route through staggered orthogonal corridors outside the zone columns so parallel lines never stack on top of one another.
- **AABB overlap resolution:** Deterministically separates colliding zone boxes and edge badges.

## Semantic Views

Switch projections from the second dropdown in the canvas toolbar:

- **Allow / Reachability:** Shows active permit paths (with block edges hidden by default for clarity until you focus a zone or click **All**).
- **Trust Violations:** Highlights unexpected flows crossing from lower-trust zones (WAN, Guest, IoT, DMZ) into higher-trust internal zones.
- **Blast Radius:** Click any zone to trace transitive reachability across the network if a host inside that zone were compromised.

## Exporting `.drawio` Diagrams

Open **Export** in the top-right command strip to download a native uncompressed `.drawio` file (`html=0`, safe plain-text labels with zero script injection) preserving zone groups, coordinates, and routed edges for draw.io / diagrams.net, Confluence, or architectural documentation.
