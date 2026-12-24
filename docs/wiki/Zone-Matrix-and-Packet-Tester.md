# Zone Matrix and Packet Tester

Both the Zone Matrix and the Packet Path Simulator run on the same pure-Rust FreeBSD `pf` evaluator in `crates/pf-core`.

## FreeBSD `pf` Evaluation Semantics

Gateview models firewall behavior in strict evaluation order:

1. **NAT / RDR rewrite:** Matching inbound NAT port forwards rewrite destination IP and port before filter evaluation.
2. **Floating rules:** Evaluated first across their assigned interfaces. A matching `quick` rule short-circuits evaluation immediately; a non-`quick` rule records a provisional match that later rules can override.
3. **Per-interface rules:** Evaluated in top-to-bottom order on the ingress interface.
4. **Implicit default deny:** If no rule matches, the packet is dropped by `pf`'s default deny posture.
5. **Alias expansion:** Nested host, network, and port aliases resolve recursively with cycle detection. External/URL table aliases that cannot be resolved offline emit an explicit warning instead of silently passing or blocking.

## Zone Matrix

![Gateview Zone Matrix](../screenshots/zone-matrix.png)

Each row represents a source zone and each column represents a destination zone:

- **ALLOW ALL (green):** Broad permit rule allows unrestricted traffic between the zones.
- **PARTIAL (amber):** Specific protocols or ports are permitted alongside block rules or default deny. Port chips summarize the permitted services (`tcp/443`, `tcp/WebPorts`, etc.).
- **BLOCKED (red):** Explicit block/reject rules stop traffic between the zones.
- **DENY (slate):** No explicit pass rules match; traffic falls through to implicit default deny.

Click any cell to populate the **Zone Matrix Inspector** with the exact matching pass and block rules and launch a pre-filled packet trace.

## Packet Path Simulator

![Gateview Packet Path Simulator](../screenshots/packet-tester.png)

Enter an **Ingress Interface**, **Source IP**, **Destination IP**, **Protocol**, and optional **Destination Port**, or click one of the **Quick Presets** generated from your loaded firewall. Click **Trace Packet Path** to inspect the stage-by-stage verdict strip (`Ingress -> NAT/RDR -> Floating Rules -> Interface Rules -> Decision`) and click any trace row to jump directly to that rule.
