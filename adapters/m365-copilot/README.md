# Microsoft 365 Copilot Declarative Agent Adapter (Phase A1)

Personal project, not for production, provided as is; not affiliated with the author's employer, Liquidware, ServiceNow, or Microsoft.

Pro-code, Git-controlled Declarative Agent adapter for hosted `avd-swarm-mcp` Mode B (`docs/mcp-server-spec.md`, `avd-ops` Decision `0057`).

- **Off by default (`default: off`).**
- **Exact 11 pinned tools:** matches `mcp_server/avd_swarm_mcp/tools.py` `TOOL_SPECS` (`dynamic_discovery: false`).
- **Zero tenant knowledge sources:** `capabilities: []` (no SharePoint, Graph, Dataverse, Email, or Teams grounding) for a `$0` Copilot Chat no-PAYG baseline.
- **Auth invariants:** static OAuth 2.1 + PKCE `S256`, RFC 8707 `resource: api://<swarm-mcp-app-id>`, DCR disabled (`dcr_enabled: false`).
- **Sovereign clouds:** Commercial-first; GCC/GCC High require per-cloud parity verification (PAYG is unsupported in GCC/GCCH); DoD/USSEC/USNat fall back to local Tier 1 AVD Workbench + `stdio` MCP.

## Offline Validation

```bash
wiqd agent validate --mode source
```
