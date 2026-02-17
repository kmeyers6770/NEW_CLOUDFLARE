# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Cloudflare Magic Transit/Magic WAN monitoring and configuration tools. Includes standalone CLI scripts and an MCP server that exposes the same functionality as Claude-accessible tools.

## Setup

- **Package manager:** `uv` (not pip)
- **Python:** 3.14+
- **Install deps:** `uv sync`
- **Environment:** Requires `.env` with `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, and optionally `CLOUDFLARE_ANALYTICS_API_TOKEN` and `CLOUDFLARE_ZONE_ID`. Router SSH credentials: `ROUTER_USERNAME`, `ROUTER_PASSWORD`, `ROUTER_ENABLE_SECRET`
- **Router inventory:** `routers.yaml` (gitignored — contains internal IPs). Defines Cloudflare endpoints by zone, on-premise routers with management IPs, zone assignments, and ISP WAN IPs

## Running

```bash
# MCP server (used by Claude Desktop)
python mcp_server.py

# Standalone CLI tools
python get_ipsec_tunnels.py
python get_routes.py
python tunnels_and_routes.py
python route_lookup.py <ip_or_cidr>
python get_tunnel_health.py
python list_zone_healthchecks.py
python check_router_tunnels.py    # SSH to routers, zone-aware peer commands
python validate_tunnels.py        # compare Cloudflare vs on-premise tunnel state
```

## Architecture

**MCP Server** (`mcp_server.py`): Uses FastMCP to expose 4 tools — `get_ipsec_tunnels`, `get_routes`, `tunnels_and_routes`, `route_lookup`. This is the primary interface for Claude. Configured via `claude_desktop_config.json`.

**Standalone CLI scripts**: Each mirrors MCP tool functionality for direct command-line use. There is intentional code duplication between these and the MCP server (shared patterns like `get_peer_ip_from_interface()`, `fetch_tunnels_raw()`, `build_nexthop_to_tunnel_map()`). `validate_tunnels.py` imports from `tunnels_and_routes.py` to avoid duplicating route/tunnel mapping logic.

**Router inventory** (`routers.yaml`): Central config for Cloudflare endpoints (grouped by zone) and on-premise routers. Each router has a management IP (`host`), a `zone` linking it to Cloudflare endpoints, and `isps` listing its WAN IPs. `check_router_tunnels.py` uses zone to build per-peer `show crypto` commands. `validate_tunnels.py` uses ISP IPs to match routers to Cloudflare tunnels via `customer_endpoint`.

**Key domain concepts:**
- **Nexthop-to-tunnel mapping**: Routes are associated with tunnels by matching the route's `nexthop` field to a tunnel's peer IP, calculated from the tunnel's `interface_address` using /30 or /31 point-to-point subnet math.
- **Two-sided tunnel validation**: `validate_tunnels.py` joins Cloudflare API data (tunnel config + GraphQL health) with on-premise Cisco router data (IKEv2/IPsec SA status via SSH) to detect mismatches.

**External integrations:**
- Cloudflare SDK (`cloudflare` package) for Magic Transit tunnel/route APIs
- Cloudflare GraphQL Analytics API for tunnel health data (`get_tunnel_health.py`, `validate_tunnels.py`)
- Netmiko for SSH to Cisco routers (`check_router_tunnels.py`, `validate_tunnels.py`)

## No Tests

There are currently no automated tests in this project.
