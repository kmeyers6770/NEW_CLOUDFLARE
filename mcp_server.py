#!/usr/bin/env python3
"""
MCP Server for Cloudflare Magic Transit operations.

Exposes tools for:
- Listing IPsec tunnels
- Listing routes
- Showing tunnels with associated routes
- Looking up routes by IP or network
- Validating tunnel state (Cloudflare vs on-premise routers)
"""

import os
import ipaddress
import json
from collections import defaultdict
from mcp.server.fastmcp import FastMCP

from cloudflare import Cloudflare
from dotenv import load_dotenv

from validate_tunnels import (
    fetch_cf_tunnel_health,
    build_cf_tunnel_map,
    build_routes_by_tunnel,
    validate,
    load_inventory,
)

load_dotenv()

CLOUDFLARE_API_TOKEN = os.getenv("CLOUDFLARE_API_TOKEN")
CLOUDFLARE_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID")

# Initialize Cloudflare client
client = Cloudflare(api_token=CLOUDFLARE_API_TOKEN)

# Initialize MCP server
mcp = FastMCP("Cloudflare Magic Transit")


def get_peer_ip_from_interface(interface_address: str) -> str | None:
    """Calculate the peer IP from a tunnel's interface_address."""
    try:
        interface = ipaddress.ip_interface(interface_address)
        network = interface.network
        host_ip = interface.ip

        if network.prefixlen == 31:
            all_ips = list(network)
            for ip in all_ips:
                if ip != host_ip:
                    return str(ip)
        elif network.prefixlen == 30:
            hosts = list(network.hosts())
            for ip in hosts:
                if ip != host_ip:
                    return str(ip)
    except Exception:
        pass
    return None


def fetch_tunnels_raw():
    """Fetch raw tunnel data from Cloudflare API."""
    response = client.magic_transit.ipsec_tunnels.list(account_id=CLOUDFLARE_ACCOUNT_ID)
    return response.model_dump().get('ipsec_tunnels', [])


def fetch_routes_raw():
    """Fetch raw route data from Cloudflare API."""
    response = client.magic_transit.routes.list(account_id=CLOUDFLARE_ACCOUNT_ID)
    return response.model_dump().get('routes', [])


def build_nexthop_to_tunnel_map(tunnels):
    """Build a mapping from nexthop IPs to tunnels."""
    nexthop_to_tunnel = {}
    for tunnel in tunnels:
        interface_address = tunnel.get('interface_address')
        if interface_address:
            peer_ip = get_peer_ip_from_interface(interface_address)
            if peer_ip:
                nexthop_to_tunnel[peer_ip] = tunnel
    return nexthop_to_tunnel


@mcp.tool()
def get_ipsec_tunnels() -> str:
    """
    List all Cloudflare Magic Transit IPsec tunnels.

    Returns tunnel details including name, endpoints, interface addresses, and health check status.
    """
    if not CLOUDFLARE_ACCOUNT_ID:
        return "Error: CLOUDFLARE_ACCOUNT_ID environment variable not set."

    try:
        tunnels = fetch_tunnels_raw()

        if not tunnels:
            return "No IPsec tunnels found for this account."

        results = []
        results.append(f"Found {len(tunnels)} IPsec tunnel(s):\n")

        for tunnel in tunnels:
            peer_ip = get_peer_ip_from_interface(tunnel.get('interface_address', ''))
            health = tunnel.get('health_check', {})

            results.append(f"[TUNNEL] {tunnel.get('name', 'unnamed')}")
            results.append(f"  ID: {tunnel.get('id', 'N/A')}")
            results.append(f"  Cloudflare Endpoint: {tunnel.get('cloudflare_endpoint', 'N/A')}")
            results.append(f"  Customer Endpoint: {tunnel.get('customer_endpoint', 'N/A')}")
            results.append(f"  Interface Address: {tunnel.get('interface_address', 'N/A')} (peer: {peer_ip or 'N/A'})")
            results.append(f"  Description: {tunnel.get('description', 'N/A')}")
            results.append(f"  Health Check: {'enabled' if health.get('enabled') else 'disabled'}")
            results.append("")

        return "\n".join(results)

    except Exception as e:
        return f"Error fetching tunnels: {e}"


@mcp.tool()
def get_routes() -> str:
    """
    List all Cloudflare Magic Transit routes.

    Returns route details including prefix, nexthop, priority, and description.
    """
    if not CLOUDFLARE_ACCOUNT_ID:
        return "Error: CLOUDFLARE_ACCOUNT_ID environment variable not set."

    try:
        routes = fetch_routes_raw()

        if not routes:
            return "No Magic Transit routes found for this account."

        results = []
        results.append(f"Found {len(routes)} route(s):\n")

        for route in routes:
            results.append(f"  Prefix: {route.get('prefix', 'N/A')}")
            results.append(f"    Nexthop: {route.get('nexthop', 'N/A')}")
            results.append(f"    Priority: {route.get('priority', 'N/A')}")
            results.append(f"    Description: {route.get('description', 'N/A')}")
            results.append("")

        return "\n".join(results)

    except Exception as e:
        return f"Error fetching routes: {e}"


@mcp.tool()
def tunnels_and_routes() -> str:
    """
    Show all IPsec tunnels with their associated routes.

    Groups routes by tunnel based on nexthop-to-interface matching.
    This helps visualize which routes are handled by which tunnel.
    """
    if not CLOUDFLARE_ACCOUNT_ID:
        return "Error: CLOUDFLARE_ACCOUNT_ID environment variable not set."

    try:
        tunnels = fetch_tunnels_raw()
        routes = fetch_routes_raw()
        nexthop_to_tunnel = build_nexthop_to_tunnel_map(tunnels)

        # Index tunnels by ID
        tunnels_by_id = {t.get('id'): t for t in tunnels if t.get('id')}

        # Group routes by tunnel
        routes_by_tunnel = defaultdict(list)
        unassociated_routes = []

        for route in routes:
            nexthop = route.get('nexthop', '')
            tunnel = nexthop_to_tunnel.get(nexthop)
            if tunnel:
                routes_by_tunnel[tunnel.get('id')].append(route)
            else:
                unassociated_routes.append(route)

        results = []
        results.append("=" * 70)
        results.append("TUNNELS AND ASSOCIATED ROUTES")
        results.append("=" * 70)

        for tunnel in tunnels:
            tunnel_id = tunnel.get('id', 'unknown')
            peer_ip = get_peer_ip_from_interface(tunnel.get('interface_address', ''))

            results.append(f"\n[TUNNEL] {tunnel.get('name', 'unnamed')}")
            results.append(f"  Cloudflare Endpoint: {tunnel.get('cloudflare_endpoint', 'N/A')}")
            results.append(f"  Customer Endpoint: {tunnel.get('customer_endpoint', 'N/A')}")
            results.append(f"  Interface: {tunnel.get('interface_address', 'N/A')} (peer: {peer_ip or 'N/A'})")
            results.append(f"  Description: {tunnel.get('description', 'N/A')}")

            tunnel_routes = routes_by_tunnel.get(tunnel_id, [])
            if tunnel_routes:
                results.append(f"  Routes ({len(tunnel_routes)}):")
                for route in tunnel_routes:
                    results.append(f"    - {route.get('prefix')} (priority: {route.get('priority')})")
            else:
                results.append("  Routes: None")

        if unassociated_routes:
            results.append(f"\n{'=' * 70}")
            results.append(f"UNASSOCIATED ROUTES ({len(unassociated_routes)})")
            results.append("=" * 70)
            for route in unassociated_routes:
                results.append(f"  - {route.get('prefix')} -> {route.get('nexthop')}")

        return "\n".join(results)

    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
def route_lookup(ip_or_network: str) -> str:
    """
    Look up routes matching an IP address or network.

    Args:
        ip_or_network: An IP address (e.g., "192.168.1.100") or CIDR network (e.g., "192.168.0.0/16")

    Returns matching routes with their associated tunnels, sorted by specificity.
    """
    if not CLOUDFLARE_ACCOUNT_ID:
        return "Error: CLOUDFLARE_ACCOUNT_ID environment variable not set."

    # Parse input
    ip_or_network = ip_or_network.strip()
    search_ip = None
    search_network = None

    if '/' in ip_or_network:
        try:
            search_network = ipaddress.ip_network(ip_or_network, strict=False)
        except ValueError:
            return f"Error: '{ip_or_network}' is not a valid network in CIDR notation."
    else:
        try:
            search_ip = ipaddress.ip_address(ip_or_network)
        except ValueError:
            return f"Error: '{ip_or_network}' is not a valid IP address or network."

    try:
        routes = fetch_routes_raw()
        tunnels = fetch_tunnels_raw()
        nexthop_to_tunnel = build_nexthop_to_tunnel_map(tunnels)

        # Find matching routes
        matches = []
        for route in routes:
            prefix_str = route.get('prefix')
            if not prefix_str:
                continue

            try:
                route_network = ipaddress.ip_network(prefix_str, strict=False)
            except ValueError:
                continue

            if search_ip:
                if search_ip in route_network:
                    matches.append((route, 'contains'))
            elif search_network:
                if route_network.overlaps(search_network):
                    if search_network.subnet_of(route_network):
                        matches.append((route, 'covers (route is broader)'))
                    elif route_network.subnet_of(search_network):
                        matches.append((route, 'subset (route is more specific)'))
                    else:
                        matches.append((route, 'overlaps'))

        # Sort by specificity
        matches.sort(key=lambda x: ipaddress.ip_network(x[0]['prefix'], strict=False).prefixlen, reverse=True)

        search_target = str(search_ip) if search_ip else str(search_network)
        results = [f"Route lookup for: {search_target}\n"]

        if not matches:
            results.append("No matching routes found.\n")
            results.append("Available route prefixes:")
            for route in routes:
                results.append(f"  - {route.get('prefix')}")
        else:
            results.append(f"Found {len(matches)} matching route(s):\n")
            for route, relationship in matches:
                nexthop = route.get('nexthop', 'N/A')
                tunnel = nexthop_to_tunnel.get(nexthop)
                tunnel_name = tunnel.get('name', 'Unknown') if tunnel else 'No tunnel found'

                results.append(f"  Route: {route.get('prefix')}")
                results.append(f"    Match: {relationship}")
                results.append(f"    Nexthop: {nexthop}")
                results.append(f"    Tunnel: {tunnel_name}")
                results.append(f"    Priority: {route.get('priority', 'N/A')}")
                if route.get('description'):
                    results.append(f"    Description: {route.get('description')}")
                results.append("")

        return "\n".join(results)

    except Exception as e:
        return f"Error: {e}"


@mcp.tool()
def validate_tunnels() -> str:
    """
    Validate IPsec tunnels by comparing Cloudflare API state with on-premise Cisco router state.

    Fetches tunnel config and health from Cloudflare, SSHes to each router (from routers.yaml)
    to check IKEv2/IPsec SA status, then reports whether both sides agree.
    Includes routes associated with each tunnel.
    """
    if not CLOUDFLARE_ACCOUNT_ID:
        return "Error: CLOUDFLARE_ACCOUNT_ID environment variable not set."

    try:
        # Fetch Cloudflare data (reuse existing helpers)
        cf_tunnels = fetch_tunnels_raw()
        cf_health = fetch_cf_tunnel_health()
        cf_routes = fetch_routes_raw()
        routes_by_tunnel = build_routes_by_tunnel(cf_tunnels, cf_routes)

        # Load router inventory and validate
        inventory = load_inventory()
        results = validate(inventory, cf_tunnels, cf_health, routes_by_tunnel)

        # Format output as text
        output = []
        output.append("TUNNEL VALIDATION: Cloudflare vs On-Premise")
        output.append("=" * 70)

        for r in results:
            output.append(f"\nRouter: {r['router']}")
            if r.get("host"):
                output.append(f"Host: {r['host']}")
            output.append(f"Status: {r['status']}")
            output.append("=" * 70)

            if r["error"]:
                output.append(f"  Error: {r['error']}")
                continue

            for t in r["tunnels"]:
                mismatch = "MISMATCH" in t["verdict"]
                indicator = "!!!" if mismatch else "   "
                output.append(f"\n{indicator} Tunnel: {t['tunnel_name']}")
                output.append(f"    ISP:              {t['isp']}")
                output.append(f"    CF Endpoint:      {t['cf_endpoint']}")
                output.append(f"    Cloudflare Health: {t['cf_health']}")
                output.append(f"    Router IKEv2:     {t['router_ikev2']}")
                output.append(f"    Router IPsec:     {t['router_ipsec']}")
                output.append(f"    Verdict:          {t['verdict']}")
                routes = t.get("routes", [])
                if routes:
                    output.append(f"    Routes ({len(routes)}):")
                    for route in routes:
                        prefix = route.get("prefix", "N/A")
                        priority = route.get("priority", "N/A")
                        desc = route.get("description", "")
                        desc_str = f" — {desc}" if desc else ""
                        output.append(f"      - {prefix} (priority: {priority}){desc_str}")
                else:
                    output.append(f"    Routes: None")

        # Summary
        output.append("\n" + "=" * 70)
        output.append("VALIDATION SUMMARY")
        output.append("=" * 70)

        total = 0
        matches = 0
        mismatches = 0
        errors = 0

        for r in results:
            if r["error"]:
                errors += 1
                output.append(f"  ! {r['router']}: {r['error']}")
                continue
            for t in r["tunnels"]:
                total += 1
                if "MATCH" in t["verdict"] and "MISMATCH" not in t["verdict"]:
                    matches += 1
                else:
                    mismatches += 1
                    output.append(f"  ! {r['router']} / {t['tunnel_name']}: {t['verdict']}")

        output.append(f"\n  Tunnels checked: {total}")
        output.append(f"  Matches:         {matches}")
        output.append(f"  Mismatches:      {mismatches}")
        if errors:
            output.append(f"  Router errors:   {errors}")

        return "\n".join(output)

    except Exception as e:
        return f"Error running validation: {e}"


if __name__ == "__main__":
    mcp.run()
