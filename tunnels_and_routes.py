import os
import ipaddress
from cloudflare import Cloudflare
from collections import defaultdict

from dotenv import load_dotenv
load_dotenv()

CLOUDFLARE_API_TOKEN = os.getenv("CLOUDFLARE_API_TOKEN")
CLOUDFLARE_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID")

client = Cloudflare(api_token=CLOUDFLARE_API_TOKEN)

if not CLOUDFLARE_ACCOUNT_ID:
    print("Error: CLOUDFLARE_ACCOUNT_ID environment variable not set.")
    exit(1)


def get_tunnels():
    """Fetch all IPsec tunnels and return as a dict keyed by tunnel ID."""
    ipsec_response = client.magic_transit.ipsec_tunnels.list(account_id=CLOUDFLARE_ACCOUNT_ID)
    ipsec_dict = ipsec_response.model_dump()

    tunnels_by_id = {}
    tunnels_by_name = {}

    for tunnel in ipsec_dict.get('ipsec_tunnels', []):
        tunnel_id = tunnel.get('id')
        tunnel_name = tunnel.get('name')
        if tunnel_id:
            tunnels_by_id[tunnel_id] = tunnel
        if tunnel_name:
            tunnels_by_name[tunnel_name] = tunnel

    return tunnels_by_id, tunnels_by_name, ipsec_dict.get('ipsec_tunnels', [])


def get_routes():
    """Fetch all Magic Transit routes."""
    routes_response = client.magic_transit.routes.list(account_id=CLOUDFLARE_ACCOUNT_ID)
    routes_dict = routes_response.model_dump()
    return routes_dict.get('routes', [])


def get_peer_ip_from_interface(interface_address):
    """
    Calculate the peer IP from a tunnel's interface_address.
    For /31 point-to-point links, the peer is the other IP in the pair.
    For /30 links, calculate accordingly.
    """
    try:
        interface = ipaddress.ip_interface(interface_address)
        network = interface.network
        host_ip = interface.ip

        if network.prefixlen == 31:
            # /31 has exactly 2 usable IPs
            hosts = list(network.hosts())
            if len(hosts) == 0:
                # For /31, use network iteration
                all_ips = list(network)
                for ip in all_ips:
                    if ip != host_ip:
                        return str(ip)
            for ip in hosts:
                if ip != host_ip:
                    return str(ip)
        elif network.prefixlen == 30:
            # /30 has 2 usable IPs (excluding network and broadcast)
            hosts = list(network.hosts())
            for ip in hosts:
                if ip != host_ip:
                    return str(ip)
        else:
            # For larger networks, the peer might be host_ip + 1 or - 1
            # This is a common convention
            next_ip = host_ip + 1
            prev_ip = host_ip - 1
            if next_ip in network:
                return str(next_ip)
            if prev_ip in network:
                return str(prev_ip)
    except Exception:
        pass
    return None


def build_nexthop_to_tunnel_map(all_tunnels):
    """
    Build a mapping from nexthop IPs to tunnels based on interface_address.
    """
    nexthop_to_tunnel = {}
    for tunnel in all_tunnels:
        interface_address = tunnel.get('interface_address')
        if interface_address:
            peer_ip = get_peer_ip_from_interface(interface_address)
            if peer_ip:
                nexthop_to_tunnel[peer_ip] = tunnel
    return nexthop_to_tunnel


def find_tunnel_for_route(route, tunnels_by_id, tunnels_by_name, nexthop_to_tunnel):
    """
    Find the tunnel associated with a route by matching nexthop to tunnel interface.
    """
    nexthop = route.get('nexthop', '')

    # Primary method: match nexthop to tunnel's peer IP (derived from interface_address)
    if nexthop in nexthop_to_tunnel:
        return nexthop_to_tunnel[nexthop]

    # Fallback: Check for direct tunnel_id field
    tunnel_id = route.get('tunnel_id')
    if tunnel_id and tunnel_id in tunnels_by_id:
        return tunnels_by_id[tunnel_id]

    # Fallback: Check if nexthop matches a tunnel ID or name
    if nexthop in tunnels_by_id:
        return tunnels_by_id[nexthop]
    if nexthop in tunnels_by_name:
        return tunnels_by_name[nexthop]

    return None


def main():
    try:
        print("Fetching IPsec tunnels...")
        tunnels_by_id, tunnels_by_name, all_tunnels = get_tunnels()
        print(f"Found {len(all_tunnels)} IPsec tunnel(s)\n")

        print("Fetching routes...")
        all_routes = get_routes()
        print(f"Found {len(all_routes)} route(s)\n")

        # Build nexthop to tunnel mapping based on interface addresses
        nexthop_to_tunnel = build_nexthop_to_tunnel_map(all_tunnels)

        # Group routes by tunnel
        routes_by_tunnel = defaultdict(list)
        unassociated_routes = []

        for route in all_routes:
            tunnel = find_tunnel_for_route(route, tunnels_by_id, tunnels_by_name, nexthop_to_tunnel)
            if tunnel:
                tunnel_id = tunnel.get('id', 'unknown')
                routes_by_tunnel[tunnel_id].append(route)
            else:
                unassociated_routes.append(route)

        # Display results grouped by tunnel
        print("=" * 80)
        print("TUNNELS AND ASSOCIATED ROUTES")
        print("=" * 80)

        for tunnel in all_tunnels:
            tunnel_id = tunnel.get('id', 'unknown')
            tunnel_name = tunnel.get('name', 'unnamed')
            cf_endpoint = tunnel.get('cloudflare_endpoint', 'N/A')
            cust_endpoint = tunnel.get('customer_endpoint', 'N/A')
            interface_addr = tunnel.get('interface_address', 'N/A')
            peer_ip = get_peer_ip_from_interface(interface_addr) if interface_addr else 'N/A'

            print(f"\n[TUNNEL] {tunnel_name}")
            print(f"  ID: {tunnel_id}")
            print(f"  Cloudflare Endpoint: {cf_endpoint}")
            print(f"  Customer Endpoint: {cust_endpoint}")
            print(f"  Interface Address: {interface_addr} (peer/nexthop: {peer_ip})")
            print(f"  Description: {tunnel.get('description', 'N/A')}")

            tunnel_routes = routes_by_tunnel.get(tunnel_id, [])
            if tunnel_routes:
                print(f"  Routes ({len(tunnel_routes)}):")
                for route in tunnel_routes:
                    prefix = route.get('prefix', 'N/A')
                    nexthop = route.get('nexthop', 'N/A')
                    priority = route.get('priority', 'N/A')
                    desc = route.get('description', '')
                    print(f"    - {prefix} -> {nexthop} (priority: {priority}) {desc}")
            else:
                print("  Routes: None associated")

        # Show unassociated routes
        if unassociated_routes:
            print(f"\n{'=' * 80}")
            print(f"ROUTES NOT ASSOCIATED WITH ANY TUNNEL ({len(unassociated_routes)})")
            print("=" * 80)
            for route in unassociated_routes:
                prefix = route.get('prefix', 'N/A')
                nexthop = route.get('nexthop', 'N/A')
                priority = route.get('priority', 'N/A')
                desc = route.get('description', '')
                scope = route.get('scope', {})
                print(f"  - {prefix} -> {nexthop} (priority: {priority})")
                if desc:
                    print(f"    Description: {desc}")
                if scope:
                    print(f"    Scope: {scope}")


    except Exception as e:
        print(f"An error occurred: {e}")
        raise


if __name__ == "__main__":
    main()
