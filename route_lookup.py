import os
import ipaddress
import sys
from cloudflare import Cloudflare

from dotenv import load_dotenv
load_dotenv()

CLOUDFLARE_API_TOKEN = os.getenv("CLOUDFLARE_API_TOKEN")
CLOUDFLARE_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID")

client = Cloudflare(api_token=CLOUDFLARE_API_TOKEN)

if not CLOUDFLARE_ACCOUNT_ID:
    print("Error: CLOUDFLARE_ACCOUNT_ID environment variable not set.")
    exit(1)


def get_routes():
    """Fetch all Magic Transit routes."""
    routes_response = client.magic_transit.routes.list(account_id=CLOUDFLARE_ACCOUNT_ID)
    routes_dict = routes_response.model_dump()
    return routes_dict.get('routes', [])


def get_tunnels():
    """Fetch all IPsec tunnels and return indexed by peer IP."""
    ipsec_response = client.magic_transit.ipsec_tunnels.list(account_id=CLOUDFLARE_ACCOUNT_ID)
    ipsec_dict = ipsec_response.model_dump()

    nexthop_to_tunnel = {}
    for tunnel in ipsec_dict.get('ipsec_tunnels', []):
        interface_address = tunnel.get('interface_address')
        if interface_address:
            peer_ip = get_peer_ip_from_interface(interface_address)
            if peer_ip:
                nexthop_to_tunnel[peer_ip] = tunnel
    return nexthop_to_tunnel


def get_peer_ip_from_interface(interface_address):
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


def parse_input(user_input):
    """
    Parse user input as either an IP address or a network.
    Returns (ip_address, network) tuple - one will be None.
    """
    user_input = user_input.strip()

    # Try parsing as a network (with prefix)
    if '/' in user_input:
        try:
            network = ipaddress.ip_network(user_input, strict=False)
            return None, network
        except ValueError:
            pass

    # Try parsing as a single IP address
    try:
        ip = ipaddress.ip_address(user_input)
        return ip, None
    except ValueError:
        pass

    return None, None


def find_matching_routes(routes, ip=None, network=None):
    """
    Find routes that match the given IP or network.
    - For IP: find routes whose prefix contains the IP
    - For network: find routes that overlap with the network
    """
    matches = []

    for route in routes:
        prefix_str = route.get('prefix')
        if not prefix_str:
            continue

        try:
            route_network = ipaddress.ip_network(prefix_str, strict=False)
        except ValueError:
            continue

        if ip:
            # Check if the IP falls within this route's prefix
            if ip in route_network:
                matches.append((route, 'contains'))
        elif network:
            # Check for overlap between networks
            if route_network.overlaps(network):
                # Determine relationship
                if network.subnet_of(route_network):
                    matches.append((route, 'covers (route is broader)'))
                elif route_network.subnet_of(network):
                    matches.append((route, 'subset (route is more specific)'))
                else:
                    matches.append((route, 'overlaps'))

    # Sort by prefix length (most specific first)
    matches.sort(key=lambda x: ipaddress.ip_network(x[0]['prefix'], strict=False).prefixlen, reverse=True)

    return matches


def main():
    # Get input from command line or prompt
    if len(sys.argv) > 1:
        user_input = sys.argv[1]
    else:
        user_input = input("Enter IP address or network (CIDR notation): ")

    ip, network = parse_input(user_input)

    if ip is None and network is None:
        print(f"Error: '{user_input}' is not a valid IP address or network.")
        print("Examples: 192.168.1.100 or 192.168.0.0/16")
        exit(1)

    search_target = str(ip) if ip else str(network)
    print(f"\nSearching for routes matching: {search_target}")
    print("-" * 60)

    # Fetch routes and tunnels
    print("Fetching routes...")
    routes = get_routes()
    print("Fetching tunnels...")
    nexthop_to_tunnel = get_tunnels()

    # Find matching routes
    matches = find_matching_routes(routes, ip=ip, network=network)

    if not matches:
        print(f"\nNo routes found for {search_target}")
        print("\nAvailable route prefixes:")
        for route in routes:
            print(f"  - {route.get('prefix')}")
    else:
        print(f"\nFound {len(matches)} matching route(s):\n")

        for route, relationship in matches:
            prefix = route.get('prefix', 'N/A')
            nexthop = route.get('nexthop', 'N/A')
            priority = route.get('priority', 'N/A')
            description = route.get('description', '')

            # Get tunnel info
            tunnel = nexthop_to_tunnel.get(nexthop)
            tunnel_name = tunnel.get('name', 'Unknown') if tunnel else 'No tunnel found'

            print(f"  Route: {prefix}")
            print(f"    Match type: {relationship}")
            print(f"    Nexthop: {nexthop}")
            print(f"    Tunnel: {tunnel_name}")
            print(f"    Priority: {priority}")
            if description:
                print(f"    Description: {description}")
            print()


if __name__ == "__main__":
    main()
