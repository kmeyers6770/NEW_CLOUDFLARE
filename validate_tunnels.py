"""
Validate IPsec tunnels by comparing Cloudflare API state with on-premise Cisco router state.

Fetches tunnel info and health from Cloudflare, SSHes to each router to check IKEv2/IPsec SA
status, then reports whether both sides agree on tunnel state.
"""

import os
import re
from pathlib import Path
from datetime import datetime, timezone, timedelta

from collections import defaultdict

import yaml
import requests
from cloudflare import Cloudflare
from dotenv import load_dotenv

from tunnels_and_routes import (
    get_routes,
    build_nexthop_to_tunnel_map,
)

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException
except ImportError:
    print("Error: netmiko not installed. Run: uv add netmiko")
    exit(1)

load_dotenv()

CLOUDFLARE_API_TOKEN = os.getenv("CLOUDFLARE_API_TOKEN")
CLOUDFLARE_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID")
CLOUDFLARE_ANALYTICS_API_TOKEN = os.getenv("CLOUDFLARE_ANALYTICS_API_TOKEN")
GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql"
INVENTORY_FILE = Path(__file__).parent / "routers.yaml"

STATE_LABELS = {0: "Down", 0.5: "Impaired", 1: "Up"}


# ---------------------------------------------------------------------------
# Cloudflare API helpers
# ---------------------------------------------------------------------------

def fetch_cf_tunnels() -> list[dict]:
    """Fetch all IPsec tunnels from Cloudflare API."""
    client = Cloudflare(api_token=CLOUDFLARE_API_TOKEN)
    response = client.magic_transit.ipsec_tunnels.list(account_id=CLOUDFLARE_ACCOUNT_ID)
    return response.model_dump().get("ipsec_tunnels", [])


def fetch_cf_tunnel_health() -> dict[str, str]:
    """Fetch tunnel health from GraphQL. Returns {tunnel_name: state_label}."""
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=2)
    datetime_start = start.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    datetime_end = end.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    query = """
    query GetTunnelHealthCheckResults($accountTag: string, $datetimeStart: string, $datetimeEnd: string) {
      viewer {
        accounts(filter: {accountTag: $accountTag}) {
          magicTransitTunnelHealthChecksAdaptiveGroups(
            limit: 100,
            filter: {
              datetime_geq: $datetimeStart,
              datetime_lt: $datetimeEnd,
            }
          ) {
            avg {
              tunnelState
            }
            dimensions {
              tunnelName
            }
          }
        }
      }
    }
    """
    payload = {
        "query": query,
        "variables": {
            "accountTag": CLOUDFLARE_ACCOUNT_ID,
            "datetimeStart": datetime_start,
            "datetimeEnd": datetime_end,
        },
    }
    response = requests.post(
        GRAPHQL_URL,
        json=payload,
        headers={
            "Authorization": f"Bearer {CLOUDFLARE_ANALYTICS_API_TOKEN}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()

    health = {}
    accounts = data.get("data", {}).get("viewer", {}).get("accounts", [])
    if accounts:
        groups = accounts[0].get("magicTransitTunnelHealthChecksAdaptiveGroups", [])
        for g in groups:
            tunnel_name = g.get("dimensions", {}).get("tunnelName", "")
            state = g.get("avg", {}).get("tunnelState")
            label = STATE_LABELS.get(state, str(state)) if state is not None else "Unknown"
            # Multiple colos report per tunnel; keep the worst state
            if tunnel_name not in health or _state_priority(label) < _state_priority(health[tunnel_name]):
                health[tunnel_name] = label
    return health


def _state_priority(label: str) -> int:
    """Lower = worse. Used to keep the worst health state per tunnel."""
    return {"Down": 0, "Impaired": 1, "Up": 2}.get(label, -1)


# ---------------------------------------------------------------------------
# Router SSH helpers
# ---------------------------------------------------------------------------

def load_inventory() -> dict:
    """Load the full inventory YAML."""
    with open(INVENTORY_FILE) as f:
        return yaml.safe_load(f)


def build_router_connection(entry: dict) -> dict:
    """Build Netmiko connection params from a router inventory entry."""
    return {
        "device_type": entry.get("device_type", "cisco_ios"),
        "host": entry["host"],
        "username": os.getenv("ROUTER_USERNAME", ""),
        "password": os.getenv("ROUTER_PASSWORD", ""),
        "secret": os.getenv("ROUTER_ENABLE_SECRET", ""),
        "port": entry.get("port", int(os.getenv("ROUTER_SSH_PORT", "22"))),
    }


def check_ikev2_sa(connection, cf_ip: str) -> str:
    """Run 'show crypto ikev2 sa remote <ip>' and return a status string."""
    output = connection.send_command(f"show crypto ikev2 sa remote {cf_ip}", read_timeout=30)
    if not output.strip() or "no data" in output.lower():
        return "NO SA"
    if "READY" in output.upper():
        return "READY"
    if "INIT" in output.upper():
        return "INIT"
    return "PRESENT"


def check_ipsec_sa(connection, cf_ip: str) -> str:
    """Run 'show crypto ipsec sa peer <ip>' and return a status string."""
    output = connection.send_command(f"show crypto ipsec sa peer {cf_ip}", read_timeout=30)
    if not output.strip() or "no data" in output.lower():
        return "NO SA"
    # Look for encaps/decaps counters as sign of active traffic
    encaps = re.search(r"#pkts encaps:\s*(\d+)", output)
    decaps = re.search(r"#pkts decaps:\s*(\d+)", output)
    if encaps and decaps:
        enc_count = int(encaps.group(1))
        dec_count = int(decaps.group(1))
        if enc_count > 0 or dec_count > 0:
            return f"ACTIVE (enc:{enc_count} dec:{dec_count})"
        return "UP (no traffic)"
    return "PRESENT"


# ---------------------------------------------------------------------------
# Validation logic
# ---------------------------------------------------------------------------

def build_cf_tunnel_map(tunnels: list[dict]) -> dict[str, dict]:
    """Build a lookup from customer_endpoint -> tunnel info."""
    result = {}
    for t in tunnels:
        cust_ep = t.get("customer_endpoint")
        if cust_ep:
            result[cust_ep] = {
                "id": t.get("id"),
                "name": t.get("name", "unnamed"),
                "cloudflare_endpoint": t.get("cloudflare_endpoint"),
                "customer_endpoint": cust_ep,
                "description": t.get("description", ""),
                "interface_address": t.get("interface_address", ""),
            }
    return result


def build_routes_by_tunnel(cf_tunnels: list[dict], routes: list[dict]) -> dict[str, list[dict]]:
    """Group routes by tunnel ID using nexthop-to-tunnel matching from tunnels_and_routes."""
    nexthop_map = build_nexthop_to_tunnel_map(cf_tunnels)
    routes_by_tunnel_id = defaultdict(list)
    for route in routes:
        nexthop = route.get("nexthop", "")
        tunnel = nexthop_map.get(nexthop)
        if tunnel:
            routes_by_tunnel_id[tunnel.get("id")].append(route)
    return routes_by_tunnel_id


def validate(inventory: dict, cf_tunnels: list[dict], cf_health: dict[str, str],
             routes_by_tunnel: dict[str, list[dict]]) -> list[dict]:
    """
    For each router, match its ISP IPs to Cloudflare tunnels via customer_endpoint,
    then SSH in and check the SA status for each matched tunnel.
    """
    cf_map = build_cf_tunnel_map(cf_tunnels)
    results = []

    for router_entry in inventory.get("routers", []):
        router_name = router_entry["name"]
        isps = router_entry.get("isps", {})
        conn_params = build_router_connection(router_entry)

        # Match this router's ISP IPs to Cloudflare tunnels
        matched_tunnels = []
        for isp_label, isp_ip in isps.items():
            cf_tunnel = cf_map.get(isp_ip)
            if cf_tunnel:
                matched_tunnels.append({
                    "isp_label": isp_label,
                    "isp_ip": isp_ip,
                    **cf_tunnel,
                })

        if not matched_tunnels:
            results.append({
                "router": router_name,
                "status": "no_tunnels_matched",
                "tunnels": [],
                "error": f"No Cloudflare tunnels matched ISP IPs: {list(isps.values())}",
            })
            continue

        # SSH to router and check each tunnel
        router_result = {
            "router": router_name,
            "host": router_entry["host"],
            "status": "unknown",
            "tunnels": [],
            "error": None,
        }

        if not conn_params["username"] or not conn_params["password"]:
            router_result["status"] = "skipped"
            router_result["error"] = "Missing credentials"
            results.append(router_result)
            continue

        try:
            print(f"Connecting to {router_name} ({conn_params['host']})...")
            connection = ConnectHandler(**conn_params)
            if conn_params.get("secret"):
                connection.enable()
            router_result["status"] = "connected"

            for mt in matched_tunnels:
                cf_ep = mt["cloudflare_endpoint"]
                tunnel_name = mt["name"]
                cf_state = cf_health.get(tunnel_name, "Unknown")

                try:
                    ikev2_status = check_ikev2_sa(connection, cf_ep)
                    ipsec_status = check_ipsec_sa(connection, cf_ep)
                except Exception as e:
                    ikev2_status = f"Error: {e}"
                    ipsec_status = f"Error: {e}"

                # Determine if both sides agree
                router_up = ikev2_status == "READY" and "NO SA" not in ipsec_status
                cf_up = cf_state == "Up"

                if cf_up and router_up:
                    verdict = "MATCH - Both Up"
                elif not cf_up and not router_up:
                    verdict = "MATCH - Both Down"
                elif cf_up and not router_up:
                    verdict = "MISMATCH - Cloudflare says Up, router disagrees"
                else:
                    verdict = "MISMATCH - Router says Up, Cloudflare disagrees"

                tunnel_routes = routes_by_tunnel.get(mt.get("id"), [])
                router_result["tunnels"].append({
                    "tunnel_name": tunnel_name,
                    "isp": f"{mt['isp_label']} ({mt['isp_ip']})",
                    "cf_endpoint": cf_ep,
                    "cf_health": cf_state,
                    "router_ikev2": ikev2_status,
                    "router_ipsec": ipsec_status,
                    "verdict": verdict,
                    "routes": tunnel_routes,
                })

            connection.disconnect()

        except NetmikoTimeoutException:
            router_result["status"] = "timeout"
            router_result["error"] = f"Connection timed out to {conn_params['host']}"
        except NetmikoAuthenticationException:
            router_result["status"] = "auth_failed"
            router_result["error"] = f"Authentication failed for {conn_params['host']}"
        except Exception as e:
            router_result["status"] = "error"
            router_result["error"] = str(e)

        results.append(router_result)

    return results


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def print_validation_results(results: list[dict]) -> None:
    """Print the validation report."""
    for r in results:
        print("\n" + "=" * 70)
        print(f"Router: {r['router']}")
        if r.get("host"):
            print(f"Host: {r['host']}")
        print(f"Status: {r['status']}")
        print("=" * 70)

        if r["error"]:
            print(f"  Error: {r['error']}")
            continue

        for t in r["tunnels"]:
            mismatch = "MISMATCH" in t["verdict"]
            indicator = "!!!" if mismatch else "   "
            print(f"\n{indicator} Tunnel: {t['tunnel_name']}")
            print(f"    ISP:              {t['isp']}")
            print(f"    CF Endpoint:      {t['cf_endpoint']}")
            print(f"    Cloudflare Health: {t['cf_health']}")
            print(f"    Router IKEv2:     {t['router_ikev2']}")
            print(f"    Router IPsec:     {t['router_ipsec']}")
            print(f"    Verdict:          {t['verdict']}")
            routes = t.get("routes", [])
            if routes:
                print(f"    Routes ({len(routes)}):")
                for route in routes:
                    prefix = route.get("prefix", "N/A")
                    priority = route.get("priority", "N/A")
                    desc = route.get("description", "")
                    desc_str = f" — {desc}" if desc else ""
                    print(f"      - {prefix} (priority: {priority}){desc_str}")
            else:
                print(f"    Routes: None")

    # Summary
    print("\n" + "=" * 70)
    print("VALIDATION SUMMARY")
    print("=" * 70)

    total = 0
    matches = 0
    mismatches = 0
    errors = 0

    for r in results:
        if r["error"]:
            errors += 1
            print(f"  ! {r['router']}: {r['error']}")
            continue
        for t in r["tunnels"]:
            total += 1
            if "MATCH" in t["verdict"] and "MISMATCH" not in t["verdict"]:
                matches += 1
            else:
                mismatches += 1
                print(f"  ! {r['router']} / {t['tunnel_name']}: {t['verdict']}")

    print(f"\n  Tunnels checked: {total}")
    print(f"  Matches:         {matches}")
    print(f"  Mismatches:      {mismatches}")
    if errors:
        print(f"  Router errors:   {errors}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    if not CLOUDFLARE_API_TOKEN or not CLOUDFLARE_ACCOUNT_ID:
        print("Error: Set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID in .env")
        return

    if not INVENTORY_FILE.exists():
        print(f"Error: {INVENTORY_FILE} not found.")
        return

    print("Tunnel Validation: Cloudflare vs On-Premise")
    print("=" * 70)

    # Step 1: Fetch Cloudflare data
    print("\nFetching Cloudflare tunnel configuration...")
    try:
        cf_tunnels = fetch_cf_tunnels()
    except Exception as e:
        print(f"Error fetching tunnels from Cloudflare: {e}")
        return

    print(f"  Found {len(cf_tunnels)} Cloudflare tunnel(s)")

    print("Fetching Cloudflare tunnel health (last 2 hours)...")
    try:
        cf_health = fetch_cf_tunnel_health()
    except Exception as e:
        print(f"Warning: Could not fetch health data: {e}")
        cf_health = {}

    print(f"  Health data for {len(cf_health)} tunnel(s)")

    print("Fetching Cloudflare routes...")
    try:
        cf_routes = get_routes()
    except Exception as e:
        print(f"Warning: Could not fetch routes: {e}")
        cf_routes = []

    print(f"  Found {len(cf_routes)} route(s)")

    routes_by_tunnel = build_routes_by_tunnel(cf_tunnels, cf_routes)

    # Step 2: Load inventory and validate
    inventory = load_inventory()

    print("\nConnecting to routers and checking tunnel state...")
    results = validate(inventory, cf_tunnels, cf_health, routes_by_tunnel)

    # Step 3: Report
    print_validation_results(results)


if __name__ == "__main__":
    main()
