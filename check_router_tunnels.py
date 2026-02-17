"""
Check Cisco router IPSec tunnel status using Netmiko.
Connects to routers via SSH and runs show commands to diagnose tunnel health.
"""

import os
from pathlib import Path

import yaml
from dotenv import load_dotenv

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException
except ImportError:
    print("Error: netmiko not installed. Run: uv add netmiko")
    exit(1)

load_dotenv()

INVENTORY_FILE = Path(__file__).parent / "routers.yaml"


def load_routers() -> dict:
    """Load router inventory from routers.yaml, inject credentials from .env."""
    if not INVENTORY_FILE.exists():
        print(f"Error: {INVENTORY_FILE} not found.")
        print("Create it with router entries. See routers.yaml comments for format.")
        exit(1)

    with open(INVENTORY_FILE) as f:
        data = yaml.safe_load(f)

    routers = {}
    for entry in data.get("routers", []):
        name = entry["name"]
        routers[name] = {
            "device_type": entry.get("device_type", "cisco_ios"),
            "host": entry["host"],
            "username": os.getenv("ROUTER_USERNAME", ""),
            "password": os.getenv("ROUTER_PASSWORD", ""),
            "secret": os.getenv("ROUTER_ENABLE_SECRET", ""),
            "port": entry.get("port", int(os.getenv("ROUTER_SSH_PORT", "22"))),
            "zone": entry.get("zone"),
        }

    return routers

# General commands (not per-peer)
TUNNEL_COMMANDS = [
    ("show crypto session", "Crypto Session Overview"),
    ("show ip interface brief | include Tunnel", "Tunnel Interfaces Status"),
]


def build_peer_commands(inventory_data: dict, zone: str) -> list[tuple[str, str]]:
    """Build per-peer show commands for the Cloudflare endpoints in a given zone."""
    endpoints = inventory_data.get("cloudflare", {}).get(zone, {})
    commands = []
    for name, ip in endpoints.items():
        commands.append(
            (f"show crypto ikev2 sa remote {ip}", f"IKEv2 SA — {name} ({ip})")
        )
        commands.append(
            (f"show crypto ipsec sa peer {ip}", f"IPSec SA — {name} ({ip})")
        )
    return commands

def check_router(name: str, params: dict, peer_commands: list[tuple[str, str]]) -> dict:
    """Connect to a router and run tunnel diagnostic commands."""
    results = {
        "name": name,
        "host": params["host"],
        "status": "unknown",
        "outputs": {},
        "error": None,
    }

    if not params["host"]:
        results["status"] = "skipped"
        results["error"] = "No host configured"
        return results

    if not params["username"] or not params["password"]:
        results["status"] = "skipped"
        results["error"] = "Missing credentials"
        return results

    all_commands = TUNNEL_COMMANDS + peer_commands

    try:
        print(f"Connecting to {name} ({params['host']})...")
        connection = ConnectHandler(**params)

        # Enter enable mode if secret is provided
        if params.get("secret"):
            connection.enable()

        results["status"] = "connected"

        for command, description in all_commands:
            try:
                output = connection.send_command(command, read_timeout=30)
                results["outputs"][command] = {
                    "description": description,
                    "output": output,
                }
            except Exception as e:
                results["outputs"][command] = {
                    "description": description,
                    "output": f"Error: {e}",
                }

        connection.disconnect()

    except NetmikoTimeoutException:
        results["status"] = "timeout"
        results["error"] = f"Connection timed out to {params['host']}"
    except NetmikoAuthenticationException:
        results["status"] = "auth_failed"
        results["error"] = f"Authentication failed for {params['host']}"
    except Exception as e:
        results["status"] = "error"
        results["error"] = str(e)

    return results


def print_results(results: dict) -> None:
    """Print the results from a router check."""
    print("\n" + "=" * 70)
    print(f"Router: {results['name']} ({results['host']})")
    print(f"Status: {results['status']}")
    print("=" * 70)

    if results["error"]:
        print(f"Error: {results['error']}")
        return

    for command, data in results["outputs"].items():
        print(f"\n--- {data['description']} ---")
        print(f"Command: {command}")
        print("-" * 40)
        output = data["output"].strip()
        if output:
            print(output)
        else:
            print("(no output)")


def main():
    print("Cisco Router IPSec Tunnel Check")
    print("=" * 70)

    with open(INVENTORY_FILE) as f:
        inventory_data = yaml.safe_load(f)

    routers = load_routers()

    if not routers:
        print("\nNo routers found in routers.yaml.")
        return

    print(f"\nConfigured routers: {', '.join(routers.keys())}")

    all_results = []
    for name, params in routers.items():
        zone = params.pop("zone", None)
        peer_commands = build_peer_commands(inventory_data, zone) if zone else []
        results = check_router(name, params, peer_commands)
        all_results.append(results)
        print_results(results)

    # Summary
    print("\n" + "=" * 70)
    print("SUMMARY")
    print("=" * 70)
    for r in all_results:
        status_icon = "✓" if r["status"] == "connected" else "✗"
        print(f"  {status_icon} {r['name']}: {r['status']}")


if __name__ == "__main__":
    main()
