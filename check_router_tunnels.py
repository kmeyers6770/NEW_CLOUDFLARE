"""
Check Cisco router IPSec tunnel status using Netmiko.
Connects to routers via SSH and runs show commands to diagnose tunnel health.
"""

import os
from dotenv import load_dotenv

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException
except ImportError:
    print("Error: netmiko not installed. Run: uv add netmiko")
    exit(1)

load_dotenv()

# Router configurations - add your routers here
# Format: name -> connection parameters
ROUTERS = {
    "COH-BRANCH2-RTR02": {
        "device_type": "cisco_ios",  # or cisco_xe for IOS-XE
        "host": os.getenv("COH_BRANCH2_RTR02_HOST", ""),
        "username": os.getenv("ROUTER_USERNAME", ""),
        "password": os.getenv("ROUTER_PASSWORD", ""),
        "secret": os.getenv("ROUTER_ENABLE_SECRET", ""),  # enable password if needed
        "port": int(os.getenv("ROUTER_SSH_PORT", "22")),
    },
    "CFA-ZTNA-RTR02": {
        "device_type": "cisco_ios",
        "host": os.getenv("CFA_ZTNA_RTR02_HOST", ""),
        "username": os.getenv("ROUTER_USERNAME", ""),
        "password": os.getenv("ROUTER_PASSWORD", ""),
        "secret": os.getenv("ROUTER_ENABLE_SECRET", ""),
        "port": int(os.getenv("ROUTER_SSH_PORT", "22")),
    },
}

# Commands to run for IPSec tunnel diagnostics
TUNNEL_COMMANDS = [
    ("show crypto isakmp sa", "IKE Phase 1 (ISAKMP) Security Associations"),
    ("show crypto ipsec sa summary", "IPSec Phase 2 Summary"),
    ("show crypto session", "Crypto Session Overview"),
    ("show ip interface brief | include Tunnel", "Tunnel Interfaces Status"),
    ("show crypto isakmp peer", "ISAKMP Peer Status"),
]


def check_router(name: str, params: dict) -> dict:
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

    try:
        print(f"Connecting to {name} ({params['host']})...")
        connection = ConnectHandler(**params)

        # Enter enable mode if secret is provided
        if params.get("secret"):
            connection.enable()

        results["status"] = "connected"

        for command, description in TUNNEL_COMMANDS:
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

    # Check which routers are configured
    configured = [name for name, params in ROUTERS.items() if params["host"]]

    if not configured:
        print("\nNo routers configured. Please set these environment variables in .env:\n")
        print("  # Router hostnames/IPs")
        print("  COH_BRANCH2_RTR02_HOST=192.168.x.x")
        print("  CFA_ZTNA_RTR02_HOST=192.168.x.x")
        print("")
        print("  # SSH credentials (shared across routers)")
        print("  ROUTER_USERNAME=admin")
        print("  ROUTER_PASSWORD=your_password")
        print("  ROUTER_ENABLE_SECRET=enable_password  # optional")
        print("  ROUTER_SSH_PORT=22  # optional, defaults to 22")
        return

    print(f"\nConfigured routers: {', '.join(configured)}")

    all_results = []
    for name, params in ROUTERS.items():
        results = check_router(name, params)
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
