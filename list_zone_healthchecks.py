"""
List zone health checks from Cloudflare using the Healthchecks REST API.
https://developers.cloudflare.com/api/resources/healthchecks/

These are configured health checks for a zone (e.g. HTTP/HTTPS/TCP checks to origins),
not Magic Transit tunnel health. Requires a zone ID.
"""

import os

import requests
from dotenv import load_dotenv

load_dotenv()

CLOUDFLARE_API_TOKEN = os.getenv("CLOUDFLARE_API_TOKEN")
CLOUDFLARE_ZONE_ID = os.getenv("CLOUDFLARE_ZONE_ID")

BASE_URL = "https://api.cloudflare.com/client/v4"


def list_health_checks(zone_id: str) -> dict:
    """List configured health checks for the given zone."""
    url = f"{BASE_URL}/zones/{zone_id}/healthchecks"
    response = requests.get(
        url,
        headers={
            "Authorization": f"Bearer {CLOUDFLARE_API_TOKEN}",
            "Content-Type": "application/json",
        },
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def main() -> None:
    if not CLOUDFLARE_API_TOKEN:
        print("Error: Set CLOUDFLARE_API_TOKEN in .env")
        return
    if not CLOUDFLARE_ZONE_ID:
        print("Error: Set CLOUDFLARE_ZONE_ID in .env (zone for which to list health checks)")
        return

    try:
        data = list_health_checks(CLOUDFLARE_ZONE_ID)
    except requests.RequestException as e:
        print(f"API request failed: {e}")
        if hasattr(e, "response") and e.response is not None:
            try:
                print(e.response.json())
            except Exception:
                print(e.response.text[:500])
        return

    if not data.get("success"):
        errors = data.get("errors", [])
        print("API error:", errors if errors else data)
        return

    checks = data.get("result", [])
    if not checks:
        print("No health checks configured for this zone.")
        return

    print(f"Health checks for zone {CLOUDFLARE_ZONE_ID} ({len(checks)} total):\n")
    for h in checks:
        name = h.get("name", "—")
        addr = h.get("address", "—")
        path = h.get("path", "")
        regions = h.get("check_regions") or []
        regions_str = ", ".join(regions) if regions else "—"
        print(f"  {name}")
        print(f"    address: {addr}{path}")
        print(f"    regions: {regions_str}")
        print()


if __name__ == "__main__":
    main()
