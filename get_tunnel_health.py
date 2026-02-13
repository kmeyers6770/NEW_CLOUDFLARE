"""
List Magic Transit / Magic WAN tunnel health check results from Cloudflare.
Uses the GraphQL Analytics API; data is available for up to one week, up to 3 months in the past.
"""

import os
from datetime import datetime, timezone, timedelta

import requests
from dotenv import load_dotenv

load_dotenv()

CLOUDFLARE_API_TOKEN = os.getenv("CLOUDFLARE_API_TOKEN")
CLOUDFLARE_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID")
CLOUDFLARE_ANALYTICS_API_TOKEN = os.getenv("CLOUDFLARE_ANALYTICS_API_TOKEN")

GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql"

# tunnelState: 0 = down, 0.5 = degraded, 1 = healthy
STATE_LABELS = {0: "down", 0.5: "degraded", 1: "healthy"}


def get_tunnel_health(
    account_tag: str,
    datetime_start: str,
    datetime_end: str,
    limit: int = 100,
) -> dict:
    """Query tunnel health check results for the given account and time range."""
    query = """
    query GetTunnelHealthCheckResults($accountTag: string, $datetimeStart: string, $datetimeEnd: string) {
      viewer {
        accounts(filter: {accountTag: $accountTag}) {
          magicTransitTunnelHealthChecksAdaptiveGroups(
            limit: %d,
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
              edgeColoName
            }
          }
        }
      }
    }
    """ % (
        limit,
    )
    payload = {
        "query": query,
        "variables": {
            "accountTag": account_tag,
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
    return response.json()


def main() -> None:
    if not CLOUDFLARE_API_TOKEN or not CLOUDFLARE_ACCOUNT_ID:
        print("Error: Set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID in .env")
        return

    # Default: last 24 hours in UTC
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=2)
    datetime_start = start.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    datetime_end = end.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    try:
        data = get_tunnel_health(
            account_tag=CLOUDFLARE_ACCOUNT_ID,
            datetime_start=datetime_start,
            datetime_end=datetime_end,
        )
    except requests.RequestException as e:
        print(f"API request failed: {e}")
        return

    errors = data.get("errors")
    if errors:
        print("GraphQL errors:", errors)
        return

    accounts = (
        data.get("data", {})
        .get("viewer", {})
        .get("accounts")
    )
    if not accounts:
        print("No account data in response.")
        return

    groups = accounts[0].get("magicTransitTunnelHealthChecksAdaptiveGroups") or []
    if not groups:
        print("No tunnel health check results for this period.")
        return

    print(f"Tunnel health ({datetime_start} — {datetime_end}, UTC):\n")
    for g in groups:
        dims = g.get("dimensions", {})
        avg = g.get("avg", {})
        tunnel_name = dims.get("tunnelName", "—")
        colo = dims.get("edgeColoName", "—")
        state = avg.get("tunnelState")
        label = STATE_LABELS.get(state, str(state)) if state is not None else "—"
        print(f"  {tunnel_name} @ {colo}: {label}")


if __name__ == "__main__":
    main()
