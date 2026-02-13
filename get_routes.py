


import os
from cloudflare import Cloudflare
from pathlib import Path
from typing import Any, Dict, Tuple

from dotenv import load_dotenv
load_dotenv()

CLOUDFLARE_API_TOKEN = os.getenv("CLOUDFLARE_API_TOKEN")
CLOUDFLARE_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID")

# It is recommended to set your API token and Account ID as environment variables
# export CLOUDFLARE_API_TOKEN="your_api_token"
# export CLOUDFLARE_ACCOUNT_ID="your_account_id"

# Initialize the Cloudflare client
# The client automatically picks up the API token from the environment variable
client = Cloudflare(
    api_token=CLOUDFLARE_API_TOKEN
)

# Get the account ID from environment variables
ACCOUNT_ID = CLOUDFLARE_ACCOUNT_ID

if not ACCOUNT_ID:
    print("Error: CLOUDFLARE_ACCOUNT_ID environment variable not set.")
    exit()

try:
    # Call the list method for magic transit routes
    # The API resource for Magic WAN routes is under `magic_transit.routes`
    routes_page = client.magic_transit.routes.list(account_id=CLOUDFLARE_ACCOUNT_ID)

    # The result is paginated, the 'result' attribute contains the list of routes
    dict_routes = routes_page.model_dump()
    
    if dict_routes:
        print(f"Found {len(dict_routes['routes'])} Magic WAN routes:")
        for route in dict_routes['routes']:
            print(f"* Prefix: {route['prefix']}, Next Hop: {route['nexthop']}, Priority: {route['priority']}, Description: {route['description']}")
    else:
        print("No Magic WAN routes found for this account.")

except Exception as e:
    print(f"An error occurred: {e}")


