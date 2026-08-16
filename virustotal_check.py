import argparse
import json
import os
from datetime import datetime, timezone

import requests
from dotenv import load_dotenv


VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
MOCK_FILE = "mock_data/virustotal_sample.json"


def parse_vt_response(ip_address, data):
    """Extract required fields from a VirusTotal API response."""

    attributes = data["data"]["attributes"]

    analysis_stats = attributes.get(
        "last_analysis_stats",
        {}
    )

    timestamp = attributes.get("last_analysis_date")

    if timestamp:
        last_analysis_date = datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        last_analysis_date = "Not available"

    return {
        "ip": ip_address,
        "malicious": analysis_stats.get("malicious", 0),
        "harmless": analysis_stats.get("harmless", 0),
        "last_analysis_date": last_analysis_date
    }


def check_ip_live(ip_address):
    """Query VirusTotal using the API."""

    load_dotenv()

    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        print("Error: VT_API_KEY is not configured.")
        return None

    headers = {
        "x-apikey": api_key
    }

    try:
        response = requests.get(
            VT_URL + ip_address,
            headers=headers,
            timeout=10
        )

        response.raise_for_status()

        data = response.json()

        return parse_vt_response(
            ip_address,
            data
        )

    except requests.exceptions.HTTPError as error:
        if response.status_code == 401:
            print(
                f"{ip_address}: Invalid VirusTotal API key."
            )
        elif response.status_code == 404:
            print(
                f"{ip_address}: IP address not found."
            )
        elif response.status_code == 429:
            print(
                f"{ip_address}: VirusTotal rate limit exceeded."
            )
        else:
            print(
                f"{ip_address}: HTTP error "
                f"{response.status_code}: {error}"
            )

    except requests.exceptions.RequestException as error:
        print(
            f"{ip_address}: Network/API request failed: {error}"
        )

    except (ValueError, KeyError, TypeError) as error:
        print(
            f"{ip_address}: Invalid JSON/API response: {error}"
        )

    return None


def check_ip_mock(ip_address):
    """Use a saved sample response for offline testing."""

    try:
        with open(MOCK_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)

        return parse_vt_response(
            ip_address,
            data
        )

    except (OSError, ValueError, KeyError, TypeError) as error:
        print(
            f"{ip_address}: Mock response error: {error}"
        )
        return None


def main():
    parser = argparse.ArgumentParser(
        description="VirusTotal IP enrichment"
    )

    parser.add_argument(
        "ips",
        nargs="+",
        help="IP addresses to check"
    )

    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use saved offline VirusTotal response"
    )

    args = parser.parse_args()

    print("VirusTotal IP Enrichment")
    print("=" * 60)

    for ip_address in args.ips:

        if args.mock:
            result = check_ip_mock(ip_address)
        else:
            result = check_ip_live(ip_address)

        if result:
            print(f"\nIP Address: {result['ip']}")
            print(
                f"Malicious detections: "
                f"{result['malicious']}"
            )
            print(
                f"Harmless detections: "
                f"{result['harmless']}"
            )
            print(
                f"Last analysis date: "
                f"{result['last_analysis_date']}"
            )


if __name__ == "__main__":
    main()
