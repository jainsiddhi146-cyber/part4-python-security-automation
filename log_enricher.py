import argparse
import json
import re
import ipaddress

import requests


IP_PATTERN = re.compile(
    r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
)


def is_public_ip(ip):
    """Return True when the IP is a valid public IPv4 address."""
    try:
        address = ipaddress.ip_address(ip)

        return (
            address.version == 4
            and not address.is_private
            and not address.is_loopback
            and not address.is_reserved
            and not address.is_link_local
        )

    except ValueError:
        return False


def extract_public_ips(log_file):
    """Extract and deduplicate public IPv4 addresses from a log file."""
    public_ips = set()

    with open(log_file, "r", encoding="utf-8") as file:
        for line in file:
            matches = IP_PATTERN.findall(line)

            for ip in matches:
                if is_public_ip(ip):
                    public_ips.add(ip)

    return public_ips


def enrich_ip(ip):
    """Query ip-api.com and return selected threat-intelligence fields."""
    url = f"http://ip-api.com/json/{ip}"

    try:
        response = requests.get(
            url,
            params={
                "fields": "status,message,country,isp,hosting,proxy,mobile"
            },
            timeout=5
        )

        response.raise_for_status()

        data = response.json()

        if data.get("status") != "success":
            return {
                "country": None,
                "isp": None,
                "hosting": None,
                "proxy": None,
                "mobile": None,
                "error": data.get("message", "API request failed")
            }

        return {
            "country": data.get("country"),
            "isp": data.get("isp"),
            "hosting": data.get("hosting"),
            "proxy": data.get("proxy"),
            "mobile": data.get("mobile")
        }

    except requests.exceptions.HTTPError as error:
        return {
            "error": f"HTTP error: {error}"
        }

    except requests.exceptions.RequestException as error:
        return {
            "error": f"Request error: {error}"
        }

    except (ValueError, json.JSONDecodeError):
        return {
            "error": "Invalid JSON response"
        }


def main():
    parser = argparse.ArgumentParser(
        description="Extract public IPs from logs and enrich them using ip-api.com"
    )

    parser.add_argument(
        "log_file",
        help="Path to the log file"
    )

    args = parser.parse_args()

    try:
        public_ips = extract_public_ips(args.log_file)

    except FileNotFoundError:
        print(f"Error: Log file not found: {args.log_file}")
        return

    except OSError as error:
        print(f"Error reading log file: {error}")
        return

    results = {}

    for ip in sorted(public_ips):
        results[ip] = enrich_ip(ip)

    print(json.dumps(results, indent=4))


if __name__ == "__main__":
    main()
