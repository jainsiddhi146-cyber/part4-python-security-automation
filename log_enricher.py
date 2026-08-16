import argparse
import json
import os
import re

import requests
from dotenv import load_dotenv


IP_API_URL = "http://ip-api.com/json/"
VT_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/"

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)


def is_private_ip(ip_address):
    """Check whether an IPv4 address belongs to a private range."""

    octets = list(map(int, ip_address.split(".")))

    if octets[0] == 10:
        return True

    if octets[0] == 172 and 16 <= octets[1] <= 31:
        return True

    if octets[0] == 192 and octets[1] == 168:
        return True

    return False


def extract_public_ips(log_file):
    """Extract unique public IPv4 addresses from the log."""

    public_ips = set()

    with open(log_file, "r", encoding="utf-8") as file:
        for line in file:
            matches = IP_PATTERN.findall(line)

            for ip_address in matches:
                octets = list(map(int, ip_address.split(".")))

                if any(octet > 255 for octet in octets):
                    continue

                if not is_private_ip(ip_address):
                    public_ips.add(ip_address)

    return public_ips


def enrich_ip_api(ip_address):
    """Enrich an IP address using ip-api.com."""

    try:
        response = requests.get(
            IP_API_URL + ip_address +
            "?fields=status,country,isp,hosting,proxy,mobile",
            timeout=10
        )

        response.raise_for_status()

        data = response.json()

        return {
            "country": data.get("country"),
            "isp": data.get("isp"),
            "hosting": data.get("hosting"),
            "proxy": data.get("proxy"),
            "mobile": data.get("mobile")
        }

    except requests.exceptions.RequestException as error:
        return {
            "error": f"ip-api request failed: {error}"
        }

    except (ValueError, TypeError) as error:
        return {
            "error": f"ip-api JSON parsing failed: {error}"
        }


def enrich_virustotal(ip_address):
    """Enrich an IP address using VirusTotal API v3."""

    load_dotenv()

    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        return {
            "error": "VT_API_KEY is not configured"
        }

    headers = {
        "x-apikey": api_key
    }

    try:
        response = requests.get(
            VT_API_URL + ip_address,
            headers=headers,
            timeout=10
        )

        response.raise_for_status()

        data = response.json()

        attributes = data["data"]["attributes"]

        stats = attributes.get(
            "last_analysis_stats",
            {}
        )

        return {
            "malicious": stats.get("malicious", 0),
            "harmless": stats.get("harmless", 0),
            "last_analysis_date": attributes.get(
                "last_analysis_date"
            )
        }

    except requests.exceptions.HTTPError:
        if response.status_code == 401:
            message = "Invalid VirusTotal API key"
        elif response.status_code == 404:
            message = "IP address not found in VirusTotal"
        elif response.status_code == 429:
            message = "VirusTotal rate limit exceeded"
        else:
            message = (
                f"VirusTotal HTTP error "
                f"{response.status_code}"
            )

        return {
            "error": message
        }

    except requests.exceptions.RequestException as error:
        return {
            "error": f"VirusTotal request failed: {error}"
        }

    except (ValueError, KeyError, TypeError) as error:
        return {
            "error": f"VirusTotal JSON parsing failed: {error}"
        }


def main():
    parser = argparse.ArgumentParser(
        description="Log parser with threat intelligence enrichment"
    )

    parser.add_argument(
        "log_file",
        help="Path to the firewall/syslog file"
    )

    args = parser.parse_args()

    public_ips = extract_public_ips(args.log_file)

    results = {}

    for ip_address in sorted(public_ips):
        results[ip_address] = {
            "ip_api": enrich_ip_api(ip_address),
            "virustotal": enrich_virustotal(ip_address)
        }

    print(
        json.dumps(
            results,
            indent=4
        )
    )


if __name__ == "__main__":
    main()
