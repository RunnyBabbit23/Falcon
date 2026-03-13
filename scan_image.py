"""
CrowdStrike Falcon - Container Image Scanner
Scans a container image for vulnerabilities before deploying to Azure.
Configured for US-GOV-1 cloud.
"""

import os
import sys
import argparse
from dotenv import load_dotenv
from falconpy import ContainerImages, ContainerVulnerabilities

load_dotenv()

FALCON_CLOUD = "usgov1"  # US-GOV-1


def get_clients():
    client_id = os.environ.get("FALCON_CLIENT_ID")
    client_secret = os.environ.get("FALCON_CLIENT_SECRET")

    if not client_id or not client_secret:
        print("ERROR: FALCON_CLIENT_ID and FALCON_CLIENT_SECRET must be set in .env")
        sys.exit(1)

    images = ContainerImages(
        client_id=client_id,
        client_secret=client_secret,
        cloud=FALCON_CLOUD
    )
    vulns = ContainerVulnerabilities(
        client_id=client_id,
        client_secret=client_secret,
        cloud=FALCON_CLOUD
    )
    return images, vulns


def scan_image(registry: str, repository: str, tag: str, fail_on: str = "critical"):
    """
    Query Falcon for image assessment results and gate on severity.

    fail_on: "critical" | "high" | "none"
    """
    images_api, vulns_api = get_clients()

    filter_str = f"registry:'{registry}'+repository:'{repository}'+latest_tag:'{tag}'"
    print(f"\nQuerying Falcon for: {registry}/{repository}:{tag}")

    response = images_api.read_combined_images_export(filter=filter_str)

    if response["status_code"] != 200:
        print(f"ERROR: API returned {response['status_code']}")
        print(response["body"])
        sys.exit(1)

    resources = response["body"].get("resources") or []
    if not resources:
        print("WARNING: No assessment found for this image.")
        print("  Ensure your ACR is connected in Falcon Console → Cloud Security → Container Registries")
        sys.exit(1)

    image = resources[0]
    crit  = image.get("critical_severity_vulnerabilities_count", 0)
    high  = image.get("high_severity_vulnerabilities_count", 0)
    med   = image.get("medium_severity_vulnerabilities_count", 0)
    low   = image.get("low_severity_vulnerabilities_count", 0)
    policy_status = image.get("policy_status", "unknown")

    print(f"\n{'='*50}")
    print(f"  Image      : {registry}/{repository}:{tag}")
    print(f"  Policy     : {policy_status}")
    print(f"  Critical   : {crit}")
    print(f"  High       : {high}")
    print(f"  Medium     : {med}")
    print(f"  Low        : {low}")
    print(f"{'='*50}\n")

    if fail_on == "critical" and crit > 0:
        print("BLOCKED: Critical vulnerabilities found. Deployment halted.")
        sys.exit(1)
    elif fail_on == "high" and (crit > 0 or high > 0):
        print("BLOCKED: Critical or High vulnerabilities found. Deployment halted.")
        sys.exit(1)

    print("APPROVED: Image cleared for deployment to Azure.")


def verify_auth():
    """Quick connectivity check — prints auth status and exits."""
    images_api, _ = get_clients()
    response = images_api.read_combined_images_export(limit=1)
    code = response["status_code"]
    print(f"Auth status: {code} ({'OK' if code == 200 else 'FAILED'})")
    if code != 200:
        sys.exit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Scan a container image with CrowdStrike Falcon")
    subparsers = parser.add_subparsers(dest="command")

    # verify-auth subcommand
    subparsers.add_parser("verify-auth", help="Test API credentials")

    # scan subcommand
    scan_parser = subparsers.add_parser("scan", help="Scan an image")
    scan_parser.add_argument("--registry",   required=True, help="e.g. myacr.azurecr.io")
    scan_parser.add_argument("--repository", required=True, help="e.g. myapp")
    scan_parser.add_argument("--tag",        required=True, help="e.g. v1.0.0")
    scan_parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "none"],
        default="critical",
        help="Severity threshold that blocks deployment (default: critical)"
    )

    args = parser.parse_args()

    if args.command == "verify-auth":
        verify_auth()
    elif args.command == "scan":
        scan_image(args.registry, args.repository, args.tag, args.fail_on)
    else:
        parser.print_help()
