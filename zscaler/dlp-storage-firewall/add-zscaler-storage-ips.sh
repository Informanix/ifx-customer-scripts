#!/usr/bin/env bash
#
# Adds the IP rules that Zscaler DLP Cloud-to-Cloud Incident Forwarding and
# Workflow Automation need to an Azure storage account.
#
# Previews by default. Nothing changes without --apply or --deny.

set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: add-zscaler-storage-ips.sh -g GROUP -n ACCOUNT -z ZIA_CLOUD -w WA_CLOUD [options]

Required:
  -g GROUP      Azure resource group
  -n ACCOUNT    Storage account name
  -z ZIA_CLOUD  ZIA cloud, for example zscalerthree.net
  -w WA_CLOUD   Workflow Automation cloud: produs1, produs2, prodeu1, prodsg1,
                prodau1, prodin1 or pocus1

Options:
  -a IPS        Extra IPv4 addresses or ranges to allow, in quotes, space separated
  --apply       Add the rules
  --deny        Add the rules, then block all other public networks
  -h, --help    Show this help
USAGE
}

fail() { echo "Error: $*" >&2; exit 1; }

group="" account="" zia_cloud="" wa_cloud="" extra="" apply=false deny=false
while [ $# -gt 0 ]; do
  case "$1" in
    -g|-n|-z|-w|-a)
      [ $# -ge 2 ] || fail "$1 needs a value"
      case "$1" in
        -g) group=$2 ;;
        -n) account=$2 ;;
        -z) zia_cloud=$2 ;;
        -w) wa_cloud=$2 ;;
        -a) extra=$2 ;;
      esac
      shift 2 ;;
    --apply) apply=true; shift ;;
    --deny) apply=true; deny=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; fail "unknown option $1" ;;
  esac
done

if [ -z "$group" ] || [ -z "$account" ] || [ -z "$zia_cloud" ] || [ -z "$wa_cloud" ]; then
  usage >&2
  fail "-g, -n, -z and -w are required"
fi
[[ $zia_cloud =~ ^[a-z0-9.-]+$ ]] || fail "invalid ZIA cloud: $zia_cloud"

# Workflow Automation NAT gateway IPs published by Zscaler, checked 2026-12-07.
# The README links to the current list.
case "$wa_cloud" in
  produs1) wa_ips="54.149.227.169 52.37.49.153 44.228.24.252" ;;
  produs2) wa_ips="35.153.234.83 18.210.79.67 34.226.175.72" ;;
  prodeu1) wa_ips="18.193.5.3 35.157.5.140 3.74.248.66" ;;
  prodsg1) wa_ips="18.138.130.185 18.140.149.197 18.143.25.73" ;;
  prodau1) wa_ips="13.238.24.253 13.239.101.197 54.153.221.167" ;;
  prodin1) wa_ips="3.7.89.58 15.207.46.214 3.108.154.179" ;;
  pocus1)  wa_ips="54.213.141.8 52.13.126.160 34.218.161.85" ;;
  *) fail "unknown Workflow Automation cloud: $wa_cloud" ;;
esac

hubs_json=$(curl -fsS "https://config.zscaler.com/api/$zia_cloud/hubs/cidr/json/required") ||
  fail "could not download the Hub IP list for $zia_cloud"

# Azure storage rules here are IPv4 only and do not accept /31 or /32 prefixes.
rules=$(printf '%s' "$hubs_json" | python3 -c '
import ipaddress, json, sys
try:
    hubs = [p for p in json.load(sys.stdin)["hubPrefixes"] if ":" not in p]
    if not hubs:
        raise ValueError("the Hub IP list has no IPv4 ranges")
    nets = [ipaddress.IPv4Network(p) for p in hubs + sys.argv[1:]]
    if any(n.prefixlen == 0 for n in nets):
        raise ValueError("refusing to allow 0.0.0.0/0")
except (KeyError, TypeError, ValueError) as error:
    sys.exit(f"Error: invalid IP list: {error}")
for n in ipaddress.collapse_addresses(nets):
    print(*(n if n.prefixlen >= 31 else [n]), sep="\n")
' $wa_ips $extra)

mapfile -t ips <<< "$rules"
printf '%s\n' "${ips[@]}"
echo
echo "${#ips[@]} rules for storage account $account"

if ! $apply; then
  echo "Preview only. Run again with --apply to add them."
  exit 0
fi

az storage account network-rule add -g "$group" --account-name "$account" \
  --ip-address "${ips[@]}" -o none
echo "IP rules now on the account:"
az storage account network-rule list -g "$group" --account-name "$account" \
  --query "length(ipRules)" -o tsv

if $deny; then
  az storage account update -g "$group" -n "$account" --default-action Deny -o none
  echo "Default action set to Deny. Only allowed networks can reach the data."
else
  echo "Default action not changed. The rules have no effect until it is Deny."
fi
