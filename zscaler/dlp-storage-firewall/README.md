# Azure storage firewall rules for Zscaler DLP

`add-zscaler-storage-ips.sh` adds the IP rules an Azure storage account needs to
receive Zscaler DLP incidents through Cloud-to-Cloud Incident Forwarding and to be
read by Zscaler Workflow Automation.

**This script changes the storage account's network settings** when run with
`--apply` or `--deny`. Without them it only prints the rules it would add. It does
not read or change the stored files, and sends nothing to Informanix.

## Prerequisites

- Azure Cloud Shell in Bash mode, or Bash 4 or later with the Azure CLI, `curl`
  and `python3`.
- The storage account already exists.
- The customer's ZIA cloud, and their Workflow Automation cloud. The admin login
  URL shows the latter: `app.us1.zsworkflow.net` is `produs1`.

## Permissions

An Azure role that can update the storage account, such as **Storage Account
Contributor**.

## Run

Preview the rules:

```bash
./add-zscaler-storage-ips.sh -g my-resource-group -n mystorageaccount \
  -z zscalerthree.net -w produs1
```

Run it again with `--apply` to add them. The rules have no effect until the
account's default action is Deny; `--deny` adds the rules and then sets that.

| Option | Effect |
| --- | --- |
| `-a "198.51.100.10 203.0.113.0/24"` | Also allow these addresses, such as DLP admins' egress IPs |
| `--apply` | Add the rules |
| `--deny` | Add the rules, then block all other public networks |

Before using `--deny`, check what else uses the storage account. Anything outside
the allowed networks loses access, including the Azure portal's view of the files.

## What it adds

- Zscaler's **required** Hub IP ranges for the ZIA cloud, downloaded on each run.
- The three Workflow Automation addresses for the chosen cloud. These are stored in
  the script and were checked on 2026-12-07. Compare them with Zscaler's
  [current list](https://help.zscaler.com/downloads/workflow-automation/data-protection/setup/integrations/configuring-dlp-application-integration-using-azure/Workflow-Automation-NAT-Gateway-IPs.txt)
  before you run it.
- Any addresses given with `-a`.

IPv6 ranges are skipped and overlapping ranges are merged. The script never removes
rules, so ranges Zscaler retires must be removed by hand.

## Testing status

Checked offline with sample data and a mock Azure CLI. It has not yet been verified
against a live storage account.

## References

- [Zscaler Hub IP addresses](https://config.zscaler.com/zscaler.net/hubs)
- [Workflow Automation: DLP integration using Azure](https://help.zscaler.com/workflow-automation/configuring-dlp-application-integration-using-azure)
- [Azure Storage firewall limitations](https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security-limitations)

MIT. See the repository [LICENSE](../../LICENSE).
