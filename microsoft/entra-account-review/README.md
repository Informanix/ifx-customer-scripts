# Microsoft Entra account review

`Export-EntraAccountReview.ps1` exports every current Entra user account, including
members, guests and disabled accounts. It gathers account creation dates and the
last successful sign-in to help review accounts that may no longer be used.

The script only reads data. It makes no changes to the tenant and sends nothing
to Informanix automatically. It works with any customer tenant and does not
require an existing account list or a Trend integration.

## Prerequisites

- PowerShell **7.2 or later**.
- The customer's tenant GUID, available in the Entra admin center under
  **Overview > Tenant ID**.
- Microsoft Graph authentication module:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

## Permissions

- Microsoft Graph delegated read permissions: `User.Read.All` and
  `AuditLog.Read.All`.
- Entra ID P1/P2 licensing for sign-in activity, and an appropriate reader role,
  such as **Reports Reader**.
- Customer policy may require an administrator to consent to these read
  permissions. The script does not assign roles or grant consent itself.

`-InventoryOnly` requests just `User.Read.All` and omits sign-in activity. Use it
when activity permissions or licensing are unavailable. Activity assessments
remain **unknown** in this mode.

## Run

Download the script and open a fresh PowerShell 7 session in its folder:

```powershell
./Export-EntraAccountReview.ps1 -TenantId 'CUSTOMER-TENANT-GUID'
```

Replace the placeholder with the customer's actual tenant GUID. Sign in through
Microsoft when prompted. No password, API key or token needs to be added to the
script. The script verifies the tenant and cloud before requesting users, scopes
the connection to the current process, and disconnects after collection.

Use a fresh session so this connection does not replace another task's Graph
connection.

| Option | Effect |
| --- | --- |
| `-StaleDays 90` | Change the inactivity threshold from the default 180 days |
| `-OutputRoot ./CustomerExports` | Choose the parent output directory |
| `-DeviceCode` | Use device-code sign-in |
| `-ClientId 'CUSTOMER-APP-GUID'` | Use an approved customer app registration |
| `-Environment USGov` | Choose a cloud: `Global`, `USGov`, `USGovDoD` or `China` |
| `-InventoryOnly` | Gather account inventory without sign-in activity |
| `-AdminNamePattern '<regex>'` | Customize the naming hint for admin-like accounts |

Run `Get-Help ./Export-EntraAccountReview.ps1 -Full` for parameter details.

## What it gathers

The script follows every page of the Microsoft Graph `/users` collection. There
is no enabled-status, account-type or name filter.

- Object ID, display name, user principal name and email address.
- Entra `userType` (such as Guest or Member), enabled status and creation date.
- Last successful sign-in, successful request ID, and interactive/non-interactive
  **attempt** timestamps when available.
- Hybrid sync status/timestamp and guest invitation state.
- Activity assessment, UTC cutoff and a separate admin-name hint.

Admin and service accounts represented as **user objects** are included. Deleted
users, application service principals and managed identities are not included.
Actual directory roles, role-assignable group membership, PIM eligibility and
mailbox type are not queried. `AdminNameHint` is a naming hint, not proof of
privileges or account purpose.

## How to read the assessment

All comparisons use UTC at collection start.

| Assessment | Meaning |
| --- | --- |
| Recent successful sign-in | Recorded success is newer than the cutoff |
| New account - below age threshold | Created after the cutoff, with no recent successful sign-in available |
| Inactivity threshold met - review required | Creation and recorded last successful sign-in are both at or before the cutoff |
| Unknown | Missing/invalid/inconsistent dates, no successful timestamp, or inventory-only collection |

The exact threshold boundary is included: 180 days without recorded successful
use qualifies for review when the account is also at least 180 days old.

Interactive and non-interactive **attempts can include failures**. They do not
clear an inactivity finding. A blank successful timestamp does not prove the
account was never used or is stale; Microsoft does not backfill this property
historically. Reporting delays can also affect recent activity.

Enabled status is independent of activity. An already disabled account can still
have recent successful sign-ins or meet the inactivity threshold. Check account
ownership, on-premises AD use and application dependencies before cleanup.

## Output and what to send back

Each run creates a new folder under `EntraExports` (or `-OutputRoot`), named with
the tenant GUID, UTC timestamp and a random suffix. Previous runs are preserved.

| File | Contents | Send to Informanix? |
| --- | --- | --- |
| `accounts.csv` | One row per object ID, with account details and activity assessment | Yes, after reviewing |
| `accounts.raw.json` | Returned user fields for exact identity correlation | Yes, after reviewing |
| `summary.json` | Tenant, scope, counts, pagination status and limitations | Yes |
| `accounts.partial.*` | Records retained after a collection failure | Only if asked; these are incomplete |

These files contain account names and sign-in information. Review them and send
them to your Informanix contact through your agreed secure channel. Do not commit
them to this public repository or include passwords, access tokens or sign-in
codes. Custom output folders should also remain outside version control.

CSV strings that look like formulas are apostrophe-prefixed for safe spreadsheet
viewing. Raw JSON preserves the original field values for automated comparison.

If a request fails, the script reports an error and writes
`Status=FailedIncomplete` in the summary when an output folder was created. It
does not report a partial collection as complete. An empty tenant produces JSON
and a summary without a CSV. `Status=Complete` means pagination completed; it
does not guarantee that every account has usable sign-in evidence. Directory
changes during collection can affect the snapshot.

## Validation

From this folder, run the offline tests:

```powershell
pwsh -NoProfile -File ./tests/Test-Export.ps1
```

The tests replace Graph authentication and requests with local mock responses.
They make no tenant calls. They cover date cutoffs, unknown data, all-page
collection, empty/single-user lists, disabled guests, duplicate IDs, partial
failures, tenant/scope checks, continuation-host restrictions and CSV formula
protection. Test artifacts are written to the operating system's temporary
directory. Parser validation and 30 offline checks passed in PowerShell 7.7;
live tenant execution has not yet been verified.

## References

- [Microsoft Graph: list users](https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0)
- [Microsoft Graph: sign-in activity](https://learn.microsoft.com/en-us/graph/api/resources/signinactivity?view=graph-rest-1.0)
- [Manage inactive Entra accounts](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-manage-inactive-user-accounts)
- [Graph PowerShell authentication](https://learn.microsoft.com/powershell/microsoftgraph/authentication-commands)

MIT. See the repository [LICENSE](../../LICENSE).
