# Device evidence from endpoint tools

When a case names a host, the product can ask the organization's endpoint tools what they know about it and keep
the answer on the case. Supported: **Fleet** (osquery), **CrowdStrike Falcon**, **Microsoft Defender for
Endpoint** and **SentinelOne**.

> **Not verified against live tenants.** The requests follow each vendor's published API and are tested against
> responses written from that documentation (`backend/tests/test_device_evidence.py`). Expect to adjust field
> names or filters on first contact with a real tenant; a field that differs shows up as an empty cell, a
> request the tool refuses shows up as "could not be read" on that section.

## What happens

1. **Identify the device** in each connected tool, by host name, then by address. A short name matches its fully
   qualified name; a different host that merely starts with the same letters does not. More than one match is
   reported as ambiguous and nothing is queried. The asset records the device's operating system.
2. **Pull evidence**, read-only, limited to a window from 24 hours before the case was detected (or opened):
   - **Fleet**: failing policies, software with known vulnerabilities, and the saved osquery queries for that
     operating system, each run as a live query against that one host.
   - **CrowdStrike**: the device record and the detections on it in the window, with the process, its parent and
     its network connections where the detection has them.
   - **Defender**: the machine record, logged-on users, alerts in the window, installed software and known
     vulnerabilities.
   - **SentinelOne**: the agent record, threats in the window and installed applications.
   No remote shell and no live-response session: those are response actions.
3. **Store it** as evidence for that asset: which tool, when, what was asked, what came back. It is shown on the
   asset (Artifacts & assets tab), given to the copilot and AI triage as untrusted data inside the data fence
   (command lines and file names can carry injected text), and listed under "What I looked at".

## When it runs

- **AI triage** pulls for up to two host or IP assets of the case that have no evidence from the last 24 hours.
- **An analyst** can pull for one asset at any time (Artifacts & assets → Pull device evidence).
- The copilot itself never asks a tool; it reads what is stored.

## Setting it up (admins)

Settings → Device evidence: switch a tool on and enter its host. Credentials are the same secrets the alert-pull
and containment workflows use, stored under Integrations → Secrets and bound to their hosts:

| Tool | Secrets | Read-only access needed |
|---|---|---|
| Fleet | `FLEET_API_TOKEN` (bound to your Fleet host) | An API-only user with the Observer role |
| CrowdStrike Falcon | `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET` (bound to the API host) | API client scopes Hosts: Read and Alerts: Read |
| Microsoft Defender for Endpoint | `DEFENDER_CLIENT_ID`, `DEFENDER_CLIENT_SECRET` (bound to `login.microsoftonline.com` and the API host), plus the Entra tenant ID | Application permissions Machine.Read.All, Alert.Read.All, User.Read.All, Software.Read.All, Vulnerability.Read.All |
| SentinelOne | `S1_API_TOKEN` (bound to the console host) | A service user with a Viewer role |

If the same credential also runs a containment workflow it has write scopes too; use a separate read-only
credential when you want evidence gathering to be unable to change anything by construction.

## Guardrails

- **Per-OS query sets** ship with the product (23 queries: processes and parents, network connections, listening
  ports, logged-in users, persistence, recently installed software, and OS-specific ones). An organization can
  replace them. Each query is one `SELECT` and names the operating systems it is for; it never runs on another.
- **Live queries per hour** per organization (default 60), since they run on production devices. Past the limit
  a pull still stores what the tool already holds and says how many queries were not run.
- **Never-query list**: hosts (or patterns such as `dc-*`) the product never asks about. This is separate from
  the containment "never contain" list: a host protected from containment is still queried unless listed here.
  The list is enforced on the device the tool resolves as well as on the name asked for, so a protected host
  cannot be reached through its address or another name.
- **Offline hosts**: "offline, last seen …" with what the tool already holds; no live query is sent.
- **Audit log**: every pull, with the asset, tool, result and what was asked.

## Failures

| What happens | What the product does |
|---|---|
| Timeout, connection error, HTTP 5xx | Tries again, up to three attempts, with a growing pause |
| HTTP 429 | Waits for `Retry-After` (up to 10 seconds) and tries again; a longer wait ends that tool's pull as "rate limited" |
| HTTP 401 / 403 | Not retried: "not authorised", check the credential and its read scopes |
| One read of several fails | That section says it could not be read; the others are kept |
| A live query fails on the device | That section says so (usually a table that does not exist on that OS version) |
| The pull takes too long | 45 seconds for all tools of one pull; a live query waits up to 30 seconds; what was not reached is reported |
| Long lists | Read page by page, up to five pages and 50 rows per section; a section that had more says so |

Error text never includes a tool's own message or a URL with a query, since both can carry secrets or device data.

## Not built

- Identifying a device by serial number or agent ID from the alert (host name and address only).
- Tuning the time window per case.
