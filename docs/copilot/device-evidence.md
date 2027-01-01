# Device evidence from endpoint tools

When a case names a host, the product can ask the organization's endpoint tools what they know about it and keep
the answer on the case. The pulls are **workflows**: they are installed, edited, enabled and watched in Workflows
like every other automation, and use the same secrets, address guard, retries and run history.

Five templates ship with the product (Workflows → Templates): **Fleet** (osquery), **CrowdStrike Falcon**,
**Microsoft Defender for Endpoint**, **SentinelOne** and **Wazuh**. An organization can also write its own: any enabled manual
workflow with a **Save device evidence** step is a device evidence workflow.

> **Not verified against live tenants.** The templates follow each vendor's published API and are tested by
> running them through the workflow engine against responses written from that documentation
> (`backend/tests/test_device_evidence.py`). Expect to adjust a filter or a key on first contact with a real
> tenant, in the workflow editor. A field that differs shows as an empty cell; a request the tool refuses shows as
> "could not be read" with the HTTP status.

## What a pull does

1. **Guard**: the asset's name is checked against the never-query list before any request.
2. **Identify**: the device is looked up by host name (by address for an IP asset). The *Device guard* step keeps
   the devices that are really that host: a short name matches its fully qualified name, a different host that
   starts with the same letters, or has the same short name in another domain, does not. None is "not found"; more
   than one is "ambiguous" and nothing is queried. The never-query list is checked again on the device the lookup
   returned, so a protected host cannot be reached through its address or another name.
3. **Read**, in a window from 24 hours before the case was detected (or opened):
   - **Fleet**: failing policies, software with known vulnerabilities, and the organization's osquery queries for
     that operating system, each as a live query on that one host (only when it is online).
   - **CrowdStrike**: the device record and the detections on it, with process, parent and network details.
   - **Defender**: the machine record, logged-on users, alerts, installed software, known vulnerabilities.
   - **SentinelOne**: the agent record, threats and installed applications.
   - **Wazuh**: the agent, its open vulnerabilities (highest score first), network ports, running processes and
     local users, as the agent's inventory last reported them (read from the indexer, not from the agent).
   No remote shell, no live-response session, no containment.
4. **Save**: the *Save device evidence* step stores the result for that asset: which tool, when, what was asked,
   what came back, and which run did it. The asset records the device's operating system. It is shown on the asset
   (Artifacts & assets), given to the copilot and AI triage as untrusted data inside the data fence, listed under
   "What I looked at", and written to the audit log.

## When it runs

- **AI triage** starts the workflows for up to two host or IP assets of the case that have no evidence from the
  last 24 hours, and waits up to 30 seconds for them so the same triage can use what they find. Later results are
  there for the next triage and for the copilot.
- **An analyst** starts them for one asset: Artifacts & assets → Pull device evidence. The panel shows that the
  workflows are running and fills in as each finishes.
- The copilot never asks a tool; it reads what is stored.

Runs are ordinary workflow runs: they are in the workflow's run history with every step's input and output.

## Setting it up (admins)

1. Workflows → Templates: install the template for each tool you use and enter its host.
2. Integrations → Secrets: add the secrets the template names, bound to the hosts it lists. They are the same
   names the alert-pull and containment workflows use:

   | Tool | Secrets | Read-only access needed |
   |---|---|---|
   | Fleet | `FLEET_API_TOKEN` | An API-only user with the Observer role |
   | CrowdStrike Falcon | `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET` | API client scopes Hosts: Read and Alerts: Read |
   | Microsoft Defender for Endpoint | `DEFENDER_CLIENT_ID`, `DEFENDER_CLIENT_SECRET` | Application permissions Machine.Read.All, Alert.Read.All, User.Read.All, Software.Read.All, Vulnerability.Read.All |
   | SentinelOne | `S1_API_TOKEN` | A service user with the Viewer role |
   | Wazuh | `WAZUH_INDEXER_PASSWORD`, `WAZUH_ROOT_CA` | An indexer user with `read` on `wazuh-states-inventory-*` and `wazuh-states-vulnerabilities-*` ([guide](../workflows/integrations/wazuh.md)) |

   A credential shared with a containment workflow also holds write access. Use a separate read-only credential
   (under another secret name, edited into the workflow) when evidence gathering must be unable to change anything.
3. Enable the workflow.
4. Settings → Device evidence: the rules every device evidence workflow obeys.

## Guardrails (Settings → Device evidence)

- **Never-query list**: hosts, or patterns such as `dc-*`, that are never asked about. Separate from the
  containment "never contain" list: a host protected from containment is still queried unless listed here. A
  refused pull is recorded on the asset and in the audit log, and the run stops.
- **Live queries per hour** per organization (default 60), since they run on production devices. Past the limit a
  pull still stores what the tool already holds and says how many queries were not run.
- **Queries per operating system**: 23 ship with the product (processes and parents, network connections,
  listening ports, logged-in users, persistence, recently installed software, and OS-specific ones). An
  organization can replace them. Each is one `SELECT` and names the operating systems it is for; the guard step
  hands a workflow only the queries for the device's operating system.

Both steps enforce these whatever the workflow looks like, including one an organization wrote itself.

## Failures

| What happens | What the workflow does |
|---|---|
| Timeout, connection error, HTTP 5xx | The step is run again, twice, after 10 and 60 seconds (the engine's retries) |
| HTTP 429 | Waits for `Retry-After` (up to 10 seconds) and asks again; a 429 that persists is retried like a timeout |
| The lookup fails (401, 403, still failing after retries) | Stored as "could not be read" for that tool, with the HTTP status only |
| One read of several fails | That section says it could not be read; the others are kept |
| A live query fails on the device | That section says so (usually a table that does not exist on that OS version); a live query is not retried |
| Long lists | Followed page by page (Fleet pages, Falcon offsets, Defender next links on the API host only, SentinelOne cursors), three pages; 50 rows are kept per section and a section that had more says so |

Stored text never includes a tool's own error message, and no credential reaches a step's output.

## Three additions to the HTTP request step

Device evidence needed them; every workflow can use them:

- `timeout`: seconds to wait for an answer (15 by default, 60 at most).
- `ca_cert`: a private root certificate (PEM text, or `{{ secrets.NAME }}` holding it) for a self-hosted tool that
  signs its own certificate, such as a Wazuh indexer. It is trusted for that request only, on top of the public
  roots; the certificate chain and host name are still checked. There is no option to skip the check.
- `on_rate_limit: "retry"`: the 429 behaviour above. Without it a 429 is returned for the workflow to branch on.
- `paginate`: follow the pages of a list. `{"mode": "page" | "offset" | "cursor" | "next_url", "items": path of the
  list, "param": query parameter, "next": path of the cursor or link, "total": path of the total, "page_size": n,
  "max_pages": n}`. The merged list is `output.all_items`; `output.pages` and `output.more_pages` say how far it
  got. Every page passes the same address guard and secret binding as the first request.

## Not built

- Identifying a device by serial number or agent ID from the alert (host name and address only).
- Trying the address when the host name finds nothing (a host asset is looked up by name, an IP asset by address).
- Tuning the time window per case.
