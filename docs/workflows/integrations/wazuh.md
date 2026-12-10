# Wazuh integrations

Both templates read from the **Wazuh indexer** (port 9200) with one read-only user. Neither talks to the Wazuh
manager API or to an agent, and neither changes anything in Wazuh.

| Template | Kind | Trigger | What it does |
|---|---|---|---|
| `wazuh-alerts-pull` | ingest | schedule `*/5 * * * *` | Wazuh alerts at or above a rule level → one pending alert each |
| `device-evidence-wazuh` | triage | manual, for a case asset | The agent's open vulnerabilities, ports, processes and users → evidence on the asset |

## Setup

1. **A read-only indexer user.** In the Wazuh dashboard: Indexer management > Security > Roles, create a role with
   the index permission `read` on `wazuh-alerts-*`, `wazuh-states-inventory-*` and `wazuh-states-vulnerabilities-*`;
   create an internal user and map it to that role.
2. **Secrets** (Settings > Integrations > Secrets), both allowed for the indexer host:
   - `WAZUH_INDEXER_PASSWORD`: that user's password.
   - `WAZUH_ROOT_CA`: the indexer's root certificate, the whole `root-ca.pem` file. It is not confidential; it is a
     secret only so the workflow steps can read it.
3. **Reach.** The indexer is usually on a private network: add its host to the organization's HTTP allowlist, and
   the server must run with `WORKFLOW_ALLOW_PRIVATE_ALLOWLIST=true` ([configuration](../../configuration.md)).
4. **Install** the template with the indexer host, port (9200) and user name; for the alerts pull also the lowest
   rule level. Dry run, then enable.

### The certificate

A Wazuh install signs its own certificates, so each HTTP step carries `"ca_cert": "{{ secrets.WAZUH_ROOT_CA }}"`.
That root is trusted for those requests only, in addition to the public roots; the chain and the host name are
still checked, so the host you enter must be a name in the indexer's certificate. If your indexer has a publicly
trusted certificate, delete the `ca_cert` line from each HTTP step and skip that secret.

## Alerts pull

`POST /wazuh-alerts-*/_search`: alerts with `timestamp` since the last successful run and `rule.level` at or above
`WAZUH_MIN_LEVEL`, oldest first.

| Alert field | From |
|---|---|
| source | `wazuh` |
| external id | the Wazuh document `_id` (a re-read alert is not created twice) |
| title | `rule.description (host)`: `predecoder.hostname` when the log names its host (syslog collected by another agent), else `agent.name` |
| severity | `rule.level`: 15 and up critical, 12 to 14 high, 7 to 11 medium, below that low (as the Wazuh dashboard groups them) |
| payload | the whole Wazuh alert |

**Limit**: one page of 500 per run. More than 500 matching alerts in five minutes are cut off, newest first to go,
so choose a level that stays under it. Install `generic-alerts-to-case` (or your own triage workflow with a
condition `source equals wazuh`) to turn the alerts into cases.

## Device evidence

Started by **Pull device evidence** on a host or IP asset of a case, and by AI triage
([how device evidence works](../../copilot/device-evidence.md)).

1. Finds the agent in `wazuh-states-inventory-system-*` by name (by `agent.host.ip` for an IP asset). A short name
   matches its fully qualified name; `ws-120` is not `ws-12`. No agent is "not found", several are "ambiguous".
2. Reads, for that agent id: `wazuh-states-vulnerabilities-*` (highest CVSS score first),
   `wazuh-states-inventory-ports-*`, `-processes-*` and `-users-*`. Up to 50 rows per section; a section says when
   there are more.

![Device evidence from Wazuh on a case asset](../../images/device-evidence.png)

What to know:

- It is the **last reported state**: the agent's inventory scan runs hourly by default. The workflow does not know
  whether the agent is connected right now.
- The inventory indices exist from **Wazuh 4.13**, the vulnerability index from 4.8. On an older version the host
  is reported as not found.
- A section the user may not read (HTTP 403) says so; the other sections are still stored.

## Verified

Run against Wazuh 4.14.11 (single-node Docker install) with one Amazon Linux agent. Windows and macOS agents write
the same indices but were not tested: a field that differs shows as an empty cell.
