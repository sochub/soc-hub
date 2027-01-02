# Wazuh integrations

The templates read from the **Wazuh indexer** (port 9200) with one read-only user. None talks to the Wazuh
manager API or to an agent, and none changes anything in Wazuh.

| Template | Kind | Trigger | What it does |
|---|---|---|---|
| `wazuh-alerts-pull` | ingest | schedule `*/5 * * * *` | Wazuh 4.x alerts at or above a rule level → one pending alert each |
| `wazuh5-findings-pull` | ingest | schedule `*/5 * * * *` | Wazuh 5.x findings at or above a rule level → one pending alert each ([below](#wazuh-5-findings-pull)) |
| `device-evidence-wazuh` | triage | manual, for a case asset | Wazuh 4.13 to 4.x: the agent's open vulnerabilities, ports, processes and users → evidence on the asset |
| `device-evidence-wazuh5` | triage | manual, for a case asset | The same for Wazuh 5.x ([below](#wazuh-5-device-evidence)) |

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

## Wazuh 5 findings pull

Wazuh 5 has no `wazuh-alerts-*`: detections are **findings** in the data streams `wazuh-findings-v5-<category>`, with
levels as words. `wazuh-alerts-pull` finds nothing there; use `wazuh5-findings-pull`. Setup as above, with these
differences:

- **Role**: `read` on `wazuh-findings-v5-*` and `.ds-wazuh-findings-v5-*` (the data streams' backing indices).
- **Reach**: Wazuh 5 binds the indexer to `127.0.0.1`. Add the server's LAN address to `network.host` in
  `/etc/wazuh-indexer/opensearch.yml` and open 9200 to the soc-hub server only.
- **Host name**: the allowlist takes DNS names, not IP addresses, and the certificate's host name is checked. The
  indexer certificate of a Wazuh 5 install names the node and its IP address; if it has no DNS name you can resolve,
  reissue it with one from the indexer's own CA (`/etc/wazuh-indexer/ca/`), same key and subject (the subject is in
  `plugins.security.nodes_dn`). A host name without DNS can be given to the `worker` service with `extra_hosts`.
- **Root certificate**: `/etc/wazuh-indexer/certs/root-ca.pem`. Pasted into the one-line secret field it loses its
  line breaks; the HTTP step rebuilds them.

`POST /wazuh-findings-v5-*/_search?size=100`: findings with `@timestamp` since the last successful run and
`wazuh.rule.level` at or above `WAZUH_MIN_LEVEL` (`informational`, `low`, `medium`, `high`, `critical`; anything
else means `medium`), oldest first, paged with `from` (5 pages).

| Alert field | From |
|---|---|
| source | `wazuh` |
| external id | the Wazuh document `_id` |
| title | `wazuh.rule.title (agent)`: `wazuh.agent.name`, else `host.name`, else `host.hostname` |
| severity | `wazuh.rule.level`; `informational` becomes info |
| payload | the finding without `event.original` and the agent's host inventory (pages stay under the 1 MB answer limit), plus `wazuh_url`: the finding in the Wazuh dashboard (`https://WAZUH_DASHBOARD_HOST/app/discover#/doc/wazuh-findings-v5*/<index>?id=<id>`) |

**Limit**: 500 findings per run. When more matched, the first 500 are created and one high alert *Wazuh findings
pull incomplete* says how many matched since when; the rest stays in Wazuh. That alert is only for the cap: when
a page fails (the first or a later one) the run fails, nothing is created, and the next run reads the window again. Vulnerability detection findings
(`wazuh.integration.name: wazuh-vd`) come in at their CVE severity and can be many after a scan; exclude them in the
query (`must_not`) if they are handled elsewhere.

Verified against Wazuh 5.0.0 (single-node install) with a Windows Server 2025 agent.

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
  is reported as not found, and so it is on **Wazuh 5**, where the fields have other names: use
  `device-evidence-wazuh5` there.
- A section the user may not read (HTTP 403) says so; the other sections are still stored.

## Wazuh 5 device evidence

`device-evidence-wazuh5` stores the same four sections. Setup as for the [findings pull](#wazuh-5-findings-pull)
(reach, host name, root certificate, same two secrets), with this role: `read` on `wazuh-states-inventory-*` and
`wazuh-states-vulnerabilities*`. What differs from the 4.x template:

- The agent is looked up by name in `wazuh-states-inventory-system` and `-hardware`: Wazuh 5 holds the first one back
  until its vulnerability feed is loaded, which takes a while on a new install.
- The agent is under `wazuh.agent` in every document. Inventory documents do not carry its address, so an IP asset
  is looked up in `wazuh-states-inventory-networks`: the agent that has the address on an interface.
- Everything is read for the agent id **and** `wazuh.cluster.name`. Clusters that share an indexer write to the same
  indices, and each has its own agent 001. An agent name or address found in two clusters is "ambiguous".
- Local users come most recent sign-in first, with their last sign-in and whether they are in sudoers (`roles`).
- A vulnerability with severity `-` and score `-1` is one Wazuh has no score for yet. When none is reported, the section
  says that this is also the answer while the vulnerability scan is off or has not run.
- The evidence is stored under the tool name **Wazuh 5**. While you move from 4.x to 5 both templates can be enabled,
  and the asset shows both answers.

## Verified

The Wazuh 5 device evidence was run against Wazuh 5.0.0 (the official indexer, manager and agent images) with two
Amazon Linux agents; its vulnerabilities section against OpenSearch 3 with the index mappings of Wazuh 5.0.0.

The 4.x templates were run against Wazuh 4.14.11 (single-node Docker install) with one Amazon Linux agent. Windows
and macOS agents write the same indices but were not tested: a field that differs shows as an empty cell.
