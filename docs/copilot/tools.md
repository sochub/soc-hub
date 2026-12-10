# Copilot tools

Tools let the copilot answer a question from a system outside SOC Hub: "what are the last 10 days of sign-ins
for ana?", "which hosts did this account log on to?". SOC Hub does not hold those events (it is case management,
not a SIEM), so the copilot fetches them when asked and answers from the rows.

## Connecting a system

**Settings > Copilot > Copilot tools** (admins). Fill in the host and a read-only credential, tick **Connected**, save.
The tools of every connected system are then available in every case chat; nothing else to install. Secrets are
stored encrypted and never shown again.

![Settings > Copilot > Copilot tools: Splunk connected](../images/settings-copilot-tools.png)

| System | Tool | Runs by itself |
|---|---|---|
| Splunk | Sign-ins of a user (`tag=authentication user="<user>"`, last N days) | yes |
| Splunk | Search (an SPL search the copilot writes) | asks first |
| CrowdStrike Next-Gen SIEM | Logons of a user (`UserLogon` events) | yes |
| CrowdStrike Next-Gen SIEM | Search (a query the copilot writes) | asks first |
| Wazuh | Sign-ins of a user (authentication alerts for that user) | yes |
| Wazuh | Alerts on a host (by agent name and minimum rule level) | yes |
| Wazuh | Search alerts (a Lucene query the copilot writes) | asks first |
| Databricks | SQL statement (the copilot writes it; tell it your tables in the settings) | asks first |

Wazuh was run against a local Wazuh 4.14 (indexer and manager in Docker, certificates from its own tool). The others have not been run
against a live tenant: they are written from each vendor's published API
(Splunk `POST /services/search/jobs` oneshot; Falcon `/humio/api/v1/repositories/<repo>/queryjobs`; Databricks
`POST /api/2.0/sql/statements`).

Wazuh connects to the **indexer** (port 9200, `wazuh-alerts-*`), not the manager API, with an indexer user that
can only read that index. A Wazuh indexer usually has a certificate from its own authority: paste that root
certificate (`root-ca.pem`) in the settings and the host name as the certificate names it. Verification is never
turned off. An indexer on a private address also needs the host in the organization's outbound allowlist
(Integrations), and the deployment to allow private allowlisted hosts (`WORKFLOW_ALLOW_PRIVATE_ALLOWLIST`).

## How the copilot uses them

1. The connected tools are listed in the copilot's context, so it can say what it is able to look up.
2. When a message asks for outside data (sign-ins, logs, events, a search, or it names the system), the model is
   asked, in a separate call with a JSON answer, which tool fits and with which inputs.
3. **Plain inputs** (a name, a number of days): the tool runs at once, its rows go into the prompt, and the
   copilot answers. Under the answer the application adds which tool the data came from and the first rows.
4. **A free-form query**: nothing runs. The chat shows a **Run tool** card with the query; the analyst can edit
   it, and on Confirm it runs and the answer is posted in the chat.

| A lookup that ran by itself | A query waiting for Confirm |
|---|---|
| ![The answer with the tool's rows under it](../images/copilot-tools.png) | ![Run tool card](../images/copilot-run-tool.png) |

Only analysts and admins make tools run; a viewer's question is answered from the case alone. In the shared case
chat everyone sees the question, the card and the answer. Every run is in the audit log (`copilot_tool` / `run`)
with who asked, the tool, the inputs sent and the row count or the error.

## Inputs are the safety boundary

The model fills the inputs, and text it read in the case may have been planted by an attacker. So:

- `text`: letters, digits, spaces and `. _ @ : + - /` only (200 characters). It cannot close the quotes the
  tool puts it in, so it cannot change the query.
- `number`: a whole number held within the tool's minimum and maximum.
- `query`: free text. A tool with a query input **always** asks the analyst first.

What keeps a confirmed query read-only is the credential: a Splunk role without delete or output commands, a Wazuh
indexer user with a read-only role, a Falcon client with the NGSIEM scope only, a Databricks principal with SELECT only.

Requests go through the same guarded sender as workflow HTTP steps (the organization's outbound address rules,
no redirects, a size cap, and no credential or full URL in an error).

## Limits

At most 200 rows, 20 columns and 300 characters a cell are kept; the model reads the first 40 rows (about 6,000
characters) and is told when that is not all of them. One tool per message. 60 runs an hour per organization.
Splunk searches are finalized after 50 seconds, a Next-Gen SIEM search is waited on for 50, a Databricks
statement is cancelled after 30. Tools work in a case chat, not yet in the general copilot.

## Adding a tool

Tools are code: one async function and one entry in `TOOLS` in `backend/app/services/copilot_tools.py`
(name, description, inputs); a new system is one entry in `SYSTEMS`, and the settings page draws itself from it.
