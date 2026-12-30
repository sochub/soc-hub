# Features

SOC Hub is **case management for security incidents**: the place where people triage, investigate, respond to and
report on incidents. It is **not a SIEM** and doesn't replace one: it doesn't collect or store logs, search events or
run detection rules. Alerts from your SIEM, EDR, email security and other tools come in through webhooks or scheduled
pull workflows, and the work on them happens here.

## Case closure details

Two optional facts on a case, asked for when it is resolved or closed and editable later. They never block a
close. How the case was found is not asked again: it is the case's **Source**, set when the case is created (user
reported, SIEM, email, phone, threat hunt, third party, other, or the name of the integration that made it).

- **Root cause**: picked from the organization's list, with free-text details. Admins edit the list under
  Settings → Closure details; a case keeps the root cause it already has when the list changes.
- **Avoidable**: yes, no or unknown, with what would have prevented it.

Where they appear: the close dialogs (case page and board), Edit case, the case page of a resolved or closed case,
the incident report PDF, `PUT /api/v1/cases/{id}`, the `update_case` and `get_case` MCP tools, and the audit log
(every change, with the old and new value). The case list filters on `source`, `root_cause` and `avoidable`
(`not_set` finds cases still missing a root cause or an avoidable answer). The choices come from `GET /api/v1/cases/closure-options`.

## Reports

**Reports** in the sidebar holds pages you put together yourself from widgets: figures, charts and tables about
cases and alerts, for a period you choose, on screen and as a PDF with the organization's report branding.
Everyone in the organization can open a report and export it; admins create, edit and delete them.

**Building one.** *New report* opens an empty page in edit mode, and *Use this template* starts from the built-in
**Leadership report**. In edit mode the widget list is on the left: drag a widget onto the page (or click it to add
it at the end), drag widgets to reorder them (the arrows do the same from the keyboard), switch each between half
and full width, open its settings, or remove it. Nothing changes for other people until you **Save**.

**Period.** Last month, this month, last or this quarter, the last 7 or 30 days, or custom dates (whole UTC days).
Figures are shown next to the period of the same length before it. The period chosen is saved with the report.

| Widgets | What they show |
|---|---|
| Outcomes | Median detected to contained and detected to recovered, avoidable rate, found proactively, false positive rate, SLA met, top root causes (a **repeat** is a root cause on more than one case), how incidents were found, **ATT&CK matrix** and **ATT&CK techniques** (below) |
| Cases | Opened, closed, open backlog, time to acknowledge and to resolve, opened against closed over time, by severity, by outcome, backlog by age |
| Alerts | Received, over time, by source, by severity, noisiest detections and devices, suppression rules that matched |
| Custom | **Trend**: one figure over the last 2 to 12 periods of the same length. **Custom chart**: cases or alerts counted by a field you pick (status, severity, source, outcome, root cause, avoidable, device, or by day, week or month), as bars or a pie, with optional filters. **Custom table**: a list of cases or alerts with the columns you pick, up to 50 rows |
| Layout | Heading, text, divider |

**ATT&CK widgets.** The matrix shows the twelve ATT&CK tactics in order, each with the number of cases it was seen
in and the techniques recorded under it; the darker the cell, the more cases. The techniques widget ranks them:
cases, median time from detected to contained, whether any of the cases was marked avoidable. A click on a cell
or a count lists the cases behind it. Both are part of the Leadership report template.

- They show what was **seen in our cases**: what analysts recorded on investigation events (the event's category is
  the tactic, its technique the technique). It is not a measure of what you can detect.
- A case counts when one of its events with that tactic or technique is dated in the period.
- **Matched briefs** counts the security briefs published in the period that match one of your observables and
  mention the technique. A brief names no technique itself, so its title and summary are compared with the
  keywords of the built-in reference: read it as "worth a look", not as a classification. A technique only briefs
  mention is shown with a dashed border. The count is empty when brief matching is off for the organization.

How the outcome figures are counted:

- **Detected to contained / recovered**: median over cases whose *contained* / *recovered* milestone falls in the
  period and that have a *detected* time at or before it.
- **Avoidable**: cases answered *yes*, out of cases answered *yes* or *no*. *Unknown* and unanswered are shown
  beside it, not counted.
- **Found proactively**: cases closed in the period whose **Source** is threat hunt or security brief.
- **False positives**: out of cases closed with an outcome other than *unknown*.
- **SLA met**: cases closed in the period without a response or resolution SLA breach.

An outcome figure opens the list of cases behind it, and rows of a custom table link to the case or alert. No
widget ranks analysts. The figures depend on what people record: the incident milestones on a case and its
[closure details](#case-closure-details). The custom widgets read a fixed list of fields; they cannot run a query
of their own.

API: `GET/POST /api/v1/reports/`, `GET/PUT/DELETE /api/v1/reports/{id}`, `GET /api/v1/reports/widgets` (the
catalog and templates), `POST /api/v1/reports/data` (the data of a set of widgets for a period),
`GET /api/v1/reports/cases?metric=` and `GET /api/v1/reports/{id}/pdf`. The leadership figures alone are also at
`GET /api/v1/stats/leadership-report` (admins). Open post-incident actions will become a widget when that feature
exists.

## Investigation checklists

A short list of questions per incident type that should be answered before a verdict means much. Built-in lists:
phishing, stolen credentials, malware, data exposure, suspicious cloud activity and vulnerability exploitation.
Admins edit them, or add their own types, under Settings → Copilot (plain text: `## Name`, `keywords: a, b`,
one `- question` per line; the keywords decide which cases a list applies to).

- **AI triage** answers the checklist of the case's type first, from the case's description, notes, events and
  indicators. Each answer must come with the words of the case it rests on, and the application checks that those
  words are really there: an answer without evidence found in the case is shown as unknown. The triage panel lists
  each answered question with its evidence (a link to the note when it came from one), the unanswered ones under
  "What to check next", and a confidence from how many were answered (all: high; half or more: medium; fewer:
  low). The severity and next steps are then proposed with the unknowns in view.
- **Without AI**: on a case's Tasks tab, **Add checklist** adds the questions as identification tasks (never
  twice). The list that fits the case is marked.

## Cases & investigation

Create and work security cases with severity/status, tags, a description, attached **artifacts**, **assets** and
**IOCs**, and an **audit trail**. A case has these tabs:

- **Activity**: the incident glance on top, then the case's alerts and one chronological feed of everything: investigation events (what
  happened, dated when it happened, with an ATT&CK category), notes and comments (@mentions, guest sharing, edit),
  ticket comments and status, containment, and system changes. **Add note** (stamped now) and **Add event** (dated
  when it happened; the category picker explains each category). An event can also carry an **ATT&CK technique**
  (such as `T1566.002`): pick one from the built-in reference, type any valid id, or press **Suggest** to have it
  read from the event's title and text. Filter by **All / Story / Notes & changes**, by text (`category:`,
  `technique:`, `tag:`, `artifact:`…) or **Pinned**; export to CSV; **Suggest** drafts events from alerts and notes,
  each with a technique when the text shows one.
  Above the feed, **Alerts** lists the alerts promoted into the case, newest first: severity, title, source and time.
  It starts with the latest five; **Show all** opens the rest. Open an alert for its key values and the raw payload. When
  the product that raised it sends a link, **Open in CrowdStrike** (or Defender, Sentinel, Wazuh, GitHub, Cloudflare,
  Google Admin, Proofpoint…) opens the original in a new tab. The link is only taken from the field that product
  documents for it and, for cloud products, only when it points at the product's own site; any other URL in a payload
  stays plain text, since it may be the attacker's.
- **Tasks**: phase-grouped playbook tasks. Each task can optionally be **assigned** to an analyst or admin (they are
  notified and follow the case; reassign or set it back to *Unassigned* any time). A task can link a workflow:
  **Run** starts it on the case, and a workflow's *Complete task* step records the outcome on the task
  (colour-coded) and ticks it. Deleting a task asks first.
- **Artifacts & assets**: one **Add** dialog asks which you're adding: an **artifact** (evidence of the attacker: IP,
  domain, hash…, enrichable, promotable to an IOC) or an **asset** (a host, account or service of yours, with its
  compromise status). The **Containment** list shows what automations contained, refused or released.
- **Evidence**, **Guests**, **Report**, **Automation**, **Audit**, and **Network**: the investigation graph limited to
  this case and whatever its artifacts and IOCs connect to (two hops).

The case header shows the SLA, AI triage, the Slack war room and the **owner**: analysts and admins reassign the case
from the owner picker (or set it to *Unassigned*); the new owner is notified.

Every new note or comment on a case with a war room is also posted there as a card (author and the start of the
text), so the channel follows the investigation without opening the case. When the war room has SOC-bot listening on, indicators and milestone times it spots in the channel appear above the
tabs as suggestions: **Add to case** / **Set milestone** or dismiss each one, or use **Add all** / **Dismiss all**.
A milestone suggestion shows the time the case currently has, and one that would be out of order stays with the
reason until the other milestone is fixed. Nothing is written until someone accepts. Details:
[docs/slack/setup.md](slack/setup.md#what-soc-bot-picks-up).

**Deleting a case** (admins only): the trash button opens a warning that lists what goes with the case (tasks,
activity, evidence files, artifact links, guest invitations, ticket links) and what can't be undone outside SOC Hub:
containment still active (deleting doesn't release a host, user or IP), evidence removed from storage, tickets that
stay open, a Slack war room that isn't archived, guests losing access. Type the case number to confirm. Artifacts and
IOCs stay in the organization, the case's alerts go back to the Alerts queue as pending, and the audit log keeps a
`case_deleted` record with the counts.

![Case Activity: Add note, Add event and the story filters](images/case-timeline.png)
![Alerts of a case, each with a way into the product that raised it](images/case-alerts.png)
![Case tasks: workflow results and Run](images/case-tasks.png)
![Artifacts, containment and assets](images/case-artifacts-assets.png)

**Incident milestones.** Every case has four milestones: **First seen**, **Detected**, **Contained** and
**Recovered**. Each is computed from case data (earliest IOC or alert, case creation, last completed containment
task, resolution) until an analyst declares an exact time. Declare them from **Edit milestones** on the glance,
the report's Milestones panel, an investigation event's **Set as…** menu, or the **Incident started** field when
creating a case (it is only used if you change it from "now"). The glance, the report and the TTD/TTC/TTR
durations all read the same values. Saving a time that would put milestones out of order is refused; an
inconsistency that already existed in the computed values never blocks an unrelated edit.

**Incident at a glance** (top of the Activity tab) shows the incident on one time axis: milestone markers, status
phases and only the items you chose. Status and severity changes always appear; investigation events and notes
appear when pinned (the flag or pin on the entry). A declared First seen earlier than the case adds a "before case"
phase. Clicking an item scrolls the feed to it.

**Status history** on the glance lists the status changes behind the phase bar, oldest first, with who made each
one (and "via MCP" when an MCP client did). When a status was changed by mistake (say a case closed by hand, then
re-opened and closed again by an MCP session), correct a change's time or from/to statuses, or delete it after
confirming. Admins can correct any change; analysts can correct their own, including the ones an MCP client made
for them.

- The case's current status never changes. The editor warns when the history no longer ends in it.
- For a resolved or closed case whose history ends in its current status, the resolved time (the end of the
  resolve span and the computed Recovered milestone) is recalculated from the corrected history: when the case last
  became resolved or closed and stayed that way. A declared Recovered milestone is not touched.
- Each correction and deletion is in the audit log (`status_history_corrected`, `status_history_deleted`) with the
  entry as it was. Deleting a status change from the Activity feed recalculates the resolved time the same way.

![Incident at a glance: milestones, status phases and pinned items](images/case-glance.png)

## Multiple organizations (optional)

Most teams use one organization and never see this. It's there for anyone who runs several separate organizations
(subsidiaries, clients) or wants incidents of some departments kept apart: each organization (a *tenant* in the API)
has its own cases, alerts, settings and members, and one account can belong to several with a **different role in
each**.

| Role | Scope | Can |
|---|---|---|
| `super_admin` | Global | Manage all organizations, switch into any, create admins, author marketplace playbooks, keep the central ignored lists |
| `admin` | Per organization | Manage members, configure SSO, import/author playbooks |
| `analyst` | Per organization | Create/update cases, artifacts, tasks |
| `viewer` | Per organization | Read-only |

The active organization rides in the JWT; switch it from the sidebar picker
(`POST /auth/switch-tenant`). All data is row-isolated by `tenant_id`.


### Organizations view (combined, for people in more than one)

![Organizations view](images/portfolio.png)

Users who belong to more than one organization get **Organizations** in the sidebar: one card per organization
(open cases, SLA breached and at risk, unassigned, pending alerts, 30-day MTTR, oldest open case) and one queue of
every organization's open cases, ordered SLA-breached first, then severity, then age. Opening a case of another
organization switches to it first, with the same checks as the switcher.

- Only organizations this session could switch into right now appear: one that requires SSO or two-factor the
  session doesn't have is left out (the page says how many), as are deactivated ones. Super admins, who can switch
  into any organization, see every active one (the first 100 by name) and appear in the platform audit like any
  other read.
- **Summary** (the document icon on a card): the last 7, 30 or 90 days of cases opened and resolved with outcomes,
  MTTR, SLA breaches, alerts received/promoted/dismissed/suppressed and notable cases, as text to copy into an
  email or report. That organization's admins can set up to 10 recipients for a **weekly email** of the 7-day
  summary (checked hourly, sent at most once a week; the first one within the hour).
## Investigation Copilot

A global, context-aware assistant. It runs on the configured AI provider, which is
local Ollama by default (see [AI providers](#ai-providers)).

- **Auto-scoped** — on a case page it has the full case context; elsewhere it's a
  tenant-level assistant. Conversations persist per case and as one general session.
- **Actions (propose → confirm)** — when you ask it to *do* something it proposes a
  structured action (create case, add artifact, add timeline note, update case,
  find related cases). Nothing is written until you **Confirm**; a preview shows
  exactly what will be saved.
- **Deterministic notes** — note/comment text is parsed from your message (not
  hallucinated), so "add a comment: …" records exactly what you said.
- **Proactive suggestions** — it flags IOCs it notices in conversation
  ("add `1.2.3.4` as an artifact?") and offers to record findings to the timeline.
- **Paste-friendly** — the message box grows with the text and keeps line breaks, so you can paste
  logs or alert bodies (Enter sends, Shift+Enter adds a line).
- **Streaming** — the reply appears as the model writes it, and a Stop button abandons it (nothing of a
  stopped exchange is kept; your text goes back to the message box). Proposed actions still arrive as a card
  once the reply is complete.
- **Edit before Confirm** — a proposal's values (note text, artifact, case title/severity/description, tags)
  can be edited on the card; the action type, target case and status stay as proposed.
- **Defanged indicators** — `hxxp://evil[.]com` or `10[.]0[.]0[.]5` in a message is recognised and stored
  as the real value.
- **Only what was asked** — a small model tends to fill every field of an action. A proposal keeps a field
  only if the message asked for it and its value is valid: "tag this as data exfiltration" proposes the tags and
  not a status or severity change; an invented search value is dropped from "find related". "Yes, do it" keeps
  what the copilot just offered.
- **Read from your words** — "find related cases", "raise the severity to high", "mark this as resolved" and
  "reopen the case" are understood from the message itself, so they still get their card when the model answers
  with nothing. Questions ("should we raise the severity?") do not.
- **Silent models** — with `OLLAMA_THINKING=false`, a reasoning model that returns nothing is asked once more
  with thinking on, and a reply that produced a card is never labelled "No response from AI".
- **Clear** — the header's Clear button starts a fresh conversation (case or general), so unrelated
  questions don't share context.

See the design notes: [global widget](copilot/A-global-widget-design.md),
[actions](copilot/B-actions-design.md).

### Shared case chat

On a case, the copilot chat is one conversation for the whole organization: everyone who opens the case sees every
question, who asked it, and the copilot's answer, and anyone can confirm an action card (it runs with their own
permissions, once). New messages from colleagues appear within a few seconds. The **Shared / Private** button in
the copilot header switches to a chat only you see; shared is the default. Only an admin can clear the shared
conversation. The general copilot (outside a case) is always private.

![Shared case chat: a colleague's question answered from Wazuh](images/copilot-tools.png)

### Tools for outside systems

The copilot can answer from a SIEM or data lake: "what are the last 10 days of sign-ins for this user?". An admin
connects Splunk, Wazuh, CrowdStrike Next-Gen SIEM or Databricks in Settings > Copilot; the copilot then finds and
uses their tools in a case chat. A tool with plain inputs runs by itself, one that takes a query the copilot wrote
waits for the analyst's Confirm. See [copilot tools](copilot/tools.md).

![Run tool card: the query waits for Confirm](images/copilot-run-tool.png)

### Sources behind claims

Every timeline entry and artifact the copilot is shown carries a label, and it is told to end each factual
sentence with the label it drew on. Before a reply is shown, each label is checked against what the copilot was
really given:

- a timeline entry becomes a link that opens it in the case's Activity (`[E14]`);
- an artifact or the description becomes short text (`[artifact]`, `[description]`);
- a label that was never in the context becomes `[unsourced]`. The check is done in code, not by the model.

Applies to the case welcome and to chat in a case. How often a model actually cites is measured by the
[evaluation](copilot/evaluation.md) (`claims_with_source`); small local models cite far less than they should.

### The case's playbook

The copilot is given the case's tasks: phase, title, done or open, who it is assigned to, and any recorded result.
It works for any tasks on the case, whether they came from a built-in playbook, one the organization wrote, or
were added by hand.

- **What next?** The answer ends with the next open tasks of the current phase (the first phase, in response
  order, that still has an open task), each by its real title and linked to the task. That line is written by
  code, so it is right whatever the model said. A task the model mentions by label (`[T12]`) is shown as the
  task's title and link; a label that is not on the case becomes `[unsourced]`.
- **Completing a task.** The copilot can propose it as an action card, with the evidence that supports it. Only
  an open task of this case can be proposed, and nothing is completed until the analyst confirms; the evidence can
  be edited first and is recorded on the task as its result.
- **No playbook yet.** The welcome names the organization's published playbook that fits best (by incident
  category, then by the words of the playbook's name) and offers to apply it as an action card.
- A question ("what should I do next?") never ends with a write the model volunteered.

### Evidence gathered automatically

When a copilot session starts on a case, and when AI triage runs, the application collects by itself what it
already holds about the case, and hands it to the model:

- **Enrichment**: the stored verdicts of the case's indicators. Indicators never looked up are queued (five per
  run), through the same queue, kill switch, TLP rule and rate limits as any enrichment.
- **Related cases** that share an indicator, **alerts** whose title or payload mentions one, **security briefs**
  that list one (when the organization has brief matching on), and **asset history**: other cases that name the
  same host or account.

It is done by code, not by the model calling tools, so small local models get it too. It is read-only apart from
the queued enrichment lookups. Each run has a budget (15 indicators, 4 seconds, 5 rows per kind); what did not
fit is reported as "not checked". The copilot's welcome ends with a **What I looked at** line. Never another
organization's data. Device evidence from Fleet, CrowdStrike, Defender, SentinelOne and Wazuh is
pulled by workflows: see [device evidence](copilot/device-evidence.md).

### Built-in security knowledge

A reference pack ships with the product: ATT&CK tactics and common techniques, what each incident response phase
needs to be done, and common benign causes of frequent alerts. The entries a case and a question mention are given
to the copilot, which cites them (`T1566 Phishing`, linked); a reference it invents is shown as `[unsourced]`.
Works offline. Details and the ATT&CK notice: [built-in security knowledge](copilot/knowledge.md).

### Similar closed cases

The copilot and AI triage are given the most similar **closed** cases of the same organization (up to three):
title, outcome, root cause, closing note, what contained it (containment actions that ran and containment tasks
that were done), severity, time to contain and the playbook used. The copilot cites the ones it relies on as links
(`case #123`) and says so when there are none.

- Precedent is a case that is closed or resolved with an outcome other than "unknown". Open cases are not
  precedent; they stay under **find related**.
- Similarity is shared indicators and assets first, then the same source, shared ATT&CK categories of the
  investigation events, shared tags and words of the title and description. No embeddings.
- Never another organization's cases. A deleted case is no longer found.

### Organization profile

**Settings → Copilot → Organization profile** (admins): free text that tells the copilot and AI triage what
is normal here: critical systems and their owners, privileged accounts, known benign activity (scanners, backup
jobs, test ranges), the organization's own domains and IP ranges, expected working hours and sign-in countries,
and any standing guidance. It is read with every chat turn and every triage, so a listed scanner is not rated as
an attack and a listed critical system is not rated as routine; the copilot says when a conclusion relied on it.

- Up to 4,000 characters. It is sent to the AI provider, so no passwords or keys.
- Only an admin can change it, through this screen or `PUT /api/v1/ai/profile`. Alerts, cases and tool output
  cannot write to it.
- Every change is in the audit log with the old and new text.
- **Close card on the welcome**: when a profile line names one of the case's indicators and the case reports the
  very activity that line calls normal, the copilot's welcome comes with a card to close the case as a false
  positive, with the outcome and a closing note quoting the line already filled in. The analyst can change both,
  and nothing happens until they confirm. A line that marks something as critical never produces the card.
- **Suggest from closed false positives** reads the closing notes of the 20 most recent cases closed as false
  positive or legitimate and proposes up to five one-line additions. Nothing is saved by the suggestion: an admin
  adds the ones they accept to the text and saves it.

## AI providers

The Copilot, case analysis and triage can run on **Ollama** (the default),
**OpenAI**, any **OpenAI-compatible** server (vLLM, LM Studio), **Anthropic**,
**Gemini**, **Vertex AI** or **AWS Bedrock**. The deployment sets a default with
env vars. Each tenant admin can override it under **Integrations → AI provider**
and check it with **Test connection**. Credentials are stored encrypted and are
write-only. Bedrock can use a cross-account role with an External ID. A broken
tenant config never falls back to the deployment provider. The Copilot header
shows which provider and model are in use. See
[configuration](configuration.md#ai-provider).

## Playbooks (marketplace)

A global catalog of MITRE-mapped IR playbooks (Phishing, Ransomware, Malware,
Unauthorized Access, Data Exfiltration, Password Spraying). Tenants **import** the
ones they want and own editable copies. Applying a playbook to a case fills in
**phase-grouped tasks** (Identification → Containment → Eradication → Recovery →
Lessons Learned) with a progress tracker. Super-admins author new marketplace
templates; tenant admins author their own. See [playbooks](playbooks/A-playbooks-design.md).


**Task automations.** A task in your own playbook can link a manual workflow (e.g. *Contain host* on the
"Isolate the host" task). When the playbook is applied to a case, the task shows the workflow and a **Run** button;
the tab follows the run and links to it. Running doesn't tick the task: check the result, then mark it done.
## Threat-intel enrichment

IOCs and artifacts are looked up in VirusTotal, URLhaus, ThreatFox, RDAP and crt.sh
(lookups only, never uploads). Results appear in an enrichment panel with per-source
verdicts, a verdict dot on the IOC list and, when the evidence is stronger than the
IOC's current level, a suggestion to raise the threat level or add tags. TLP-aware:
automatic up to `auto_max_tlp` (default green), manual runs at amber/red need
confirmation, and private IPs and internal domains are never sent out. Configured per
tenant in Integrations. See [configuration](configuration.md#threat-intel-enrichment).

## Workflow secrets

Tenant admins store API tokens in Integrations -> Secrets and reference them in
workflow HTTP nodes as `{{ secrets.NAME }}`. Values are encrypted, write-only,
restricted to allowed hosts, sent over HTTPS only, and never appear in run history (placeholders and `••••`
instead). Only names a template actually references are resolved. A Workflows
banner flags workflows with plaintext credentials; its Review dialog converts them
to secrets in one step. HTTP nodes set to execute in dry run use real secrets. See [configuration](configuration.md#workflow-secrets).

## Evidence attachments

An **Evidence** tab on each case holds uploaded files (local disk or S3, up to
`MAX_UPLOAD_MB`). Every upload is SHA-256 hashed and added as a `file_hash` artifact;
samples can be flagged malicious and are then stored as an AES ZIP (password
`infected`). Downloads are forced, never rendered; uploads, downloads and deletes are
audited; deletes are soft and only admins can see deleted files. File names and contents are never logged. See
[configuration](configuration.md#evidence-attachments).

## Incident reports

A **Report** tab on each case drafts and exports an incident report: executive summary, impact, lessons learned,
lifecycle milestones with TTD/TTC/TTR, timeline, indicators (defanged in the PDF), actions, and evidence with hashes.
Export as PDF or JSON, as a key report or a full one with the audit trail. The TLP marking can't go below the
case's highest IOC TLP. "Draft with AI" proposes the text but nothing is saved until you review it. Every export is
audited with its SHA-256, also sent in `X-Content-SHA256`. Viewers can't export. PDFs render offline with embedded
fonts. See [configuration](configuration.md#incident-reports).

## Notifications and @mentions

Type `@` in a case comment to mention a teammate. A bell in the top bar and a `/notifications` page show
mentions, assignments, new comments, status/severity changes and SLA breaches on cases you own or follow
(owners always follow; commenting or being mentioned follows too; Follow/Following toggle in the case
header). Mentions, assignments and SLA breaches also go out as a Slack DM, or email if Slack isn't connected, at most once
per user per case every 5 minutes, and never with comment text. See
[configuration](configuration.md#notifications-and-mentions).

## Telemetry dashboard

The **Overview** page, a dark, developer-centric dashboard:

- KPI tiles (total / open / critical / resolution rate / MTTR / this week) — the
  Total/Open/Critical tiles deep-link to a pre-filtered case list.
- Opened-vs-resolved 30-day trend, severity donut, **severity × status heatmap**,
  **open-case aging buckets**, status & IOC-type breakdowns, top shared indicators,
  recent-activity timeline, and priority queue.

## Investigation graph

An interactive force-directed map of **cases ◉, artifacts ▢, and IOCs ◇**. Dashed
**value-match bridges** connect an IOC to an artifact sharing the same value —
surfacing cross-case correlation at a glance. Filter by node type / severity /
threat, search, toggle "connected only", zoom, pan, drag nodes, and click any node
for a detail dossier with links into cases. A case's **Network** tab shows the same graph limited to that case and
what its artifacts and IOCs connect to.

## Alert ingestion

External tools post alerts to `POST /api/v1/alerts/webhook` using a **per-webhook**
`X-API-Key` (create one per source in **Settings → Integrations**). The key determines the destination tenant; a leaked key can only ever
write to its owning tenant.

Ingestion is **idempotent** on `(tenant, source, external_id)`, where `source` is
the webhook's name: re-posting an alert with the same `external_id` returns the
existing alert (HTTP 200) and does not re-trigger `alert.ingested` workflows, so
senders can safely retry. Consequences:

- **Renaming a webhook resets the namespace** — after a rename, an `external_id`
  seen under the old name is accepted as a new alert.
- **A genuinely re-fired alert that reuses its `external_id`** (e.g. the same
  detection firing again later) is treated as a duplicate and dropped. Senders
  that want each firing recorded must make `external_id` unique per firing
  (e.g. append a timestamp or occurrence id).

### "Was this you?" user verification

Two built-in workflows (**Workflows → templates**, kind triage) ask the user an identity alert names whether the
activity was theirs: **Ask the user by email** (`email_ask_user`) and **Ask the user on Slack** (`slack_ask_user`).
*It was me* dismisses the alert with the user's confirmation as the reason; *It wasn't me*, or no answer within
an hour, promotes it into a high case grouped by user with a note saying what happened. Silence never closes an
alert. Use one of them instead of *Identity alerts: group by user into a case* for the same sources. Someone who
controls the user's mailbox or Slack can answer *It was me*, so keep it for low-to-medium alerts.

### Alerts dashboard

**Alerts → Dashboard** answers the shift's first questions over every alert of the period, not just a loaded
page: how many arrived and whether that is more than the period before, how many still wait and how old the
oldest are, which kinds of alert fire most, which devices raise the most alerts (or the most high and critical
ones), which sources and suppression rules account for the volume. Last hour, 24 hours, 7 days or a custom
range; source and severity filters; every counter, row and chart point opens the Alerts list filtered to it. See
[alerts/dashboard.md](alerts/dashboard.md).

### Alert pre-triage (optional)

Off by default. **Settings → Copilot → Alert pre-triage** rates every incoming alert before a person looks at it: a
priority to sort the queue by, a verdict, a confidence and the reasons. It reads your own alert history first (a
kind of alert never seen, a host new for it, a spike, an indicator on your IOC list or on an open case, what
people did with alerts like it) and asks the AI model only when that does not settle it. At the confidences an
admin sets, alerts are **promoted** into a case (one case per kind of alert, or the open case they match) or
**dismissed**, and a dismissed alert can be **reopened**. Dismissal only repeats what people already decided on
several days, and never touches a high or critical alert. *Score only* shows what it would do without doing it.
Addresses many unrelated alerts share, such as a CDN, go on the **Ignored indicators** list, where entries expire unless you choose never.
Super admins can keep central lists that organizations subscribe to.
See [alerts/pretriage.md](alerts/pretriage.md) and [its evaluation](alerts/pretriage-evaluation.md).

### Filtering alerts by field

**Field filters** on the Alerts page narrows the list by any field your integration sends, such as the agent,
host, user, source IP or detection rule. Each condition is a field, an operator and a value, with the same
fields and operators as suppression rules (below): `source`, `title`, `severity` or `payload.<path>`, compared
case-insensitively with equals, is not, contains, starts with, ends with, or in CIDR. All conditions must hold,
together with the source, severity and status filters.

- The Field box suggests the paths seen in the last 300 alerts (of the selected source), and any path can be
  typed, nested ones included (`payload.agent.name`). A key that itself contains a dot can't be named.
- In an expanded alert, **Filter alerts by** turns any short payload value into an *equals* filter in one click.
- The Value box suggests the field's most common values with how many alerts have each, and narrows them as
  you type (`backup` finds `backup-server-test`). Suggestions are counted over every stored alert that matches
  the source, severity, status and time range, not the loaded page; any other value can still be typed.
  Lists, objects and values over 200 characters are not suggested.
- The **time range** button (next to Field filters) limits by when sochub received the alert, not the event
  time inside it: quick ranges (last 15 minutes, hour, 6 hours, 24 hours, 7 days, today), any "last N
  minutes/hours/days", or exact From / Before dates. A relative range is re-evaluated on every refresh, and
  **Auto-refresh** reloads the list every 30 seconds, minute or 5 minutes. The picker shows the timezone used
  (the browser's) and the ranges you used recently. Sort the Received column for oldest or newest first, to
  read an endpoint's alerts in order.
- Filtering runs on the server across all alerts, so paging and the count are exact. Filters live in the URL,
  so a filtered view is a link you can share or bookmark.
- A list or object field matches as its JSON text, so `contains` finds an item in a list such as rule groups.
- REST: `GET /alerts/?where=[{"field":"payload.agent_name","op":"equals","value":"test"}]` with
  `received_from` / `received_before`; `GET /alerts/fields` lists the known paths and
  `GET /alerts/field-values?field=payload.agent.name&q=back` the values with counts (it takes the same source,
  severity, status and time parameters). The MCP `list_alerts` tool takes the same `conditions`. In the URL a
  relative range is `range=24h` (or `15m`, `7d`, `today`) and an absolute one `from` / `to`.

### Suppression rules

![Suppression rules](images/suppressions.png)

**Alerts → Suppressions** holds rules for known noise (a VPN egress range, an approved scanner, a service
account). A rule is a list of conditions that must all hold: `source`, `title`, `severity` or `payload.<path>`
(list items by index), compared case-insensitively with equals, is not, contains, starts with, ends with, or
in CIDR. Regular expressions are not supported.

- A **new** alert (webhook or the `alert_create` workflow node) that matches an enabled, unexpired rule is
  stored as **dismissed**, links to the rule (`suppression_rule_id`, "Suppressed by rule #N"), and emits no
  `alert.ingested`, so it starts no workflows. Nothing is dropped.
- The **play icon** next to a rule runs it over the alerts that are already **pending**, however old. It first
  shows how many it would dismiss ("10,000+" beyond the limit of one run), with a sample; on confirmation they
  are dismissed and linked to the rule as at ingest. Alerts in a case and alerts a person **reopened** are
  left alone. A run dismisses up to 10,000 alerts and says when more are left. Only enabled, unexpired rules
  can run. There is no bulk undo (reopen alerts one by one), and workflows the alerts already started keep
  running.
- Rules expire after 7, 30 or 90 days, or never. **Preview** shows how many of the last 500 alerts a rule
  would have matched, and warns when that is most of them.
- **Suppress similar** on an alert opens a rule pre-filled with its source and title, and its payload fields
  as suggestions.
- A rule that has suppressed anything keeps its hit count and can't be deleted or have its conditions
  changed, only disabled (create a new rule instead). Creating, changing, deleting, running and every
  suppression are in the audit log.
- Analysts and admins manage rules; viewers can read them.

### Alert retention

**Alerts → Retention** (admins) deletes old alerts on a schedule, for example dismissed alerts after 90 days
when your SIEM already keeps them. A policy has:

- **Keep for** N days (1 to 3650), measured from when SOC Hub received the alert.
- The **statuses** it deletes: dismissed, pending (never triaged), or both. Promoted alerts belong to a case
  and are never deleted.
- Optional **conditions**, the same vocabulary as suppression rules (`source equals wazuh`, `payload.<path>`, ...),
  all of which must hold.

Rules that always apply:

- An alert **linked to a case** is never deleted, so a case keeps the alerts it was built from. Cases are never
  deleted automatically.
- Nothing cascades: workflow runs, email artifacts and suppression rules that pointed at a deleted alert keep
  their own rows and just lose the link.
- New policies start **disabled**. **Preview** shows how many alerts would be deleted now, the oldest one, a
  sample, and how many matching alerts are kept because a case holds them. Enabling a policy shows the same
  preview for confirmation.
- Enabled policies run daily at 02:30 UTC (`purge-alerts` in the Celery beat schedule), up to 100,000 alerts
  per policy per run; a larger backlog clears over the following days.
- **Run now** runs a policy immediately, enabled or not, after confirming against the same preview.
- Each policy shows its **last run**: when, whether it was scheduled or run now, and how many alerts it
  deleted, or that it failed (the error class; the traceback is in the worker log). A failure doesn't stop the
  other policies, and the next good run clears it. Every run now, and every scheduled run that deletes
  something, writes an `alerts_purged` audit entry with the count, the trigger, who ran it and the policy's
  scope.

## Ticketing (Jira, HaloPSA, ConnectWise)

An admin connects one ticketing system per organization in **Settings → Integrations → Ticketing / PSA**:
Jira Cloud (a person's API token, or an Atlassian **service account** with OAuth 2.0 credentials) or Data Center,
HaloPSA, or ConnectWise Manage. Credentials are encrypted and never shown again;
**Test** signs in and reads the configured project or board without creating anything.

Tickets belong to **case tasks**, not to whole cases: hand one task (e.g. "Reset the user's password") to the
team that works in Jira or the PSA, and keep the rest of the case in SOC Hub.

- **Create**: each open task in the case **Tasks** tab has **Create ticket** (analysts and admins). The ticket is
  titled `[SOC Hub #<case>] <task>` and carries the task description, phase, case title, severity and link.
  Optionally, open tasks added after you turn it on get a ticket automatically when their case is at or above a
  chosen severity.
- **Pull** (every 5 minutes, or **Sync now** on the task): the ticket's status shows on the task, and new
  comments land in the case Activity naming the task. **Closing the ticket ticks the task**, with
  "Closed in Jira SEC-12 (Done)" as its result.
- **Push**: ticking the task in SOC Hub posts `[SOC Hub] Task completed: <result>` on the ticket (reopening it
  posts a note too). Nothing else from the case is posted.
- Removing the connection keeps each task's ticket link but stops syncing. Sync errors appear on the card.

The provider calls follow each vendor's public API documentation and have not yet been run against live
accounts.

## Automated containment guardrails

![Containment guardrails](images/config-containment.png)

**Settings → Integrations → Containment guardrails** (admins) limits what automations may contain:

- **Never contain automatically**: one entry per line, `host|user|ip|any pattern  # note`. Host and user patterns are
  case-insensitive with `*` wildcards (`dc-*`, `ceo@acme.com`); `ip` takes an address or CIDR range, and a target range
  that overlaps it counts.
- **Actions per 24 hours** for the whole organization (default 25) and **contained targets per case** (default 5).

Every built-in response workflow (CrowdStrike, SentinelOne, Cloudflare, Entra ID, Google Workspace, Okta) checks them
in a **containment guard** step before acting. A refused action stops the run and adds a note to the case. The case's
**Artifacts & assets → Containment** list shows active, refused and released actions with how to undo each;
**Mark released** records the undo and frees the case's slot.

## Profile and two-factor authentication

Each user has a Profile page: name, job title, time zone, photo (shown across the
app to people who share a tenant), password change (signs out other sessions) and
authenticator-app two-factor sign-in. Tenant admins can require two-factor for their
tenant and reset a member's two-factor if they lose their device. See
[configuration.md](configuration.md#profile-and-two-factor-authentication).

## Single Sign-On (SAML and OIDC)

Tenant admins configure their own IdP (Okta, Entra ID, Google, …) over SAML or
OpenID Connect under **Settings → Single Sign-On**, with optional **JIT provisioning**
(auto-create users on first SSO login with a default role). Each tenant picks a login
method per audience: **Member sign-in** and **Guest sign-in** (`Password`, `SAML` or
`OIDC`). Choosing SSO turns password sign-in off for that audience, except a break-glass
password fallback for admins with MFA (audited). Users sign in via "Sign in with SSO"
using their tenant slug. An SSO session opens only the tenant whose IdP issued it, and
super admins never sign in through a tenant IdP. See [sso/oidc.md](sso/oidc.md) and
[sso/saml-design.md](sso/saml-design.md).

**Roles from IdP groups** (optional, same settings page): list IdP group names for Admin, Analyst and Viewer. At every
SSO sign-in, the member gets the highest role whose groups they are in (names compare case-insensitively); a member
in none of them gets the default role. Roles take effect on that sign-in and are audited (`sso_role_sync`). If the
IdP omits the groups claim the role is left unchanged, and a sign-in never demotes the organization's last admin
(audited as `sso_role_sync_blocked`). With no groups listed, roles are managed in SOC Hub only. The same claim drives
escalation-group sync.
On the sign-in page, an email whose domain is listed in an organization's SSO email domains (and whose members sign
in with SAML or OIDC) grays out the password field and turns the button into **Continue with SSO**, straight to that
IdP. The lookup is per domain only, so the page can't be used to learn whether an account exists or is a super admin;
instead, **Sign in with a password instead** stays available for break-glass accounts (the super admin, admins with
MFA), and the password policy above still refuses everyone else. A domain two organizations list gives no hint.

## AI clients (MCP)

Tenant admins can switch on **Settings -> AI clients (MCP)** so members connect Claude Code, Claude Desktop or
Cursor to `<PUBLIC_BASE_URL>/mcp`. After a browser sign-in and consent (with a tenant picker), the client gets 76
tools covering an analyst's day-to-day work (alerts, cases, notes, investigation events, artifacts, assets, IOCs,
tasks and their workflows, enrichment, triage, suppression drafts, tickets, containment records, the client summary)
and admin authoring of playbooks and workflows, always with the signed-in person's live role. Anything that can hide
alerts or run on its own (workflows, suppression rules) is saved **disabled** for a person to review and enable. Writes show "via MCP" in the case Activity tab and as
`mcp.<tool>` audit entries; users and admins can revoke connected apps. See [mcp/README.md](mcp/README.md).

## Security briefs

A **Briefs** page (Intel group) that keeps the team current: recent vulnerabilities and incidents from public
security feeds, each with a short AI-written brief of what happened, why it matters to a SOC team, and lessons
learned. It is **off by default** and switched on per organization by an admin under **Settings -> Briefs**
(Organization group), where all of its configuration lives; the Briefs page itself only shows the briefs. While it is off the page, the navigation entry and the `/api/v1/briefs` API do not exist for that
organization (404), and when no organization has it on the deployment makes no outbound calls for it at all.

**Sources.** Built-in sources are shared by every organization on the deployment: VulnDigest briefs, the sochub-run
feed of exploited and notable vulnerabilities (`BRIEFS_CENTRAL_FEED_URL`), the CISA Known Exploited Vulnerabilities catalog (entries added in the last 30 days)
and the CISA cybersecurity advisories feed. An admin can switch any built-in off for their own organization, and
add up to 20 RSS or Atom feeds of their own (https only) under **Settings -> Briefs**, which also shows when each
source was last fetched and, in plain words, why the last fetch failed. An organization's own sources and their
items are visible to that organization only.

**Fetching.** A scheduled job runs every 30 minutes and fetches each source about once an hour: at most 50 new
items per fetch, 2 MB per response (the CISA catalog, a single large file, gets 8 MB), a 15 second timeout, and the
User-Agent `sochub-briefs`. An organization's own feed URL goes through the same guard as workflow HTTP requests
(never an internal address, the connection is pinned to the checked address, redirects are not followed).

**The page.** Filter by kind, source, CVE, unread, saved or text; filters live in the URL. Unread items are marked
as such; opening an item or its link marks it read, and each member has their own read and saved marks. Clicking a
CVE shows every item that mentions it.

**AI briefs.** Each organization's own AI provider (see [AI providers](#ai-providers)) writes its briefs, so
nothing is shared between organizations. The scheduled run briefs items published in the last 7 days, newest
first, up to **40 briefs per organization per UTC day**. Analysts and admins can also ask for one item with
**Brief me**; that counts toward the day's total but is not stopped by it. Every brief is labelled **AI-written**
with the model that wrote it, next to the source's own summary: treat it as a reading aid and open the original
before acting on it. If the organization has no working AI provider, items simply show the source summary.

**Untrusted text.** Everything a feed sends is untrusted. Documents with a DOCTYPE or entity declarations are
refused, HTML is stripped, text is stored and shown as plain text, and only `http(s)` links are rendered (opened in
a new tab with `rel="noopener noreferrer"`). The model receives the article inside the same untrusted-data fence
the copilot uses for case data and is told never to follow instructions in it. Only feed text is sent to the
model, never case data.

**Matches with your observables.** Each item's title and summary are scanned for indicators (IP addresses,
domains, URLs, file hashes, email addresses; defanged forms such as `hxxp://` and `[.]` are read as the real
value), shown on the card as plain text. The item's own link and its feed's host are not counted. Extraction is
precision-first, because a wrong indicator becomes a wrong match: a value is kept when the author defanged it,
when it comes right after indicator language ("connections from", "traffic to", "C2"), when it continues such a
list, or when it is a file hash. Version numbers ("upgrade to 5.2.3.18", "25.1.1.1 and earlier"), vendor
reference links, product names and private or loopback addresses are never kept, so a plainly written indicator
with no such context can be missed. When one of
those indicators, or a CVE id the item mentions, is also one of the organization's artifacts or IOCs, the brief is
flagged **Matches your observables** with the matched values, the cases they are on (up to five each) and whether
it is an IOC; a **Matches my observables** filter lists only those, and the Briefs entry in the sidebar marks
unread matches. Matching is exact on the value, ignoring case (a domain does not match a URL on that host), never
uses private-type artifacts, and is computed inside the deployment each time the list is read: an observable added
today flags last month's brief, nothing is stored per organization, and nothing about the observables is sent
anywhere, including to the AI model. A feed only carries a summary, so indicators that appear only in the full
article are not seen. An admin can switch matching off under **Settings -> Briefs** (it is on by default);
indicators are still listed, since they are part of the article.

**Create a case from a brief.** Analysts and admins can open a case straight from a brief (**Create case**, or
`POST /api/v1/briefs/{id}/case`). It is an ordinary case, created the same way as any other (the person who
clicked owns it, AI triage runs, `case.created` workflows fire), tagged `brief` and the brief's kind, with source
`brief`. The description carries the brief as plain labelled lines (case descriptions are shown as text): source
and date, the title, the link to the original, the AI-written brief when there is one, and the source summary,
each flattened to one line. The brief's CVE ids and indicators (up to 25) are added as artifacts described
"From brief: <source>". The brief then shows its cases; a second case from the same brief is allowed after a
warning. A case made from a brief does not make that brief match the organization's observables: only observables
seen elsewhere count.

**Share to Slack.** With Slack connected and a default channel set (**Settings -> Integrations -> Slack**),
analysts and admins can post a brief to that channel with an optional note (**Share to Slack**, or
`POST /api/v1/briefs/{id}/share/slack`). The message has the title linked to the original, source, date, kind and
CVE ids, the AI-written brief (labelled as such) or else the start of the source summary, the values that match
the organization's observables when matching is on, and who shared it. Every piece of feed text and the note are
escaped, so nothing in them can mention people, ping a channel or add links. Each share is recorded and audited,
and the brief shows where and when it was last shared.

**Outbound calls.** The built-in feed URLs above (`vulndigest.sochub.io` and `cisa.gov`), any feed an admin added, the
organization's AI provider, and Slack when someone shares a brief. Nothing about the organization is sent to a feed.

**Retention.** Items older than 90 days are deleted, with their briefs and read/saved marks.
