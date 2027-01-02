# Alert pre-triage

Optional, per organization, **off by default** (**Settings → Copilot → Alert pre-triage**, admins). When on, every
incoming alert is rated before a person looks at it: a **priority** (0-100) to sort the queue by, a **verdict**
(`malicious`, `suspicious`, `benign`), a **confidence** (0-100) and the reasons, in plain words. At the
confidences you set, alerts are promoted into a case or dismissed without waiting for anyone.

It rates the alerts your SIEM or EDR sent. It reads no logs and detects nothing by itself.

## Modes

| Mode | What happens |
|---|---|
| Off | Nothing. Alerts wait for a person, as they arrive. |
| Score only | Every alert gets its priority, verdict and reasons. Nothing is promoted or dismissed; each alert says what would have happened. Run this for a week before the next one. |
| Score and act | As above, and alerts at or above your thresholds are promoted or dismissed. |

Only alerts received after the feature was turned on are scored. A sweep runs every minute, so a score appears
up to about a minute after the alert arrives. Workflows on `alert.ingested` run as before; if a workflow or a
person handles an alert first, pre-triage leaves it alone.

## How an alert is rated

**1. Signals from your own alert history, without a model.** Alerts are grouped by *kind*: the source plus the
title, with the parts that change between firings (numbers, addresses, hashes, the host or user the alert
names) replaced. Over the last 30 days:

| Signal | Effect |
|---|---|
| New kind of alert (none like it before the last 24 hours) | raises the priority |
| Seen before, but never for this host or user | raises |
| Volume spike of this kind in the last hour | raises |
| An indicator is an active IOC of yours, or enrichment rated it malicious | raises strongly: **malicious**, confidence 90 |
| A hash, domain, URL or public IP of the alert is on an open case, or its host is an asset of one | raises: **suspicious**, confidence 85, joins that case |
| People promoted alerts like this | raises |
| People dismissed alerts like this, often enough (below) | lowers strongly: **benign** |
| The sender's severity | the starting point |

An IP or domain on the [ignored list](#ignored-indicators) is left out of the two indicator rows.

Only decisions made by people count: a dismissal or promotion by a signed-in person, in the app or confirmed in
the copilot. Decisions by suppression rules, workflows, MCP clients and pre-triage itself are ignored, so it
never learns from its own output. Hosts and users are read from well-known payload fields (`host`, `hostname`,
`agent.name`, `user`, `username`, `user.name` and similar).

**2. The model, only when the signals do not settle it.** It receives the alert (inside the same fences as all
untrusted text), the signals and your organization profile, and answers with a verdict and one sentence. One
answer serves every alert of the same kind for an hour, so a burst of 500 equal alerts costs one call. If the
model is busy, an alert waits up to 10 minutes for it; if it is unavailable, the alert is scored from the
signals alone and is never acted on.

**3. Confidence comes from agreement, not from the model's opinion of itself.** A model verdict alone is 60,
70 when the alert is also unusual, and never more. Higher needs your IOC list, an open case, or what people
decided before.

## What it may do by itself

**Promote** (`malicious` or `suspicious` at or above *Promote at confidence*): the alert joins the open case it
matches, or one case per kind of alert per 24 hours. An outbreak on 200 hosts is one case with 200 assets. The
case says why; `case.created` workflows and AI triage run as for any case.

**Dismiss** (`benign` at or above *Dismiss at confidence*), only when all of this holds. These limits are fixed,
not settings:

- people dismissed at least **5** alerts of this kind on at least **3 different days** in 30 days (one bulk
  dismiss of 200 alerts is one day), and promoted none;
- the alert is for a host or user this kind was already seen with, and there is no volume spike;
- the sender's severity is not high or critical;
- no indicator is on your IOC list, and nothing matches an open case (a match on an ignored indicator still counts here).

So it only repeats a decision people already made several times. The dismiss reason lists the facts, and the
audit log records it as `pretriage`.

**Reopen**: any dismissed alert can be put back in the queue from the Alerts list (`POST /alerts/{id}/reopen`).
Pre-triage never acts on a reopened alert again.

## Ignored indicators

A CDN, a public DNS resolver or a shared hosting address appears in many alerts that have nothing to do with each
other. Without this list, one such address on an open case rates every other alert that contains it `suspicious`, and
in *Score and act* can pull them into that case.

**Settings → Ignored indicators** (admins) lists what pre-triage does not count as a match:

| Entry | Covers |
|---|---|
| `203.0.113.9` | that IPv4 address |
| `203.0.113.0/24` | the range; `/8` is the broadest accepted |
| `cdn.example.net` | that domain only |
| `*.cdn.example.net` | every subdomain, not `cdn.example.net` itself; `*.com` or `*.co.uk` is refused |

- A listed address or domain is not counted as an IOC, as an enrichment verdict or as a match with an open case. Other
  indicators and the host in the same alert count as before, and so does a **URL or a file hash** on a listed host:
  attackers put files on CDNs too.
- **Ignored is not benign.** The model and your alert history can still rate the alert `malicious`, and an alert with an
  ignored match is never dismissed by pre-triage. The reasons name the value and the entry that covered it.
- **Entries expire** after 90 days unless you choose otherwise (up to a year, or never), because address ranges change
  owner. Keep *Never* for addresses that are yours or hardly change, such as a public resolver. An
  expired entry has no effect and stays on the list until an admin renews or deletes it. Matches never renew it.
- Up to 500 entries per organization. Adding, changing, renewing and deleting are in the audit log.
- **Shared lists.** On a deployment with several organizations, super admins keep central lists on
  the same page, such as "Large CDNs", and choose which ones are shared. Admins see the shared lists below their own
  entries and subscribe to them or not; nobody is subscribed automatically.
  - A subscription follows the list, nothing is copied: an entry that is added, expires or is deleted takes effect for
    every subscriber. An organization can't change or leave out single entries, only unsubscribe.
  - An active IOC of the organization still counts when only a shared list covers it: somebody else keeps the list. An
    entry of its own does overrule it.
  - When a list stops being shared, its entries have no effect and subscribers see that. Their subscriptions count again
    if it is shared again; they can unsubscribe at any time.
  - A list can show its author: the name (never the email address) of the super admin who created it and the organization
    they had selected at that moment. This is off by default and set per list, because it names one organization to all
    others that see the list.
  - The reasons on an alert name the list. Up to 50 lists with 500 entries each.
  - **Audit log.** Subscribing and unsubscribing are in the organization's log. So is every change to a list it subscribes
    to that changes how its alerts are rated: an entry added, renewed or deleted, the list shared, no longer shared,
    renamed or deleted. These rows say `super_admin` and name nobody; who did it is in the platform log.
- The list only affects pre-triage. It doesn't change IOCs, artifacts or suppression rules, and alerts already scored
  keep their score.

## Seeing how it does

- **Alerts** shows the priority and verdict per alert once scoring is on, sorts by priority, and filters by
  *Handled by pre-triage*. An expanded alert lists the reasons and what was done or would have been done.
- **Settings → Copilot → Alert pre-triage** shows the last 30 days: scored, promoted (and how many of those cases were
  closed as false positive), dismissed (and how many a person reopened), and in *Score only*, what it would
  have done.
- [pretriage-evaluation.md](pretriage-evaluation.md) measures the scoring and a model offline.

## Limits

- An alert promoted by pre-triage and later closed as a false positive is counted in the numbers above but does
  not yet count as a dismissal by people. Dismiss a few such alerts by hand, or write a suppression rule.
- Threat intel is read-only: it uses your IOC list and enrichment results that already exist, and starts no
  lookups for alerts.
- The ignored list takes IPv4 only: IPv6 addresses are not read from alerts.
- API: `GET/PUT /api/v1/alert-pretriage/settings`; `GET/POST /api/v1/alert-pretriage/ignored-indicators` and
  `PUT/DELETE .../{id}` (reading: every member, changing: admins); `GET /api/v1/ignored-lists/`,
  `GET .../{id}/entries` and `PUT/DELETE .../{id}/subscription` (admins), the rest of `/ignored-lists` is for super admins; alerts carry `priority` and `pretriage`;
  `GET /alerts/?sort=-priority&pretriage_action=promoted|dismissed|any`.
