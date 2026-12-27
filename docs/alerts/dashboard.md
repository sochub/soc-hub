# Alerts dashboard

**Alerts → Dashboard**: what arrived in a period, what kind, from which devices, and what is still waiting. A
starting point for a shift; every widget opens the Alerts list filtered to what it shows.

| Widget | Shows |
|---|---|
| Counters | Received (with the change against the period before), pending, high or critical pending, promoted, dismissed by people, suppressed by rules. Alerts promoted or dismissed by [pre-triage](pretriage.md) are counted apart |
| Alert volume | Alerts per hour (periods up to 72 hours) or per day, with high and critical as a second line. Click a point to open that hour or day |
| Most frequent detections | The ten kinds of alert with the most alerts, with how many were high or critical |
| Top devices | The ten hosts with the most alerts; **High or critical only** ranks them by those instead |
| By source, by severity | Where the alerts came from and how severe the senders rated them |
| Suppression rules that matched | The rules that dismissed alerts, at ingest or when run on pending alerts, most hits first |
| Pending alerts, by age | Every pending alert, whenever it arrived: under 1 hour, 1 to 4, 4 to 24, over 24, and the five oldest |

**Period and filters.** Last hour, 24 hours (the default), 7 days or a custom range, with optional automatic
refresh and the time of the last update, as on the Alerts list. Source and severity narrow every widget.

**Totals are counted on the server** over every matching alert of the organization in the period, not over the
rows loaded in a table. They are alerts received by sochub, not log volume.

## How alerts are grouped

- **Kind of alert**: the source and the title, with the parts that change between firings (numbers, addresses,
  hashes, the host or user the alert names) replaced. `Failed logins 12 on WS-1` and `Failed logins 40 on ws-2`
  are one kind.
- **Device**: the host an alert names, read from well-known payload fields (`host`, `hostname`, `computer`,
  `device`, `host.name`, `agent.name`, `predecoder.hostname` and similar), lower-cased. When an alert names both
  the host an event came from and the agent or collector that reported it, the first one counts. An alert that
  names no host counts for no device.

Both are stamped on each alert by a sweep that runs every minute, for every organization, newest alerts first.
A new alert is grouped by its source and exact title for up to a minute, and after an upgrade the history fills
in over the following minutes (500 alerts per organization per minute); the dashboard says how many alerts of
the period are still to be grouped. The field lists are fixed for now: an integration whose host field is not
among them shows no devices.

API: `GET /api/v1/alerts/dashboard?received_from=&received_before=&source=&severity=` (any signed-in member);
`GET /alerts/?kind=&device=` are the list filters the widgets use, and alerts carry `fingerprint` and `device`.
