# Built-in security knowledge

The copilot does not rely on the model's memory for reference facts. A reference pack ships with the product
(`backend/app/knowledge/pack.py`, plain data in the code): it is versioned with the product (`VERSION`) and needs
no network.

## What is in it

| Kind | Entries | Each has |
|---|---|---|
| ATT&CK tactics | the 12 the case event categories use | ID, name, one line |
| ATT&CK techniques | 44 common techniques and sub-techniques | ID, name, tactic, what it is, usual detection, mitigation |
| Incident response phases | identification, containment, eradication, recovery, lessons learned | what the phase is for and what "done" means |
| Common benign causes | 8 frequent alert types | what usually explains it and what to check |

Known-exploited status of a CVE comes from the CISA Known Exploited Vulnerabilities entries the security briefs
already hold. Only recent additions are ingested there, so a CVE that is not found is not thereby unexploited: the
copilot is only told about hits.

Not in the pack: what the alert fields of each supported source mean.

## How it is used

For each case welcome and chat turn, the entries that the case's title, description and tags and the analyst's
message mention are put in the prompt as a Reference section: at most three techniques, one benign cause and one
response phase. Matching is by keywords, in code; no model is involved.

The copilot is told to cite an entry by its id (`[ref: T1566]`). Before a reply is shown each citation is checked:
an ATT&CK entry becomes its name and a link to attack.mitre.org, a known-exploited CVE a link to its NVD page,
another entry its name, and an id that is not in the pack becomes `[unsourced]`.

## Measured

The evaluation set has four reference questions (`reference_answers`): three ask for a technique, one asks when
containment is done. On a 1.7B local model: 1 of 4 right without the pack, 4 of 4 with it. With the pack on, that
model also mislabels reference entries as case sources more often (6 invalid source labels against 1); each is
caught and shown as `[unsourced]`.

## Notice

ATT&CK technique and tactic IDs and names are from MITRE ATT&CK®. © The MITRE Corporation. This work is reproduced
and distributed with the permission of The MITRE Corporation. See the
[ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). The descriptions,
detections and mitigations in the pack are written for this product.
