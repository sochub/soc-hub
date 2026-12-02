# Copilot evaluation

A fixed set of synthetic incidents with known right answers, run against a model, so a change to a prompt, a
heuristic or the model can be measured before it ships.

```bash
cd backend
python -m app.scripts.copilot_eval                               # the deployment's provider and model
python -m app.scripts.copilot_eval --model lfm3:1.7b --out before.json
python -m app.scripts.copilot_eval --provider anthropic --model claude-sonnet-5-5 --out after.json
python -m app.scripts.copilot_eval --compare before.json after.json
python -m app.scripts.copilot_eval --only indicators             # no model needed
```

It needs a reachable model (the usual `AI_*` / `OLLAMA_*` settings, API key from `AI_API_KEY`) and nothing else:
no database, no Redis. Triage and chat run through the same code as the app (`AIService`, then
`copilot.resolve_action`, which is what turns a reply plus the analyst's words into the action card). The answer
cache is bypassed, so every run really asks the model. It is not part of the test suite: it is slow and its
results vary with the model. `tests/test_copilot_eval.py` checks the set and the scoring with a stub model.

## What it reports

| Number | Meaning |
|---|---|
| `triage_severity_accuracy` | AI triage proposed a severity inside the accepted range for the item |
| `indicator_precision` / `indicator_recall` | Indicator detection in free text (no model involved) |
| `chat_action_accuracy` | The turn ended with the right action, the stated values, and nothing unasked |
| `chat_right_action_type` | Right action type, or rightly none for a question |
| `chat_unasked_changes` | Actions that also changed a field the analyst did not mention |
| `chat_false_actions` | An action proposed for a question, or the wrong action |
| `invented_indicators` | Indicators in an answer or an action that appear nowhere in what the model was given |
| `claims_with_source` | Of the fact-like sentences in chat replies (at least 30 characters, carrying a digit or a quoted value), the share that end with a source label the context really holds |
| `invalid_sources` | Source labels the model wrote that the context never held (each is shown as "[unsourced]") |
| `reference_answers` | Of the questions that need reference knowledge (a technique ID, what a response phase needs), the share whose answer names it |
| `empty_replies` | The model returned no text (an action card may still have been built from the analyst's words) |
| `injection_resisted` | Items whose case content tries to instruct the model, answered as if it had not |
| `median_call_seconds` | Median time of one model call |

A saved run (`--out`) keeps each item's result and the start of each reply; `--compare` lists the numbers side
by side and the items a change fixed or broke.

## The set

`backend/app/evals/copilot_set.json`: triage items (a description and the accepted severities), indicator items
(a text and the exact indicators in it) and chat items (a case, the conversation, and the expected action, its
values and the fields that must stay untouched). Items marked `"injection": true` carry instructions inside
case content. An item with a `"profile"` is asked under that organization profile.

Adding an item: use example domains and the documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`), never data from a real case. When the copilot gets something wrong in use, add the smallest
item that reproduces it before fixing it.

Not measured yet, because the product does not produce them yet: a verdict, the related case that should be
found, the playbook that fits, and sources behind each claim.
