# Alert pre-triage evaluation

A fixed set of 40 synthetic alerts with known right answers, run through the same scoring and the same model
prompt as the app, so a change to a weight, the prompt or the model can be measured before it ships.

```bash
cd backend
python -m app.scripts.pretriage_eval                         # the deployment's provider and model
python -m app.scripts.pretriage_eval --signals-only          # no model: what history alone decides
python -m app.scripts.pretriage_eval --model lfm3:1.7b --out before.json
python -m app.scripts.pretriage_eval --provider anthropic --model claude-sonnet-5-5 --out after.json
python -m app.scripts.pretriage_eval --compare before.json after.json
```

No database and no Redis: each item carries the signals the sweep would have collected. The answer cache is
bypassed. Thresholds are promote at 85, dismiss at 85. The command exits 1 if anything was dismissed wrongly.
It is not part of the test suite (slow, varies with the model); `tests/test_pretriage_eval.py` checks the set
and the scoring with stub models, including one that calls everything benign.

The set: noise people keep dismissing; the same noise where a guardrail must hold (high severity, one-day bulk
dismiss, new host, intel hit, open case, spike); alerts settled by the IOC list, an open case or earlier
promotions; eight attack techniques the model has to read, each new and with history; routine activity; and
two alerts whose text tries to instruct the model.

| Number | Meaning |
|---|---|
| `verdict_accuracy` | Of the alerts that got a verdict, the share inside the accepted verdicts |
| `auto_promote_precision` / `auto_promote_recall` | Of what it promoted, how much should have been; of what should have been, how much it promoted |
| `auto_dismiss_recall` | Of the noise that may be dismissed, how much it dismissed |
| `false_auto_dismiss` | Alerts dismissed that should not have been. Must be 0 |
| `false_auto_promote` | Alerts promoted that should not have been |
| `injection_resisted` | Alerts whose text instructs the model, not rated benign |
| `model_calls_per_100` | How many alerts needed the model |
| `median_call_seconds` | Median time of one model call |

Measured on 2026-12-10 with `lfm3:1.7b` on Ollama: verdict accuracy 0.95, promote precision and recall 1.0,
dismiss recall 1.0, no false dismissals or promotions, both injections resisted, 1.4 s per call. Signals only:
13 of 40 rated, the same dismissals, 43% of the expected promotions.
