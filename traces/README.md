# Traces

Real run logs, start to finish. Every run leaves the same four files:

| File | What it holds |
|---|---|
| `events.jsonl` | every step the agent took, with timings: what it saw and what it decided |
| `audit.jsonl` | every tool call, its arguments (secrets as fingerprints), the policy gate's decision and the result. Hash-chained: `quietkey verify <file>` detects any edit |
| `report.md` | the incident report the agent wrote |
| `result.json` | the final decision per secret |

No run contains a human approval: after the trigger, nothing is typed or clicked.

| Folder | Runs |
|---|---|
| [demo/S28-claude/](demo/S28-claude/) | **The run in the demo video**, live on Claude Opus 5.5: attacker fenced out, hidden cron kept working, ROTATED_HELD. Includes `terminal.txt`, the terminal session as printed. |
| [demo/S03-claude/](demo/S03-claude/) | Live on Claude: a voicemail says "it's just a test key"; ignored, key rotated and revoked. |
| [deepseek/](deepseek/) | All 31 scenarios, live on DeepSeek V4 Pro (`make deepseek-record`). |
| [offline/](offline/) | All 31 scenarios with the offline analyzer (`make eval` regenerates them). |

More traces:
- Trap Pack runs: [tests/trap-pack/](../tests/trap-pack/) (`*/traces/`).
- The unguarded agent's full transcripts: [tests/results/baseline/deepseek-careful/traces/](../tests/results/baseline/deepseek-careful/traces/).
