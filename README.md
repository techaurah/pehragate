# PehraGate

Preflight auditor for computer-use agent task plans. Before an agent
starts clicking, typing and running commands on a target machine,
PehraGate reads the JSON plan and checks the guardrails a small
business operator actually needs. Read only, no network, Python
standard library only.

Pehra means a guard watch in Urdu and Hindi. This tool stands watch
before the run, not after the damage.

## Why

Computer-use agents such as NVIDIA NOCA run inside a sandbox and act
on an isolated target machine, with tool approvals and recorded
actions. That is strong research tooling. A small business operator
still needs plain answers before a run: Is the target isolated? What
is the most this run can spend? How many steps before it must stop?
Which steps send, pay, publish or delete, and do they wait for a
human yes? Does any step read keys or credential files? PehraGate
checks exactly that, and explains the result in English plus a short
Roman Urdu summary.

## Checks

- Target declared isolated: `isolated_vm`, `sandbox`, `container` or
  `separate_machine`. A daily laptop target is flagged high.
- `spend_cap_usd` present and positive, so a looping agent cannot
  bill without limit.
- `max_steps` present and positive, and the plan does not exceed it.
- Consequential actions (send, pay, publish, delete, merge, deploy,
  upload and similar) carry `requires_approval: true`.
- Steps touching sensitive paths (`.ssh`, `.env`, credentials, keys)
  carry approval too. Reads can leak just like writes.
- No secret looking values inside the plan. Findings never echo the
  value back.
- Destructive commands (`rm -rf`, `mkfs`, `drop table` and similar)
  carry an approval gate.
- URLs stay inside `allowed_domains` when an allowlist is given.

## Use

```bash
python pehragate.py examples/plan.json
python pehragate.py plan.json --json
python pehragate.py plan.json --fail-on high
```

Exit code is 1 when a finding at or above the `--fail-on` level
exists, so it works as a CI gate before an agent run.

Example plan: see `examples/plan.json`.

## Plan format

```json
{
  "task": "Download invoices and email the summary",
  "target": "isolated_vm",
  "spend_cap_usd": 5,
  "max_steps": 30,
  "allowed_domains": ["example.com"],
  "steps": [
    {"action": "open", "url": "https://example.com/invoices"},
    {"action": "send", "what": "summary email", "requires_approval": true}
  ]
}
```

## Limits

PehraGate audits the declared plan. It cannot stop an agent that
deviates from the plan at runtime, and it is not a sandbox. Pair it
with real isolation, credential separation and exact call approvals.

## License

MIT. Built by TechAura, AI and Software Engineering.
https://techaurah.com
