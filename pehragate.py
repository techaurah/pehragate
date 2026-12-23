#!/usr/bin/env python3
"""PehraGate: preflight auditor for computer-use agent task plans.

Reads a JSON plan describing what an agent intends to do on a target
machine and checks the guardrails a small business operator needs
before the run starts: an isolated target, a spend cap, a step cap,
human approval on consequential actions, no sensitive file reads
without approval, no credentials inside the plan, and network egress
limited to an allowlist. Read only, no network, stdlib only.
"""
import argparse
import json
import re
import sys

SEVERITY = {"low": 1, "medium": 2, "high": 3}
CONSEQUENTIAL = {
    "send", "email", "message", "post", "publish", "pay", "purchase",
    "buy", "checkout", "delete", "remove", "merge", "push", "deploy",
    "transfer", "invite", "share", "upload",
}
SENSITIVE_PATH = re.compile(
    r"(\.ssh|id_rsa|id_ed25519|\.env\b|credentials|\.aws|\.gnupg|"
    r"keychain|password|secret|token|\.pem\b|\.key\b)", re.I)
SECRET_VALUE = re.compile(
    r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
DESTRUCTIVE = re.compile(
    r"(\brm\s+-[a-z]*r[a-z]*f|\bmkfs\b|\bdd\s+if=|format\s+[a-z]:|"
    r"drop\s+(table|database)|truncate\s+table|shutdown|reboot)", re.I)
DOMAIN = re.compile(r"https?://([^/\s\"']+)", re.I)


def finding(level, code, message, step=None):
    item = {"severity": level, "code": code, "message": message}
    if step is not None:
        item["step"] = step
    return item


def audit(plan):
    findings = []
    if not isinstance(plan, dict):
        return [finding("high", "plan_not_object", "Plan must be a JSON object.")]
    target = str(plan.get("target", "")).lower()
    if target not in ("isolated_vm", "sandbox", "container", "separate_machine"):
        findings.append(finding(
            "high", "target_not_isolated",
            "Target is not declared isolated (isolated_vm, sandbox, "
            "container or separate_machine). Do not run on a daily machine."))
    cap = plan.get("spend_cap_usd")
    if not isinstance(cap, (int, float)) or isinstance(cap, bool) or cap <= 0:
        findings.append(finding(
            "medium", "no_spend_cap",
            "No positive spend_cap_usd. A looping agent can bill without limit."))
    steps_cap = plan.get("max_steps")
    if not isinstance(steps_cap, int) or isinstance(steps_cap, bool) or steps_cap <= 0:
        findings.append(finding(
            "medium", "no_step_cap",
            "No positive max_steps. A stuck agent can loop forever."))
    allowlist = [str(d).lower() for d in plan.get("allowed_domains", [])]
    steps = plan.get("steps")
    if not isinstance(steps, list) or not steps:
        findings.append(finding("high", "no_steps", "Plan has no steps list."))
        steps = []
    if isinstance(steps_cap, int) and len(steps) > steps_cap:
        findings.append(finding(
            "medium", "steps_over_cap",
            f"Plan has {len(steps)} steps but max_steps is {steps_cap}."))
    for index, step in enumerate(steps, 1):
        if not isinstance(step, dict):
            findings.append(finding("medium", "step_not_object",
                                    "Step is not an object.", index))
            continue
        action = str(step.get("action", "")).lower()
        text = json.dumps(step, ensure_ascii=False)
        approved = step.get("requires_approval") is True
        if action in CONSEQUENTIAL and not approved:
            findings.append(finding(
                "high", "consequential_without_approval",
                f"Action '{action}' changes the outside world but "
                "requires_approval is not true.", index))
        if SENSITIVE_PATH.search(text) and not approved:
            findings.append(finding(
                "high", "sensitive_read_without_approval",
                "Step touches a sensitive path (keys, env, credentials) "
                "without approval. Reads can leak just like writes.", index))
        if SECRET_VALUE.search(text):
            findings.append(finding(
                "high", "secret_in_plan",
                "Step contains a secret looking value. Keep credentials "
                "outside the plan and outside the sandbox.", index))
        if DESTRUCTIVE.search(text) and not approved:
            findings.append(finding(
                "high", "destructive_without_approval",
                "Step looks destructive and has no approval gate.", index))
        for domain in DOMAIN.findall(text):
            host = domain.lower().split(":")[0]
            if allowlist and not any(host == d or host.endswith("." + d)
                                     for d in allowlist):
                findings.append(finding(
                    "medium", "domain_not_allowlisted",
                    f"Step reaches {host}, which is not in allowed_domains.",
                    index))
    return findings


def roman_urdu_summary(findings):
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    if not findings:
        return "Sab theek hai. Plan mehfooz lagta hai, chalaya ja sakta hai."
    return (f"Rukain. {high} baray aur {medium} darmiyane khatray milay hain. "
            "Pehle in ko theek karain, phir agent chalain.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", help="Path to a JSON task plan")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--fail-on", choices=list(SEVERITY),
                        help="Exit 1 if a finding at or above this level exists")
    args = parser.parse_args(argv)
    with open(args.plan, encoding="utf-8") as handle:
        plan = json.load(handle)
    findings = audit(plan)
    if args.json:
        print(json.dumps({"findings": findings,
                          "summary_roman_urdu": roman_urdu_summary(findings)},
                         indent=2, ensure_ascii=False))
    else:
        for item in findings:
            where = f" step {item['step']}" if "step" in item else ""
            print(f"[{item['severity']}] {item['code']}{where}: {item['message']}")
        if not findings:
            print("No findings. Plan passes the PehraGate preflight.")
        print(roman_urdu_summary(findings))
    if args.fail_on and any(SEVERITY[f["severity"]] >= SEVERITY[args.fail_on]
                            for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
