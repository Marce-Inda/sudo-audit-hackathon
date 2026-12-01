# Sudo Audit

**Catch unintended network blocks before approving a policy.**

A platform team wants to restrict outbound traffic from its payments service to a private network. In the demo, Sudo Audit shows that the proposed policy would also block a sample Stripe connection. The reviewer can see the affected connection, the default-deny decision, and the sentence that supports it.

[Run the offline demo](#run-the-demo) · [See the evaluation results](#evaluation)

## What makes it different

- **Trace a decision back to the policy.** Gemini turns Spanish policy text into a structured proposal with source quotes. A Python simulator evaluates connections and shows the matched rule or default action alongside the supporting quote.
- **Resolve uncertainty before simulation.** When the policy says “trusted networks,” Sudo Audit asks for the network range. Validation also checks for conflicts, unsupported values, and missing explicit restrictions.
- **Review the impact before approval.** The reviewer sees which connections would be affected and can approve or decline. The audit log links that decision to the simulation they reviewed.

## Run the demo

Use Linux with Python 3.10 or later. On Windows, run the demo in Linux through WSL. From the repository root, run:

```bash
python3 -m demo.replay_payments
python3 -m demo.replay_payments ambiguous
```

Both commands replay recorded Gemini responses and run locally without dependencies, credentials, or network access. The demo shows an English translation of each policy and keeps the original Spanish wording in the evidence quotes.

| Case | What to look for |
| --- | --- |
| Precise policy | The simulator allows six of the twelve sample connections and would block six, including the synthetic Stripe connection. |
| Ambiguous policy | The reviewer sees a question about “trusted networks.” Enter `10.0.0.0/8` to complete the policy and see the resulting simulation. |

After reviewing the results, enter `y` to record approval or press Enter to decline. The CLI writes the review decision and its linked simulation to `audit.jsonl`. The traffic data is synthetic, and the Stripe hostname is an example label for a documentation IP address.

The prototype runs in user space. The `audit` mode shows which denials would be logged, and `enforce` mode shows which connections would be blocked.

The validator checks explicit CIDRs and port lists introduced by `TCP`, `UDP`, or `puerto(s)`. When the source pairs a CIDR with a protocol and port list, it checks those values together. If a supported restriction is missing or assigned to the wrong destination, the CLI stops and asks the operator to review the wording. Review each new proposal against its source before approving it.

## Evaluation

In one recorded evaluation with Gemini 3.6 Flash, **9 of 9 concrete policies** matched the expected decisions on the tested connections, and **3 of 3 ambiguous policies** prompted for the expected clarification. The [evaluation cases](examples/evaluation-policies.json) cover negation, rule priority, protocol restrictions, and distinct destination-and-port combinations. The results apply to this sample.

```bash
python3 -m demo.evaluate_policies --replay examples/evaluation-recordings
python3 -m unittest discover -s tests
```

## Try a new policy

The live interpreter accepts Spanish policy text. Install the optional Gemini dependencies and set `GEMINI_API_KEY` in a local `.env` file or in your environment. The default model is `gemini-3.6-flash`. Set `GEMINI_MODEL` to select a different model. Each HTTP attempt uses a 30-second timeout. If Gemini times out or reaches a quota limit, the bundled demo remains available offline.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 -m policyir.cli --help
```

You can record a fresh run of the sample with `python3 -m demo.replay_payments --record "$(mktemp -d)"`. Use synthetic data for shared recordings. Responses can contain quotes, and the audit log stores the original text. Keep the final audit hash separately if you want to verify the chain later with `policyir.audit.verify_audit_log(path, final_hash)`.
