# Sudo Audit

**Catch unintended network blocks before approving a policy change.**

Sudo Audit is an AI-assisted network policy review tool with deterministic validation, connectivity regression checks, auditable review decisions, and a reproducible Docker verification lab.

[Open the interactive demo](https://marce-inda.github.io/sudo-audit-hackathon/) · [Watch the English-narrated walkthrough](https://marce-inda.github.io/sudo-audit-hackathon/media/sudo-audit-devpost.mp4) · [See the evaluation results](#evaluation)

## Problem and business value

Platform engineering, site reliability, and security teams need to restrict network access while keeping essential service dependencies available. A policy can be syntactically valid and still interrupt payments, inventory, or other application workflows. Reviewing a proposed rule set manually makes it difficult to identify exactly which required connection will break.

Sudo Audit brings the impact check into the review workflow before deployment. A reviewer can identify a regression, trace the decision to the policy text, and share an auditable report with the team. The intended business value is fewer avoidable outages, less manual review effort, and clearer approval decisions. The current prototype demonstrates these capabilities in a payments use case. Production adoption, operational savings, and commercial demand remain to be validated.

## Solution and current capabilities

- **Interpret and validate policy intent.** Gemini interprets Spanish policy text into structured PolicyIR with source quotes. Python checks schema constraints, conflicts, evidence, and supported restrictions. Recognized ambiguous network terms require clarification.
- **Review changes before approval.** Compare current and proposed policies against the same connection sample and independently specified requirements. A failed requirement blocks approval, with the decision and supporting evidence available for review.
- **Verify reachability in a controlled lab.** Actual HTTP requests to local mock services exercise baseline, restrictive, and corrected Docker network configurations. Predictions are saved before the restricted and corrected runs.
- **Exercise repeatable agent-generated scenarios.** Gemini can propose a bounded sequence of probes. The same validated sequence is executed in each configuration, so repeated attempts can be compared.
- **Export evidence for review.** Markdown reports and hash-linked JSONL audit records are available in both the browser walkthrough and the local workflow.

| Entry point | Current behavior |
| --- | --- |
| [Public web demo](https://marce-inda.github.io/sudo-audit-hackathon/) | English interactive replay of two proposals, prepared review records, and recorded Docker evidence. Runs without credentials or a backend. |
| Local web demo | Recomputes the two review previews from recorded inputs and creates new audit events when exporting a decision. |
| CLI with optional Gemini API | Accepts new Spanish policy text, validates model output, checks supplied connections and requirements, and records review decisions. |
| Docker lab | Executes real HTTP probes on isolated local networks using the saved policy interpretations. The optional planner can create additional sequences over the same three mock services. |

## Architecture

```mermaid
flowchart TD
    A[Spanish policy text and clarification] --> B[Gemini interpreter or recorded response]
    B --> C[Grounding checks and PolicyIR validation]
    D[Current policy, connection sample, requirements] --> E[Deterministic decision engine and comparison]
    C --> E
    E --> F[Approval gate and human review]
    F --> G[Markdown report and JSONL audit]
    H[Gemini scenario planner or saved plan] --> I[Validated mock-service sequence]
    I --> J[Docker runner: baseline, restrictive, corrected]
    J -->|Observed baseline traffic| E
    E -->|Saved predictions| K[Compare predictions with observations]
    J -->|HTTP receipts and reachability| K
    K --> L[Recorded evidence]
    E --> M[English browser walkthrough]
    G --> M
    L --> M
```

| Component | Implementation |
| --- | --- |
| Policy interpretation | [Interpreter](policyir/interpreter.py), [grounding and ambiguity guards](policyir/guards.py), [response recordings](policyir/recorder.py) |
| Policy schema and semantics | [PolicyIR schema](policyir/schema.json), [validation](policyir/parser.py), [conflict checks](policyir/conflicts.py), [decision engine](policyir/decisions.py) |
| Change review | [Traffic impact](policyir/impact.py), [before-and-after comparison](policyir/review.py), [CLI and approval gate](policyir/cli.py) |
| Evidence and presentation | [Policy versions](policyir/versioning.py), [audit chain](policyir/audit.py), [Markdown reports](policyir/report.py), [browser replay and local server](demo/web_demo.py) |
| Independent verification | [Scenario planner](lab/agent.py), [bounded HTTP probe](lab/probe.py), [lab runner](lab/run.py), [Docker network configuration](lab/compose.yaml) |
| Evaluation | [Policy evaluator](demo/evaluate_policies.py), [test suite](tests/), [recorded benchmark](examples/heldout-results.json) |

The engine evaluates a cgroup-named subject and one traffic direction per policy. Its supported network selectors include IPv4 and IPv6 CIDRs, TCP and UDP, explicit ports, rule priorities, and default actions. The audit and enforce modes describe predicted logging and blocking behavior in the policy preview. Docker independently verifies destination reachability for the payments example.

## Security and data handling

- **AI trust boundary.** The interpreter requests structured JSON and source quotes. Deterministic validators check the proposal and independently defined connectivity requirements. Recognized ambiguous or unsupported inputs are rejected or require clarification. The guards cover supported policy patterns, so the operator must review the interpretation and provide accurate requirements and representative traffic.
- **Approval boundary.** A failed connectivity requirement prevents approval, including when the CLI's demonstration-only `--yes` option is selected. The local reviewer name and hash-linked decision record support review traceability. Identity verification and enterprise authorization are outside the prototype's scope.
- **Bounded agent execution.** The planner returns a list of service identifiers. Validation requires all three predefined mock services, repeated payment probes, and at most nine steps. The executor resolves identifiers to fixed lab endpoints and runs the plan without giving the model a command execution or policy deployment interface.
- **Lab isolation.** The Compose networks are internal, with no published service ports. Containers run as an unprivileged user, drop capabilities, use read-only filesystems and a read-only probe mount, and disable privilege escalation. The test uses ordinary HTTP over TCP port 443 to check reachability and peer receipts. TLS and general packet-filter behavior are outside the lab's verification scope.
- **Audit integrity.** SHA-256 hashes link the JSONL events and policy versions. Keep a trusted final hash independently to detect rewritten or truncated histories. The chain is a verification mechanism without digital signatures or an external immutable log.
- **Data exposure.** Public demo inputs, recordings, and evidence are synthetic examples and mock-service observations. The public page contains embedded replay data. The local web server binds to loopback by default and supports only fixed demo reviews. Live interpretation sends the submitted policy and clarification answers to Gemini, and live scenario planning sends the synthetic goal. API keys are read from local configuration. Local recordings, reports, and audit events can include policy text, evidence quotes, destinations, and reviewer identifiers, so review them before sharing.

### Scope of the prototype

The deliverable is a pre-deployment review prototype with experimentally verified lab reachability. It targets a bounded policy language and sample-based validation. Production enforcement, eBPF compilation, automatic pull request integration, multi-tenant hosting, authentication, and production traffic collection remain outside its implementation. The public demo provides a fixed reproducible example, while new policy interpretation and scenario generation run locally using optional Gemini credentials.

## Web demo

Open [the interactive review](https://marce-inda.github.io/sudo-audit-hackathon/) to see why the original proposal would block the sample payment-provider connection. Select **Try corrected proposal**, review both connectivity requirements, then select **Record demo approval**. Download the Markdown report and matching audit log from either completed review.

The public demo runs in English without a sign-in or API key. The policy preview uses recorded Gemini responses and sample traffic. The recorded Docker lab result shows real connections to mock services. Recording demo approval reveals a prepared review record.

### Interface screenshots

Screenshots from the public interactive demo:

| Original proposal | Corrected proposal | Docker lab and agent retry results |
| --- | --- | --- |
| [![Approval blocked](media/07-interface-blocked.jpg)](media/07-interface-blocked.jpg) | [![Demo approval recorded](media/08-interface-corrected.jpg)](media/08-interface-corrected.jpg) | [![Recorded Docker and agent results](media/09-interface-lab-and-agent.jpg)](media/09-interface-lab-and-agent.jpg) |

### Run the web demo locally

From the repository root, run:

```bash
python3 -m demo.web_demo
```

Open [the local demo](http://127.0.0.1:8000/). The local server creates a fresh audit record when a review decision is exported.

The web demo presents the sample policies, evidence, and reports in English. The interpreter was evaluated on the original Spanish text. The synthetic source fixtures and recorded responses preserve that wording so the results can be reproduced. The web demo runs locally with Python 3.10+ on Linux or WSL and needs no API key or third-party Python packages.

To share a self-contained replay, run `python3 -m demo.web_demo --export-html sudo-audit-demo.html` and open the generated file in any browser. It includes both review states, reports, and audit logs, and the approval button replays a prepared demo decision.

## Docker lab

The [recorded lab evidence](examples/lab-runs/payments.json) captures actual HTTP requests over TCP inside three isolated Docker networks. The payment provider, internal service, and unrelated destination are local mocks. The web demo shows the recorded run and lets reviewers download its predictions, connection results, and control checks.

| Phase | Payment provider | Unrelated destination |
| --- | --- | --- |
| Baseline | Reached | Reached |
| Restrictive policy | Unreachable | Unreachable |
| Corrected policy | Reached | Unreachable |

Run it from the repository root with Python 3.10+, Docker Engine, and Docker Compose:

```bash
work_dir="$(mktemp -d)"
python3 -m lab.run --output "$work_dir/run" --evidence "$work_dir/lab-evidence.json"
```

The baseline records the destinations actually reached. Sudo Audit consumes that CSV, replays the two Gemini interpretations, and writes its predictions before either test phase runs. Docker enforces destination reachability through independently configured network attachments. The lab exercises destination isolation using HTTP over TCP port 443. The policy preview evaluates port and protocol constraints in user space.

The runner checks that the destinations are reachable again from the baseline network configuration after testing both phases. Timeouts and application errors fail the comparison. The runner creates a new Compose project for each run and removes its containers and networks afterward. Run one copy of this lab per Docker daemon because the recorded policy uses fixed CIDRs. The first run may pull the official Python image.

### Agent-generated retry test

The optional Gemini planner proposes an ordered list of mock-service IDs. The executor validates the list, resolves IDs to the three lab destinations, and runs the same sequence in every phase. Repeated probes produce separate observations and receipts. The lab's expected outcomes come from fixed test requirements.

Replay the [saved Gemini plan](examples/lab-runs/agent-plan.json) without credentials:

```bash
work_dir="$(mktemp -d)"
python3 -m lab.run --scenario examples/lab-runs/agent-plan.json --output "$work_dir/run"
```

The [recorded retry evidence](examples/lab-runs/agent-retries.json) contains the original plan, predictions, and observations. All ten predictions matched the two test phases. The provider was reached on all three baseline attempts and all three corrected attempts, and on zero attempts under the restrictive configuration. [View the recorded retry test](https://marce-inda.github.io/sudo-audit-hackathon/#agent-review) or [download the English subtitles for the walkthrough](media/sudo-audit-devpost.srt).

To create another scenario, install the optional Gemini dependencies and configure the API key as described below. Then run:

```bash
work_dir="$(mktemp -d)"
python3 -m lab.agent --goal "Try the payment provider three times with an unrelated request between attempts." \
  --output "$work_dir/scenario.json"
python3 -m lab.run --scenario "$work_dir/scenario.json" --output "$work_dir/new-run"
```

## Review a proposed change

Use Linux with Python 3.10 or later. On Windows, run the demo in Linux through WSL. From the repository root, run:

```bash
python3 -m demo.replay_change
```

1. The first proposal restricts outbound payments traffic to the private network. The tool reports six newly denied sample connections. It flags the required Stripe connection and blocks approval.
2. The corrected proposal adds an exception for the sample Stripe endpoint on TCP port 443. It keeps Stripe allowed while denying unrelated external HTTPS. Both requirements pass. Enter `y` to record approval.

Both proposals replay real Gemini responses locally. The [baseline](examples/changes/payments-current.json), [requirements](examples/changes/payments-requirements.json), and traffic are synthetic. The baseline represents the current policy within the example. The audit log records both policy versions, the changes, the requirement results, and the review decision.

For another review, pass the current PolicyIR JSON with `--baseline` and supply a separate requirements file with `--requirements`. Each requirement names a workload, direction, destination IP, port, protocol, and expected `allow` or `deny` action. Requirements are checked even when a connection is absent from the traffic sample. The expected action is checked in both simulation modes. In `audit` mode, a denial would only be logged. A failed requirement returns exit code `6`, including when `--yes` is set.

### Share the review in a pull request

Run the demo with `--report-dir` to export the blocked and corrected reviews as separate Markdown files.

```bash
report_dir="$(mktemp -d)"
python3 -m demo.replay_change --report-dir "$report_dir"
ls "$report_dir"
```

`payments-regression.md` identifies the requirement that stopped approval. `payments-corrected.md` records that the Stripe connection stays allowed and the unrelated external connection would be blocked. Copy the report into a pull request to share the decision with reviewers.

For your own review, add `--report PATH` to the CLI command that uses `--baseline`. The report records the approval outcome, policy versions, required connectivity, proposed evidence, changes in sampled traffic, and hashes that point to the audit log. Choose a new output path for each review. Check the included source quotes before sharing a report outside your team.

## Inspect the recorded interpreter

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

The policy evaluation engine runs in user space. The `audit` mode shows which denials would be logged, and `enforce` mode shows which connections would be blocked.

The validator checks explicit CIDRs and port lists. It keeps the ports for each protocol separate when the source lists multiple protocols for one destination. If a supported restriction is missing or assigned to the wrong destination or protocol, the CLI stops and asks the operator to review the wording. Review each new proposal against its source before approving it.

## Evaluation

The automated test suite contains 101 tests. The independent Docker runs reproduced 6 of 6 predictions in the standard case and 10 of 10 in the agent-generated retry case. The baseline connectivity controls passed in both runs. The browser exposes the saved evidence for each result.

In one recorded evaluation with Gemini 3.6 Flash, **9 of 9 concrete policies** matched the expected decisions on the tested connections, and **3 of 3 ambiguous policies** prompted for the expected clarification. The [evaluation cases](examples/evaluation-policies.json) cover negation, rule priority, protocol restrictions, and distinct destination-and-port combinations. The results apply to this sample.

```bash
python3 -m demo.evaluate_policies --replay examples/evaluation-recordings
python3 -m unittest discover -s tests
```

The [independent benchmark](examples/heldout-policies.json) contains 36 additional synthetic policies with 108 expected connection decisions and six expected clarifications. The expected outcomes were written before recording model responses. The evaluator reports connection coverage, unexpected permissions, and unintended blocks alongside policy-level outcomes.

### Independent benchmark results

All 36 policies were evaluated using recorded responses from Gemini 3.6 Flash. The comparison uses the same responses and expected decisions on both runs. The [current case-by-case results](examples/heldout-results.json) and [recordings](examples/heldout-recordings/) are included.

| Measure | Before validator fix | After validator fix |
| --- | ---: | ---: |
| Concrete policies matching expected decisions | 26 / 30 | 30 / 30 |
| Expected clarifications | 6 / 6 | 6 / 6 |
| Proposals rejected by validation | 4 | 0 |
| Connection checks evaluated | 93 / 108 | 108 / 108 |
| Unexpected allows among evaluated denials | 0 / 44 | 0 / 52 |
| Unexpected denials among evaluated allows | 0 / 49 | 0 / 56 |

The validator recognizes phrases equivalent to “is limited to” and “is permitted” as evidence for an allow rule when the source links the phrase to the rule's destination. It also preserves each protocol's port restrictions when a policy lists multiple protocols for that destination. Regression tests cover negated statements, missing destinations, and port combinations that expand permissions.

Reproduce the evaluation offline:

```bash
python3 -m demo.evaluate_policies --cases examples/heldout-policies.json \
  --replay examples/heldout-recordings
```

To record a fresh run with the Gemini setup below and save a new summary:

```bash
run_dir="$(mktemp -d)"
python3 -m demo.evaluate_policies --cases examples/heldout-policies.json \
  --model gemini-3.6-flash --record "$run_dir/recordings" --results "$run_dir/results.json"
```

To resume an interrupted run, reuse its recording directory, add `--resume`, and choose a new results path. The evaluator returns a nonzero exit code when a case fails or is unevaluated, and writes the results JSON for inspection.

## Try a new policy

The live interpreter accepts Spanish policy text. Use the CLI help for exact options, and supply a baseline and independent requirements for a change review. Install the optional Gemini dependencies and set `GEMINI_API_KEY` in a local `.env` file or in your environment. The default model is `gemini-3.6-flash`. Set `GEMINI_MODEL` to select a different model. Each HTTP attempt uses a 30-second timeout. If Gemini times out or reaches a quota limit, the bundled demo remains available offline.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 -m policyir.cli --help
```

You can record a fresh run of the sample with `python3 -m demo.replay_payments --record "$(mktemp -d)"`. Use synthetic data for shared recordings. Responses can contain quotes, and the audit log stores the original text. To verify the chain against an independently retained final hash, use `policyir.audit.verify_audit_log(path, final_hash)`.
