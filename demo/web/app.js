"use strict";

const get = (id) => document.getElementById(id);
const embedded = get("replay-data");
const replay = embedded ? JSON.parse(embedded.textContent) : null;
const choices = ["proposed", "corrected"];
const reviews = {};
const decisions = {};
const names = {
  "payments-provider": "Payment provider must stay reachable",
  "restrict-external-https": "Unrelated external HTTPS must be blocked",
};
const phaseNames = {baseline: "Baseline", restricted: "Restrictive policy", corrected: "Corrected policy"};
let selected = "proposed";
let busy = false;

function element(tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function saveFile(content, filename) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([content], {type: "text/plain;charset=utf-8"}));
  link.download = filename;
  document.body.append(link);
  link.click();
  setTimeout(() => { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
}

function showLab(evidence) {
  if (!evidence) return;
  const outcomeNames = {allow: "Reached", deny: "Unreachable", error: "Error"};
  const predictionNames = {allow: "Allow", deny: "Deny"};
  const checks = evidence.result.checks;
  const stages = [];
  get("lab-results").replaceChildren(...Object.entries(phaseNames).map(([phase, label]) => {
    const row = document.createElement("tr");
    const provider = checks.find((check) => check.phase === phase && check.service === "provider");
    const unrelated = checks.find((check) => check.phase === phase && check.service === "unrelated");
    const heading = element("th", label);
    heading.scope = "row";
    const outcome = outcomeNames[provider.observed];
    const stage = document.createElement("li");
    stage.append(element("span", label), element("strong", outcome));
    stage.dataset.outcome = provider.observed;
    stages.push(stage);
    row.append(
      heading,
      element("td", predictionNames[provider.predicted] || "Baseline control"),
      element("td", outcome),
      element("td", outcomeNames[unrelated.observed]),
    );
    return row;
  }));
  const predictions = checks.filter((check) => check.predicted);
  const matches = predictions.filter((check) => check.matched).length;
  get("lab-summary").textContent = `${matches} of ${predictions.length} predictions matched`;
  get("lab-download").addEventListener("click", () =>
    saveFile(JSON.stringify(evidence, null, 2) + "\n", "sudo-audit-lab-evidence.json"));
  get("lab-stages").replaceChildren(...stages);
  get("lab-overview").hidden = false;
  get("lab-review").hidden = false;
}

function showAgent(evidence) {
  if (!evidence) return;
  const services = {internal: "Inventory", provider: "Payment provider", unrelated: "Unrelated service"};
  const {scenario, result} = evidence;
  const predictions = result.checks.filter((check) => check.predicted);
  const matches = predictions.filter((check) => check.matched).length;
  get("agent-summary").textContent = `${matches} of ${predictions.length} predictions matched`;
  get("agent-description").textContent = `The agent proposed the retry sequence. The Docker lab ran the same sequence in each phase.`;
  get("agent-steps").replaceChildren(...scenario.plan.steps.map((service) => element("li", services[service])));
  get("agent-results").replaceChildren(...Object.entries(phaseNames).map(([phase, label]) => {
    const row = document.createElement("tr");
    const attempts = result.checks.filter((check) => check.phase === phase && check.service === "provider");
    const reached = attempts.filter((attempt) => attempt.observed === "allow").length;
    const heading = element("th", label);
    heading.scope = "row";
    row.append(heading, element("td", `${reached} of ${attempts.length} attempts`));
    return row;
  }));
  get("agent-download").addEventListener("click", () =>
    saveFile(JSON.stringify(evidence, null, 2) + "\n", "sudo-audit-agent-run.json"));
  get("agent-review").hidden = false;
}

async function request(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) throw new Error("The review could not be completed. Try again.");
  return response.json();
}

function render(focus = false) {
  const review = reviews[selected];
  const blocked = review.failed.length > 0;
  const approved = !blocked && Boolean(decisions[selected]);
  const passing = review.requirements.length - review.failed.length;
  get("review").hidden = false;
  for (const choice of choices) {
    get(choice).setAttribute("aria-pressed", String(choice === selected));
    get(choice).disabled = busy;
  }
  get("decision").dataset.state = blocked ? "blocked" : "clear";
  get("decision-label").textContent = blocked ? "Approval blocked" : approved ? "Demo approval recorded" : "Ready for review";
  get("decision-title").textContent = blocked ? "Checkout would lose its payment connection." : "Checkout would keep its payment connection.";
  get("decision-detail").textContent = blocked
    ? "The proposed policy allows only private-network traffic, which excludes the payment provider."
    : "The targeted exception allows the payment connection while unrelated external HTTPS remains blocked.";
  get("next").textContent = blocked ? "Try corrected proposal" : "Record demo approval";
  get("next").hidden = approved;
  get("next").disabled = busy;
  get("summary").textContent = `${passing} of ${review.requirements.length} requirements passed`;
  get("requirements").replaceChildren(...review.requirements.map((item) => {
    const requirement = item.requirement;
    const failed = item.after.decision !== requirement.expected;
    const row = element("article", "", "requirement");
    const name = element("h3", names[requirement.id] || requirement.description);
    const result = element("div", "", "result");
    result.append(
      element("strong", failed ? "Failed" : "Passed", failed ? "fail" : "pass"),
      element("span", `Current ${item.before.decision} → Proposed ${item.after.decision}`),
    );
    const evidence = [item.explanation, ...item.destination_evidence.map((quote) => `«${quote}»`)];
    const details = element("details", "", "requirement-evidence");
    details.append(
      element("summary", "See the policy evidence"),
      element("p", `${requirement.destination} · ${requirement.protocol.toUpperCase()} ${requirement.port}`, "endpoint"),
      element("blockquote", evidence.join(" · ")),
    );
    row.append(name, result, details);
    return row;
  }));
  get("changes-count").textContent = `${review.counts.newly_denied} newly denied`;
  get("changes").replaceChildren(...review.changes.map(({ before, after }) => {
    const row = document.createElement("tr");
    const endpoint = after.hostname || after.destination;
    row.append(
      element("td", `${endpoint} · ${after.port}/${after.protocol}`),
      element("td", before.impact),
      element("td", after.impact),
    );
    return row;
  }));
  get("source").textContent = review.text;
  get("rules").replaceChildren(...review.rules.map((rule) => element("li", rule)));
  get("model").textContent = `Recorded response · ${review.model} · Policy and evidence translated from Spanish`;
  get("report").disabled = busy || (!blocked && !approved);
  get("audit").disabled = get("report").disabled;
  get("export-note").textContent = !blocked && !approved ? "Complete the demo approval to export this review." : "";
  if (focus) get("decision-title").focus();
}

function select(choice) {
  selected = choice;
  get("feedback").textContent = "";
  render(true);
}

async function operate(action) {
  busy = true;
  get("feedback").textContent = "";
  render();
  try {
    await action();
  } catch (error) {
    get("feedback").textContent = error.message;
  } finally {
    busy = false;
    render();
  }
}

async function download(kind) {
  await operate(async () => {
    const decision = decisions[selected] ||= replay
      ? replay.decisions[selected]
      : await request(`/api/reviews/${selected}/decision`);
    const extension = kind === "report" ? "md" : "jsonl";
    saveFile(decision[kind], `payments-${selected}.${extension}`);
  });
}

for (const choice of choices) get(choice).addEventListener("click", () => select(choice));
get("next").addEventListener("click", async () => {
  if (selected === "proposed") {
    select("corrected");
    return;
  }
  await operate(async () => {
    decisions.corrected = replay ? replay.decisions.corrected : await request("/api/reviews/corrected/decision", {
      method: "POST",
      headers: {"X-Sudo-Audit-Demo": "approve"},
    });
  });
  if (decisions.corrected) get("decision-title").focus();
});
get("report").addEventListener("click", () => download("report"));
get("audit").addEventListener("click", () => download("audit"));

const initial = replay ? Promise.resolve(replay) : request("/api/reviews");
initial.then((data) => {
  Object.assign(reviews, data.reviews);
  get("feedback").textContent = "";
  render();
  showLab(data.lab);
  showAgent(data.agent);
}).catch((error) => {
  get("feedback").textContent = error.message;
  for (const choice of choices) get(choice).disabled = true;
});
