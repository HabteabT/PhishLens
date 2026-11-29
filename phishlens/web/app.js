const form = document.querySelector("#composer");
const result = document.querySelector("#result");
const content = document.querySelector("#content");
const remember = document.querySelector("#remember");
const rememberHelp = document.querySelector("#remember-help");
const privacy = document.querySelector("#privacy");
const count = document.querySelector("#count");
const examples = document.querySelector("#examples");
const submit = document.querySelector("#submit");
const kindButtons = Array.from(document.querySelectorAll("[data-kind]"));

let inputKind = "auto";
let busy = false;

const STATUS = {
  used: "Ran",
  skipped: "Not applicable",
  not_configured: "Off",
  unavailable: "Did not finish",
};

const SEVERITY = {
  info: "Note",
  low: "Mild clue",
  medium: "Strong clue",
  high: "Serious clue",
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function articleFor(label) {
  return /^[aeiou]/i.test(label) ? "an" : "a";
}

function setKind(kind) {
  inputKind = kind;
  kindButtons.forEach((button) => {
    button.setAttribute("aria-pressed", button.dataset.kind === kind ? "true" : "false");
  });
}

function updateCount() {
  count.textContent = `${content.value.length} / 20000`;
}

function showError(message) {
  clear(result);
  delete result.dataset.verdict;
  result.append(
    el("p", "kicker", "Result"),
    el("h2", null, "The check did not finish"),
    el("p", "lede", message)
  );
}

function renderClue(clue) {
  const card = el("article", `clue clue-${clue.severity}`);
  const top = el("div", "clue-top");
  top.append(
    el("span", "severity", SEVERITY[clue.severity] || clue.severity),
    el("span", "source-pill", clue.source_label)
  );
  card.append(top, el("h4", null, clue.title), el("p", null, clue.detail));
  if (clue.evidence) card.append(el("p", "evidence", clue.evidence));
  return card;
}

function render(data) {
  clear(result);
  result.dataset.verdict = data.verdict;

  const row = el("div", "verdict-row");
  const ring = el("div", "ring");
  ring.style.setProperty("--p", String(data.score));
  const hole = el("div", "ring-hole");
  hole.append(el("span", "ring-value", String(data.score)), el("span", "ring-caption", "of 100"));
  ring.append(hole);

  const summary = el("div", "verdict-copy");
  const kindLabel = data.input_kind_label || "message";
  summary.append(
    el("p", "kicker", "Result"),
    el("h2", "verdict-label", data.verdict_label),
    el("p", "read-as", `Read as ${articleFor(kindLabel)} ${kindLabel.toLowerCase()}`)
  );
  row.append(ring, summary);

  const bandLine = `Score bands: Low risk ${data.bands.low}, Suspicious ${data.bands.suspicious}, Likely phishing ${data.bands.likely_phishing}. Higher means more or stronger clues.`;
  result.append(
    row,
    el("p", "band-line", bandLine),
    el("p", "disclaimer", data.disclaimer),
    el("h3", null, "Assessment"),
    el("p", "assessment", data.assessment)
  );

  const clues = data.observations.filter((item) => item.kind !== "model");
  const comments = data.observations.filter((item) => item.kind === "model");
  result.append(el("h3", null, "Observed clues"));
  if (!clues.length) {
    result.append(
      el(
        "p",
        "empty-clues",
        "No clues were listed by the checks that ran. That is not a certificate of safety."
      )
    );
  } else {
    const list = el("div", "clue-list");
    clues.forEach((clue) => list.append(renderClue(clue)));
    result.append(list);
  }

  if (comments.length) {
    result.append(el("h3", null, "Model comment"));
    const list = el("div", "clue-list");
    comments.forEach((clue) => list.append(renderClue(clue)));
    result.append(list);
  }

  result.append(el("h3", null, "What to do next"));
  const steps = el("ol", "steps");
  data.next_steps.forEach((step) => steps.append(el("li", null, step)));
  result.append(steps);

  result.append(el("h3", null, "Sources"));
  const sources = el("ul", "sources");
  data.sources.forEach((source) => {
    const item = el("li", "source");
    const top = el("div", "source-top");
    top.append(
      el("span", "source-name", source.label),
      el("span", `status status-${source.status}`, STATUS[source.status] || source.status)
    );
    item.append(top, el("p", "source-detail", source.detail));
    sources.append(item);
  });
  result.append(sources, el("p", "storage-note", data.storage_note));
}

async function analyze() {
  if (busy) return;
  if (!content.value.trim()) {
    showError("Paste a link, email, or message first.");
    return;
  }
  busy = true;
  submit.disabled = true;
  submit.textContent = "Analyzing…";
  result.setAttribute("aria-busy", "true");
  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        content: content.value,
        input_kind: inputKind,
        remember: remember.checked,
      }),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      const detail = data && typeof data.detail === "string" ? data.detail : "Check the text and try again.";
      showError(detail);
      return;
    }
    render(data);
  } catch {
    showError("PhishLens isn't reachable. Start it and try again.");
  } finally {
    busy = false;
    submit.disabled = false;
    submit.textContent = "Analyze";
    result.removeAttribute("aria-busy");
  }
}

kindButtons.forEach((button) => {
  button.addEventListener("click", () => setKind(button.dataset.kind));
});

content.addEventListener("input", updateCount);
content.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
    event.preventDefault();
    form.requestSubmit();
  }
});

document.querySelector("#clear").addEventListener("click", () => {
  content.value = "";
  updateCount();
  content.focus();
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  analyze();
});

async function loadMeta() {
  try {
    const response = await fetch("/api/meta");
    const meta = await response.json();
    if (!meta.storage_enabled) {
      remember.disabled = true;
      remember.checked = false;
      rememberHelp.textContent = "Saving is off on this server. Nothing is written.";
    } else {
      remember.disabled = false;
      rememberHelp.textContent = "Saves the full message on this server, and only if you check this.";
    }
    if (meta.ai_configured || meta.threat_intel_configured) {
      privacy.textContent =
        "An optional service is configured. An AI review receives the text you submit. A reputation check receives extracted links. PhishLens still does not open those links.";
    } else {
      privacy.textContent =
        "Analysis stays on this machine. Links are not opened, and nothing is saved unless saving is turned on and you opt in.";
    }
  } catch {
    privacy.textContent = "PhishLens isn't reachable. Start it and try again.";
  }
}

async function loadExamples() {
  try {
    const response = await fetch("/api/examples");
    const data = await response.json();
    data.examples.forEach((sample) => {
      const button = el("button", "example", sample.label);
      button.type = "button";
      button.addEventListener("click", () => {
        content.value = sample.content;
        updateCount();
        setKind("auto");
        content.focus();
      });
      examples.append(button);
    });
  } catch {
    examples.append(el("p", "hint", "Samples could not be loaded. You can still paste your own text."));
  }
}

setKind("auto");
updateCount();
loadMeta();
loadExamples();
