const form = document.querySelector("#composer");
const result = document.querySelector("#result");
const content = document.querySelector("#content");
const remember = document.querySelector("#remember");
const rememberHelp = document.querySelector("#remember-help");
const privacy = document.querySelector("#privacy");
const count = document.querySelector("#count");
const examples = document.querySelector("#examples");
const submit = document.querySelector("#submit");
const sampleButton = document.querySelector("#sample");
const fileInput = document.querySelector("#capture");
const fileNote = document.querySelector("#file-note");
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
  card.append(top, el("h4", null, clue.title));
  if (clue.evidence) card.append(el("p", "evidence", clue.evidence));
  if (clue.detail) {
    const more = el("details", "more");
    more.append(el("summary", null, "Why"), el("p", null, clue.detail));
    card.append(more);
  }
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

function addList(parent, title, rows, emptyText) {
  parent.append(el("h3", null, title));
  if (!rows.length) {
    parent.append(el("p", "hint", emptyText));
    return;
  }
  const list = el("ul", "steps");
  rows.forEach((row) => list.append(el("li", null, row)));
  parent.append(list);
}

function appendCapture(report) {
  const capture = report.capture;
  const block = el("section", "reading");
  block.append(
    el("p", "kicker", capture.fictional ? "Fictional capture" : "Capture"),
    el("h3", null, "This reading does not change the score"),
    el("p", "assessment", report.summary)
  );
  addList(block, "Names in the message and the capture", report.names_in_both, "None.");
  addList(block, "Names only in the message", report.names_only_in_message, "None.");
  addList(block, "Names only in the capture", report.names_only_in_capture, "None.");
  addList(
    block,
    "DNS names",
    capture.dns_names.map((item) => `${item.name} (${item.count})`),
    "No DNS question names were read."
  );
  addList(
    block,
    "TLS server names",
    capture.tls_names.map((item) => `${item.name} (${item.count})`),
    "No TLS server name was visible."
  );
  addList(
    block,
    "HTTP host names",
    capture.http_hosts.map((item) => `${item.name} (${item.count})`),
    "No unencrypted HTTP Host header was read."
  );
  addList(
    block,
    "TCP connections",
    capture.connections.map((item) => {
      const start = item.started ? "connection start" : "later packets";
      const packets = item.packets === 1 ? "1 packet" : `${item.packets} packets`;
      return `${item.source} → ${item.destination} · ${packets} · ${start}`;
    }),
    "No TCP connections were read."
  );
  block.append(
    el(
      "p",
      "hint",
      `${capture.file_format} · ${capture.packet_count} packets · ${capture.parsed_packets} read · ${capture.skipped_packets} skipped`
    )
  );
  addList(block, "What the capture does not show", capture.limitations, "None.");
  block.append(el("p", "storage-note", report.storage_note));
  result.append(block);
}

function renderReport(report, messageSavedNote) {
  if (!report.message) {
    clear(result);
    delete result.dataset.verdict;
    result.append(
      el("p", "kicker", "Result"),
      el("h2", null, "Capture only"),
      el("p", "lede", "No message was pasted, so there is no message score. The capture below is not a phishing verdict.")
    );
    appendCapture(report);
    return;
  }
  render(report.message);
  appendCapture(report);
  if (!messageSavedNote) return;
  const notes = result.querySelectorAll(".storage-note");
  if (!notes.length) return;
  notes[0].textContent = messageSavedNote;
  notes[notes.length - 1].textContent =
    "This capture was not saved. PhishLens read it in memory for this request and then discarded it.";
}

async function readJson(response) {
  return response.json().catch(() => null);
}

function begin() {
  busy = true;
  submit.disabled = true;
  sampleButton.disabled = true;
  submit.textContent = "Analyzing…";
  result.setAttribute("aria-busy", "true");
}

function finish() {
  busy = false;
  submit.disabled = false;
  sampleButton.disabled = false;
  submit.textContent = "Analyze";
  result.removeAttribute("aria-busy");
}

async function saveMessageIfAsked() {
  if (!remember.checked || !content.value.trim()) return "";
  const response = await fetch("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      content: content.value,
      input_kind: inputKind,
      remember: true,
    }),
  });
  const data = await readJson(response);
  if (!response.ok) {
    const detail = data && typeof data.detail === "string" ? data.detail : "Check the text and try again.";
    showError(detail);
    return null;
  }
  return data.storage_note || "";
}

async function analyze() {
  if (busy) return;
  const file = fileInput.files && fileInput.files[0];
  if (!content.value.trim() && !file) {
    showError("Paste a link, email, or message first.");
    return;
  }
  if (file && file.size > 8 * 1024 * 1024) {
    showError("That capture is larger than 8 MB. Export a smaller file from the lab.");
    return;
  }
  begin();
  try {
    if (!file) {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          content: content.value,
          input_kind: inputKind,
          remember: remember.checked,
        }),
      });
      const data = await readJson(response);
      if (!response.ok) {
        const detail = data && typeof data.detail === "string" ? data.detail : "Check the text and try again.";
        showError(detail);
        return;
      }
      render(data);
      return;
    }
    const savedNote = await saveMessageIfAsked();
    if (savedNote === null) return;
    const body = new FormData();
    body.append("file", file, file.name);
    body.append("content", content.value);
    const response = await fetch("/api/capture", { method: "POST", body });
    const data = await readJson(response);
    if (!response.ok) {
      const detail = data && typeof data.detail === "string" ? data.detail : "PhishLens could not read that file.";
      showError(detail);
      return;
    }
    renderReport(data, savedNote);
  } catch {
    showError("PhishLens isn't reachable. Start it and try again.");
  } finally {
    finish();
  }
}

async function useFictionalCapture() {
  if (busy) return;
  begin();
  try {
    const savedNote = await saveMessageIfAsked();
    if (savedNote === null) return;
    const response = await fetch("/api/capture/sample", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: content.value }),
    });
    const data = await readJson(response);
    if (!response.ok) {
      const detail = data && typeof data.detail === "string" ? data.detail : "PhishLens could not read the fictional capture.";
      showError(detail);
      return;
    }
    renderReport(data, savedNote);
  } catch {
    showError("PhishLens isn't reachable. Start it and try again.");
  } finally {
    finish();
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
  fileInput.value = "";
  fileNote.textContent = "pcap or pcapng, up to 8 MB. PhishLens does not listen to your network. The file is read for this request and is not saved.";
  updateCount();
  content.focus();
});

sampleButton.addEventListener("click", useFictionalCapture);

fileInput.addEventListener("change", () => {
  const file = fileInput.files && fileInput.files[0];
  fileNote.textContent = file
    ? `${file.name} · ${file.size} bytes. It will be read for this request and not saved.`
    : "pcap or pcapng, up to 8 MB. PhishLens does not listen to your network. The file is read for this request and is not saved.";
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
