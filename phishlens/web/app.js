const form = document.querySelector("#composer");
const result = document.querySelector("#result");
const content = document.querySelector("#content");
const remember = document.querySelector("#remember");
const rememberHelp = document.querySelector("#remember-help");
const privacy = document.querySelector("#privacy");
const privacyLead = document.querySelector("#privacy-lead");
const announce = document.querySelector("#announce");
const count = document.querySelector("#count");
const examples = document.querySelector("#examples");
const submit = document.querySelector("#submit");
const sampleButton = document.querySelector("#sample");
const fileInput = document.querySelector("#capture");
const fileNote = document.querySelector("#file-note");
const checks = document.querySelector("#checks");
const liveNote = document.querySelector("#live-note");
const pictureInput = document.querySelector("#picture");
const pictureNote = document.querySelector("#picture-note");
const FILE_HINT = "Export a pcap or pcapng from Wireshark. Up to 8 MB. Read once, then discarded.";
const LIVE_HINT = "Live check is on. Paste, and the score updates. The link is not opened.";
const PICTURE_HINT = "The picture stays in this browser. PhishLens reads a QR code if it finds one, and does not save the picture.";
let metaState = { training_enabled: false };
const kindButtons = Array.from(document.querySelectorAll("[data-kind]"));

let inputKind = "auto";
let busy = false;
let liveTimer = 0;
let liveSeq = 0;
let deepSeq = 0;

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

function announceResult(text) {
  if (announce) announce.textContent = text;
}

function showEmpty() {
  clear(result);
  delete result.dataset.verdict;
  if (announce) result.append(announce);
  const row = el("div", "verdict-row");
  const ring = el("div", "ring");
  ring.style.setProperty("--p", "0");
  const hole = el("div", "ring-hole");
  hole.append(el("span", "ring-value", "—"), el("span", "ring-caption", "of 100"));
  ring.append(hole);
  const copy = el("div", "verdict-copy");
  copy.append(
    el("p", "kicker", "Result"),
    el("h2", null, "Nothing analyzed yet"),
    el("p", "lede", "Paste a message. The score appears here on its own. A low score is not a certificate of safety.")
  );
  row.append(ring, copy);
  result.append(row);
  announceResult("");
}

function showError(message) {
  clear(result);
  delete result.dataset.verdict;
  if (announce) result.append(announce);
  result.append(
    el("p", "kicker", "Result"),
    el("h2", null, "The check did not finish"),
    el("p", "lede", message)
  );
  announceResult(message);
}

function revealResult() {
  if (window.matchMedia("(max-width: 959px)").matches) {
    result.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function firstSentence(text) {
  const value = String(text || "").trim();
  const cut = value.indexOf(". ");
  if (cut === -1) return value;
  return value.slice(0, cut + 1);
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
  const detail = String(clue.detail || "").trim();
  if (detail && detail.length <= 220) {
    card.append(el("p", null, detail));
  } else if (detail) {
    card.append(el("p", null, firstSentence(detail)));
    const more = el("details", "more");
    more.append(el("summary", null, "Why"), el("p", null, detail));
    card.append(more);
  }
  return card;
}

function render(data) {
  clear(result);
  result.dataset.verdict = data.verdict;
  if (announce) result.append(announce);

  const row = el("div", "verdict-row");
  const ring = el("div", "ring");
  ring.style.setProperty("--p", "0");
  const score = String(data.score);
  const paintScore = () => ring.style.setProperty("--p", score);
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    paintScore();
  } else {
    requestAnimationFrame(() => requestAnimationFrame(paintScore));
  }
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
  if (data.verdict === "low") {
    summary.append(el("p", "limit", "A low score is not a certificate of safety."));
  }
  const firstAction = Array.isArray(data.next_steps) && data.next_steps.length ? data.next_steps[0] : "";
  if (firstAction) summary.append(el("p", "action-first", firstAction));
  if (data.verdict === "likely_phishing") {
    const help = (data.next_steps || []).find((step) => step.includes("already entered a password"));
    if (help) summary.append(el("p", "action-first", help));
  }
  row.append(ring, summary);

  result.append(
    row,
    el("h3", null, "Assessment"),
    el("p", "assessment", data.assessment)
  );
  announceResult(`${data.verdict_label}. Score ${data.score} of 100. ${firstAction}`);
  if (Array.isArray(data.facts) && data.facts.length) {
    const facts = el("ul", "facts");
    data.facts.forEach((fact) => facts.append(el("li", null, fact)));
    result.append(el("h3", null, "Reading"), facts);
  }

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

  const steps = el("ul", "steps");
  data.next_steps.forEach((step) => steps.append(el("li", null, step)));
  const sources = el("ul", "sources");
  data.sources.forEach((source) => {
    const item = el("li", "source");
    const top = el("div", "source-top");
    top.append(
      el("span", "source-name", source.label),
      el("span", `status status-${source.status}`, STATUS[source.status] || source.status)
    );
    item.append(top);
    sources.append(item);
  });
  result.append(el("h3", null, "Checks"), sources);
  const notes = el("details", "more");
  notes.append(el("summary", null, "What to do next"), steps);
  result.append(notes, el("p", "storage-note", data.storage_note));
  if (metaState.training_enabled) result.append(trainActions());
}

function addList(parent, title, rows) {
  if (!rows.length) return;
  parent.append(el("h3", null, title));
  const list = el("ul", "steps");
  rows.forEach((row) => list.append(el("li", null, row)));
  parent.append(list);
}

function appendCapture(report) {
  const capture = report.capture;
  const block = el("section", "reading");
  const shared = report.names_in_both.length
    ? `Shared name: ${report.names_in_both.join(", ")}.`
    : "No shared name.";
  block.append(
    el("p", "kicker", capture.fictional ? "Fictional capture" : "Capture"),
    el("h3", null, "This reading does not change the score"),
    el("p", "assessment", shared)
  );
  addList(block, "Only in the capture", report.names_only_in_capture);
  const detail = el("details", "more");
  const body = el("div");
  addList(body, "DNS names", capture.dns_names.map((item) => `${item.name} (${item.count})`));
  addList(body, "TLS server names", capture.tls_names.map((item) => `${item.name} (${item.count})`));
  addList(body, "HTTP host names", capture.http_hosts.map((item) => `${item.name} (${item.count})`));
  addList(
    body,
    "TCP connections",
    capture.connections.map((item) => {
      const start = item.started ? "connection start" : "later packets";
      const packets = item.packets === 1 ? "1 packet" : `${item.packets} packets`;
      return `${item.source} to ${item.destination}, ${packets}, ${start}`;
    })
  );
  addList(body, "What the capture does not show", capture.limitations);
  detail.append(
    el("summary", null, `${capture.parsed_packets} packets read`),
    body
  );
  block.append(detail, el("p", "storage-note", report.storage_note));
  result.append(block);
}

function trainActions() {
  const row = el("div", "actions");
  [["phishing", "Save as phishing"], ["ordinary", "Save as ordinary"]].forEach(([label, title]) => {
    const button = el("button", "secondary", title);
    button.type = "button";
    button.addEventListener("click", () => saveLabel(label, button));
    row.append(button);
  });
  return row;
}

async function saveLabel(label, button) {
  button.disabled = true;
  try {
    const response = await fetchReady("/api/train", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: content.value, label }),
    });
    const data = await readJson(response);
    const note = result.querySelector(".storage-note");
    if (!response.ok) {
      const detail = data && typeof data.detail === "string" ? data.detail : "The label was not saved.";
      if (note) note.textContent = detail;
      return;
    }
    if (note) {
      note.textContent = `Saved on this machine (${data.count}). A model can use it only when an API key is set, and it cannot lower the score.`;
    }
  } catch {
    const note = result.querySelector(".storage-note");
    if (note) note.textContent = "PhishLens isn't reachable. Start it and try again.";
  } finally {
    button.disabled = false;
  }
}

function renderReport(report, messageSavedNote) {
  if (!report.message) {
    clear(result);
    delete result.dataset.verdict;
    if (announce) result.append(announce);
    result.append(
      el("p", "kicker", "Result"),
      el("h2", null, "Capture only"),
      el("p", "lede", "No message score. The capture is not a phishing verdict.")
    );
    announceResult("Capture only. No message score.");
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

async function fetchReady(url, options) {
  let lastError;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      return await fetch(url, options);
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, 400 * (attempt + 1)));
    }
  }
  throw lastError;
}

function setLiveNote(text) {
  if (liveNote) liveNote.textContent = text;
}

function cancelLive() {
  window.clearTimeout(liveTimer);
  liveSeq += 1;
  deepSeq += 1;
  setLiveNote(LIVE_HINT);
}

function scheduleLive(reveal) {
  window.clearTimeout(liveTimer);
  const seq = ++liveSeq;
  if (fileInput.files && fileInput.files[0]) return;
  if (!content.value.trim()) {
    setLiveNote(LIVE_HINT);
    showEmpty();
    return;
  }
  setLiveNote("Checking the pasted text...");
  liveTimer = window.setTimeout(() => liveAnalyze(reveal, seq), 450);
}

async function liveAnalyze(reveal, seq) {
  if (busy || seq !== liveSeq) return;
  const text = content.value;
  if (!text.trim() || (fileInput.files && fileInput.files[0])) return;
  result.setAttribute("aria-busy", "true");
  try {
    const response = await fetchReady("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        content: text,
        input_kind: inputKind,
        remember: false,
        live: true,
      }),
    });
    if (seq !== liveSeq) return;
    const data = await readJson(response);
    if (!response.ok) {
      const detail = data && typeof data.detail === "string" ? data.detail : "Check the text and try again.";
      showError(detail);
      setLiveNote(detail);
      return;
    }
    render(data);
    setLiveNote("Local check finished. Checking public sources. The link is not opened.");
    if (reveal) revealResult();
    deepAnalyze(reveal);
  } catch {
    if (seq !== liveSeq) return;
    showError("PhishLens isn't reachable. Start it and try again.");
    setLiveNote("PhishLens isn't reachable. Start it and try again.");
  } finally {
    if (seq === liveSeq) result.removeAttribute("aria-busy");
  }
}

async function deepAnalyze(reveal) {
  if (busy) return;
  const text = content.value;
  if (!text.trim() || (fileInput.files && fileInput.files[0])) return;
  const seq = ++deepSeq;
  try {
    const response = await fetchReady("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        content: text,
        input_kind: inputKind,
        remember: remember.checked,
        live: false,
      }),
    });
    if (seq !== deepSeq || content.value !== text) return;
    const data = await readJson(response);
    if (!response.ok) {
      const detail = data && typeof data.detail === "string" ? data.detail : "The public checks did not finish.";
      setLiveNote(detail);
      return;
    }
    render(data);
    setLiveNote("Public checks finished. A miss is not proof the message is safe.");
    if (reveal) revealResult();
  } catch {
    if (seq !== deepSeq) return;
    setLiveNote("Public checks did not finish. The local score still stands.");
  }
}

function begin() {
  cancelLive();
  busy = true;
  submit.disabled = true;
  sampleButton.disabled = true;
  submit.textContent = "Analyzing...";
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
  const response = await fetchReady("/api/analyze", {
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
      const response = await fetchReady("/api/analyze", {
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
      revealResult();
      return;
    }
    const savedNote = await saveMessageIfAsked();
    if (savedNote === null) return;
    const body = new FormData();
    body.append("file", file, file.name);
    body.append("content", content.value);
    const response = await fetchReady("/api/capture", { method: "POST", body });
    const data = await readJson(response);
    if (!response.ok) {
      const detail = data && typeof data.detail === "string" ? data.detail : "PhishLens could not read that file.";
      showError(detail);
      return;
    }
    renderReport(data, savedNote);
    revealResult();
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
    const response = await fetchReady("/api/capture/sample", {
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
    revealResult();
  } catch {
    showError("PhishLens isn't reachable. Start it and try again.");
  } finally {
    finish();
  }
}

kindButtons.forEach((button) => {
  button.addEventListener("click", () => {
    setKind(button.dataset.kind);
    scheduleLive(false);
  });
});

content.addEventListener("input", () => {
  updateCount();
  scheduleLive(false);
});
content.addEventListener("paste", () => {
  window.setTimeout(() => scheduleLive(true), 0);
});
content.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
    event.preventDefault();
    form.requestSubmit();
  }
});

document.querySelector("#clear").addEventListener("click", () => {
  cancelLive();
  content.value = "";
  fileInput.value = "";
  if (pictureInput) pictureInput.value = "";
  fileNote.textContent = FILE_HINT;
  if (pictureNote) pictureNote.textContent = PICTURE_HINT;
  updateCount();
  showEmpty();
  content.focus();
});

sampleButton.addEventListener("click", useFictionalCapture);

fileInput.addEventListener("change", () => {
  const file = fileInput.files && fileInput.files[0];
  fileNote.textContent = file
    ? `${file.name}, ${file.size} bytes. It will be read for this request and not saved.`
    : FILE_HINT;
  if (file) cancelLive();
});

async function readPicture() {
  const file = pictureInput && pictureInput.files && pictureInput.files[0];
  if (!file) {
    if (pictureNote) pictureNote.textContent = PICTURE_HINT;
    return;
  }
  if (file.size > 8 * 1024 * 1024) {
    pictureNote.textContent = "That picture is larger than 8 MB. Choose a smaller screenshot.";
    pictureInput.value = "";
    return;
  }
  pictureNote.textContent = "Reading the picture in this browser...";
  try {
    const bitmap = await createImageBitmap(file);
    const canvas = document.createElement("canvas");
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const context = canvas.getContext("2d");
    if (!context) {
      pictureNote.textContent = "This browser could not read the picture. Paste the text from it instead.";
      return;
    }
    context.drawImage(bitmap, 0, 0);
    const image = context.getImageData(0, 0, canvas.width, canvas.height);
    const decoded = typeof jsQR === "function" ? jsQR(image.data, image.width, image.height) : null;
    if (!decoded || !decoded.data) {
      pictureNote.textContent = "No QR code was found. Paste the words from the picture instead. The picture was not saved.";
      return;
    }
    content.value = decoded.data;
    updateCount();
    setKind("auto");
    pictureNote.textContent = "QR code read. The link is not opened. The picture was not saved.";
    scheduleLive(true);
  } catch {
    pictureNote.textContent = "The picture could not be read. Paste the text from it instead.";
  }
}

if (pictureInput) {
  pictureInput.addEventListener("change", () => {
    readPicture();
  });
}

const qrSample = document.querySelector("#qr-sample");
if (qrSample) {
  qrSample.addEventListener("click", async () => {
    if (pictureNote) pictureNote.textContent = "Reading the fictional QR sample in this browser...";
    try {
      const response = await fetchReady("/qr-sample.png");
      if (!response.ok) {
        pictureNote.textContent = "The fictional QR sample could not be loaded.";
        return;
      }
      const blob = await response.blob();
      const file = new File([blob], "qr-sample.png", { type: "image/png" });
      const transfer = new DataTransfer();
      transfer.items.add(file);
      if (pictureInput) pictureInput.files = transfer.files;
      await readPicture();
    } catch {
      if (pictureNote) pictureNote.textContent = "The fictional QR sample could not be read.";
    }
  });
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  analyze();
});

async function loadMeta() {
  try {
    const response = await fetchReady("/api/meta");
    const meta = await response.json();
    metaState = meta;
    const model = meta.ai_configured ? `Model ${meta.ai_model}` : "Model off";
    const reputation = meta.threat_intel_configured ? "Reputation on" : "Reputation off";
    const registration = meta.lookups_enabled ? "Registration on" : "Registration off";
    const list = meta.urlhaus_configured ? "List on" : "List off";
    const google = meta.safe_browsing_configured ? "Google on" : "Google off";
    const labels = meta.training_enabled ? `${meta.training_examples} saved labels` : "Labels off";
    checks.textContent = `${model} · ${reputation} · ${registration} · ${list} · ${google} · ${labels}`;
    if (!meta.storage_enabled) {
      remember.disabled = true;
      remember.checked = false;
      rememberHelp.textContent = "Saving is off on this server. Nothing is written.";
    } else {
      remember.disabled = false;
      rememberHelp.textContent = "Saves the full message on this server, and only if you check this.";
    }
    let notice = "Stays on this machine. Links are not opened.";
    if (meta.ai_configured || meta.threat_intel_configured) {
      notice = "A configured service receives this text or its links. Links are still not opened. Extra checks can raise the score and cannot lower it.";
    } else if (meta.safe_browsing_configured) {
      notice = "The link is not opened. Public checks send the domain name, and Google Safe Browsing receives the link text. These checks can raise the score and cannot lower it.";
    } else if (meta.lookups_enabled || meta.urlhaus_configured) {
      notice = "The link is not opened. Public checks send only the domain name to registration and certificate services. These checks can raise the score and cannot lower it.";
    }
    privacy.textContent = notice;
    if (privacyLead) privacyLead.textContent = notice;
  } catch {
    privacy.textContent = "PhishLens isn't reachable. Start it and try again.";
  }
}

async function loadExamples() {
  try {
    const response = await fetchReady("/api/examples");
    const data = await response.json();
    data.examples.forEach((sample) => {
      const button = el("button", "example", sample.label);
      button.type = "button";
      button.addEventListener("click", () => {
        content.value = sample.content;
        updateCount();
        setKind("auto");
        content.focus();
        scheduleLive(true);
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
