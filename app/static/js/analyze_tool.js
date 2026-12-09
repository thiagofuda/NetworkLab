const form = document.querySelector("#analysis-form");
const input = document.querySelector("#analysis-input");
const fileInput = document.querySelector("#analysis-file");
const submit = document.querySelector("#analysis-submit");
const loadExample = document.querySelector("#load-example");
const statusLine = document.querySelector("#analysis-status");
const findings = document.querySelector("#analysis-findings");
const responseDetails = document.querySelector("#analysis-response");
const jsonOutput = document.querySelector("#analysis-json");
const limit = Number(form.dataset.limit);
const sizeError = `Input exceeds ${limit / 1024} KiB.`;

function showStatus(message, type = "secondary") {
  statusLine.className = `text-${type}`;
  statusLine.textContent = message;
}

function resetResult() {
  findings.replaceChildren();
  findings.hidden = true;
  responseDetails.hidden = true;
  responseDetails.open = false;
  jsonOutput.textContent = "";
}

function addFinding(message) {
  const item = document.createElement("li");
  item.className = "list-group-item";
  item.textContent = message;
  findings.append(item);
  findings.hidden = false;
}

function showResult(result) {
  if ("errors" in result) {
    showStatus(result.valid
      ? "Policy structure is valid. Review any warnings."
      : "The policy has validation errors.", result.valid ? "success" : "danger");
    for (const [label, issues] of [["Error", result.errors], ["Warning", result.warnings]]) {
      for (const issue of issues) {
        const location = issue.path || (issue.line ? `Line ${issue.line}` : "");
        addFinding([label, location, issue.message, issue.suggestion].filter(Boolean).join(" · "));
      }
    }
  } else if (result.summary) {
    showStatus(`Plan analyzed (${result.provider.toUpperCase()}).`, "success");
    addFinding(Object.entries(result.summary)
      .map(([action, count]) => `${action.replaceAll("_", " ")}: ${count}`).join(" · "));
  } else {
    const inconclusive = result.status === "inconclusive";
    showStatus(inconclusive ? "Analysis is inconclusive." : "Analysis complete.",
      inconclusive ? "body" : "success");
  }
  if (result.findings) {
    if (result.findings.length === 0) {
      addFinding("No findings reported.");
    }
    for (const finding of result.findings) {
      const reference = finding.statement_indexes
        ? `Statements ${finding.statement_indexes.map((index) => index + 1).join(", ")}`
        : finding.resource;
      const note = finding.review_only ? "Review only" : finding.status;
      addFinding([finding.severity, finding.assessment, reference, finding.message,
        finding.explanation, note].filter(Boolean).join(" · "));
    }
  }
  if (result.truncated) {
    addFinding("Some results were omitted because the response limit was reached.");
  }
}

fileInput.addEventListener("change", async () => {
  const file = fileInput.files[0];
  if (!file) return;
  resetResult();
  input.value = "";
  if (file.size > limit) {
    fileInput.value = "";
    showStatus(sizeError, "danger");
    return;
  }
  submit.disabled = true;
  loadExample.disabled = true;
  try {
    input.value = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
    showStatus("File loaded. Submit the form to analyze it.");
  } catch {
    showStatus("Could not read the file as UTF-8 text.", "danger");
  } finally {
    fileInput.value = "";
    submit.disabled = false;
    loadExample.disabled = false;
  }
});

loadExample.addEventListener("click", () => {
  resetResult();
  input.value = document.querySelector("#analysis-example").value;
  showStatus("Example loaded. Submit the form to analyze it.");
  input.focus();
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  resetResult();
  const value = input.value;
  let body = value;
  const firstCharacter = value.trimStart()[0];
  if (form.dataset.statements === "true" && !["{", "["].includes(firstCharacter)) {
    const statements = value.split("\n").map((line) => line.trim()).filter(Boolean);
    body = JSON.stringify({ statements });
  }
  if (!value.trim()) {
    showStatus("Enter some input before submitting.", "danger");
    return;
  }
  if (new TextEncoder().encode(body).byteLength > limit) {
    showStatus(sizeError, "danger");
    return;
  }

  submit.disabled = true;
  fileInput.disabled = true;
  loadExample.disabled = true;
  showStatus("Running analysis…");
  try {
    // Usa a rota publica para manter os limites aplicados pelo proxy.
    const response = await fetch(form.dataset.endpoint, {
      method: "POST",
      headers: { "Content-Type": form.dataset.contentType },
      body,
    });
    const result = await response.json().catch(() => null);
    if (result) {
      jsonOutput.textContent = JSON.stringify(result, null, 2);
      responseDetails.hidden = false;
    }
    if (!response.ok || !result) {
      const detail = result?.detail;
      const message = typeof detail === "string" ? detail : detail?.message;
      showStatus(message || `The request could not be completed (HTTP ${response.status}).`,
        "danger");
      return;
    }
    showResult(result);
  } catch {
    showStatus("Could not reach InfraLab. Try again.", "danger");
  } finally {
    submit.disabled = false;
    fileInput.disabled = false;
    loadExample.disabled = false;
  }
});

submit.disabled = false;
loadExample.disabled = false;
