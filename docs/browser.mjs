import { analyzeUrl } from "./url-analysis.mjs";

const form = document.querySelector("#url-form");
const output = document.querySelector("#url-result");

function append(tag, text, parent = output) {
  const element = document.createElement(tag);
  element.textContent = text;
  parent.append(element);
  return element;
}

form.addEventListener("submit", event => {
  event.preventDefault();
  output.replaceChildren();
  try {
    const result = analyzeUrl(form.elements.indicator.value);
    append("h3", result.score + " / 100 · " + result.classification);
    const host = append("p", "Destination: ");
    append("code", result.host, host);
    if (!result.findings.length) append("p", "No indicators matched these browser checks.");
    const list = append("ul", "");
    for (const item of result.findings) {
      append("li", "+" + item.points + " · " + item.title + ". " + item.detail, list);
    }
    append("p", "Browser checks cover URL text only. Scores are estimates. DNS, reputation, domain registration, redirects, and page content are outside this analysis.");
  } catch (error) {
    append("p", error instanceof Error ? error.message : "Unable to analyze this URL.");
  }
});
