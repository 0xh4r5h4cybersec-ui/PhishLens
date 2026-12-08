# Static Webpage Source Analysis

PhishLens can inspect pasted HTML or a saved `.html`/`.htm` file as inert source text. The parser is bounded to a maximum of 2 MiB by default, and dashboard limits can be lower depending on the operating mode.

## What it checks

- Password inputs and credential-like forms.
- Absolute form destinations and, when a page URL was supplied, destinations on another registrable domain.
- Hidden iframe and hyperlink patterns, including common `hidden`, ARIA, zero-size, and inline CSS indicators.
- Iframe, script, and other resource references, with cross-domain comparisons when page context is available.
- Meta refresh directives, executable URL schemes, and data URIs.
- A small set of script constructs that can decode or dynamically create code (`eval`, `atob`, `document.write`, `String.fromCharCode`, and `new Function`).
- Account or verification terms and common brand names in the page title.
- Absolute HTTP(S) URLs and domains; extracted URLs are also passed through the passive URL analyzer.

Each finding includes evidence, severity, explanation, and an analyst next step. Common benign patterns (identity providers, CDNs, hidden tracking elements, legitimate login forms) can trigger findings. These are investigation leads, not proof of phishing.

## Safety and limits

The optional page URL is parsed only as comparison context. PhishLens does not open the page, resolve names, follow redirects, render HTML, execute JavaScript, submit forms, or fetch external resources. Source bytes are not saved to SQLite. Extracted values are shown defanged in tables. Static analysis cannot establish what a live page does, and absence of a finding is not proof of safety.

## Example

Use only synthetic markup such as:

```html
<title>Account verification</title>
<form action="https://collect.example.invalid/submit" method="post">
  <input type="password" name="password">
</form>
```

With a supplied page context such as `https://login.example.com/`, the analyzer can report the password input and cross-domain form action. The destination remains unvisited.
