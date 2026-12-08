// Passive URL checks for the public browser edition.
const brands = ["amazon", "apple", "facebook", "google", "microsoft", "netflix", "paypal", "venmo", "whatsapp"];
const substitutions = new Map(Object.entries({0: "o", 1: "l", 3: "e", 4: "a", 5: "s", 7: "t"}));
const terms = /\b(account|auth|billing|credential|invoice|login|password|secure|signin|verify)\b/gi;

function differsByOne(label, brand) {
  if (label.length === brand.length) {
    return [...label].filter((char, index) => char !== brand[index]).length === 1;
  }
  const [shorter, longer] = label.length < brand.length ? [label, brand] : [brand, label];
  return longer.length - shorter.length === 1 && [...longer].some(
    (_, index) => longer.slice(0, index) + longer.slice(index + 1) === shorter,
  );
}

export function analyzeUrl(input) {
  if (input.length > 8192) throw new Error("Limit the URL to 8,192 characters.");
  const source = input.trim();
  if (!/^https?:\/\/[^/\\?#]+/i.test(source) || /[\x00-\x1f\x7f\\]/.test(source)) {
    throw new Error("Enter a complete HTTP or HTTPS URL with a hostname.");
  }

  let url;
  try {
    url = new URL(source);
  } catch {
    throw new Error("The browser could not parse this URL.");
  }

  const findings = [];
  const add = (points, title, detail) => findings.push({ points, title, detail });
  const host = url.hostname.replace(/\.$/, "");
  const ip = host.startsWith("[") || /^\d+(?:\.\d+){3}$/.test(host);
  const authority = source.split(/[/?#]/)[2];
  if (authority.includes("@")) add(50, "User information before the host", "The text before @ may distract from the destination.");
  if (ip) add(25, "Literal IP address", "Verify who controls the address through a trusted source.");
  if (url.protocol === "http:") add(1, "HTTP scheme", "The URL specifies a connection without TLS.");
  if (url.port && !["80", "443"].includes(url.port)) add(25, "Unusual port", "Check whether the destination normally uses this port.");
  const labels = host.split(".");
  if (labels.some(label => label.startsWith("xn--"))) {
    add(5, "Internationalized hostname", "Review the hostname for visually similar characters.");
  }
  if (!ip && labels.length >= 2) {
    // Compare the last name before the suffix. This edition has no public suffix list.
    const label = labels.at(-2);
    const normalized = [...label].map(char => substitutions.get(char) ?? char).join("");
    const match = !brands.includes(label) && brands.find(
      brand => normalized === brand || differsByOne(label, brand),
    );
    if (match) add(50, "Possible brand lookalike", "The hostname label " + label + " resembles " + match + ". Verify the domain through the brand’s official channel.");
  }
  const wording = (url.pathname + url.search).replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  const matches = [...new Set((wording.match(terms) ?? []).map(word => word.toLowerCase()))];
  if (matches.length) add(4, "Sign-in or verification wording", matches.join(", ") + " also appears in legitimate URLs.");
  const score = Math.min(80, findings.reduce((total, finding) => total + finding.points, 0));
  const classification = score >= 75 ? "Critical" : score >= 50 ? "High" : score >= 25 ? "Medium" : "Low";
  return { host, score, classification, findings };
}
