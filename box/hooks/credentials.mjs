/** Credential formats that are recognisable on sight, shared by both hooks. */

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const PLACEHOLDERS = join(homedir(), ".boxproof", "placeholders.json");

const FORMATS = {
  "AWS access key id": /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  "GitHub token": /\bgh[oprsu]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}/g,
  "GitLab token": /\bglpat-[A-Za-z0-9_-]{20,}/g,
  "Anthropic API key": /\bsk-ant-[A-Za-z0-9_-]{20,}/g,
  "OpenAI API key": /\bsk-proj-[A-Za-z0-9_-]{20,}/g,
  "Slack token": /\bxox[abprs]-[A-Za-z0-9-]{20,}/g,
  "Google API key": /\bAIza[A-Za-z0-9_-]{35}/g,
  "Stripe live key": /\b[rs]k_live_[A-Za-z0-9]{20,}/g,
  "private key": /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----/g,
};

/**
 * Names of the credential formats found in the text.
 *
 * The placeholders a credential proxy puts in the box look like real tokens on
 * purpose. They are let through by equality with the exact declared string, and
 * every match is looked at, so a real token next to a placeholder still counts.
 */
export function findCredentials(text) {
  const allowed = existsSync(PLACEHOLDERS) ? JSON.parse(readFileSync(PLACEHOLDERS, "utf8")) : [];
  return Object.entries(FORMATS)
    .filter(([, format]) => [...text.matchAll(format)].some(([match]) => !allowed.includes(match)))
    .map(([name]) => name);
}
