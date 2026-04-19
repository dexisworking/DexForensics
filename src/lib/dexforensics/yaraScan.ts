import type { FsNode, YaraRuleDef } from "./types";

export interface YaraMatch {
  ruleId: string;
  ruleName: string;
  sourceLabel: string;
  matchedText: string;
  start: number;
}

export function flattenFileCorpus(root: FsNode, basePath = ""): { label: string; text: string }[] {
  const path = basePath ? `${basePath}\\${root.name}` : root.name;
  if (root.type === "file") {
    return root.content ? [{ label: path, text: root.content }] : [];
  }
  if (!root.children?.length) return [];
  return root.children.flatMap((ch) => flattenFileCorpus(ch, path));
}

function matchRule(text: string, pattern: string | RegExp): { start: number; len: number } | null {
  if (pattern instanceof RegExp) {
    const re = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);
    const m = re.exec(text);
    if (m && m.index !== undefined) return { start: m.index, len: m[0].length };
    return null;
  }
  const trimmed = pattern.trim();
  if (trimmed.startsWith("/") && trimmed.lastIndexOf("/") > 0) {
    const last = trimmed.lastIndexOf("/");
    const body = trimmed.slice(1, last);
    const flags = trimmed.slice(last + 1);
    try {
      const re = new RegExp(body, flags.includes("i") ? "gi" : "g");
      const m = re.exec(text);
      if (m && m.index !== undefined) return { start: m.index, len: m[0].length };
    } catch {
      return null;
    }
    return null;
  }
  const lower = text.toLowerCase();
  const sub = trimmed.toLowerCase();
  const idx = lower.indexOf(sub);
  if (idx === -1) return null;
  return { start: idx, len: trimmed.length };
}

export function runYaraScan(
  files: { label: string; text: string }[],
  memory: { label: string; text: string }[],
  rules: YaraRuleDef[],
): YaraMatch[] {
  const matches: YaraMatch[] = [];
  const scan = (label: string, text: string) => {
    for (const r of rules) {
      const hit = matchRule(text, r.pattern);
      if (hit) {
        matches.push({
          ruleId: r.id,
          ruleName: r.name,
          sourceLabel: label,
          matchedText: text.slice(hit.start, hit.start + hit.len),
          start: hit.start,
        });
      }
    }
  };
  for (const f of files) scan(f.label, f.text);
  for (const m of memory) scan(m.label, m.text);
  return matches;
}
