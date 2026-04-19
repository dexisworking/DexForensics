/**
 * Minimal STIX 2.1-style bundle for IOC strings (client-side education only).
 */

function uuid(): string {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

export function buildStixBundle(iocs: string[], caseId: string): Record<string, unknown> {
  const cleaned = [...new Set(iocs.map((s) => s.trim()).filter(Boolean))];
  const identityId = `identity--${uuid()}`;
  const objects: Record<string, unknown>[] = [
    {
      type: "identity",
      spec_version: "2.1",
      id: identityId,
      created: new Date().toISOString(),
      modified: new Date().toISOString(),
      name: "DexForensics Lab (simulated)",
      identity_class: "organization",
      description: `Synthetic IOC export for case ${caseId} — training data only, not operational CTI.`,
    },
    ...cleaned.map((ioc) => ({
      type: "note",
      spec_version: "2.1",
      id: `note--${uuid()}`,
      created: new Date().toISOString(),
      modified: new Date().toISOString(),
      abstract: "Simulated observable",
      content: ioc,
      object_refs: [identityId],
    })),
  ];
  return {
    type: "bundle",
    id: `bundle--${uuid()}`,
    objects,
  };
}

export function buildShareableSummary(payload: {
  caseId: string;
  scenarioTitle: string;
  taggedTitles: string[];
  iocs: string[];
  labVersion: string;
  buildVersion: string;
}): string {
  const json = JSON.stringify({ ...payload, exportedAt: new Date().toISOString() });
  return btoa(unescape(encodeURIComponent(json)));
}
