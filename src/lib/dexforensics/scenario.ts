/**
 * @deprecated Import from `@/lib/dexforensics/cases` and `@/lib/dexforensics/types` instead.
 * Re-exports the legacy “single case” shape for compatibility.
 */
export type * from "./types";
export {
  FORENSICS_CASE_LIST,
  getForensicsCase,
  artifactById,
  collectArtifactIdsFromSelection as collectAllArtifactIdsFromSelection,
} from "./cases";

import { getForensicsCase } from "./cases";

const legacy = getForensicsCase("ransomware_prep");
export const CASE_ID = legacy.caseId;
export const IMAGE_SHA256 = legacy.imageSha256;
export const artifacts = legacy.artifacts;
export const fileTree = legacy.fileTree;
export const memoryHits = legacy.memoryHits;
export const logLines = legacy.logLines;
