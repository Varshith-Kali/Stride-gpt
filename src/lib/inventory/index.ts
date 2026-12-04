import { apiInventoryStore } from "./api-store";
import { getInventoryBackendMode, MAX_ENTRIES } from "./config";
import { memoryInventoryStore } from "./memory-store";
import type { InventoryStore } from "./store";

export function selectStore(mode?: string): InventoryStore {
  const effective = mode ?? getInventoryBackendMode();
  if (effective === "api") {
    return apiInventoryStore;
  }
  return memoryInventoryStore;
}

export const inventoryStore: InventoryStore = selectStore();

export { MAX_ENTRIES, getInventoryBackendMode };
export type { InventoryStore } from "./store";
export type {
  InventoryCounts,
  InventoryEntry,
  InventoryRisk,
  InventoryStrideCategory,
  InventoryThreatItem,
} from "./types";
export {
  buildEntry,
  computeInventoryMetrics,
  getRiskScoreBandColor,
  isValidInventoryId,
  RISK_SCORE_TOOLTIP,
  validateInventoryEntry,
} from "./validate";
