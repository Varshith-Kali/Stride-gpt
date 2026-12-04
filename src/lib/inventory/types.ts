import type { AppType, Threat } from "@/lib/stride-engine";

export type InventoryRisk = Threat["risk"];
export type InventoryStrideCategory = Threat["strideCategory"];

export interface InventoryThreatItem {
  id: string;
  title: string;
  strideCategory: InventoryStrideCategory;
  risk: InventoryRisk;
  component: string;
}

export interface InventoryCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface InventoryEntry {
  id: string;
  schemaVersion: 1;
  appName: string;
  appType: AppType;
  framework: "STRIDE";
  createdAt: string;
  counts: InventoryCounts;
  riskScore: number;
  threats: InventoryThreatItem[];
}
