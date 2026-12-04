import type { AppType, Threat } from "@/lib/stride-engine";
import { sanitizeText, clamp } from "@/lib/validation";
import type {
  InventoryCounts,
  InventoryEntry,
  InventoryRisk,
  InventoryStrideCategory,
  InventoryThreatItem,
} from "./types";

const ALLOWED_APP_TYPES: ReadonlySet<AppType> = new Set<AppType>([
  "Web application",
  "Mobile application",
  "Desktop application",
  "Cloud service/API",
  "IoT device",
  "Generative AI application",
  "Agentic AI application",
  "Microservice architecture",
  "Other",
]);

const ALLOWED_STRIDE_CATEGORIES: ReadonlySet<InventoryStrideCategory> =
  new Set<InventoryStrideCategory>([
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
  ]);

const ALLOWED_RISKS: ReadonlySet<InventoryRisk> = new Set<InventoryRisk>([
  "Critical",
  "High",
  "Medium",
  "Low",
]);

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SAFE_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

export const MAX_APP_NAME_LEN = 120;
export const MAX_INVENTORY_THREATS = 50;
export const MAX_THREAT_TITLE_LEN = 300;
export const MAX_COMPONENT_LEN = 200;

export const RISK_SCORE_TOOLTIP =
  "Weighted severity: Critical 10 \u00b7 High 6 \u00b7 Medium 3 \u00b7 Low 1";

export function getRiskScoreBandColor(score: number): string {
  if (score >= 70) return "text-red-600";
  if (score >= 40) return "text-orange-700";
  return "text-slate-600";
}

function hasForbiddenOwnKeys(obj: object): boolean {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
  }
  return false;
}

export function isValidInventoryId(id: unknown): id is string {
  return (
    typeof id === "string" &&
    !FORBIDDEN_KEYS.has(id.toLowerCase()) &&
    SAFE_ID_RE.test(id)
  );
}

export function computeInventoryMetrics(threats: InventoryThreatItem[]): {
  counts: InventoryCounts;
  riskScore: number;
} {
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;

  for (const t of threats) {
    if (t.risk === "Critical") critical++;
    else if (t.risk === "High") high++;
    else if (t.risk === "Medium") medium++;
    else if (t.risk === "Low") low++;
  }

  const total = critical + high + medium + low;
  const riskScore =
    total === 0
      ? 0
      : Math.round(
          ((10 * critical + 6 * high + 3 * medium + 1 * low) / (10 * total)) *
            100
        );

  return {
    counts: {
      critical,
      high,
      medium,
      low,
      total,
    },
    riskScore: Math.max(0, Math.min(100, riskScore)),
  };
}

function validateThreatItem(
  raw: unknown,
  idx: number
): InventoryThreatItem | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  if (hasForbiddenOwnKeys(raw)) return null;

  const r = raw as Record<string, unknown>;
  if (typeof r.title !== "string") return null;
  const title = clamp(sanitizeText(r.title), MAX_THREAT_TITLE_LEN);
  if (!title) return null;

  const rawId =
    typeof r.id === "string" ? clamp(sanitizeText(r.id), 20).toUpperCase() : "";
  const id =
    rawId && SAFE_ID_RE.test(rawId)
      ? rawId
      : `T${String(idx + 1).padStart(3, "0")}`;

  const strideCategory: InventoryStrideCategory =
    typeof r.strideCategory === "string" &&
    ALLOWED_STRIDE_CATEGORIES.has(r.strideCategory as InventoryStrideCategory)
      ? (r.strideCategory as InventoryStrideCategory)
      : "Tampering";

  const risk: InventoryRisk =
    typeof r.risk === "string" && ALLOWED_RISKS.has(r.risk as InventoryRisk)
      ? (r.risk as InventoryRisk)
      : "Medium";

  const component =
    typeof r.component === "string"
      ? clamp(sanitizeText(r.component), MAX_COMPONENT_LEN)
      : "";

  return {
    id,
    title,
    strideCategory,
    risk,
    component,
  };
}

export function validateInventoryEntry(raw: unknown): InventoryEntry | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  if (hasForbiddenOwnKeys(raw)) return null;

  const r = raw as Record<string, unknown>;
  if (!isValidInventoryId(r.id)) return null;
  if (r.schemaVersion !== 1) return null;
  if (r.framework !== "STRIDE") return null;
  if (typeof r.appType !== "string" || !ALLOWED_APP_TYPES.has(r.appType as AppType)) {
    return null;
  }
  if (typeof r.appName !== "string") return null;
  const appName =
    clamp(sanitizeText(r.appName), MAX_APP_NAME_LEN) || "Untitled Application";

  if (typeof r.createdAt !== "string") return null;
  const parsedTime = Date.parse(r.createdAt);
  if (!Number.isFinite(parsedTime)) return null;
  const createdAt = new Date(parsedTime).toISOString();

  if (!Array.isArray(r.threats)) return null;
  const threats: InventoryThreatItem[] = [];
  for (let i = 0; i < r.threats.length && threats.length < MAX_INVENTORY_THREATS; i++) {
    const item = validateThreatItem(r.threats[i], threats.length);
    if (item) threats.push(item);
  }

  const { counts, riskScore } = computeInventoryMetrics(threats);

  return {
    id: r.id,
    schemaVersion: 1,
    appName,
    appType: r.appType as AppType,
    framework: "STRIDE",
    createdAt,
    counts,
    riskScore,
    threats,
  };
}

export function buildEntry(
  input: { appName?: string; appType: AppType },
  result: { threats: Threat[] }
): InventoryEntry {
  const id = crypto.randomUUID();
  const appName =
    clamp(sanitizeText(input.appName || ""), MAX_APP_NAME_LEN) ||
    "Untitled Application";
  const appType: AppType = ALLOWED_APP_TYPES.has(input.appType)
    ? input.appType
    : "Web application";

  const rawThreats = Array.isArray(result.threats)
    ? result.threats.slice(0, MAX_INVENTORY_THREATS)
    : [];

  const threats: InventoryThreatItem[] = rawThreats
    .map((t, idx) =>
      validateThreatItem(
        {
          id: t.id,
          title: t.threat,
          strideCategory: t.strideCategory,
          risk: t.risk,
          component: t.component,
        },
        idx
      )
    )
    .filter((t): t is InventoryThreatItem => t !== null);

  const { counts, riskScore } = computeInventoryMetrics(threats);

  return {
    id,
    schemaVersion: 1,
    appName,
    appType,
    framework: "STRIDE",
    createdAt: new Date().toISOString(),
    counts,
    riskScore,
    threats,
  };
}
