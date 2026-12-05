import type {
  AppType,
  AuthMethod,
  ThreatModelInput,
  Threat,
  LlmImage,
} from "@/lib/stride-engine";

export const APP_TYPES = [
  "Web application",
  "Mobile application",
  "Desktop application",
  "Cloud service/API",
  "IoT device",
  "Generative AI application",
  "Agentic AI application",
  "Microservice architecture",
  "Other",
] as const;

export const AUTH_METHODS = [
  "None",
  "Username/password",
  "OAuth 2.0",
  "OIDC",
  "SAML",
  "SSO",
  "API keys",
  "JWT",
  "Certificate-based",
  "mTLS",
] as const;

const ALLOWED_APP_TYPES: ReadonlySet<AppType> = new Set<AppType>(APP_TYPES);

const ALLOWED_AUTH_METHODS: ReadonlySet<AuthMethod> = new Set<AuthMethod>(
  AUTH_METHODS
);

export const LIMITS = {
  APP_NAME: 200,
  DESCRIPTION: 8000,
  THREAT_ID: 20,
  THREAT_TITLE: 300,
  THREAT_DESCRIPTION: 2000,
  THREAT_COMPONENT: 200,
  MAX_THREATS: 50,
  MAX_MITIGATIONS: 100,
  MAX_DFD_COMPONENTS: 50,
  MAX_DFD_FLOWS: 100,
} as const;

export function sanitizeText(s: string): string {
  return s
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "")
    .trim();
}

export function clamp(s: string, max: number): string {
  return s.length > max ? s.slice(0, max) : s;
}

export function validateThreatModelInput(
  raw: unknown
): ThreatModelInput | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Partial<ThreatModelInput>;

  const appName =
    typeof r.appName === "string"
      ? clamp(sanitizeText(r.appName), LIMITS.APP_NAME)
      : "";

  if (typeof r.description !== "string") return null;
  const description = sanitizeText(r.description);
  if (description.length < 10 || description.length > LIMITS.DESCRIPTION) {
    return null;
  }

  if (!r.appType || !ALLOWED_APP_TYPES.has(r.appType as AppType)) return null;

  if (!Array.isArray(r.authentication)) return null;
  const authentication = r.authentication.filter(
    (a): a is AuthMethod =>
      typeof a === "string" && ALLOWED_AUTH_METHODS.has(a as AuthMethod)
  );

  return {
    appName,
    appType: r.appType as AppType,
    description: clamp(description, LIMITS.DESCRIPTION),
    authentication,
    internetFacing: !!r.internetFacing,
    sensitiveData: !!r.sensitiveData,
    usesCloud: !!r.usesCloud,
    hasMultipleTenants: !!r.hasMultipleTenants,
  };
}

const STRIDE_CATEGORIES: readonly Threat["strideCategory"][] = [
  "Spoofing",
  "Tampering",
  "Repudiation",
  "Information Disclosure",
  "Denial of Service",
  "Elevation of Privilege",
];

function normalizeStrideCategory(raw: string): Threat["strideCategory"] {
  const cleaned = sanitizeText(raw).toLowerCase();
  for (const category of STRIDE_CATEGORIES) {
    if (cleaned === category.toLowerCase()) return category;
  }
  for (const category of STRIDE_CATEGORIES) {
    if (cleaned.includes(category.toLowerCase())) return category;
  }
  return "Tampering";
}

export function sanitizeThreats(threats: unknown[]): Threat[] {
  return threats
    .filter((t): t is Threat => {
      if (!t || typeof t !== "object" || Array.isArray(t)) return false;
      const th = t as Partial<Threat>;
      return (
        typeof th.threat === "string" &&
        typeof th.description === "string" &&
        typeof th.strideCategory === "string"
      );
    })
    .map((th, idx) => {
      const rawId =
        typeof th.id === "string"
          ? clamp(sanitizeText(th.id), LIMITS.THREAT_ID).toUpperCase()
          : "";
      const normalizedId = rawId
        ? rawId.replace(/^(T)[-_](\d{1,4})$/, "$1$2")
        : `T${String(idx + 1).padStart(3, "0")}`;
      return {
        id: normalizedId,
        category: typeof th.category === "string" ? clamp(sanitizeText(th.category), 100) : "",
        threat: clamp(sanitizeText(th.threat), LIMITS.THREAT_TITLE),
        component: clamp(sanitizeText(th.component || ""), LIMITS.THREAT_COMPONENT),
        description: clamp(sanitizeText(th.description), LIMITS.THREAT_DESCRIPTION),
        strideCategory: normalizeStrideCategory(th.strideCategory),
        mitreAttack: Array.isArray(th.mitreAttack)
          ? th.mitreAttack
              .filter((m) => typeof m === "string")
              .map((m) => clamp(sanitizeText(m), 60))
              .slice(0, 10)
          : [],
        risk: ["Low", "Medium", "High", "Critical"].includes(th.risk as string)
          ? (th.risk as Threat["risk"])
          : "Medium",
      };
    })
    .slice(0, LIMITS.MAX_THREATS);
}

const ALLOWED_IMAGE_TYPES = new Set<LlmImage["mimeType"]>([
  "image/png",
  "image/jpeg",
  "image/webp",
  "application/pdf",
]);

const MAX_IMAGES = 5;
const MAX_IMAGE_B64_CHARS = 5_592_405;
const BASE64_PAYLOAD_RE = /^[A-Za-z0-9+/=\r\n]+$/;

function hasExpectedBase64Prefix(
  mimeType: LlmImage["mimeType"],
  b64Payload: string
): boolean {
  const clean = b64Payload.replace(/[\r\n]/g, "").slice(0, 24);
  if (clean.length < 6) return false;
  if (mimeType === "image/png") return clean.startsWith("iVBORw0KGgo");
  if (mimeType === "image/jpeg") return clean.startsWith("/9j/");
  if (mimeType === "image/webp") return clean.startsWith("UklGR");
  if (mimeType === "application/pdf") return clean.startsWith("JVBERi0");
  return false;
}

export function validateImages(raw: unknown): LlmImage[] {
  if (!Array.isArray(raw)) return [];
  return (raw as unknown[])
    .filter((item): item is LlmImage => {
      if (!item || typeof item !== "object") return false;
      const img = item as Record<string, unknown>;
      const mime = img.mimeType as LlmImage["mimeType"];
      if (!ALLOWED_IMAGE_TYPES.has(mime)) return false;
      if (typeof img.dataUrl !== "string") return false;
      const prefix = `data:${mime};base64,`;
      if (!img.dataUrl.startsWith(prefix)) return false;
      if (img.dataUrl.length > MAX_IMAGE_B64_CHARS) return false;
      const b64Payload = img.dataUrl.slice(prefix.length);
      if (!b64Payload || !BASE64_PAYLOAD_RE.test(b64Payload)) return false;
      if (!hasExpectedBase64Prefix(mime, b64Payload)) return false;
      return true;
    })
    .map((img) => {
      const mime = img.mimeType as LlmImage["mimeType"];
      const fallbackName = mime === "application/pdf" ? "diagram.pdf" : "diagram.png";
      const safeName =
        typeof img.name === "string"
          ? clamp(
              sanitizeText(img.name).replace(/[/\\]+/g, "_"),
              180
            ) || fallbackName
          : fallbackName;
      return {
        mimeType: mime,
        dataUrl: img.dataUrl as string,
        name: safeName,
      };
    })
    .slice(0, MAX_IMAGES);
}

const FORBIDDEN_RECORD_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);
const SAFE_THREAT_KEY_RE = /^[A-Za-z0-9_-]{1,20}$/;

function validateThreatKeyedRecord(
  raw: unknown,
  requireNonEmptyValue: boolean
): Record<string, string> {
  const result: Record<string, string> = Object.create(null);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return result;
  let count = 0;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (count >= LIMITS.MAX_THREATS) break;
    if (typeof k !== "string" || typeof v !== "string") continue;
    const cleanKey = clamp(sanitizeText(k), LIMITS.THREAT_ID);
    if (
      !cleanKey ||
      FORBIDDEN_RECORD_KEYS.has(cleanKey.toLowerCase()) ||
      !SAFE_THREAT_KEY_RE.test(cleanKey)
    ) {
      continue;
    }
    const sanitized = clamp(sanitizeText(v), 500);
    if (requireNonEmptyValue && !sanitized) continue;
    result[cleanKey] = sanitized;
    count++;
  }
  return result;
}

export function validateCurrentControls(
  raw: unknown
): Record<string, string> {
  return validateThreatKeyedRecord(raw, false);
}

export function validateJustifications(
  raw: unknown
): Record<string, string> {
  return validateThreatKeyedRecord(raw, true);
}
