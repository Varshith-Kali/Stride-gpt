export const MAX_ENTRIES = 10;

export type InventoryBackendMode = "memory" | "api";

export function getInventoryBackendMode(): InventoryBackendMode {
  const raw =
    typeof process !== "undefined"
      ? process.env?.NEXT_PUBLIC_INVENTORY_BACKEND
      : undefined;
  return raw === "api" ? "api" : "memory";
}
