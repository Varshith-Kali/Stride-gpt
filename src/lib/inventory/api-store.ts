import { MAX_ENTRIES } from "./config";
import type { InventoryStore } from "./store";
import type { InventoryEntry } from "./types";
import { isValidInventoryId, validateInventoryEntry } from "./validate";

const API_TIMEOUT_MS = 10_000;
const _listeners = new Set<() => void>();

function notifyAll(): void {
  for (const listener of _listeners) {
    listener();
  }
}

async function fetchWithTimeout(
  url: string,
  init: NonNullable<Parameters<typeof fetch>[1]>
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), API_TIMEOUT_MS);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } catch (e: unknown) {
    if (e instanceof Error && e.name === "AbortError") {
      throw new Error("Inventory service request timed out");
    }
    throw new Error("Unable to reach inventory service");
  } finally {
    clearTimeout(timer);
  }
}

async function parseApiError(res: Response): Promise<Error> {
  if (res.status === 401 || res.status === 403) {
    return new Error("Not authorised");
  }
  return new Error(`Inventory service error (${res.status})`);
}

export const apiInventoryStore: InventoryStore = {
  backend: "api",

  async list(): Promise<InventoryEntry[]> {
    const res = await fetchWithTimeout("/api/inventory", {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      cache: "no-store",
    });
    if (!res.ok) throw await parseApiError(res);
    const raw = (await res.json()) as unknown;
    const list = Array.isArray(raw)
      ? raw
      : raw && typeof raw === "object" && Array.isArray((raw as { entries?: unknown }).entries)
        ? ((raw as { entries: unknown[] }).entries)
        : [];
    const validated: InventoryEntry[] = [];
    for (const item of list) {
      const clean = validateInventoryEntry(item);
      if (clean) validated.push(structuredClone(clean));
      if (validated.length >= MAX_ENTRIES) break;
    }
    return validated;
  },

  async get(id: string): Promise<InventoryEntry | null> {
    if (!isValidInventoryId(id)) return null;
    const res = await fetchWithTimeout(`/api/inventory/${encodeURIComponent(id)}`, {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      cache: "no-store",
    });
    if (res.status === 404) return null;
    if (!res.ok) throw await parseApiError(res);
    const raw = (await res.json()) as unknown;
    const clean = validateInventoryEntry(raw);
    return clean ? structuredClone(clean) : null;
  },

  async save(entry: InventoryEntry): Promise<InventoryEntry> {
    const clean = validateInventoryEntry(entry);
    if (!clean) {
      throw new Error("Invalid inventory entry");
    }
    const res = await fetchWithTimeout("/api/inventory", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(clean),
    });
    if (!res.ok) throw await parseApiError(res);
    const raw = (await res.json()) as unknown;
    const saved = validateInventoryEntry(raw) ?? clean;
    notifyAll();
    return structuredClone(saved);
  },

  async remove(id: string): Promise<boolean> {
    if (!isValidInventoryId(id)) return false;
    const res = await fetchWithTimeout(`/api/inventory/${encodeURIComponent(id)}`, {
      method: "DELETE",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    if (res.status === 404) return false;
    if (!res.ok) throw await parseApiError(res);
    notifyAll();
    return true;
  },

  async clear(): Promise<void> {
    const res = await fetchWithTimeout("/api/inventory", {
      method: "DELETE",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    if (!res.ok) throw await parseApiError(res);
    notifyAll();
  },

  subscribe(listener: () => void): () => void {
    _listeners.add(listener);
    return () => {
      _listeners.delete(listener);
    };
  },
};
