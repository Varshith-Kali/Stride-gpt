import { MAX_ENTRIES } from "./config";
import type { InventoryEntry } from "./types";
import { isValidInventoryId, validateInventoryEntry } from "./validate";

export interface InventoryRepository {
  list(): Promise<InventoryEntry[]>;
  get(id: string): Promise<InventoryEntry | null>;
  save(entry: InventoryEntry): Promise<InventoryEntry>;
  remove(id: string): Promise<boolean>;
  clear(): Promise<void>;
}

const _serverEntries: InventoryEntry[] = [];

const inMemoryServerRepository: InventoryRepository = {
  async list(): Promise<InventoryEntry[]> {
    return _serverEntries.map((item) => structuredClone(item));
  },

  async get(id: string): Promise<InventoryEntry | null> {
    if (!isValidInventoryId(id)) return null;
    const found = _serverEntries.find((item) => item.id === id);
    return found ? structuredClone(found) : null;
  },

  async save(entry: InventoryEntry): Promise<InventoryEntry> {
    const clean = validateInventoryEntry(entry);
    if (!clean) {
      throw new Error("Invalid inventory entry");
    }
    const existingIndex = _serverEntries.findIndex(
      (item) => item.id === clean.id
    );
    if (existingIndex !== -1) {
      _serverEntries.splice(existingIndex, 1);
    }
    _serverEntries.unshift(clean);
    if (_serverEntries.length > MAX_ENTRIES) {
      _serverEntries.length = MAX_ENTRIES;
    }
    return structuredClone(clean);
  },

  async remove(id: string): Promise<boolean> {
    if (!isValidInventoryId(id)) return false;
    const idx = _serverEntries.findIndex((item) => item.id === id);
    if (idx === -1) return false;
    _serverEntries.splice(idx, 1);
    return true;
  },

  async clear(): Promise<void> {
    _serverEntries.length = 0;
  },
};

const UPSTREAM_TIMEOUT_MS = 10_000;

async function fetchUpstream(
  url: string,
  init: NonNullable<Parameters<typeof fetch>[1]>
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
  try {
    return await fetch(url, {
      ...init,
      redirect: "error",
      signal: controller.signal,
    });
  } catch (e: unknown) {
    if (e instanceof Error && e.name === "AbortError") {
      throw new Error("Upstream inventory storage timed out");
    }
    throw new Error("Unable to reach upstream inventory storage");
  } finally {
    clearTimeout(timer);
  }
}

function createWebhookRepository(
  baseUrl: string,
  authToken?: string
): InventoryRepository {
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  const buildHeaders = (withJson = false): Record<string, string> => {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (withJson) {
      headers["Content-Type"] = "application/json";
    }
    if (authToken) {
      headers["Authorization"] = `Bearer ${authToken}`;
    }
    return headers;
  };

  return {
    async list(): Promise<InventoryEntry[]> {
      const res = await fetchUpstream(normalizedBase, {
        method: "GET",
        headers: buildHeaders(),
        cache: "no-store",
      });
      if (!res.ok) {
        throw new Error(`Upstream storage error (${res.status})`);
      }
      const raw = (await res.json()) as unknown;
      const list = Array.isArray(raw)
        ? raw
        : raw &&
            typeof raw === "object" &&
            Array.isArray((raw as { entries?: unknown }).entries)
          ? (raw as { entries: unknown[] }).entries
          : [];
      const validated: InventoryEntry[] = [];
      for (const item of list) {
        const clean = validateInventoryEntry(item);
        if (clean) validated.push(clean);
        if (validated.length >= MAX_ENTRIES) break;
      }
      return validated;
    },

    async get(id: string): Promise<InventoryEntry | null> {
      if (!isValidInventoryId(id)) return null;
      const res = await fetchUpstream(`${normalizedBase}/${encodeURIComponent(id)}`, {
        method: "GET",
        headers: buildHeaders(),
        cache: "no-store",
      });
      if (res.status === 404) return null;
      if (!res.ok) {
        throw new Error(`Upstream storage error (${res.status})`);
      }
      const raw = (await res.json()) as unknown;
      return validateInventoryEntry(raw);
    },

    async save(entry: InventoryEntry): Promise<InventoryEntry> {
      const clean = validateInventoryEntry(entry);
      if (!clean) {
        throw new Error("Invalid inventory entry");
      }
      const res = await fetchUpstream(normalizedBase, {
        method: "POST",
        headers: buildHeaders(true),
        body: JSON.stringify(clean),
      });
      if (!res.ok) {
        throw new Error(`Upstream storage error (${res.status})`);
      }
      const raw = (await res.json().catch(() => null)) as unknown;
      return validateInventoryEntry(raw) ?? clean;
    },

    async remove(id: string): Promise<boolean> {
      if (!isValidInventoryId(id)) return false;
      const res = await fetchUpstream(`${normalizedBase}/${encodeURIComponent(id)}`, {
        method: "DELETE",
        headers: buildHeaders(),
      });
      if (res.status === 404) return false;
      if (!res.ok) {
        throw new Error(`Upstream storage error (${res.status})`);
      }
      return true;
    },

    async clear(): Promise<void> {
      const res = await fetchUpstream(normalizedBase, {
        method: "DELETE",
        headers: buildHeaders(),
      });
      if (!res.ok) {
        throw new Error(`Upstream storage error (${res.status})`);
      }
    },
  };
}

function isSafeExternalStorageUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return false;
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (
      !host ||
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host === "0.0.0.0" ||
      host === "169.254.169.254" ||
      host === "100.100.100.200" ||
      host === "metadata.google.internal" ||
      host.endsWith(".internal") ||
      host.endsWith(".local") ||
      host.startsWith("127.") ||
      host.startsWith("10.") ||
      host.startsWith("192.168.") ||
      host.startsWith("169.254.") ||
      host.startsWith("fc") ||
      host.startsWith("fd") ||
      host.startsWith("fe80:") ||
      host.startsWith("::ffff:127.") ||
      host.startsWith("::ffff:10.") ||
      host.startsWith("::ffff:192.168.") ||
      host.startsWith("::ffff:169.254.") ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

let _activeRepository: InventoryRepository | null = null;

export function registerInventoryRepository(repo: InventoryRepository): void {
  _activeRepository = repo;
}

export function getInventoryRepository(): InventoryRepository {
  if (_activeRepository) return _activeRepository;

  const webhookUrl = process.env.INVENTORY_STORAGE_URL?.trim();
  if (webhookUrl && isSafeExternalStorageUrl(webhookUrl)) {
    _activeRepository = createWebhookRepository(
      webhookUrl,
      process.env.INVENTORY_STORAGE_TOKEN?.trim()
    );
    return _activeRepository;
  }

  return inMemoryServerRepository;
}
