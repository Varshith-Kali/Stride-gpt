import { MAX_ENTRIES } from "./config";
import type { InventoryStore } from "./store";
import type { InventoryEntry } from "./types";
import { isValidInventoryId, validateInventoryEntry } from "./validate";

let _entries: InventoryEntry[] = [];
const _listeners = new Set<() => void>();

function notifyAll(): void {
  for (const listener of _listeners) {
    listener();
  }
}

function cloneEntry(entry: InventoryEntry): InventoryEntry {
  return structuredClone(entry);
}

export const memoryInventoryStore: InventoryStore = {
  backend: "memory",

  async list(): Promise<InventoryEntry[]> {
    const validated: InventoryEntry[] = [];
    for (const item of _entries) {
      const clean = validateInventoryEntry(item);
      if (clean) validated.push(cloneEntry(clean));
    }
    return validated;
  },

  async get(id: string): Promise<InventoryEntry | null> {
    if (!isValidInventoryId(id)) return null;
    const found = _entries.find((e) => e.id === id);
    if (!found) return null;
    const clean = validateInventoryEntry(found);
    return clean ? cloneEntry(clean) : null;
  },

  async save(entry: InventoryEntry): Promise<InventoryEntry> {
    const clean = validateInventoryEntry(entry);
    if (!clean) {
      throw new Error("Invalid inventory entry");
    }
    const stored = cloneEntry(clean);
    _entries = [
      stored,
      ..._entries.filter((existing) => existing.id !== stored.id),
    ].slice(0, MAX_ENTRIES);
    notifyAll();
    return cloneEntry(stored);
  },

  async remove(id: string): Promise<boolean> {
    if (!isValidInventoryId(id)) return false;
    const before = _entries.length;
    _entries = _entries.filter((e) => e.id !== id);
    const removed = _entries.length !== before;
    if (removed) notifyAll();
    return removed;
  },

  async clear(): Promise<void> {
    if (_entries.length === 0) return;
    _entries = [];
    notifyAll();
  },

  subscribe(listener: () => void): () => void {
    _listeners.add(listener);
    return () => {
      _listeners.delete(listener);
    };
  },
};
