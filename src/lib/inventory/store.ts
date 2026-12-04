import type { InventoryEntry } from "./types";

export interface InventoryStore {
  readonly backend: "memory" | "api";
  list(): Promise<InventoryEntry[]>;
  get(id: string): Promise<InventoryEntry | null>;
  save(entry: InventoryEntry): Promise<InventoryEntry>;
  remove(id: string): Promise<boolean>;
  clear(): Promise<void>;
  subscribe(listener: () => void): () => void;
}
