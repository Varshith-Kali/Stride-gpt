"use client";

import { useCallback, useEffect, useState } from "react";
import {
  inventoryStore,
  type InventoryEntry,
} from "@/lib/inventory";

export function useInventory() {
  const [entries, setEntries] = useState<InventoryEntry[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const list = await inventoryStore.list();
      setEntries(list);
      setError(null);
    } catch (e: unknown) {
      const msg =
        e instanceof Error
          ? e.message
          : "Unable to load threat model inventory.";
      setError(msg);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const unsubscribe = inventoryStore.subscribe(() => {
      void refresh();
    });
    return unsubscribe;
  }, [refresh]);

  const remove = useCallback(
    async (id: string) => {
      try {
        const ok = await inventoryStore.remove(id);
        await refresh();
        return ok;
      } catch (e: unknown) {
        const msg =
          e instanceof Error ? e.message : "Unable to remove inventory entry.";
        setError(msg);
        return false;
      }
    },
    [refresh]
  );

  const clear = useCallback(async () => {
    try {
      await inventoryStore.clear();
      await refresh();
    } catch (e: unknown) {
      const msg =
        e instanceof Error ? e.message : "Unable to clear inventory.";
      setError(msg);
    }
  }, [refresh]);

  return {
    entries,
    loading,
    error,
    remove,
    clear,
    refresh,
  };
}
