import { useCallback, useEffect, useRef, useState } from "react";
import { useApi } from "../api";

export function useResource<T>(path: string, refresh = 0) {
  const api = useApi();
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshError, setRefreshError] = useState<string | null>(null);
  const requestId = useRef(0);

  const load = useCallback(async () => {
    const id = ++requestId.current;
    setLoading(true);
    setError(null);
    setRefreshError(null);
    try {
      const value = await api<T | undefined>(path);
      if (id !== requestId.current) return;
      setData(value ?? null);
    } catch (loadError) {
      if (id !== requestId.current) return;
      setError(loadError instanceof Error ? loadError.message : "Unknown request failure.");
    } finally {
      if (id === requestId.current) {
        setLoading(false);
      }
    }
  }, [api, path]);

  /**
   * Refetches without the loading state, so the current view stays in place (polling). A
   * failure keeps the last good data and sets `refreshError`; resolves true on success.
   * Success also clears an error left by the initial load. Superseded requests are ignored
   * and resolve false.
   */
  const revalidate = useCallback(async () => {
    const id = ++requestId.current;
    try {
      const value = await api<T | undefined>(path);
      if (id !== requestId.current) return false;
      setData(value ?? null);
      setError(null);
      setRefreshError(null);
      setLoading(false);
      return true;
    } catch (loadError) {
      if (id !== requestId.current) return false;
      setRefreshError(loadError instanceof Error ? loadError.message : "Unknown request failure.");
      setLoading(false);
      return false;
    }
  }, [api, path]);

  useEffect(() => {
    void load();
    return () => {
      requestId.current += 1;
    };
  }, [load, refresh]);

  return { data, loading, error, refreshError, reload: load, revalidate };
}
