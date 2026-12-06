import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode
} from "react";
import { useApi } from "../api";
import type { Access } from "../types";

export interface AccessState {
  data: Access | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
  canOperate: boolean;
  canApprove: boolean;
  canAdminister: boolean;
}

const OPERATE_ROLES = new Set(["Bower.Operator", "Bower.Approver", "Bower.Administrator"]);
const APPROVE_ROLES = new Set(["Bower.Approver", "Bower.Administrator"]);

function toCapabilities(access: Access | null) {
  const roles = Array.isArray(access?.roles) ? access.roles : [];
  return {
    canOperate: roles.some((role) => OPERATE_ROLES.has(role)),
    canApprove: roles.some((role) => APPROVE_ROLES.has(role)),
    canAdminister: roles.includes("Bower.Administrator")
  };
}

const AccessContext = createContext<AccessState | null>(null);

export function AccessProvider({
  data,
  loading,
  error,
  reload,
  children
}: {
  data: Access | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
  children: ReactNode;
}) {
  const value = useMemo<AccessState>(
    () => ({ data, loading, error, reload, ...toCapabilities(data) }),
    [data, loading, error, reload]
  );
  return <AccessContext.Provider value={value}>{children}</AccessContext.Provider>;
}

/**
 * Returns the signed-in principal's access snapshot and role capabilities.
 * Inside <App>, this reads the single shared fetch performed by useConsoleView.
 * When a page is rendered standalone (e.g. unit tests), it falls back to fetching /api/access/me directly.
 */
export function useAccess(): AccessState {
  const provided = useContext(AccessContext);
  const api = useApi();
  const [data, setData] = useState<Access | null>(null);
  const [loading, setLoading] = useState(!provided);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  const reload = useCallback(() => {
    setAttempt((value) => value + 1);
  }, []);

  useEffect(() => {
    if (provided) {
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    api<Access>("/api/access/me")
      .then((result) => {
        if (active) {
          setData(result);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setData(null);
          setError(err instanceof Error ? err.message : "Could not check your access.");
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, [api, attempt, provided]);

  return useMemo<AccessState>(() => {
    if (provided) {
      return provided;
    }
    return { data, loading, error, reload, ...toCapabilities(data) };
  }, [provided, data, loading, error, reload]);
}
