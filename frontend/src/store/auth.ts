import { create } from "zustand";
import { setCsrfToken } from "@/lib/api";
import type { User } from "@/types";

interface AuthState {
  user: User | null;
  permissions: string[];
  preferences: Record<string, unknown>;
  status: "loading" | "authenticated" | "anonymous";
  setSession: (user: User, csrf: string, permissions?: string[], preferences?: Record<string, unknown>) => void;
  setPreferences: (preferences: Record<string, unknown>) => void;
  clear: () => void;
  setStatus: (status: AuthState["status"]) => void;
}

export const useAuthStore = create<AuthState>((set) => ({
  user: null,
  permissions: [],
  preferences: {},
  status: "loading",
  setSession: (user, csrf, permissions = [], preferences = {}) => {
    setCsrfToken(csrf);
    set({ user, permissions, preferences, status: "authenticated" });
  },
  setPreferences: (preferences) => set({ preferences }),
  clear: () => {
    setCsrfToken(null);
    set({ user: null, permissions: [], preferences: {}, status: "anonymous" });
  },
  setStatus: (status) => set({ status }),
}));

export function useIsAdmin(): boolean {
  return useAuthStore((state) => state.user?.role === "admin");
}
