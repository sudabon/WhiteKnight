import { useSyncExternalStore } from "react"
import { Navigate, Outlet } from "react-router"
import { tokenStore } from "@/auth/tokenStore"

export function useSession() {
  return useSyncExternalStore(tokenStore.subscribe, tokenStore.getSnapshot)
}

export function RequireAuth() {
  const { authenticated, expired } = useSession()
  if (authenticated) return <Outlet />
  return <Navigate to={expired ? "/login?reason=expired" : "/login"} replace />
}
