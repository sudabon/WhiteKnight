import { useQueryClient } from "@tanstack/react-query"
import { useEffect } from "react"
import { Link, Navigate, Outlet, Route, Routes } from "react-router"
import { LoginPage } from "@/auth/LoginPage"
import { RequireAuth } from "@/auth/RequireAuth"
import { tokenStore } from "@/auth/tokenStore"
import { Button } from "@/components/ui/button"
import { Audit } from "@/pages/project/Audit"
import { AuthContexts } from "@/pages/project/AuthContexts"
import { Candidates } from "@/pages/project/Candidates"
import { Findings } from "@/pages/project/Findings"
import { LlmUsage } from "@/pages/project/LlmUsage"
import { Overview } from "@/pages/project/Overview"
import { ProjectLayout } from "@/pages/project/ProjectLayout"
import { Report } from "@/pages/project/Report"
import { CreateProject } from "@/pages/projects/CreateProject"
import { ProjectList } from "@/pages/projects/ProjectList"

function ConsoleLayout() {
  return (
    <>
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-3">
          <Link to="/projects" className="font-semibold tracking-tight">WhiteKnight</Link>
          <Button type="button" variant="outline" onClick={() => tokenStore.clear()}>ログアウト</Button>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-8"><Outlet /></main>
    </>
  )
}

export function App() {
  const queryClient = useQueryClient()
  useEffect(() => tokenStore.subscribe(() => queryClient.clear()), [queryClient])

  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<RequireAuth />}>
        <Route element={<ConsoleLayout />}>
          <Route path="/projects" element={<ProjectList />} />
          <Route path="/projects/new" element={<CreateProject />} />
          <Route path="/projects/:projectId" element={<ProjectLayout />}>
            <Route index element={<Overview />} />
            <Route path="auth-contexts" element={<AuthContexts />} />
            <Route path="candidates" element={<Candidates />} />
            <Route path="findings" element={<Findings />} />
            <Route path="report" element={<Report />} />
            <Route path="audit" element={<Audit />} />
            <Route path="llm-usage" element={<LlmUsage />} />
          </Route>
          <Route path="*" element={<Navigate to="/projects" replace />} />
        </Route>
      </Route>
    </Routes>
  )
}
