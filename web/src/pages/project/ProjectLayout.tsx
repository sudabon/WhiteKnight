import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useEffect, useRef } from "react"
import { Link, Outlet, useLocation, useParams } from "react-router"
import { ApiError } from "@/api/client"
import { getProject, projectPath } from "@/api/endpoints/projects"
import { ErrorPanel } from "@/components/ErrorPanel"
import { StateBadge } from "@/components/StateBadge"

export function ProjectLayout() {
  const { projectId } = useParams()
  if (!projectId) return <ErrorPanel message="プロジェクトが見つかりません。" />
  return <ProjectData key={projectId} id={projectId} />
}

function ProjectData({ id }: { id: string }) {
  const location = useLocation()
  const queryClient = useQueryClient()
  const query = useQuery({
    queryKey: ["project", id],
    queryFn: ({ signal }) => getProject(id, signal),
    refetchInterval: ({ state }) => {
      const status = state.data?.state
      if (state.error instanceof ApiError && state.error.status === 404) return false
      return status === "investigating" || status === "verifying" ? 2000 : false
    },
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
  })
  const status = query.data?.state
  const previousStatus = useRef(status)
  useEffect(() => {
    if (status && previousStatus.current && status !== previousStatus.current) {
      void queryClient.invalidateQueries({ queryKey: ["project-resources", id] })
      void queryClient.invalidateQueries({ queryKey: ["projects"] })
    }
    previousStatus.current = status
  }, [id, queryClient, status])

  const project = query.data
  return (
    <section className="grid min-w-0 gap-5">
      <div>
        <Link className="text-sm font-medium text-primary underline-offset-4 hover:underline" to="/projects">
          プロジェクト一覧に戻る
        </Link>
      </div>
      {query.isPending && <p role="status" className="text-muted">プロジェクトを読み込んでいます…</p>}
      {query.error && (
        <ErrorPanel
          error={query.error}
          message={query.error instanceof ApiError && query.error.status === 404
            ? "プロジェクトが見つかりません。" : undefined}
        />
      )}
      {project && (
        <>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <h1 className="min-w-0 break-words text-2xl font-semibold tracking-tight">{project.name}</h1>
            <StateBadge state={project.state} />
          </div>
          {project.failure && (
            <div role="alert" className="grid gap-1 rounded-md border border-red-200 bg-red-50 p-4 text-sm text-red-950">
              <code className="font-semibold">{project.failure.code}</code>
              <p className="whitespace-pre-wrap break-words">{project.failure.message}</p>
            </div>
          )}
          <nav aria-label="プロジェクト詳細" className="flex flex-wrap gap-1 border-b border-border text-sm">
            {[
              { suffix: "", label: "概要" },
              { suffix: "/auth-contexts", label: "認証コンテキスト" },
              { suffix: "/candidates", label: "候補と承認" },
              { suffix: "/findings", label: "所見" },
              { suffix: "/report", label: "レポート" },
              { suffix: "/audit", label: "監査ログ" },
              { suffix: "/llm-usage", label: "LLM 使用量" },
            ].map(({ suffix, label }) => {
              const to = projectPath(id) + suffix
              const selected = location.pathname === to
              return (
                <Link
                  aria-current={selected ? "page" : undefined}
                  className="border-b-2 border-transparent px-3 py-2 text-muted hover:text-primary aria-[current=page]:border-primary aria-[current=page]:font-medium aria-[current=page]:text-primary"
                  key={suffix}
                  to={to}
                >
                  {label}
                </Link>
              )
            })}
          </nav>
          <Outlet context={project} />
        </>
      )}
    </section>
  )
}
