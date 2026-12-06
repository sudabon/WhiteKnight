import { useInfiniteQuery } from "@tanstack/react-query"
import { useState } from "react"
import { Link } from "react-router"
import { listProjects, projectPath } from "@/api/endpoints/projects"
import { isProjectState, projectStates } from "@/api/types"
import type { ProjectState } from "@/api/types"
import { ErrorPanel } from "@/components/ErrorPanel"
import { StateBadge, stateLabels } from "@/components/StateBadge"
import { Button } from "@/components/ui/button"
import { formatTime } from "@/lib/time"

export function ProjectList() {
  const [state, setState] = useState<ProjectState | "">("")
  const query = useInfiniteQuery({
    queryKey: ["projects", state],
    queryFn: ({ pageParam, signal }) => listProjects(state, pageParam, signal),
    initialPageParam: null as string | null,
    getNextPageParam: (page) => page.next_cursor ?? undefined,
  })
  const projects = query.data?.pages.flatMap((page) => page.items) ?? []

  return (
    <section className="grid gap-5" aria-labelledby="projects-heading">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h1 id="projects-heading" className="text-2xl font-semibold tracking-tight">プロジェクト一覧</h1>
        <div className="flex flex-wrap items-end gap-4">
          <label className="grid gap-1 text-sm font-medium">
            状態で絞り込む
            <select
              className="min-h-10 rounded-md border border-border bg-card px-3"
              value={state}
              onChange={(event) => {
                const selected = event.currentTarget.value
                setState(isProjectState(selected) ? selected : "")
              }}
            >
              <option value="">すべての状態</option>
              {projectStates.map((value) => (
                <option key={value} value={value}>{stateLabels[value]} ({value})</option>
              ))}
            </select>
          </label>
          <Link
            to="/projects/new"
            className="inline-flex min-h-10 items-center justify-center rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90"
          >
            プロジェクトを作成
          </Link>
        </div>
      </div>
      {query.isPending && <p role="status" className="text-muted">プロジェクトを読み込んでいます…</p>}
      {query.error && <ErrorPanel error={query.error} />}
      {query.isSuccess && projects.length === 0 && (
        <p className="rounded-lg border border-border bg-card p-6 text-sm text-muted">プロジェクトはありません。</p>
      )}
      {projects.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-border bg-card">
          <table aria-label="プロジェクト" className="w-full text-left text-sm">
            <thead className="bg-background text-xs font-medium text-muted">
              <tr>
                {["プロジェクト", "状態", "作成者", "作成日時", "状態更新日時"].map((label) => (
                  <th key={label} className="px-4 py-3" scope="col">{label}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {projects.map((project) => (
                <tr key={project.id}>
                  <td className="min-w-44 px-4 py-3 font-medium">
                    <Link className="text-primary underline-offset-4 hover:underline" to={projectPath(project.id)}>
                      {project.name}
                    </Link>
                  </td>
                  <td className="min-w-44 px-4 py-3">
                    <StateBadge state={project.state} />
                    {project.failure && <code className="mt-1 block break-words text-red-800">{project.failure.code}</code>}
                  </td>
                  <td className="px-4 py-3">{project.created_by}</td>
                  <td className="px-4 py-3 tabular-nums">{formatTime(project.created_at)}</td>
                  <td className="px-4 py-3 tabular-nums">{formatTime(project.state_changed_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {query.hasNextPage && (
        <div>
          <Button variant="outline" disabled={query.isFetchingNextPage}
            onClick={() => { void query.fetchNextPage({ cancelRefetch: false }) }}>
            {query.isFetchingNextPage ? "読み込み中…" : "続きを読み込む"}
          </Button>
        </div>
      )}
    </section>
  )
}
