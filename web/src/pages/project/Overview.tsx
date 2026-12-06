import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useEffect, useRef, useState } from "react"
import { Link, useOutletContext } from "react-router"
import { projectPath, startInvestigation } from "@/api/endpoints/projects"
import type { Project } from "@/api/types"
import { tokenStore } from "@/auth/tokenStore"
import { ErrorPanel } from "@/components/ErrorPanel"
import { stateLabels } from "@/components/StateBadge"
import { Button } from "@/components/ui/button"
import { getStateActions } from "@/domain/stateActions"
import { refreshOnInvalidState } from "@/lib/formErrors"
import { formatTime } from "@/lib/time"
import { CancelProjectDialog } from "@/pages/project/CancelProjectDialog"

function formatElapsed(sinceIso: string, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((nowMs - Date.parse(sinceIso)) / 1000))
  const minutes = Math.floor(diffSec / 60)
  const seconds = diffSec % 60
  return minutes > 0 ? `${minutes}分 ${seconds}秒` : `${seconds}秒`
}

export function Overview() {
  const project = useOutletContext<Project>()
  const queryClient = useQueryClient()
  const submittingInvestigate = useRef(false)
  const actions = getStateActions(project.state)
  const [nowMs, setNowMs] = useState(() => Date.now())

  useEffect(() => {
    if (project.state !== "investigating") return
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [project.state])

  const investigateMutation = useMutation({
    mutationFn: () => startInvestigation(project.id),
    onMutate: () => tokenStore.getRevision(),
    onSuccess: async (result, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      await queryClient.cancelQueries({ queryKey: ["project", project.id], exact: true })
      if (revision !== tokenStore.getRevision()) return
      queryClient.setQueryData<Project>(["project", project.id], (current) =>
        current ? { ...current, state: result.state } : current,
      )
      void queryClient.invalidateQueries({ queryKey: ["project", project.id], exact: true })
      void queryClient.invalidateQueries({ queryKey: ["projects"] })
    },
    onError: (error, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      refreshOnInvalidState(queryClient, project.id, error)
    },
    onSettled: () => {
      submittingInvestigate.current = false
    },
  })

  function handleStartInvestigation() {
    if (!actions.startInvestigate || submittingInvestigate.current || investigateMutation.isPending) return
    submittingInvestigate.current = true
    investigateMutation.mutate()
  }

  const configuration = [
    ["プロジェクト ID", project.id],
    ["開始 URL", project.start_url],
    ["許可ドメイン", project.allowed_api_domains.join("\n")],
    ["許可する内部 CIDR", project.allowed_internal_cidrs?.join("\n") || "設定なし"],
    ["送信レート (件/秒)", project.rate_limit_rps],
    ["最大同時実行数", project.max_concurrency],
    ["リクエストタイムアウト (秒)", project.request_timeout_seconds],
    ["作成者", project.created_by],
    ["作成日時", formatTime(project.created_at)],
    ["状態更新日時", formatTime(project.state_changed_at)],
  ]

  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <Button
          type="button"
          disabled={!actions.startInvestigate || investigateMutation.isPending}
          onClick={handleStartInvestigation}
        >
          {investigateMutation.isPending ? "調査を開始中…" : "調査を開始"}
        </Button>
        <CancelProjectDialog project={project} />
        {project.state === "awaiting_approval" && (
          <Link
            to={`${projectPath(project.id)}/candidates`}
            className="text-sm font-medium text-primary underline-offset-4 hover:underline"
          >
            候補と承認画面を開く
          </Link>
        )}
      </div>
      {investigateMutation.error && <ErrorPanel error={investigateMutation.error} />}
      {project.state === "investigating" && (
        <div role="status" className="rounded-md border border-blue-200 bg-blue-50 p-4 text-sm text-blue-950">
          調査を実行中です…（経過時間: {formatElapsed(project.state_changed_at, nowMs)}）
        </div>
      )}
      <section className="rounded-lg border border-border bg-card p-5">
        <h2 className="mb-4 text-base font-semibold">プロジェクト設定</h2>
        <dl className="grid gap-x-8 gap-y-4 sm:grid-cols-2">
          {configuration.map(([label, value]) => (
            <div key={label} className="min-w-0 border-t border-border pt-3">
              <dt className="text-xs font-medium text-muted">{label}</dt>
              <dd className="mt-1 whitespace-pre-wrap break-words text-sm">{value}</dd>
            </div>
          ))}
        </dl>
      </section>
      <section className="rounded-lg border border-border bg-card p-5">
        <h2 className="mb-4 text-base font-semibold">遷移履歴</h2>
        <ol className="divide-y divide-border text-sm">
          {[...project.transitions].sort((a, b) => Date.parse(a.at) - Date.parse(b.at)).map((transition, index) => (
            <li key={index} className="grid items-start gap-1 py-3 sm:grid-cols-[1fr_1.5fr_1fr]">
              <span className="text-muted tabular-nums">{formatTime(transition.at)}</span>
              <span>
                {transition.from && <>{stateLabels[transition.from]} ({transition.from}) → </>}
                {stateLabels[transition.to]} ({transition.to})
              </span>
              <span className="break-words">{transition.actor}</span>
            </li>
          ))}
        </ol>
      </section>
    </>
  )
}
