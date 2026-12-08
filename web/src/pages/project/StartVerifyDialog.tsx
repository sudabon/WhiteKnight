import * as AlertDialog from "@radix-ui/react-alert-dialog"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useRef, useState } from "react"
import { useNavigate } from "react-router"
import { ApiError } from "@/api/client"
import { projectPath } from "@/api/endpoints/projects"
import { startVerification } from "@/api/endpoints/verify"
import type { Project } from "@/api/types"
import { tokenStore } from "@/auth/tokenStore"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"
import { getStateActions } from "@/domain/stateActions"

function conflictMessage(error: unknown): string | undefined {
  if (!(error instanceof ApiError) || error.status !== 409) return undefined
  switch (error.code) {
    case "no_approved_candidates":
      return "承認済みの候補がないため、検証を開始できません。"
    case "plan_integrity_mismatch":
      return "保存済みの計画が承認時と一致しないため、検証を開始できません。候補一覧を確認してください。"
    case "invalid_state":
      return "プロジェクトの状態が一致しないため、検証を開始できません。"
    default:
      return undefined
  }
}

export function StartVerifyDialog({
  project,
  approvedCount,
}: {
  project: Project
  approvedCount: number
}) {
  const { id, state, allowed_api_domains } = project
  const actions = getStateActions(state, approvedCount)
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const submitting = useRef(false)

  const mutation = useMutation({
    mutationFn: () => startVerification(id),
    onMutate: () => tokenStore.getRevision(),
    onSuccess: async (result, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      await queryClient.cancelQueries({ queryKey: ["project", id], exact: true })
      if (revision !== tokenStore.getRevision()) return
      queryClient.setQueryData<Project>(["project", id], (current) =>
        current ? { ...current, state: result.state } : current,
      )
      void queryClient.invalidateQueries({ queryKey: ["project", id], exact: true })
      void queryClient.invalidateQueries({ queryKey: ["projects"] })
      setOpen(false)
      void navigate(`${projectPath(id)}/findings`, {
        state: { startedCandidateCount: result.candidate_count },
      })
    },
    onError: (error, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      if (error instanceof ApiError && error.status === 409) {
        void queryClient.invalidateQueries({ queryKey: ["project", id], exact: true })
        void queryClient.invalidateQueries({ queryKey: ["project-resources", id, "candidates"] })
      }
      setOpen(false)
    },
    onSettled: () => {
      submitting.current = false
    },
  })

  function confirmStart() {
    if (!actions.startVerify || submitting.current || mutation.isPending) return
    submitting.current = true
    mutation.mutate()
  }

  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-center gap-3">
        <AlertDialog.Root
          open={open}
          onOpenChange={(next) => {
            if (!submitting.current) {
              if (next) mutation.reset()
              setOpen(next)
            }
          }}
        >
          <AlertDialog.Trigger asChild>
            <Button type="button" disabled={!actions.startVerify || mutation.isPending}>
              検証を開始
            </Button>
          </AlertDialog.Trigger>
          <AlertDialog.Portal>
            <AlertDialog.Overlay className="fixed inset-0 z-40 bg-slate-950/45" />
            <AlertDialog.Content className="fixed top-1/2 left-1/2 z-50 max-h-[90dvh] w-[calc(100%_-_2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 overflow-auto rounded-xl border border-border bg-card p-6 shadow-lg">
              <AlertDialog.Title className="text-lg font-semibold">検証開始の確認</AlertDialog.Title>
              <AlertDialog.Description className="mt-2 grid gap-2 text-sm leading-relaxed text-muted">
                <span>承認済み候補の計画どおりに、診断対象へ実際のリクエストが送信されます。</span>
                <span className="font-medium text-foreground">承認済みの候補数: {approvedCount} 件</span>
              </AlertDialog.Description>
              <div className="mt-3 rounded-md border border-border bg-background p-3 text-xs">
                <p className="font-medium text-muted">許可ドメイン (allowed_api_domains)</p>
                <ul className="mt-1 list-disc pl-5 font-mono">
                  {allowed_api_domains.map((domain, idx) => (
                    <li key={idx}>{domain}</li>
                  ))}
                </ul>
              </div>
              <div className="mt-5 flex flex-wrap justify-end gap-2">
                <AlertDialog.Cancel asChild>
                  <Button type="button" variant="outline" disabled={mutation.isPending}>中止</Button>
                </AlertDialog.Cancel>
                <Button
                  type="button"
                  disabled={!actions.startVerify || mutation.isPending}
                  onClick={confirmStart}
                >
                  {mutation.isPending ? "検証を開始中…" : "検証の開始を確定"}
                </Button>
              </div>
            </AlertDialog.Content>
          </AlertDialog.Portal>
        </AlertDialog.Root>
        {state === "awaiting_approval" && approvedCount === 0 && (
          <p className="text-xs text-muted">検証を開始するには 1 件以上の候補の承認が必要です。</p>
        )}
      </div>
      {mutation.error && !open && (
        <ErrorPanel error={mutation.error} message={conflictMessage(mutation.error)} />
      )}
    </div>
  )
}
