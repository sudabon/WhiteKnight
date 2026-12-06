import * as AlertDialog from "@radix-ui/react-alert-dialog"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useRef, useState } from "react"
import { ApiError } from "@/api/client"
import { postApprovals } from "@/api/endpoints/candidates"
import type { ApproveResponse, CandidateItem } from "@/api/types"
import { tokenStore } from "@/auth/tokenStore"
import { DryRunRequestList } from "@/components/DryRunRequestList"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"
import { buildDestructiveApproval } from "@/domain/approval"
import { refreshOnInvalidState } from "@/lib/formErrors"

export function DestructiveApprovalDialog({
  projectId,
  candidate,
  open,
  onOpenChange,
  onApproved,
}: {
  projectId: string
  candidate: CandidateItem | null
  open: boolean
  onOpenChange: (open: boolean) => void
  onApproved: (response: ApproveResponse) => void
}) {
  const queryClient = useQueryClient()
  const [confirmed, setConfirmed] = useState(false)
  const submitting = useRef(false)

  const mutation = useMutation({
    mutationFn: ({ target, hash }: { target: CandidateItem; hash: string }) =>
      postApprovals(projectId, buildDestructiveApproval(target, hash)),
    onMutate: () => tokenStore.getRevision(),
    onSuccess: async (result, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      onApproved(result)
      setConfirmed(false)
      onOpenChange(false)
      await queryClient.invalidateQueries({ queryKey: ["project-resources", projectId, "candidates"] })
    },
    onError: (error, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      refreshOnInvalidState(queryClient, projectId, error)
      if (error instanceof ApiError && error.status === 422 && error.code === "approval_rejected") {
        void queryClient.invalidateQueries({ queryKey: ["project-resources", projectId, "candidates"] })
      }
    },
    onSettled: () => {
      submitting.current = false
    },
  })

  function handleOpenChange(next: boolean) {
    if (submitting.current) return
    if (!next) {
      setConfirmed(false)
      mutation.reset()
    }
    onOpenChange(next)
  }

  function handleConfirm() {
    if (!candidate || !candidate.plan || !confirmed || submitting.current || mutation.isPending) return
    submitting.current = true
    mutation.mutate({ target: candidate, hash: candidate.plan.plan_hash })
  }

  const rejectionReasons =
    mutation.error instanceof ApiError && mutation.error.code === "approval_rejected"
      ? mutation.error.details.map((d) => `${candidate?.id ?? d.field}: ${d.reason}`)
      : []

  return (
    <AlertDialog.Root open={open && candidate !== null} onOpenChange={handleOpenChange}>
      <AlertDialog.Portal>
        <AlertDialog.Overlay className="fixed inset-0 z-40 bg-slate-950/45" />
        <AlertDialog.Content className="fixed top-1/2 left-1/2 z-50 max-h-[90dvh] w-[calc(100%_-_2rem)] max-w-2xl -translate-x-1/2 -translate-y-1/2 overflow-auto rounded-xl border border-border bg-card p-6 shadow-lg">
          {candidate && candidate.plan && (
            <div className="grid gap-4">
              <AlertDialog.Title className="text-lg font-semibold text-red-900">
                破壊的候補の個別承認確認 ({candidate.id})
              </AlertDialog.Title>
              <AlertDialog.Description className="rounded-md border border-red-300 bg-red-50 p-3 text-sm leading-relaxed text-red-950">
                この候補は書き込み・削除などの副作用を伴いうる破壊的な検証リクエストを含みます。送信予定リクエストと計画ハッシュをすべて確認したうえで承認してください。
              </AlertDialog.Description>

              <dl className="grid gap-2 rounded-md border border-border bg-background p-3 text-xs sm:grid-cols-2">
                <div>
                  <dt className="text-muted">クラス (class)</dt>
                  <dd className="font-mono font-semibold">{candidate.class}</dd>
                </div>
                <div>
                  <dt className="text-muted">エンドポイント</dt>
                  <dd className="font-mono break-all">
                    {candidate.endpoint.id} ({candidate.endpoint.method} {candidate.endpoint.path_template})
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">ソース位置 (source_ref)</dt>
                  <dd className="font-mono break-all">
                    {candidate.source_ref.file}:{candidate.source_ref.line}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">ベース URL (base_url)</dt>
                  <dd className="font-mono break-all">{candidate.plan.base_url}</dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="text-muted">根拠 (rationale)</dt>
                  <dd className="whitespace-pre-wrap break-words">{candidate.rationale}</dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="text-muted">計画ハッシュ (plan_hash)</dt>
                  <dd className="font-mono break-all">{candidate.plan.plan_hash}</dd>
                </div>
              </dl>

              <div className="grid gap-2">
                <h3 className="text-sm font-semibold">
                  送信予定リクエスト ({candidate.plan.requests.length} 件)
                </h3>
                <DryRunRequestList requests={candidate.plan.requests} />
              </div>

              <label className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50/50 p-3 text-sm">
                <input
                  type="checkbox"
                  checked={confirmed}
                  disabled={mutation.isPending}
                  onChange={(event) => setConfirmed(event.currentTarget.checked)}
                />
                <span>書き込み・削除などの副作用を伴いうることを理解し、この候補の承認を確定します。</span>
              </label>

              {mutation.error && (
                <ErrorPanel
                  error={mutation.error}
                  message={
                    rejectionReasons.length > 0
                      ? `承認は拒否されました（何も承認されていません）: ${rejectionReasons.join(", ")}`
                      : undefined
                  }
                />
              )}

              <div className="flex flex-wrap justify-end gap-2">
                <AlertDialog.Cancel asChild>
                  <Button type="button" variant="outline" disabled={mutation.isPending}>中止</Button>
                </AlertDialog.Cancel>
                <Button
                  type="button"
                  className="bg-red-800 hover:bg-red-900"
                  disabled={!confirmed || mutation.isPending}
                  onClick={handleConfirm}
                >
                  {mutation.isPending ? "承認中…" : "破壊的候補の承認を確定"}
                </Button>
              </div>
            </div>
          )}
        </AlertDialog.Content>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  )
}
