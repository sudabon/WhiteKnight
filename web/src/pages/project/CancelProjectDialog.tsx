import * as AlertDialog from "@radix-ui/react-alert-dialog"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useRef, useState } from "react"
import { cancelProject } from "@/api/endpoints/projects"
import type { Project } from "@/api/types"
import { tokenStore } from "@/auth/tokenStore"
import { ErrorPanel } from "@/components/ErrorPanel"
import { Button } from "@/components/ui/button"
import { getStateActions } from "@/domain/stateActions"
import { refreshOnInvalidState } from "@/lib/formErrors"

export function CancelProjectDialog({ project }: { project: Project }) {
  const { id, state } = project
  const [open, setOpen] = useState(false)
  const submitting = useRef(false)
  const queryClient = useQueryClient()
  const cancellable = getStateActions(state).cancel
  const mutation = useMutation({
    mutationFn: () => cancelProject(id),
    onMutate: () => tokenStore.getRevision(),
    onSuccess: async (updated, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      await queryClient.cancelQueries({ queryKey: ["project", id], exact: true })
      if (revision !== tokenStore.getRevision()) return
      queryClient.setQueryData(["project", id], updated)
      void queryClient.invalidateQueries({ queryKey: ["projects"] })
    },
    onError: (error, _, revision) => {
      if (revision !== tokenStore.getRevision()) return
      refreshOnInvalidState(queryClient, id, error)
    },
    onSettled: () => {
      submitting.current = false
      setOpen(false)
    },
  })

  function confirm() {
    if (!cancellable || submitting.current || mutation.isPending) return
    submitting.current = true
    mutation.mutate()
  }

  return (
    <>
      <div>
        <AlertDialog.Root open={open} onOpenChange={(next) => {
          if (!submitting.current) {
            if (next) mutation.reset()
            setOpen(next)
          }
        }}>
          <AlertDialog.Trigger asChild>
            <Button type="button" variant="outline" disabled={!cancellable || mutation.isPending}>
              プロジェクトを取り消す
            </Button>
          </AlertDialog.Trigger>
          <AlertDialog.Portal>
            <AlertDialog.Overlay className="fixed inset-0 z-40 bg-slate-950/45" />
            <AlertDialog.Content className="fixed top-1/2 left-1/2 z-50 max-h-[90dvh] w-[calc(100%_-_2rem)] max-w-md -translate-x-1/2 -translate-y-1/2 overflow-auto rounded-xl border border-border bg-card p-6 shadow-lg">
              <AlertDialog.Title className="text-lg font-semibold">プロジェクトの取り消し</AlertDialog.Title>
              <AlertDialog.Description className="mt-2 text-sm leading-relaxed text-muted">
                この操作は元に戻せません。実行中の調査・検証は停止されます。
              </AlertDialog.Description>
              <div className="mt-5 flex flex-wrap justify-end gap-2">
                <AlertDialog.Cancel asChild>
                  <Button type="button" variant="outline" disabled={mutation.isPending}>閉じる</Button>
                </AlertDialog.Cancel>
                <Button
                  type="button"
                  className="bg-red-800 hover:bg-red-900"
                  disabled={!cancellable || mutation.isPending}
                  onClick={confirm}
                >
                  {mutation.isPending ? "取り消し中…" : "取り消しを確定"}
                </Button>
              </div>
            </AlertDialog.Content>
          </AlertDialog.Portal>
        </AlertDialog.Root>
      </div>
      {mutation.error && !open && <ErrorPanel error={mutation.error} />}
    </>
  )
}
