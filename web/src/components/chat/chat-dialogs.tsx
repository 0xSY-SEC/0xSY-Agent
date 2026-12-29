"use client";

import { GitBranch, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import type { UserItem } from "@/lib/types";

export interface EditResendDialogProps {
  editTarget: UserItem | null;
  editText: string;
  branchBusy: boolean;
  onEditTextChange: (value: string) => void;
  onClose: () => void;
  onSubmit: () => void;
}

export function EditResendDialog({
  editTarget,
  editText,
  branchBusy,
  onEditTextChange,
  onClose,
  onSubmit,
}: EditResendDialogProps) {
  return (
    <Dialog
      open={editTarget !== null}
      onOpenChange={(open) => {
        if (!open && !branchBusy) onClose();
      }}
    >
      <DialogContent className="sm:max-w-lg" data-testid="edit-resend-dialog">
        <DialogHeader>
          <DialogTitle>编辑并重发</DialogTitle>
          <DialogDescription>将在新分支会话中发送修改后的内容，原会话历史保持不变。</DialogDescription>
        </DialogHeader>
        <Textarea
          value={editText}
          onChange={(e) => onEditTextChange(e.target.value)}
          rows={6}
          aria-label="编辑消息内容"
          data-testid="edit-resend-textarea"
          className="max-h-64 text-sm"
        />
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose} disabled={branchBusy}>
            取消
          </Button>
          <Button
            type="button"
            onClick={() => void onSubmit()}
            disabled={(!editText.trim() && (editTarget?.images?.length ?? 0) === 0) || branchBusy}
            data-testid="edit-resend-submit"
          >
            {branchBusy ? <Loader2 className="animate-spin" /> : <GitBranch />}
            重发
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface ClearOutputSchemaDialogProps {
  open: boolean;
  outputSchemaSummary: string;
  onOpenChange: (open: boolean) => void;
  onConfirm: () => void;
}

export function ClearOutputSchemaDialog({
  open,
  outputSchemaSummary,
  onOpenChange,
  onConfirm,
}: ClearOutputSchemaDialogProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md" data-testid="clear-output-schema-dialog">
        <DialogHeader>
          <DialogTitle>清除结构化输出格式？</DialogTitle>
          <DialogDescription>
            清除后，该会话后续回复不再被强制要求符合当前 JSON
            Schema。后端通过消息接口处理清除请求，因此将在下一条消息发送成功后生效。
          </DialogDescription>
        </DialogHeader>
        {outputSchemaSummary ? (
          <pre className="max-h-40 overflow-auto border bg-muted/40 p-2 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap">
            {outputSchemaSummary}
          </pre>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button type="button" onClick={onConfirm} data-testid="clear-output-schema-confirm">
            清除
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
