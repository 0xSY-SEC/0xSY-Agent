"use client";

import { Plus, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export interface KeyValuePair {
  id: string;
  key: string;
  value: string;
  /** Existing server entry: its value is hidden; leaving the input empty keeps the stored value. */
  existing?: boolean;
  /** Existing server entry has a value set (`is_set: true`). */
  isSet?: boolean;
}

let nextRowSeq = 0;
export function makeKeyValuePair(
  key = "",
  value = "",
  options?: { existing?: boolean; isSet?: boolean },
): KeyValuePair {
  nextRowSeq += 1;
  return {
    id: `kv-${nextRowSeq}`,
    key,
    value,
    ...(options?.existing ? { existing: true } : {}),
    ...(options?.isSet ? { isSet: true } : {}),
  };
}

export function recordToPairs(record: Record<string, string>): KeyValuePair[] {
  return Object.entries(record).map(([key, value]) => makeKeyValuePair(key, value));
}

/** Convert rows into a record; returns `null` when a non-empty row has a blank key. */
export function pairsToRecord(pairs: KeyValuePair[]): Record<string, string> | null {
  const out: Record<string, string> = {};
  for (const row of pairs) {
    const key = row.key.trim();
    if (!key) {
      if (row.value.trim() !== "") return null;
      continue;
    }
    out[key] = row.value;
  }
  return out;
}

export interface KeyValueEditorProps {
  label: string;
  pairs: KeyValuePair[];
  keyPlaceholder: string;
  valuePlaceholder: string;
  hint?: string;
  error?: string;
  disabled?: boolean;
  onChange: (pairs: KeyValuePair[]) => void;
}

export function KeyValueEditor({
  label,
  pairs,
  keyPlaceholder,
  valuePlaceholder,
  hint,
  error,
  disabled,
  onChange,
}: KeyValueEditorProps) {
  const updateRow = (id: string, field: "key" | "value", next: string) => {
    onChange(pairs.map((row) => (row.id === id ? { ...row, [field]: next } : row)));
  };

  return (
    <div className="space-y-2" data-testid="mcp-kv-editor">
      <Label>{label}</Label>
      {pairs.length > 0 ? (
        <div className="space-y-2">
          {pairs.map((row, index) => (
            <div key={row.id} className="flex items-center gap-2">
              <Input
                value={row.key}
                onChange={(e) => updateRow(row.id, "key", e.target.value)}
                placeholder={keyPlaceholder}
                aria-label={`${label} 第 ${index + 1} 行键名`}
                disabled={disabled || Boolean(row.existing)}
                title={row.existing ? "已有条目的键名不可修改；如需改名请删除后重新添加" : undefined}
                className="min-w-0 flex-1 font-mono text-xs"
              />
              <Input
                value={row.value}
                onChange={(e) => updateRow(row.id, "value", e.target.value)}
                placeholder={row.isSet ? "已设置（留空保持不变）" : valuePlaceholder}
                aria-label={`${label} 第 ${index + 1} 行值`}
                title={row.isSet ? "已设置；输入新值可覆盖，留空保持不变" : undefined}
                data-secret-set={row.isSet ? "true" : undefined}
                disabled={disabled}
                className="min-w-0 flex-[1.3] font-mono text-xs"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                disabled={disabled}
                onClick={() => onChange(pairs.filter((item) => item.id !== row.id))}
                aria-label={`删除${label}第 ${index + 1} 行`}
                title="删除该行"
              >
                <Trash2 className="size-icon" />
              </Button>
            </div>
          ))}
        </div>
      ) : null}
      <Button
        type="button"
        variant="outline"
        size="xs"
        disabled={disabled}
        onClick={() => onChange([...pairs, makeKeyValuePair()])}
      >
        <Plus className="size-icon" />
        添加一行
      </Button>
      {error ? (
        <p className="text-xs text-destructive" role="alert">
          {error}
        </p>
      ) : hint ? (
        <p className="text-xs leading-relaxed text-muted-foreground">{hint}</p>
      ) : null}
    </div>
  );
}
