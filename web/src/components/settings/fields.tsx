"use client";

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";

export function RestartBadge() {
  return (
    <span
      className="inline-flex h-control-xs items-center rounded-full border border-amber-500/40 bg-amber-500/10 px-2 text-[10px] leading-none font-normal text-amber-700 dark:text-amber-300"
      title="保存后需重启 oxsy web 才能生效"
    >
      需重启
    </span>
  );
}

interface NumberInputFieldProps {
  id: string;
  label: string;
  value: string;
  min: number;
  max?: number;
  hint?: string;
  error?: string;
  monoFieldName?: string;
  /** Optional `data-testid` applied to the underlying `<input>`. */
  testId?: string;
  /** Marks fields that only take effect after restarting `oxsy web`. */
  restartRequired?: boolean;
  onChange: (value: string) => void;
}

export function NumberInputField({
  id,
  label,
  value,
  min,
  max,
  hint,
  error,
  monoFieldName,
  testId,
  restartRequired = false,
  onChange,
}: NumberInputFieldProps) {
  const errorId = `${id}-error`;
  const hintId = `${id}-hint`;
  const describedBy = error ? errorId : hint ? hintId : undefined;
  return (
    <div className="min-w-0 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Label htmlFor={id}>{label}</Label>
          {restartRequired ? <RestartBadge /> : null}
        </div>
        {monoFieldName ? <span className="font-mono text-[11px] text-muted-foreground/80">{monoFieldName}</span> : null}
      </div>
      <Input
        id={id}
        data-testid={testId}
        type="number"
        inputMode="numeric"
        min={min}
        max={max}
        step={1}
        value={value}
        aria-invalid={Boolean(error)}
        aria-describedby={describedBy}
        onChange={(event) => onChange(event.target.value)}
      />
      {error ? (
        <p id={errorId} role="alert" className="text-xs text-destructive">
          {error}
        </p>
      ) : hint ? (
        <p id={hintId} className="text-xs leading-relaxed text-muted-foreground">
          {hint}
        </p>
      ) : null}
    </div>
  );
}

interface SwitchFieldProps {
  id: string;
  label: string;
  description?: string;
  checked: boolean;
  /** Marks fields that only take effect after restarting `oxsy web`. */
  restartRequired?: boolean;
  onCheckedChange: (checked: boolean) => void;
}

export function SwitchField({
  id,
  label,
  description,
  checked,
  restartRequired = false,
  onCheckedChange,
}: SwitchFieldProps) {
  const descriptionId = description ? `${id}-description` : undefined;
  return (
    <div
      className={cn(
        "flex min-w-0 items-start justify-between gap-4 rounded-md border px-4 py-3 transition-colors",
        checked ? "bg-muted/20" : "bg-transparent",
      )}
    >
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <Label htmlFor={id} className="cursor-pointer">
            {label}
          </Label>
          {restartRequired ? <RestartBadge /> : null}
        </div>
        {description ? (
          <p id={descriptionId} className="text-xs leading-relaxed text-muted-foreground">
            {description}
          </p>
        ) : null}
      </div>
      <Switch
        id={id}
        checked={checked}
        onCheckedChange={onCheckedChange}
        aria-describedby={descriptionId}
        className="shrink-0"
      />
    </div>
  );
}
