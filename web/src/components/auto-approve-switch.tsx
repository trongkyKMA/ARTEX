"use client";

import * as React from "react";

import { ZapIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

// Unattended mode: what would wait for a person is approved at once. Turning it on asks
// for confirmation; turning it off does not.
export function AutoApproveSwitch() {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [failed, setFailed] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const id = React.useId();

  React.useEffect(() => {
    api
      .autoApprove()
      .then((r) => setEnabled(r.enabled))
      .catch(() => setFailed(true));
  }, []);

  const save = async (next: boolean) => {
    setBusy(true);
    try {
      const r = await api.setAutoApprove(next);
      setEnabled(r.enabled);
      toast.success(r.enabled ? "Auto-approve is on" : "Auto-approve is off: approvals wait for you again");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Failed to change auto-approve");
    } finally {
      setBusy(false);
      setConfirmOpen(false);
    }
  };

  const hint = enabled
    ? "On: held commands and CVE steps are approved without a person and recorded below. Deny rules still block."
    : "Off: held commands and CVE steps wait for you to approve them.";

  return (
    <div
      className={cn(
        "flex items-start justify-between gap-4 rounded-lg border px-4 py-3",
        enabled ? "border-amber-400/60 bg-amber-50/50 dark:bg-amber-950/20" : "bg-muted/40",
      )}
    >
      <div className="flex min-w-0 items-start gap-2.5">
        <ZapIcon className={cn("mt-0.5 size-4 shrink-0", enabled ? "text-amber-500" : "text-muted-foreground")} />
        <div className="flex flex-col gap-1">
          <Label htmlFor={id}>Auto-approve</Label>
          <p className="text-muted-foreground text-xs">
            {failed ? "Could not load the current state. Reload the page to try again." : hint}
          </p>
        </div>
      </div>
      <Switch
        id={id}
        checked={enabled ?? false}
        disabled={enabled === null || busy}
        onCheckedChange={(next) => (next ? setConfirmOpen(true) : void save(false))}
      />
      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Turn on auto-approve?</AlertDialogTitle>
            <AlertDialogDescription>
              Agents will run commands on targets without anyone reviewing them, in every task and chat, until you turn
              this off. That includes reverse shells and file writes, and everything waiting now in running tasks. Deny
              rules, asset rules and steps you rejected still apply. Turn it on only if the authorization of every
              running engagement covers this.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy}
              onClick={(e) => {
                e.preventDefault();
                void save(true);
              }}
            >
              Turn on
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
