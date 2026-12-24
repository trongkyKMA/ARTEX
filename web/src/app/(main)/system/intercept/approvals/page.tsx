import { ApprovalRecords } from "@/components/approval-records";
import { AutoApproveSwitch } from "@/components/auto-approve-switch";

export default function ApprovalsPage() {
  return (
    <div className="flex min-w-0 flex-1 flex-col gap-5 p-4 sm:p-6">
      <AutoApproveSwitch />
      <ApprovalRecords />
    </div>
  );
}
