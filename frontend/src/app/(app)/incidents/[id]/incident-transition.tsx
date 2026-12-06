"use client";

import { ConfirmAction, valueOf } from "@/components/confirm-action";
import { moveIncident } from "./actions";

export function IncidentTransition({
  incidentId,
  version,
  control,
}: {
  incidentId: string;
  version: number;
  control: {
    verb: string;
    label: string;
    title: string;
    confirm: string;
    reason: boolean;
    danger?: boolean;
    detail: string;
  };
}) {
  return (
    <ConfirmAction
      trigger={control.label}
      triggerLabel={control.label}
      title={control.title}
      confirmLabel={control.confirm}
      danger={control.danger}
      action={moveIncident}
      fields={{ incident_id: incidentId, verb: control.verb, expected_version: String(version) }}
      extra={
        control.reason
          ? (state) => (
              <label className="mb-3 block text-sm">
                Reason
                <textarea
                  name="reason"
                  required
                  maxLength={2000}
                  rows={3}
                  defaultValue={valueOf(state, "reason")}
                  className="mt-1 w-full rounded border border-line bg-surface p-2"
                />
              </label>
            )
          : null
      }
    >
      {control.detail}
    </ConfirmAction>
  );
}
