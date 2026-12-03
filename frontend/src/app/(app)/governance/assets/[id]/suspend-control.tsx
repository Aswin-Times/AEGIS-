"use client";

import { ConfirmAction, valueOf } from "@/components/confirm-action";
import { CONTROL, Field } from "@/components/form-field";
import { suspendAsset } from "./actions";

export function SuspendControl({ assetId }: { assetId: string }) {
  return (
    <ConfirmAction
      trigger="Suspend asset"
      triggerLabel="Suspend asset"
      title="Suspend this asset?"
      confirmLabel="Confirm suspension"
      danger
      action={suspendAsset}
      fields={{ asset_id: assetId }}
      extra={(state) => (
        <Field label="Suspension reason" error={state.fieldErrors?.reason}>
          {({ id, describedBy, invalid }) => (
            <textarea
              id={id}
              name="reason"
              required
              maxLength={2000}
              rows={3}
              defaultValue={valueOf(state, "reason")}
              aria-describedby={describedBy}
              aria-invalid={invalid}
              className={CONTROL}
            />
          )}
        </Field>
      )}
    >
      AEGIS will block new gateway actions from this asset. The asset will need a new approval
      before it can act again. Your reason is recorded in its history.
    </ConfirmAction>
  );
}
