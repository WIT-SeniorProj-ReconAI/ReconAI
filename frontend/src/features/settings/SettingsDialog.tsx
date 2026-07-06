import { useEffect, useState, type FormEvent } from "react";
import {
  changePassword,
  updatePreferences,
  type ModelOption,
  type User,
} from "../../api/recon";
import { DialogShell } from "../../components/ui/DialogShell";
import { groupModelsByLab } from "../../lib/models";

type SettingsDialogProps = {
  user: User;
  models: ModelOption[];
  currentModel: string;
  onClose: () => void;
  onModelChange: (model: string) => void;
  onUserChange: (user: User) => void;
};

export function SettingsDialog({
  user,
  models,
  currentModel,
  onClose,
  onModelChange,
  onUserChange,
}: SettingsDialogProps) {
  const [settingsModel, setSettingsModel] = useState("");
  const [settingsCurrentPassword, setSettingsCurrentPassword] = useState("");
  const [settingsNewPassword, setSettingsNewPassword] = useState("");
  const [settingsConfirmPassword, setSettingsConfirmPassword] = useState("");
  const [settingsSaving, setSettingsSaving] = useState(false);
  const [passwordSaving, setPasswordSaving] = useState(false);
  const [settingsMessage, setSettingsMessage] = useState<string | null>(null);
  const [settingsError, setSettingsError] = useState<string | null>(null);

  useEffect(() => {
    if (!models.length) return;
    const savedDefault = models.find((option) => option.id === user.default_model_id)?.id;
    const selected = models.find((option) => option.id === currentModel)?.id;
    const globalDefault = models.find((option) => option.is_default)?.id;
    setSettingsModel(savedDefault || selected || globalDefault || models[0].id);
  }, [currentModel, models, user.default_model_id]);

  async function onSaveDefaultModel() {
    if (!settingsModel) return;
    setSettingsSaving(true);
    setSettingsError(null);
    setSettingsMessage(null);
    try {
      const updated = await updatePreferences(settingsModel);
      onUserChange(updated);
      onModelChange(settingsModel);
      setSettingsMessage("Default model saved.");
    } catch {
      setSettingsError("Failed to save default model.");
    } finally {
      setSettingsSaving(false);
    }
  }

  async function onChangePassword(e: FormEvent) {
    e.preventDefault();
    setSettingsError(null);
    setSettingsMessage(null);
    if (settingsNewPassword !== settingsConfirmPassword) {
      setSettingsError("New passwords do not match.");
      return;
    }
    setPasswordSaving(true);
    try {
      await changePassword(settingsCurrentPassword, settingsNewPassword);
      setSettingsCurrentPassword("");
      setSettingsNewPassword("");
      setSettingsConfirmPassword("");
      setSettingsMessage("Password updated.");
    } catch (err) {
      const status = (err as { response?: { status?: number } }).response?.status;
      setSettingsError(
        status === 401 ? "Current password is incorrect." : "Failed to update password.",
      );
    } finally {
      setPasswordSaving(false);
    }
  }

  return (
    <DialogShell title="Settings" subtitle={user.email} widthClass="max-w-lg" onClose={onClose}>
      {(settingsMessage || settingsError) && (
        <div
          className={`mb-4 rounded border px-3 py-2 text-sm ${
            settingsError
              ? "border-red-300 bg-red-50 text-red-700"
              : "border-green-300 bg-green-50 text-green-700"
          }`}
        >
          {settingsError || settingsMessage}
        </div>
      )}

      <div className="space-y-5">
        <section className="space-y-2">
          <h3 className="text-sm font-semibold text-gray-700">Default model</h3>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={settingsModel}
              onChange={(e) => setSettingsModel(e.target.value)}
              className="min-w-0 flex-1 rounded border px-2 py-1.5 text-sm"
            >
              {groupModelsByLab(models).map((group) => (
                <optgroup key={group.lab} label={group.lab}>
                  {group.options.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.label}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
            <button
              type="button"
              onClick={onSaveDefaultModel}
              disabled={!settingsModel || settingsSaving || user.default_model_id === settingsModel}
              className="rounded bg-gray-800 px-3 py-1.5 text-sm text-white hover:bg-gray-700 disabled:cursor-default disabled:opacity-50"
            >
              {settingsSaving
                ? "Saving..."
                : user.default_model_id === settingsModel
                  ? "Saved"
                  : "Save default"}
            </button>
          </div>
        </section>

        <form onSubmit={onChangePassword} className="space-y-3 border-t border-gray-200 pt-4">
          <h3 className="text-sm font-semibold text-gray-700">Change password</h3>
          <label className="flex flex-col text-sm">
            <span className="text-gray-600">Current password</span>
            <input
              className="rounded border px-2 py-1"
              type="password"
              minLength={8}
              autoComplete="current-password"
              value={settingsCurrentPassword}
              onChange={(e) => setSettingsCurrentPassword(e.target.value)}
              required
            />
          </label>
          <label className="flex flex-col text-sm">
            <span className="text-gray-600">New password</span>
            <input
              className="rounded border px-2 py-1"
              type="password"
              minLength={8}
              autoComplete="new-password"
              value={settingsNewPassword}
              onChange={(e) => setSettingsNewPassword(e.target.value)}
              required
            />
          </label>
          <label className="flex flex-col text-sm">
            <span className="text-gray-600">Confirm new password</span>
            <input
              className="rounded border px-2 py-1"
              type="password"
              minLength={8}
              autoComplete="new-password"
              value={settingsConfirmPassword}
              onChange={(e) => setSettingsConfirmPassword(e.target.value)}
              required
            />
          </label>
          <div className="flex justify-end">
            <button
              disabled={passwordSaving}
              className="rounded bg-gray-800 px-3 py-1.5 text-sm text-white hover:bg-gray-700 disabled:opacity-50"
            >
              {passwordSaving ? "Updating..." : "Update password"}
            </button>
          </div>
        </form>
      </div>
    </DialogShell>
  );
}
