import React, { useState } from 'react';
import { api } from '../api.ts';
import { errorBox, input, primaryButton } from './ui.ts';

/** Changes the signed-in user's password. The server then signs the user out everywhere. */
export const PasswordForm: React.FC<{ currentLabel?: string }> = ({ currentLabel = 'Current password' }) => {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (next !== confirm) return setError('New passwords do not match.');
    setBusy(true);
    try {
      await api('/api/auth/change-password', { currentPassword: current, newPassword: next });
      window.dispatchEvent(new Event('sentinel:password-changed'));
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const field = (name: string, value: string, set: (v: string) => void, autoComplete: string) => (
    <label className="block">
      <span className="text-xs text-slate-300">{name}</span>
      <input
        type="password"
        required
        autoComplete={autoComplete}
        maxLength={256}
        value={value}
        onChange={(e) => set(e.target.value)}
        className={`${input} mt-1 font-mono`}
      />
    </label>
  );

  return (
    <form onSubmit={submit} className="space-y-3">
      {error && <div className={errorBox} role="alert">{error}</div>}
      {field(currentLabel, current, setCurrent, 'current-password')}
      {field('New password (at least 8 characters)', next, setNext, 'new-password')}
      {field('Confirm new password', confirm, setConfirm, 'new-password')}
      <button type="submit" disabled={busy} className={primaryButton}>{busy ? 'Saving...' : 'Change password'}</button>
    </form>
  );
};
