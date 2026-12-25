import React, { useCallback, useEffect, useState } from 'react';
import { Copy, Users } from 'lucide-react';
import { api } from '../api.ts';
import { PageTitle } from '../components/PageTitle.tsx';
import { errorBox, formatTime, input, panel, primaryButton, quietButton, successBox, tableHead } from '../components/ui.ts';
import { EmployeeAccount, EmployeeActivity, EmployeeRole } from '../ml/types.ts';

const EMPTY = { employeeId: '', username: '', displayName: '', email: '', role: 'SECURITY_OPERATOR' as EmployeeRole };
const ROLES: EmployeeRole[] = ['SECURITY_OPERATOR', 'ANALYST'];

export const EmployeeManagementView: React.FC = () => {
  const [employees, setEmployees] = useState<EmployeeAccount[]>([]);
  const [activity, setActivity] = useState<EmployeeActivity[]>([]);
  const [selected, setSelected] = useState('');
  const [form, setForm] = useState(EMPTY);
  const [secret, setSecret] = useState<{ username: string; password: string } | null>(null);
  const [confirmReset, setConfirmReset] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [list, history] = await Promise.all([
        api('/api/employees'),
        api(`/api/employees/activity?limit=200${selected ? `&id=${encodeURIComponent(selected)}` : ''}`),
      ]);
      setEmployees(list.employees);
      setActivity(history.activity);
    } catch (err: any) {
      setError(err.message);
    }
  }, [selected]);

  useEffect(() => {
    load();
    const id = setInterval(load, 5000);
    return () => clearInterval(id);
  }, [load]);

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError('');
    try {
      await work();
      await load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const create = (e: React.FormEvent) => {
    e.preventDefault();
    run(async () => {
      const d = await api('/api/employees', form);
      setSecret({ username: d.employee.username, password: d.temporaryPassword });
      setForm(EMPTY);
    });
  };

  const post = (id: string, action: string, body: object) => run(async () => { await api(`/api/employees/${id}/${action}`, body); });

  const reset = (id: string) => {
    if (confirmReset !== id) return setConfirmReset(id);
    setConfirmReset('');
    run(async () => {
      const d = await api(`/api/employees/${id}/reset-password`, {});
      setSecret({ username: d.employee.username, password: d.temporaryPassword });
    });
  };

  const text = (key: 'employeeId' | 'username' | 'displayName' | 'email', name: string, placeholder: string, required = false) => (
    <label className="block">
      <span className="text-xs text-slate-400">{name}</span>
      <input
        required={required}
        value={form[key]}
        placeholder={placeholder}
        onChange={(e) => setForm({ ...form, [key]: e.target.value })}
        className={`${input} mt-1 font-mono`}
      />
    </label>
  );

  return (
    <div className="space-y-6">
      <PageTitle icon={<Users className="w-5 h-5 text-cyan-400" />} title="Employee Management" description="Create accounts, assign roles, control access and review sign-in and activity history." />
      {error && <div className={errorBox} role="alert">{error}</div>}
      {secret && (
        <div className={`${successBox} flex flex-wrap items-center justify-between gap-3`} role="status">
          <div>
            Temporary password for <b>{secret.username}</b>:{' '}
            <code className="px-2 py-1 bg-slate-950 rounded text-white select-all" data-testid="temp-password">{secret.password}</code>
            <div className="mt-1 text-slate-300">Shown only once. The employee must replace it at first sign-in.</div>
          </div>
          <div className="flex gap-2">
            <button className={quietButton} onClick={() => navigator.clipboard?.writeText(secret.password)}>
              <Copy className="w-3.5 h-3.5 inline mr-1" />Copy
            </button>
            <button className={quietButton} onClick={() => setSecret(null)}>Done</button>
          </div>
        </div>
      )}

      <form onSubmit={create} className={`${panel} p-5 grid grid-cols-1 md:grid-cols-3 xl:grid-cols-6 gap-3 items-end`}>
        {text('employeeId', 'Employee ID', 'EMP-001', true)}
        {text('username', 'Username', 'priya.k', true)}
        {text('displayName', 'Full name', 'Optional')}
        {text('email', 'Email', 'Optional')}
        <label className="block">
          <span className="text-xs text-slate-400">Role</span>
          <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as EmployeeRole })} className={`${input} mt-1`}>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </label>
        <button type="submit" disabled={busy} className={primaryButton}>Create employee</button>
      </form>

      <div className={`${panel} overflow-x-auto`}>
        <table className="w-full text-left text-xs">
          <thead className={tableHead}>
            <tr>{['Employee ID', 'Name / username', 'Role', 'Status', 'Last sign-in', 'Actions'].map((h) => <th key={h} className="py-2.5 px-3">{h}</th>)}</tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {employees.length === 0 && <tr><td colSpan={6} className="py-8 text-center text-slate-500">No employees yet.</td></tr>}
            {employees.map((emp) => (
              <tr key={emp.id}>
                <td className="py-2 px-3 font-mono text-cyan-300">{emp.employeeId}</td>
                <td className="py-2 px-3 text-slate-200">{emp.displayName}<div className="text-slate-500 font-mono">{emp.username}</div></td>
                <td className="py-2 px-3">
                  <select aria-label={`Role for ${emp.username}`} value={emp.role} disabled={busy} onChange={(e) => post(emp.id, 'role', { role: e.target.value })} className={input}>
                    {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                </td>
                <td className="py-2 px-3">
                  <span className={emp.active ? 'text-emerald-300' : 'text-rose-300'}>{emp.active ? 'Active' : 'Deactivated'}</span>
                  {emp.mustChangePassword && <div className="text-amber-300">Temporary password</div>}
                </td>
                <td className="py-2 px-3 text-slate-400">{formatTime(emp.lastLoginAt)}</td>
                <td className="py-2 px-3">
                  <div className="flex flex-wrap gap-1.5">
                    <button className={quietButton} disabled={busy} onClick={() => post(emp.id, 'status', { active: !emp.active })}>
                      {emp.active ? 'Deactivate' : 'Activate'}
                    </button>
                    <button className={quietButton} disabled={busy} onClick={() => reset(emp.id)}>
                      {confirmReset === emp.id ? 'Confirm reset' : 'Reset password'}
                    </button>
                    <button className={quietButton} onClick={() => setSelected(emp.id)}>History</button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className={`${panel} p-5`}>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Login and activity history — {selected ? employees.find((e) => e.id === selected)?.username : 'all employees'}
          </h2>
          {selected && <button className={quietButton} onClick={() => setSelected('')}>Show all</button>}
        </div>
        <div className="max-h-96 overflow-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className={tableHead}>
              <tr>{['Time', 'Employee', 'Action', 'Details', 'Address'].map((h) => <th key={h} className="py-2 px-3">{h}</th>)}</tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {activity.length === 0 && <tr><td colSpan={5} className="py-6 text-center text-slate-500">No activity yet.</td></tr>}
              {activity.map((a) => (
                <tr key={a.id}>
                  <td className="py-1.5 px-3 text-slate-500">{formatTime(a.timestamp)}</td>
                  <td className="py-1.5 px-3 text-slate-200">{a.username} ({a.employeeId})</td>
                  <td className={`py-1.5 px-3 ${a.status === 'SUCCESS' ? 'text-cyan-300' : 'text-amber-300'}`}>{a.action}</td>
                  <td className="py-1.5 px-3 text-slate-400">{a.details}</td>
                  <td className="py-1.5 px-3 text-slate-500">{a.ipAddress}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
