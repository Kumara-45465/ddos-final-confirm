import React, { useEffect, useState } from 'react';
import { UserCircle } from 'lucide-react';
import { api } from '../api.ts';
import { PageTitle } from '../components/PageTitle.tsx';
import { PasswordForm } from '../components/PasswordForm.tsx';
import { formatTime, panel, roleLabel } from '../components/ui.ts';
import { AdminUser, EmployeeActivity } from '../ml/types.ts';

export const ProfileView: React.FC<{ user: AdminUser }> = ({ user }) => {
  const [activity, setActivity] = useState<EmployeeActivity[]>([]);
  useEffect(() => {
    api('/api/auth/my-activity').then((d) => setActivity(d.activity)).catch(() => {});
  }, []);

  const facts: [string, string][] = [
    ['Name', user.displayName],
    ['Employee ID', user.employeeId || ''],
    ['Username', user.username],
    ['Email', user.email],
    ['Role', roleLabel(user.role)],
    ['Last sign-in', formatTime(user.lastLoginAt)],
  ];

  return (
    <div className="space-y-6">
      <PageTitle icon={<UserCircle className="w-5 h-5 text-cyan-400" />} title="My Profile" description="Your account details, password and recent activity." />
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        <dl className={`${panel} p-5 space-y-2 text-xs`}>
          {facts.map(([k, v]) => (
            <div key={k} className="flex justify-between gap-4 border-b border-slate-800/70 pb-2">
              <dt className="text-slate-500">{k}</dt>
              <dd className="text-slate-200 font-mono break-all">{v}</dd>
            </div>
          ))}
        </dl>
        <div className={`${panel} p-5`}>
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">Change password</h2>
          <PasswordForm />
        </div>
      </div>
      <div className={`${panel} p-5`}>
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-3">My recent activity</h2>
        <ul className="max-h-80 overflow-y-auto space-y-1.5 text-xs font-mono">
          {activity.map((a) => (
            <li key={a.id} className="flex flex-wrap justify-between gap-2 p-2 bg-slate-950 border border-slate-800 rounded">
              <span className="text-slate-300"><span className="text-cyan-300">{a.action}</span> {a.details}</span>
              <span className="text-slate-500">{formatTime(a.timestamp)}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
};
