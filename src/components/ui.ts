export const panel = 'bg-slate-900/80 border border-slate-800 rounded-lg';
export const input =
  'w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-cyan-500';
export const primaryButton =
  'px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold rounded-lg disabled:opacity-50';
export const quietButton =
  'px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs rounded-lg disabled:opacity-50';
export const errorBox = 'p-3 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-300 text-xs';
export const successBox = 'p-3 rounded-lg bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 text-xs';
export const tableHead = 'bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800';
export const roleLabel = (role: string) => role.replace(/_/g, ' ');
export const formatTime = (t: number | null | undefined) => (t ? new Date(t).toLocaleString() : 'Never');
