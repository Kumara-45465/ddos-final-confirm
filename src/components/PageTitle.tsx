import React from 'react';
import { panel } from './ui.ts';

export const PageTitle: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  children?: React.ReactNode;
}> = ({ icon, title, description, children }) => (
  <div className={`${panel} p-5 flex flex-wrap items-center justify-between gap-4`}>
    <div>
      <h1 className="text-base font-bold text-white flex items-center gap-2">
        {icon}
        <span>{title}</span>
      </h1>
      <p className="text-xs text-slate-400 mt-1">{description}</p>
    </div>
    {children}
  </div>
);
