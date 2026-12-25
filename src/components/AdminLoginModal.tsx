import React, { useState, useEffect } from 'react';
import {
  ShieldCheck,
  Lock,
  User,
  KeyRound,
  AlertTriangle,
  Eye,
  EyeOff,
  X,
  History,
  CheckCircle2,
  Clock,
} from 'lucide-react';
import { motion } from 'motion/react';
import { AuthAuditLog, AuthStatusResponse } from '../ml/types.ts';

interface AdminLoginModalProps {
  isOpen: boolean;
  onClose: () => void;
  onLoginSuccess: (session: any) => void;
  authStatus?: AuthStatusResponse | null;
  /** First-screen mode: not dismissable, only Admin Sign In / first-run setup are shown. */
  fullPage?: boolean;
}

export const AdminLoginModal: React.FC<AdminLoginModalProps> = ({
  isOpen,
  onClose,
  onLoginSuccess,
  authStatus,
  fullPage = false,
}) => {
  const setupRequired = Boolean(authStatus?.setupRequired);
  const [activeTab, setActiveTab] = useState<'login' | 'setup' | 'change_password' | 'audit'>(
    setupRequired ? 'setup' : 'login'
  );
  const [username, setUsername] = useState('admin');
  const [accountType, setAccountType] = useState<'admin' | 'employee'>('admin');
  const isEmployee = accountType === 'employee';
  const [password, setPassword] = useState('');
  const [confirmSetupPassword, setConfirmSetupPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const [currentPass, setCurrentPass] = useState('');
  const [newPass, setNewPass] = useState('');
  const [confirmPass, setConfirmPass] = useState('');

  const [auditLogs, setAuditLogs] = useState<AuthAuditLog[]>([]);
  const [loadingAudit, setLoadingAudit] = useState(false);

  useEffect(() => {
    if (isOpen) {
      setActiveTab(authStatus?.setupRequired ? 'setup' : 'login');
      setErrorMsg(null);
      setSuccessMsg(null);
    }
  }, [isOpen, authStatus?.setupRequired]);

  useEffect(() => {
    if (activeTab === 'audit' && isOpen) {
      setLoadingAudit(true);
      fetch('/api/auth/audit-logs', { credentials: 'include' })
        .then((r) => r.json())
        .then((data) => {
          if (Array.isArray(data)) setAuditLogs(data);
        })
        .catch(() => {})
        .finally(() => setLoadingAudit(false));
    }
  }, [activeTab, isOpen]);

  if (!isOpen) return null;

  const handleSetupAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    if (password.length < 8) {
      setErrorMsg('Administrator passcode must be at least 8 characters.');
      return;
    }
    if (password !== confirmSetupPassword) {
      setErrorMsg('Passcodes do not match.');
      return;
    }
    setIsLoading(true);
    try {
      const res = await fetch('/api/auth/setup', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: username.trim(), password }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        setErrorMsg(data.error || 'Failed to initialize administrator.');
      } else {
        setSuccessMsg('Administrator account created and signed in.');
        setTimeout(() => {
          onLoginSuccess(data.session);
          onClose();
        }, 400);
      }
    } catch (err: any) {
      setErrorMsg(err.message || 'Network error during admin setup.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    setIsLoading(true);
    try {
      const res = await fetch(isEmployee ? '/api/auth/employee/login' : '/api/auth/login', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: username.trim(), password }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        setErrorMsg(data.error || 'Authentication failed.');
      } else {
        setSuccessMsg(isEmployee ? 'Signed in.' : 'Signed in as Administrator.');
        setTimeout(() => {
          onLoginSuccess(data.session);
          onClose();
        }, 400);
      }
    } catch (err: any) {
      setErrorMsg(err.message || 'Network error during authentication.');
    } finally {
      setIsLoading(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    if (newPass !== confirmPass) {
      setErrorMsg('New passcodes do not match.');
      return;
    }
    if (newPass.length < 8) {
      setErrorMsg('New passcode must be at least 8 characters.');
      return;
    }
    setIsLoading(true);
    try {
      const res = await fetch('/api/auth/change-password', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username,
          currentPassword: currentPass,
          newPassword: newPass,
        }),
      });
      const data = await res.json();
      if (!res.ok || data.error) {
        setErrorMsg(data.error || 'Failed to change password.');
      } else {
        setSuccessMsg('Passcode updated. Please sign in again.');
        setTimeout(() => {
          onLoginSuccess(null); // refreshes auth status; all sessions were signed out
          onClose();
        }, 900);
        setCurrentPass('');
        setNewPass('');
        setConfirmPass('');
      }
    } catch (err: any) {
      setErrorMsg(err.message || 'Network error.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      className={`fixed inset-0 z-50 overflow-y-auto flex p-4 ${fullPage ? '' : 'bg-slate-950/80 backdrop-blur-sm'}`}
    >
      <div className="m-auto w-full max-w-lg">
      {fullPage && (
        <motion.div
          className="mb-6 text-center"
          initial={{ opacity: 0, y: -20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.15, duration: 0.6 }}
        >
          <div className="shield-orbit mx-auto mb-8">
            <span /><span /><span />
            <ShieldCheck className="w-9 h-9 text-cyan-300" />
          </div>
          <h1 className="shimmer-title text-3xl font-bold tracking-tight">Adaptive DDoS Sentinel</h1>
          <p className="mt-1 text-sm text-slate-400">Reinforcement learning network defense console</p>
        </motion.div>
      )}
      <motion.div
        key={errorMsg || 'card'}
        initial={errorMsg ? { x: 0 } : { opacity: 0, y: 30, scale: 0.96 }}
        animate={errorMsg ? { x: [0, -12, 10, -6, 4, 0] } : { opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.45 }}
        className="login-card relative w-full bg-slate-900/90 backdrop-blur-xl border border-slate-700 rounded-xl shadow-2xl overflow-hidden text-slate-100"
      >
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <h2 className="text-base font-bold text-white">{isEmployee ? 'SOC Employee Access' : 'SOC Administrator Access'}</h2>
              <p className="text-xs text-slate-400">HttpOnly cookie-backed session security</p>
            </div>
          </div>
          {!fullPage && (
            <button onClick={onClose} className="p-1 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800">
              <X className="w-5 h-5" />
            </button>
          )}
        </div>

        <div className="flex border-b border-slate-800 bg-slate-950/50 px-6 pt-2 gap-4">
          {setupRequired ? (
            <button
              onClick={() => setActiveTab('setup')}
              className={`flex items-center gap-2 pb-2.5 px-2 text-xs font-semibold border-b-2 ${
                activeTab === 'setup' ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" />
              First-Run Admin Setup
            </button>
          ) : (
            (['admin', 'employee'] as const).map((type) => (
              <button
                key={type}
                onClick={() => {
                  setActiveTab('login');
                  setAccountType(type);
                  setUsername(type === 'admin' ? 'admin' : '');
                  setPassword('');
                  setErrorMsg(null);
                  setSuccessMsg(null);
                }}
                className={`flex items-center gap-2 pb-2.5 px-2 text-xs font-semibold border-b-2 ${
                  activeTab === 'login' && accountType === type ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400'
                }`}
              >
                {type === 'admin' ? <Lock className="w-3.5 h-3.5" /> : <User className="w-3.5 h-3.5" />}
                {type === 'admin' ? 'Admin Sign In' : 'Employee Sign In'}
              </button>
            ))
          )}
          {!fullPage && (<>
          <button
            onClick={() => setActiveTab('change_password')}
            className={`flex items-center gap-2 pb-2.5 px-2 text-xs font-semibold border-b-2 ${
              activeTab === 'change_password' ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400'
            }`}
          >
            <KeyRound className="w-3.5 h-3.5" />
            Rotate Passcode
          </button>
          <button
            onClick={() => setActiveTab('audit')}
            className={`flex items-center gap-2 pb-2.5 px-2 text-xs font-semibold border-b-2 ${
              activeTab === 'audit' ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            Auth Trail
          </button>
          </>)}
        </div>

        <div className="p-6">
          {errorMsg && (
            <div className="mb-4 flex items-start gap-2 p-3 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-300 text-xs">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
              <span>{errorMsg}</span>
            </div>
          )}

          {successMsg && (
            <div className="mb-4 flex items-start gap-2 p-3 rounded-lg bg-emerald-950/60 border border-emerald-500/40 text-emerald-300 text-xs">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
              <span>{successMsg}</span>
            </div>
          )}

          {activeTab === 'setup' && (
            <form onSubmit={handleSetupAdmin} className="space-y-4">
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-300">
                No administrator passcode was supplied via environment variables. Create the local administrator credentials below (minimum 8 characters) to unlock firewall controls, model rollback, and DB backups.
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Username</label>
                <div className="relative">
                  <User className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-white font-mono focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">New Administrator Passcode</label>
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="At least 8 characters"
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-white font-mono focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Confirm Passcode</label>
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={confirmSetupPassword}
                  onChange={(e) => setConfirmSetupPassword(e.target.value)}
                  placeholder="Re-enter passcode"
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-white font-mono focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                {!fullPage && (
                  <button type="button" onClick={onClose} className="px-4 py-2 text-xs text-slate-400 bg-slate-800 rounded-lg">
                    Cancel
                  </button>
                )}
                <button type="submit" disabled={isLoading} className="px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg">
                  {isLoading ? 'Configuring...' : 'Configure Administrator'}
                </button>
              </div>
            </form>
          )}

          {activeTab === 'login' && (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">{isEmployee ? 'Employee Username' : 'Administrator Username'}</label>
                <div className="relative">
                  <User className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-white font-mono focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Passcode</label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={isEmployee ? 'Enter your password' : 'Enter administrator passcode'}
                    className="w-full pl-9 pr-10 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-white font-mono focus:outline-none focus:border-cyan-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword(!showPassword)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {authStatus?.isLocked && (
                <div className="p-3 bg-rose-950/80 border border-rose-500/50 rounded-lg text-rose-300 text-xs">
                  Account locked after repeated failed attempts. Retry in {authStatus.lockoutRemainingSeconds}s.
                </div>
              )}

              <div className="pt-2 flex justify-end gap-2">
                {!fullPage && (
                  <button type="button" onClick={onClose} className="px-4 py-2 text-xs text-slate-400 bg-slate-800 rounded-lg">
                    Cancel
                  </button>
                )}
                <button
                  type="submit"
                  disabled={isLoading || Boolean(authStatus?.isLocked)}
                  className="px-5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg disabled:opacity-50"
                >
                  {isLoading ? 'Verifying...' : 'Sign In'}
                </button>
              </div>
            </form>
          )}

          {activeTab === 'change_password' && (
            <form onSubmit={handleChangePassword} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Current Passcode</label>
                <input
                  type="password"
                  required
                  value={currentPass}
                  onChange={(e) => setCurrentPass(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">New Passcode (min 8 chars)</label>
                <input
                  type="password"
                  required
                  value={newPass}
                  onChange={(e) => setNewPass(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-white font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Confirm New Passcode</label>
                <input
                  type="password"
                  required
                  value={confirmPass}
                  onChange={(e) => setConfirmPass(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-lg text-sm text-white font-mono"
                />
              </div>
              <div className="flex justify-end">
                <button type="submit" disabled={isLoading} className="px-5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg">
                  {isLoading ? 'Updating...' : 'Update Passcode'}
                </button>
              </div>
            </form>
          )}

          {activeTab === 'audit' && (
            <div className="space-y-2 max-h-60 overflow-y-auto">
              {loadingAudit ? (
                <div className="text-center py-6 text-xs text-slate-500">Loading audit events...</div>
              ) : auditLogs.length === 0 ? (
                <div className="text-center py-6 text-xs text-slate-500">No events logged yet.</div>
              ) : (
                auditLogs.map((log) => (
                  <div key={log.id} className="p-2.5 rounded bg-slate-950 border border-slate-800 text-xs flex justify-between gap-2">
                    <div>
                      <div className="font-mono font-semibold text-slate-200">{log.event} · {log.username}</div>
                      <div className="text-[11px] text-slate-400">{log.details}</div>
                    </div>
                    <div className="text-[10px] text-slate-500 font-mono flex items-center gap-1 shrink-0">
                      <Clock className="w-3 h-3" />
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </div>
      </motion.div>
      </div>
    </motion.div>
  );
};
