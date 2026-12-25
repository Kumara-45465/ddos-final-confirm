import React, { useEffect, useState } from 'react';
import { Link2, ShieldAlert, CheckCircle2, AlertTriangle, ShieldCheck } from 'lucide-react';
import { PhishingAnalysisRecord } from '../ml/types.ts';

export const PhishingView: React.FC = () => {
  const [urlInput, setUrlInput] = useState('https://micros0ft-login-verify.xyz/oauth/signin');
  const [result, setResult] = useState<PhishingAnalysisRecord | null>(null);
  const [history, setHistory] = useState<PhishingAnalysisRecord[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadHistory = async () => {
    try {
      const res = await fetch('/api/security/phishing/history');
      if (res.ok) {
        const d = await res.json();
        setHistory(d.history || []);
      }
    } catch {}
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setErrorMsg(null);
    try {
      const res = await fetch('/api/security/phishing/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: urlInput.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        setErrorMsg(data.error || 'Phishing check failed.');
        return;
      }
      setResult(data);
      await loadHistory();
    } catch (err: any) {
      setErrorMsg(err?.message || 'Error analyzing URL.');
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-slate-900/90 border border-slate-800 rounded-lg p-5">
        <h1 className="text-base font-bold text-white flex items-center gap-2">
          <Link2 className="w-5 h-5 text-cyan-400" />
          <span>Phishing URL &amp; Lookalike Domain Analysis</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Static lexical, typosquatting, Punycode/homoglyph, and IOC verification. Submitted URLs are strictly inspected offline and NEVER automatically visited or fetched.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleAnalyze} className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Submit URL or Domain for Safe Static Inspection
          </h2>
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="e.g. https://paypa1-secure-update.top/login"
            className="w-full px-3 py-2.5 bg-slate-950 border border-slate-700 rounded-lg font-mono text-cyan-300"
          />
          {errorMsg && <div className="text-rose-400">{errorMsg}</div>}
          <div className="flex flex-wrap gap-2">
            <button
              type="submit"
              className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold rounded-lg"
            >
              Analyze Safely (No Auto-Fetch)
            </button>
            <button
              type="button"
              onClick={() => setUrlInput('https://github.com/openai')}
              className="px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg"
            >
              Load Safe Example
            </button>
            <button
              type="button"
              onClick={() => setUrlInput('http://198.51.100.250/account/verify-password')}
              className="px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg"
            >
              Load IP-Literal Lure
            </button>
          </div>
          <div className="p-3 bg-emerald-950/30 border border-emerald-500/30 rounded text-[11px] text-emerald-300 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>Zero-Navigation Sandbox Guarantee: Server performs zero HTTP GET/HEAD requests to submitted URLs.</span>
          </div>
        </form>

        <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Risk Assessment &amp; Lexical Evidence
          </h2>
          {!result ? (
            <div className="py-10 text-center text-xs text-slate-500">
              Submit a URL or domain to inspect brand impersonation distance, IDN Punycode, credential masking, and local IOCs.
            </div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between p-3 bg-slate-950 rounded border border-slate-800">
                <div className="flex items-center gap-2">
                  {result.verdict === 'HIGH_RISK_PHISHING' ? (
                    <ShieldAlert className="w-5 h-5 text-rose-400" />
                  ) : result.verdict === 'SUSPICIOUS' ? (
                    <AlertTriangle className="w-5 h-5 text-amber-400" />
                  ) : (
                    <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                  )}
                  <span className="font-mono font-bold text-white">{result.verdict}</span>
                </div>
                <span className="font-mono tabular-nums text-lg font-bold text-rose-400">
                  Risk: {result.riskScore} / 100
                </span>
              </div>

              <div className="font-mono text-[11px] text-slate-400">
                Normalized Host: <span className="text-cyan-300">{result.normalizedDomain}</span>
                {result.matchedBrand && (
                  <span className="ml-3 text-amber-300">Impersonated Brand: {result.matchedBrand}</span>
                )}
              </div>

              <div className="space-y-1.5">
                {result.evidence.map((ev, idx) => (
                  <div key={idx} className="p-2.5 bg-slate-950 rounded border border-slate-800 text-slate-300">
                    {ev}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* History */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-4 border-b border-slate-800 text-xs font-semibold uppercase tracking-wider text-slate-300">
          Analyzed Phishing URL History ({history.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="px-4 py-2">Time</th>
                <th className="px-4 py-2">Normalized Domain</th>
                <th className="px-4 py-2">Verdict</th>
                <th className="px-4 py-2">Score</th>
                <th className="px-4 py-2">Primary Evidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {history.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-6 text-center text-slate-500 font-sans">
                    No phishing analyses stored yet.
                  </td>
                </tr>
              ) : (
                history.map((h) => (
                  <tr key={h.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2 text-slate-400 tabular-nums">{new Date(h.timestamp).toLocaleTimeString()}</td>
                    <td className="px-4 py-2 text-cyan-300">{h.normalizedDomain}</td>
                    <td className="px-4 py-2 font-bold text-amber-300">{h.verdict}</td>
                    <td className="px-4 py-2 tabular-nums text-rose-400">{h.riskScore}</td>
                    <td className="px-4 py-2 font-sans text-slate-300">{h.evidence[0]}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
