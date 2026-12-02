import { useMemo, useState } from 'react';
import { Check, CheckCircle2, Copy, Download, Globe, ShieldCheck } from 'lucide-react';
import { SAMPLE_LAB_HEADERS, SAMPLE_LAB_HTML, scanLabApp } from './utils/securityEngines';

const SEV_STYLE = {
  critical: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  high: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
  medium: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
  low: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
};

const HARDENED_HEADERS = `[[headers]]
  for = "/*"
  [headers.values]
    Strict-Transport-Security = "max-age=31536000; includeSubDomains"
    Content-Security-Policy = "default-src 'self'; object-src 'none';"
    X-Frame-Options = "DENY"
    X-Content-Type-Options = "nosniff"`;

export default function App() {
  const [headersText, setHeadersText] = useState(SAMPLE_LAB_HEADERS);
  const [htmlText, setHtmlText] = useState(SAMPLE_LAB_HTML);
  const [copiedFix, setCopiedFix] = useState(false);

  const findings = useMemo(() => scanLabApp(headersText, htmlText), [headersText, htmlText]);

  const grade = useMemo(() => {
    const crit = findings.filter((f) => f.severity === 'critical').length;
    const high = findings.filter((f) => f.severity === 'high').length;
    if (findings.length === 0) return 'A+';
    if (crit > 0 || high >= 3) return 'D';
    if (high >= 1) return 'C';
    return 'B';
  }, [findings]);

  const copyFix = async () => {
    try {
      await navigator.clipboard.writeText(HARDENED_HEADERS);
      setCopiedFix(true);
      setTimeout(() => setCopiedFix(false), 2000);
    } catch {
      // Ignore clipboard failure
    }
  };

  const exportScan = () => {
    const blob = new Blob([JSON.stringify({ grade, totalFindings: findings.length, findings }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'appshield-owasp-report.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[#060b09] text-slate-100">
      <header className="sticky top-0 z-30 border-b border-white/10 bg-[#060b09]/90 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-400/15 text-emerald-400 ring-1 ring-emerald-400/30">
              <Globe className="h-5 w-5" />
            </span>
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-white">
                AppShield OWASP
              </h1>
              <p className="font-mono text-[11px] text-emerald-400">
                Web App Lab Security &amp; OWASP Top 10 Auditor · by Abhay Naik
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={copyFix}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3 py-2 font-mono text-xs font-semibold text-slate-200 hover:border-emerald-400"
            >
              {copiedFix ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedFix ? 'Copied Fix Config' : 'Copy Hardened Headers'}
            </button>
            <button
              type="button"
              onClick={exportScan}
              className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-400/30 bg-emerald-400/10 px-3.5 py-2 font-mono text-xs font-semibold text-emerald-300 hover:bg-emerald-400/20"
            >
              <Download className="h-3.5 w-3.5" /> Export JSON
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <Metric label="Security Grade" value={grade} color={grade === 'A+' ? 'text-emerald-400' : 'text-amber-300'} />
          <Metric label="Total Findings" value={findings.length} color="text-white" />
          <Metric
            label="Critical / High"
            value={findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length}
            color="text-rose-400"
          />
          <Metric label="Audit Mode" value="OWASP Lab" color="text-emerald-400" />
        </div>

        <div className="grid gap-6 lg:grid-cols-12">
          <div className="space-y-4 rounded-2xl border border-white/10 bg-[#0b1310] p-5 lg:col-span-6">
            <h2 className="font-display text-base font-bold text-white">
              Lab Response Headers &amp; HTML Input
            </h2>
            <div>
              <label className="mb-1 block font-mono text-[10px] text-slate-400 uppercase">
                HTTP Response Headers
              </label>
              <textarea
                rows={6}
                value={headersText}
                onChange={(e) => setHeadersText(e.target.value)}
                className="w-full rounded-xl border border-white/10 bg-black/50 p-3 font-mono text-xs text-sky-300 outline-none focus:border-emerald-400"
              />
            </div>
            <div>
              <label className="mb-1 block font-mono text-[10px] text-slate-400 uppercase">
                HTML / Script Lab Snippet
              </label>
              <textarea
                rows={7}
                value={htmlText}
                onChange={(e) => setHtmlText(e.target.value)}
                className="w-full rounded-xl border border-white/10 bg-black/50 p-3 font-mono text-xs text-emerald-300 outline-none focus:border-emerald-400"
              />
            </div>
          </div>

          <div className="space-y-3 rounded-2xl border border-white/10 bg-[#0b1310] p-5 lg:col-span-6">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-2 font-display text-base font-bold text-white">
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
                OWASP Top 10 Findings
              </h3>
              <span className="font-mono text-xs text-slate-400">{findings.length} issue(s)</span>
            </div>

            <div className="max-h-[450px] space-y-2.5 overflow-y-auto pr-1">
              {findings.length > 0 ? (
                findings.map((f, idx) => (
                  <div key={idx} className="rounded-xl border border-white/10 bg-black/40 p-3.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] text-slate-400">{f.owasp}</span>
                      <span
                        className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
                          SEV_STYLE[f.severity] || SEV_STYLE.medium
                        }`}
                      >
                        {f.severity}
                      </span>
                    </div>
                    <p className="mt-1 text-xs font-bold text-white">{f.title}</p>
                    <p className="mt-1 font-mono text-[11px] text-emerald-300">{f.remediation}</p>
                  </div>
                ))
              ) : (
                <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/15 p-4 text-xs text-emerald-300">
                  <CheckCircle2 className="h-4 w-4" />
                  <span>All baseline OWASP header &amp; DOM checks passed!</span>
                </div>
              )}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}

function Metric({ label, value, color }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-[#0b1310] p-4">
      <p className="font-mono text-[10px] text-slate-400 uppercase">{label}</p>
      <p className={`mt-1 font-display text-2xl font-bold ${color}`}>{value}</p>
    </div>
  );
}
