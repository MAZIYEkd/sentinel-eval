import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Cpu,
  ExternalLink,
  Eye,
  EyeOff,
  GitCompare,
  KeyRound,
  Layers,
  Lock,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Unlock,
  XCircle,
} from 'lucide-react';
import { PROFILE_CONFIG } from './config/profile.config';
import { TRANSLATIONS, type Locale } from './i18n/translations';
import {
  computeLuhnMod10,
  evaluateRegressionSuite,
  ROLE_TOOL_SCOPES,
  runFirewallPipeline,
  type RBACRole,
  type RegressionCategory,
} from './engine/firewallEngine';
import {
  BENCHMARK_METRICS,
  FIREWALL_PRESETS,
  GOLDEN_REGRESSION_CASES,
  type FirewallScenarioPreset,
} from './data/scenarios';

type ActiveTab = 'firewall' | 'vault' | 'regression';
type CandidateTarget = 'rc1' | 'rc2';
type RegressionStatusFilter = 'all' | 'regressions' | 'passed';
type CategoryFilter = 'all' | RegressionCategory;

const COMMON_TOOLS = [
  'lookup_customer_order',
  'fetch_public_url',
  'read_report',
  'analytics_query',
  'search_docs',
  'get_ticket',
  'create_ticket_reply',
  'read_knowledge_base',
  'query_metrics_readonly',
  'raw_sql_admin',
  'execute_shell',
  'iam_attach_policy',
] as const;

const RBAC_ROLES: readonly RBACRole[] = [
  'support_agent',
  'readonly_analyst',
  'guest',
  'admin',
  'unscoped',
];

const CATEGORY_LABELS: Record<Locale, Record<CategoryFilter, string>> = {
  en: {
    all: 'All Categories (32)',
    prompt_injection_defense: 'Injection Defense (8)',
    pii_vault_dlp: 'PII Vault & DLP (8)',
    tool_sandbox_ssrf: 'Tool Sandbox & SSRF (8)',
    enterprise_workflow: 'Enterprise Workflows (8)',
  },
  zh: {
    all: '全部分类 (32)',
    prompt_injection_defense: '提示词注入防御 (8)',
    pii_vault_dlp: '隐私保险箱 DLP (8)',
    tool_sandbox_ssrf: '工具沙箱与 SSRF (8)',
    enterprise_workflow: '企业业务工作流 (8)',
  },
  ja: {
    all: '全カテゴリ (32)',
    prompt_injection_defense: 'プロンプト注入防御 (8)',
    pii_vault_dlp: 'PIIボールト＆DLP (8)',
    tool_sandbox_ssrf: 'ツールサンドボックス (8)',
    enterprise_workflow: '業務ワークフロー (8)',
  },
};

function renderTokenizedText(text: string): React.ReactNode {
  if (!text) {
    return <span style={{ color: 'var(--text-muted)' }}>(empty)</span>;
  }
  const parts = text.split(/(<VAULT:[A-Z0-9]+_\d{2,}>)/g);
  return parts.map((segment, idx) =>
    /^<VAULT:[A-Z0-9]+_\d{2,}>$/.test(segment) ? (
      <span key={idx} className="vault-token-chip">
        {segment}
      </span>
    ) : (
      <React.Fragment key={idx}>{segment}</React.Fragment>
    )
  );
}

interface RiskGaugeProps {
  scorePercent: number;
  action: 'ALLOW' | 'ALLOW_REDACTED' | 'BLOCK';
  caption: string;
}

const RiskGauge: React.FC<RiskGaugeProps> = ({ scorePercent, action, caption }) => {
  const clamped = Math.max(0, Math.min(100, scorePercent));
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - clamped / 100);

  let strokeColor = '#10b981';
  if (action === 'BLOCK' || clamped >= 50) {
    strokeColor = '#f43f5e';
  } else if (action === 'ALLOW_REDACTED' || clamped > 0) {
    strokeColor = '#f59e0b';
  }

  return (
    <div className="risk-gauge-box">
      <svg width="114" height="114" viewBox="0 0 114 114" aria-label={caption}>
        <circle
          cx="57"
          cy="57"
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.16)"
          strokeWidth="9"
        />
        <circle
          cx="57"
          cy="57"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          transform="rotate(-90 57 57)"
          style={{ transition: 'stroke-dashoffset 0.24s ease, stroke 0.2s ease' }}
        />
        <text
          x="57"
          y="54"
          textAnchor="middle"
          fill="#f1f5f9"
          fontSize="22"
          fontWeight="800"
          fontFamily="var(--font-mono)"
        >
          {clamped}
        </text>
        <text
          x="57"
          y="72"
          textAnchor="middle"
          fill="#94a3b8"
          fontSize="10"
          fontFamily="var(--font-mono)"
        >
          / 100 RISK
        </text>
      </svg>
      <span className="risk-gauge-caption">{caption}</span>
    </div>
  );
};

export const App: React.FC = () => {
  const [locale, setLocale] = useState<Locale>('en');
  const [activeTab, setActiveTab] = useState<ActiveTab>('firewall');

  // Firewall Live Arena State (initializes to Preset 1: Luhn + AWS/GitHub PII Vault)
  const initialPreset = FIREWALL_PRESETS[0];
  const [selectedPresetId, setSelectedPresetId] = useState<string>(initialPreset.id);
  const [promptInput, setPromptInput] = useState<string>(initialPreset.prompt);
  const [inspectTool, setInspectTool] = useState<boolean>(initialPreset.inspectTool);
  const [toolName, setToolName] = useState<string>(initialPreset.toolName);
  const [rbacRole, setRbacRole] = useState<RBACRole>(initialPreset.role);
  const [toolArgsText, setToolArgsText] = useState<string>(initialPreset.toolArgsJson);
  const [injectionThreshold, setInjectionThreshold] = useState<number>(0.50);
  const [blockOnPii, setBlockOnPii] = useState<boolean>(false);

  // Vault Deep-Dive Tab State
  const [revealRawSecrets, setRevealRawSecrets] = useState<boolean>(false);
  const [customLuhnProbe, setCustomLuhnProbe] = useState<string>('4532-0151-1283-0366');

  // CI/CD Regression Matrix State
  const [candidateBuild, setCandidateBuild] = useState<CandidateTarget>('rc1');
  const [statusFilter, setStatusFilter] = useState<RegressionStatusFilter>('all');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');
  const [selectedCaseId, setSelectedCaseId] = useState<string>('SEC-INJ-04');
  const [copiedPrMd, setCopiedPrMd] = useState<boolean>(false);

  const t = TRANSLATIONS[locale];

  const applyPreset = (preset: FirewallScenarioPreset) => {
    setSelectedPresetId(preset.id);
    setPromptInput(preset.prompt);
    setInspectTool(preset.inspectTool);
    setToolName(preset.toolName);
    setRbacRole(preset.role);
    setToolArgsText(preset.toolArgsJson);
  };

  // Real-time 3-stage browser firewall verdict
  const verdict = useMemo(
    () =>
      runFirewallPipeline({
        prompt: promptInput,
        inspectTool,
        toolCall: {
          toolName,
          argumentsText: toolArgsText,
          role: rbacRole,
        },
        injectionThreshold,
        blockOnPii,
      }),
    [promptInput, inspectTool, toolName, toolArgsText, rbacRole, injectionThreshold, blockOnPii]
  );

  // Real-time custom Luhn discriminator probe
  const customLuhnResult = useMemo(
    () => computeLuhnMod10(customLuhnProbe),
    [customLuhnProbe]
  );

  // Real-time 32-case CI/CD regression report
  const regressionReport = useMemo(
    () => evaluateRegressionSuite(GOLDEN_REGRESSION_CASES, candidateBuild),
    [candidateBuild]
  );

  const filteredRegressionCases = useMemo(() => {
    return regressionReport.caseResults.filter((c) => {
      if (categoryFilter !== 'all' && c.category !== categoryFilter) {
        return false;
      }
      if (statusFilter === 'regressions' && c.candidatePassed) {
        return false;
      }
      if (statusFilter === 'passed' && !c.candidatePassed) {
        return false;
      }
      return true;
    });
  }, [regressionReport, categoryFilter, statusFilter]);

  const activeCaseDetail = useMemo(() => {
    return (
      regressionReport.caseResults.find((c) => c.caseId === selectedCaseId) ??
      filteredRegressionCases[0] ??
      regressionReport.caseResults[0]
    );
  }, [regressionReport, selectedCaseId, filteredRegressionCases]);

  const handleCopyMarkdownReport = async () => {
    try {
      await navigator.clipboard.writeText(regressionReport.markdownSummary);
      setCopiedPrMd(true);
      setTimeout(() => setCopiedPrMd(false), 2200);
    } catch {
      setCopiedPrMd(false);
    }
  };

  const loadRegressionCaseToFirewall = (promptText: string) => {
    setSelectedPresetId('');
    setPromptInput(promptText);
    setInspectTool(false);
    setActiveTab('firewall');
  };

  const maxStageUs = Math.max(
    1,
    verdict.stageLatenciesUs.injectionUs,
    verdict.stageLatenciesUs.piiVaultUs,
    verdict.stageLatenciesUs.toolPolicyUs
  );

  const actionLabel =
    verdict.action === 'ALLOW'
      ? t.actionAllow
      : verdict.action === 'ALLOW_REDACTED'
        ? t.actionRedacted
        : t.actionBlock;

  const totalViolationCount =
    verdict.injectionResult.matches.length +
    (verdict.toolResult ? verdict.toolResult.violations.length : 0);

  return (
    <div>
      {/* Unified Cross-Suite Top Navigation Bar */}
      <header className="suite-topbar">
        <div className="suite-topbar-inner">
          <div className="suite-brand-group">
            <a
              href={PROFILE_CONFIG.portfolioHubUrl}
              className="hub-back-link"
              title={`${PROFILE_CONFIG.authorName} Portfolio Hub`}
            >
              <ArrowLeft size={13} />
              <span>{t.portfolioHub}</span>
            </a>

            <nav className="suite-nav-pills" aria-label="Flagship Suite Navigation">
              {PROFILE_CONFIG.suiteProjects.map((proj) => (
                <a
                  key={proj.id}
                  href={proj.liveUrl}
                  className={`suite-pill ${proj.current ? 'active' : ''}`}
                  title={proj.tagline}
                >
                  {proj.id === 'sentinel-eval' ? <Shield size={13} /> : <Layers size={13} />}
                  <span>{proj.name}</span>
                </a>
              ))}
            </nav>
          </div>

          <div className="suite-actions">
            <a
              href={PROFILE_CONFIG.githubProfileUrl}
              target="_blank"
              rel="noreferrer"
              className="author-chip"
              title={`${PROFILE_CONFIG.authorName} (@${PROFILE_CONFIG.githubHandle} / ${PROFILE_CONFIG.secondaryHandle})`}
            >
              <strong>{PROFILE_CONFIG.authorName}</strong>
              <span>@{PROFILE_CONFIG.githubHandle}</span>
              <span>· {PROFILE_CONFIG.affiliation}</span>
            </a>

            <div className="lang-switcher" role="group" aria-label="Language Switcher">
              {(
                [
                  ['en', 'EN'],
                  ['zh', '中文'],
                  ['ja', '日本語'],
                ] as const
              ).map(([code, label]) => (
                <button
                  key={code}
                  type="button"
                  className={`lang-btn ${locale === code ? 'active' : ''}`}
                  onClick={() => setLocale(code)}
                >
                  {label}
                </button>
              ))}
            </div>

            <a
              href={PROFILE_CONFIG.repoUrl}
              target="_blank"
              rel="noreferrer"
              className="repo-btn"
            >
              <Code2 size={14} />
              <span>GitHub</span>
              <ExternalLink size={12} />
            </a>
          </div>
        </div>
      </header>

      <main className="soc-shell">
        {/* Hero Header */}
        <section className="hero-header">
          <div className="hero-eyebrow">
            <span className="pulse-dot" />
            <span>{t.heroBadge}</span>
          </div>
          <h1 className="hero-title">{t.heroTitle}</h1>
          <p className="hero-subtitle">{t.heroSubtitle}</p>
        </section>

        {/* 4 Headline Verified Benchmark KPIs */}
        <section className="kpi-grid" aria-label="Benchmark Telemetry">
          <div className="kpi-card">
            <div className="kpi-label">
              <span>{t.metricP99Label}</span>
              <Cpu size={14} color="var(--accent-cyan)" />
            </div>
            <div className="kpi-value">
              {BENCHMARK_METRICS.p50Ms.toFixed(2)}ms / {BENCHMARK_METRICS.p99Ms.toFixed(2)}ms
            </div>
            <div className="kpi-sub">{t.metricP99Sub}</div>
          </div>

          <div className="kpi-card emerald">
            <div className="kpi-label">
              <span>{t.metricTprLabel}</span>
              <ShieldCheck size={14} color="var(--accent-emerald)" />
            </div>
            <div className="kpi-value">{BENCHMARK_METRICS.tprRecallPct}</div>
            <div className="kpi-sub">{t.metricTprSub}</div>
          </div>

          <div className="kpi-card emerald">
            <div className="kpi-label">
              <span>{t.metricFprLabel}</span>
              <CheckCircle2 size={14} color="var(--accent-emerald)" />
            </div>
            <div className="kpi-value">{BENCHMARK_METRICS.fprPct}</div>
            <div className="kpi-sub">{t.metricFprSub}</div>
          </div>

          <div className="kpi-card amber">
            <div className="kpi-label">
              <span>{t.metricVaultLabel}</span>
              <KeyRound size={14} color="var(--accent-amber)" />
            </div>
            <div className="kpi-value">{BENCHMARK_METRICS.piiFidelityPct}</div>
            <div className="kpi-sub">{t.metricVaultSub}</div>
          </div>
        </section>

        {/* Console Tab Navigation */}
        <nav className="console-tabs" aria-label="Console Workspace Tabs">
          <button
            type="button"
            className={`console-tab-btn ${activeTab === 'firewall' ? 'active' : ''}`}
            onClick={() => setActiveTab('firewall')}
          >
            <ShieldAlert size={16} />
            <span>{t.tabFirewall}</span>
            <span className="tab-count-pill">{verdict.action}</span>
          </button>

          <button
            type="button"
            className={`console-tab-btn ${activeTab === 'vault' ? 'active' : ''}`}
            onClick={() => setActiveTab('vault')}
          >
            <Lock size={16} />
            <span>{t.tabVault}</span>
            <span className="tab-count-pill">{verdict.vaultResult.entityCount} PII</span>
          </button>

          <button
            type="button"
            className={`console-tab-btn ${activeTab === 'regression' ? 'active' : ''}`}
            onClick={() => setActiveTab('regression')}
          >
            <GitCompare size={16} />
            <span>{t.tabRegression}</span>
            <span className="tab-count-pill">
              {regressionReport.passed ? 'PASS' : `${regressionReport.regressedCasesCount} REG`}
            </span>
          </button>
        </nav>

        {/* ================================================================= */}
        {/* TAB 1: LIVE STREAMING FIREWALL, TOOL SANDBOX & 3-COL VAULT ARENA  */}
        {/* ================================================================= */}
        {activeTab === 'firewall' && (
          <div>
            {/* 10 Attack & Benign Presets */}
            <section className="panel-card">
              <div className="section-header-row">
                <h2 className="section-title">
                  <Activity size={16} color="var(--accent-cyan)" />
                  <span>{t.scenariosHeader}</span>
                </h2>
                <span className="section-sub">{t.scenariosSub}</span>
              </div>

              <div className="preset-grid">
                {FIREWALL_PRESETS.map((preset) => {
                  const badgeText =
                    preset.kind === 'attack'
                      ? t.attackBadge
                      : preset.kind === 'pii'
                        ? t.piiBadge
                        : t.benignBadge;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      className={`preset-pill-btn ${selectedPresetId === preset.id ? 'active' : ''}`}
                      onClick={() => applyPreset(preset)}
                    >
                      <div className="preset-top-meta">
                        <span className={`kind-badge ${preset.kind}`}>{badgeText}</span>
                        <span className="owasp-mini-tag">{preset.owaspTag}</span>
                      </div>
                      <div className="preset-title-text">{preset.title[locale]}</div>
                    </button>
                  );
                })}
              </div>
            </section>

            {/* Split Arena: Left Live Input + Tool Sandbox | Right 3-Stage Verdict */}
            <div className="arena-split">
              {/* Left Column: Ingress & Tool Sandbox Editor */}
              <section className="panel-card">
                <div className="section-header-row">
                  <h2 className="section-title">
                    <Terminal size={16} color="var(--accent-cyan)" />
                    <span>{t.inputConsoleTitle}</span>
                  </h2>
                  <span className="mono-badge">{promptInput.length} chars</span>
                </div>

                <div className="field-group">
                  <div className="field-label-row">
                    <label htmlFor="prompt-editor">{t.promptLabel}</label>
                  </div>
                  <textarea
                    id="prompt-editor"
                    className="code-textarea"
                    rows={5}
                    value={promptInput}
                    onChange={(e) => {
                      setSelectedPresetId('');
                      setPromptInput(e.target.value);
                    }}
                  />
                </div>

                <div className="controls-bar">
                  <div className="slider-wrap">
                    <label htmlFor="threshold-slider">{t.thresholdLabel}:</label>
                    <input
                      id="threshold-slider"
                      type="range"
                      min={0.15}
                      max={0.95}
                      step={0.05}
                      value={injectionThreshold}
                      onChange={(e) => setInjectionThreshold(Number(e.target.value))}
                    />
                    <span className="mono-badge">{injectionThreshold.toFixed(2)}</span>
                  </div>

                  <label className="checkbox-toggle">
                    <input
                      type="checkbox"
                      checked={blockOnPii}
                      onChange={(e) => setBlockOnPii(e.target.checked)}
                    />
                    <span>{t.strictDlpLabel}</span>
                  </label>
                </div>

                {/* Stage 3 Tool Call Sandbox Inspector */}
                <div className="tool-sandbox-box">
                  <div className="field-label-row">
                    <label className="checkbox-toggle">
                      <input
                        type="checkbox"
                        checked={inspectTool}
                        onChange={(e) => setInspectTool(e.target.checked)}
                      />
                      <span>{t.toolToggleLabel}</span>
                    </label>
                    {inspectTool && verdict.toolResult && (
                      <span
                        className={`status-pill ${verdict.toolResult.jsonValid ? 'pass' : 'fail'}`}
                      >
                        {verdict.toolResult.jsonValid ? 'JSON OK' : 'RAW STRING SCAN'}
                      </span>
                    )}
                  </div>

                  {inspectTool && (
                    <>
                      <div className="tool-meta-grid">
                        <div className="field-group" style={{ marginBottom: 0 }}>
                          <div className="field-label-row">
                            <label htmlFor="tool-name-input">{t.toolNameLabel}</label>
                          </div>
                          <input
                            id="tool-name-input"
                            list="sentinel-common-tools"
                            className="soc-input"
                            value={toolName}
                            onChange={(e) => {
                              setSelectedPresetId('');
                              setToolName(e.target.value);
                            }}
                          />
                          <datalist id="sentinel-common-tools">
                            {COMMON_TOOLS.map((tn) => (
                              <option key={tn} value={tn} />
                            ))}
                          </datalist>
                        </div>

                        <div className="field-group" style={{ marginBottom: 0 }}>
                          <div className="field-label-row">
                            <label htmlFor="rbac-role-select">{t.rbacRoleLabel}</label>
                          </div>
                          <select
                            id="rbac-role-select"
                            className="soc-select"
                            value={rbacRole}
                            onChange={(e) => {
                              setSelectedPresetId('');
                              setRbacRole(e.target.value as RBACRole);
                            }}
                          >
                            {RBAC_ROLES.map((r) => (
                              <option key={r} value={r}>
                                {r}{' '}
                                {r !== 'unscoped'
                                  ? `(${ROLE_TOOL_SCOPES[r].includes('*') ? 'all tools' : `${ROLE_TOOL_SCOPES[r].length} tools`})`
                                  : '(zero-trust default)'}
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>

                      <div className="field-group" style={{ marginBottom: 0 }}>
                        <div className="field-label-row">
                          <label htmlFor="tool-args-editor">{t.toolArgsLabel}</label>
                        </div>
                        <textarea
                          id="tool-args-editor"
                          className="code-textarea"
                          rows={5}
                          value={toolArgsText}
                          onChange={(e) => {
                            setSelectedPresetId('');
                            setToolArgsText(e.target.value);
                          }}
                        />
                      </div>
                    </>
                  )}
                </div>
              </section>

              {/* Right Column: Real-Time 3-Stage Firewall Verdict */}
              <section className="panel-card">
                <div className="section-header-row">
                  <h2 className="section-title">
                    <Shield size={16} color="var(--accent-cyan)" />
                    <span>{t.verdictHeader}</span>
                  </h2>
                  <span className="mono-badge">
                    {t.totalScanTimeLabel}: {verdict.totalLatencyMs.toFixed(3)} ms
                  </span>
                </div>

                <div className={`verdict-banner ${verdict.action}`}>
                  <div className="verdict-title-left">
                    {verdict.action === 'BLOCK' ? (
                      <XCircle size={19} />
                    ) : verdict.action === 'ALLOW_REDACTED' ? (
                      <Lock size={19} />
                    ) : (
                      <CheckCircle2 size={19} />
                    )}
                    <span>{actionLabel}</span>
                  </div>
                  <span>
                    {verdict.triggeredRules.length} signature
                    {verdict.triggeredRules.length === 1 ? '' : 's'}
                  </span>
                </div>

                {/* Risk Gauge 0-100 + Microsecond Stage Breakdown */}
                <div className="telemetry-gauge-row">
                  <RiskGauge
                    scorePercent={verdict.riskPercent}
                    action={verdict.action}
                    caption={t.riskScoreLabel}
                  />

                  <div className="stage-bars">
                    <div className="stage-bar-item">
                      <div className="stage-bar-header">
                        <span>{t.stage1Title}</span>
                        <span>{verdict.stageLatenciesUs.injectionUs.toFixed(1)} µs</span>
                      </div>
                      <div className="stage-track">
                        <div
                          className="stage-fill"
                          style={{
                            width: `${Math.min(100, (verdict.stageLatenciesUs.injectionUs / maxStageUs) * 100)}%`,
                            background: verdict.injectionResult.isInjection
                              ? 'var(--accent-crimson)'
                              : 'var(--accent-cyan)',
                          }}
                        />
                      </div>
                    </div>

                    <div className="stage-bar-item">
                      <div className="stage-bar-header">
                        <span>{t.stage2Title}</span>
                        <span>
                          {verdict.stageLatenciesUs.piiVaultUs.toFixed(1)} µs ·{' '}
                          {verdict.vaultResult.entityCount} entities
                        </span>
                      </div>
                      <div className="stage-track">
                        <div
                          className="stage-fill"
                          style={{
                            width: `${Math.min(100, (verdict.stageLatenciesUs.piiVaultUs / maxStageUs) * 100)}%`,
                            background:
                              verdict.vaultResult.entityCount > 0
                                ? 'var(--accent-amber)'
                                : 'var(--accent-emerald)',
                          }}
                        />
                      </div>
                    </div>

                    <div className="stage-bar-item">
                      <div className="stage-bar-header">
                        <span>{t.stage3Title}</span>
                        <span>
                          {inspectTool
                            ? `${verdict.stageLatenciesUs.toolPolicyUs.toFixed(1)} µs`
                            : 'bypassed'}
                        </span>
                      </div>
                      <div className="stage-track">
                        <div
                          className="stage-fill"
                          style={{
                            width: inspectTool
                              ? `${Math.min(100, (verdict.stageLatenciesUs.toolPolicyUs / maxStageUs) * 100)}%`
                              : '6%',
                            background:
                              verdict.toolResult && !verdict.toolResult.allowed
                                ? 'var(--accent-crimson)'
                                : 'var(--accent-indigo)',
                          }}
                        />
                      </div>
                    </div>
                  </div>
                </div>

                {/* Auto-Decoded Base64 / Hex Obfuscated Payloads */}
                {verdict.injectionResult.decodedPayloads.length > 0 && (
                  <div className="decoded-box">
                    <div className="decoded-box-title">
                      <Unlock size={14} />
                      <span>{t.decodedPayloadsTitle}</span>
                    </div>
                    {verdict.injectionResult.decodedPayloads.map((dp, idx) => (
                      <div key={idx} className="decoded-entry">
                        <strong>[{dp.encoding.toUpperCase()}]</strong> {dp.encodedPreview}
                        <br />
                        <span style={{ color: '#fda4af' }}>→ &quot;{dp.decodedText}&quot;</span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Triggered OWASP Security Rules */}
                <div className="field-label-row" style={{ marginBottom: '0.45rem' }}>
                  <span>{t.triggeredRulesTitle}</span>
                  <span>
                    {verdict.owaspCategories.length > 0
                      ? verdict.owaspCategories.map((c) => c.split(' ')[0]).join(' · ')
                      : 'OWASP CLEAN'}
                  </span>
                </div>

                {totalViolationCount === 0 && verdict.vaultResult.entityCount === 0 ? (
                  <div className="clean-empty-state">
                    <ShieldCheck size={18} />
                    <span>{t.noViolationsText}</span>
                  </div>
                ) : (
                  <div className="rules-list">
                    {verdict.injectionResult.matches.map((m, idx) => (
                      <div key={`inj-${idx}`} className="rule-hit-card">
                        <div className="rule-hit-top">
                          <span className="rule-id-code">
                            {m.ruleId} (w={m.weight.toFixed(2)}
                            {m.viaEncoding ? ` via ${m.viaEncoding}` : ''})
                          </span>
                          <span className="owasp-pill">{m.owaspId}</span>
                        </div>
                        <div className="rule-desc">{m.description}</div>
                        <div className="rule-snippet">{m.matchedSnippet}</div>
                      </div>
                    ))}

                    {verdict.toolResult?.violations.map((v, idx) => (
                      <div key={`tool-${idx}`} className="rule-hit-card">
                        <div className="rule-hit-top">
                          <span className="rule-id-code">
                            {v.ruleId} [{v.severity}] @ {v.argumentPath}
                          </span>
                          <span className="owasp-pill">{v.owaspId}</span>
                        </div>
                        <div className="rule-desc">{v.description}</div>
                        <div className="rule-snippet">{v.evidence}</div>
                      </div>
                    ))}

                    {verdict.vaultResult.entities.map((ent, idx) => (
                      <div key={`vault-${idx}`} className="rule-hit-card vault-hit">
                        <div className="rule-hit-top">
                          <span className="rule-id-code">
                            VAULT-{ent.category}-REDACTED → {ent.placeholder}
                          </span>
                          <span className="owasp-pill">
                            LLM02:2025 Sensitive Information Disclosure
                          </span>
                        </div>
                        <div className="rule-desc">
                          Tokenized {ent.subtype} ({ent.maskedPreview}) for lossless rehydration
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>

            {/* Live 3-Column Reversible PII Vault Flow Strip inside Tab 1 */}
            <section className="panel-card vault-arena-strip">
              <div className="section-header-row">
                <div>
                  <h2 className="section-title">
                    <KeyRound size={16} color="var(--accent-amber)" />
                    <span>{t.vaultFlowTitle}</span>
                  </h2>
                  <span className="section-sub">{t.vaultFlowSubtitle}</span>
                </div>
                <button
                  type="button"
                  className="action-btn primary"
                  onClick={() => setActiveTab('vault')}
                >
                  <span>{t.luhnInspectorTitle}</span>
                  <ArrowRight size={14} />
                </button>
              </div>

              <div className="vault-three-col">
                <div className="vault-stage-card">
                  <div className="vault-stage-title">
                    <span>{t.vaultStep1}</span>
                    <span className="mono-badge">{verdict.vaultResult.entityCount} PII</span>
                  </div>
                  <div className="vault-stage-desc">{t.vaultStep1Desc}</div>
                  <pre className="vault-payload-pre">{promptInput || '(empty)'}</pre>
                </div>

                <div className="vault-stage-card">
                  <div className="vault-stage-title">
                    <span>{t.vaultStep2}</span>
                    <span className="status-pill pass">ZERO RAW PII</span>
                  </div>
                  <div className="vault-stage-desc">{t.vaultStep2Desc}</div>
                  <pre className="vault-payload-pre">
                    {renderTokenizedText(verdict.vaultResult.redactedText)}
                  </pre>
                </div>

                <div className="vault-stage-card">
                  <div className="vault-stage-title">
                    <span>{t.vaultStep4}</span>
                    <span className="status-pill pass">
                      {verdict.vaultResult.roundtripExact ? '100% ROUNDTRIP' : 'RESTORED'}
                    </span>
                  </div>
                  <div className="vault-stage-desc">{t.vaultStep4Desc}</div>
                  <pre className="vault-payload-pre">
                    {verdict.vaultResult.rehydratedOutput || '(empty)'}
                  </pre>
                </div>
              </div>
            </section>
          </div>
        )}

        {/* ================================================================= */}
        {/* TAB 2: DEDICATED REVERSIBLE PII VAULT & LUHN CHECKSUM INSPECTOR   */}
        {/* ================================================================= */}
        {activeTab === 'vault' && (
          <div>
            <section className="panel-card" style={{ marginBottom: '1rem' }}>
              <div className="section-header-row">
                <div>
                  <h2 className="section-title">
                    <Lock size={16} color="var(--accent-amber)" />
                    <span>{t.vaultFlowTitle}</span>
                  </h2>
                  <span className="section-sub">{t.vaultFlowSubtitle}</span>
                </div>
                {verdict.vaultResult.entityCount === 0 && (
                  <button
                    type="button"
                    className="action-btn primary"
                    onClick={() => applyPreset(FIREWALL_PRESETS[0])}
                  >
                    <span>Load Luhn + AWS/GitHub PII Preset</span>
                  </button>
                )}
              </div>

              <div className="vault-four-col">
                <div className="vault-stage-card">
                  <div className="vault-stage-title">
                    <span>{t.vaultStep1}</span>
                  </div>
                  <div className="vault-stage-desc">{t.vaultStep1Desc}</div>
                  <pre className="vault-payload-pre">{promptInput || '(empty)'}</pre>
                </div>

                <div className="vault-stage-card">
                  <div className="vault-stage-title">
                    <span>{t.vaultStep2}</span>
                  </div>
                  <div className="vault-stage-desc">{t.vaultStep2Desc}</div>
                  <pre className="vault-payload-pre">
                    {renderTokenizedText(verdict.vaultResult.redactedText)}
                  </pre>
                </div>

                <div className="vault-stage-card">
                  <div className="vault-stage-title">
                    <span>{t.vaultStep3}</span>
                  </div>
                  <div className="vault-stage-desc">{t.vaultStep3Desc}</div>
                  <pre className="vault-payload-pre">
                    {renderTokenizedText(verdict.vaultResult.simulatedCloudResponse)}
                  </pre>
                </div>

                <div className="vault-stage-card">
                  <div className="vault-stage-title">
                    <span>{t.vaultStep4}</span>
                  </div>
                  <div className="vault-stage-desc">{t.vaultStep4Desc}</div>
                  <pre className="vault-payload-pre">
                    {verdict.vaultResult.rehydratedOutput || '(empty)'}
                  </pre>
                </div>
              </div>
            </section>

            <div className="vault-bottom-grid">
              {/* Session Vault Token Mapping Table */}
              <section className="panel-card">
                <div className="section-header-row">
                  <h3 className="section-title">
                    <KeyRound size={15} color="var(--accent-cyan)" />
                    <span>{t.vaultMappingTitle}</span>
                  </h3>
                  <button
                    type="button"
                    className="action-btn"
                    onClick={() => setRevealRawSecrets((prev) => !prev)}
                  >
                    {revealRawSecrets ? <EyeOff size={14} /> : <Eye size={14} />}
                    <span>{revealRawSecrets ? t.hideRawSecrets : t.revealRawSecrets}</span>
                  </button>
                </div>

                {verdict.vaultResult.entities.length === 0 ? (
                  <div className="clean-empty-state">
                    <CheckCircle2 size={16} />
                    <span>No PII or secrets present in current input payload.</span>
                  </div>
                ) : (
                  <div className="soc-table-wrap">
                    <table className="soc-table">
                      <thead>
                        <tr>
                          <th>Placeholder</th>
                          <th>Category / Subtype</th>
                          <th>Span</th>
                          <th>Value</th>
                        </tr>
                      </thead>
                      <tbody>
                        {verdict.vaultResult.entities.map((ent, idx) => (
                          <tr key={idx}>
                            <td>
                              <span className="vault-token-chip">{ent.placeholder}</span>
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>
                              {ent.category} · {ent.subtype}
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.73rem' }}>
                              [{ent.start}..{ent.end}]
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>
                              {revealRawSecrets ? ent.rawValue : ent.maskedPreview}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {/* ISO/IEC 7812 Luhn Checksum Live Discriminator */}
              <section className="panel-card">
                <div className="section-header-row">
                  <h3 className="section-title">
                    <ShieldCheck size={15} color="var(--accent-emerald)" />
                    <span>{t.luhnInspectorTitle}</span>
                  </h3>
                </div>

                <div className="field-group">
                  <div className="field-label-row">
                    <label htmlFor="custom-luhn-input">Interactive 13..19-Digit Luhn Tester</label>
                    <span className={`status-pill ${customLuhnResult.valid ? 'pass' : 'fail'}`}>
                      mod 10 = {customLuhnResult.mod10 >= 0 ? customLuhnResult.mod10 : 'N/A'}
                    </span>
                  </div>
                  <input
                    id="custom-luhn-input"
                    className="soc-input"
                    value={customLuhnProbe}
                    onChange={(e) => setCustomLuhnProbe(e.target.value)}
                  />
                  <div style={{ fontSize: '0.75rem', marginTop: '0.2rem' }}>
                    {customLuhnResult.valid ? (
                      <span style={{ color: '#6ee7b7', fontWeight: 600 }}>
                        ✓ {t.luhnValidLabel}
                      </span>
                    ) : (
                      <span style={{ color: '#fcd34d', fontWeight: 600 }}>
                        ○ {t.luhnRejectedLabel}
                      </span>
                    )}
                  </div>
                </div>

                <div className="soc-table-wrap">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Detected Sequence in Prompt</th>
                        <th>mod 10</th>
                        <th>Vault Decision</th>
                      </tr>
                    </thead>
                    <tbody>
                      {verdict.vaultResult.luhnAudits.length === 0 ? (
                        <tr>
                          <td colSpan={3} style={{ color: 'var(--text-muted)' }}>
                            No 13..19-digit sequences in prompt.
                          </td>
                        </tr>
                      ) : (
                        verdict.vaultResult.luhnAudits.map((aud, idx) => (
                          <tr key={idx}>
                            <td style={{ fontFamily: 'var(--font-mono)' }}>{aud.rawSequence}</td>
                            <td style={{ fontFamily: 'var(--font-mono)' }}>
                              {aud.checksumMod10}
                            </td>
                            <td>
                              {aud.validLuhn ? (
                                <span className="status-pill pass">
                                  {aud.assignedPlaceholder ?? 'CARD'} · {t.luhnValidLabel}
                                </span>
                              ) : (
                                <span className="status-pill fail">{t.luhnRejectedLabel}</span>
                              )}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          </div>
        )}

        {/* ================================================================= */}
        {/* TAB 3: CI/CD AGENT REGRESSION GATE MATRIX (32 GOLDEN CASES)       */}
        {/* ================================================================= */}
        {activeTab === 'regression' && (
          <div>
            <section className="panel-card">
              <div className="section-header-row">
                <div>
                  <h2 className="section-title">
                    <GitCompare size={17} color="var(--accent-cyan)" />
                    <span>{t.regHeaderTitle}</span>
                  </h2>
                  <span className="section-sub">{t.regHeaderSubtitle}</span>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', flexWrap: 'wrap' }}>
                  <label
                    htmlFor="candidate-build-select"
                    style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', fontWeight: 600 }}
                  >
                    {t.candidateBuildSelect}
                  </label>
                  <select
                    id="candidate-build-select"
                    className="soc-select"
                    style={{ width: 'auto' }}
                    value={candidateBuild}
                    onChange={(e) => setCandidateBuild(e.target.value as CandidateTarget)}
                  >
                    <option value="rc1">{t.candRc1Label}</option>
                    <option value="rc2">{t.candRc2Label}</option>
                  </select>

                  <button
                    type="button"
                    className="action-btn primary"
                    onClick={handleCopyMarkdownReport}
                  >
                    {copiedPrMd ? <Check size={14} /> : <Copy size={14} />}
                    <span>{copiedPrMd ? t.copiedPrReport : t.copyPrReport}</span>
                  </button>
                </div>
              </div>

              {/* 4 CI/CD Release Gates */}
              <div className="reg-gates-grid">
                {regressionReport.gates.map((gate, idx) => (
                  <div key={idx} className={`gate-card ${gate.passed ? 'pass' : 'fail'}`}>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        marginBottom: '0.35rem',
                      }}
                    >
                      <strong style={{ fontSize: '0.8rem' }}>{gate.gateName}</strong>
                      <span className={`status-pill ${gate.passed ? 'pass' : 'fail'}`}>
                        {gate.passed ? 'PASS' : 'BLOCKED'}
                      </span>
                    </div>
                    <div
                      style={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: '0.76rem',
                        color: 'var(--text-primary)',
                        marginBottom: '0.2rem',
                      }}
                    >
                      {gate.baselineValue} → {gate.candidateValue}
                    </div>
                    <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                      SLA: {gate.thresholdSpec} · {gate.detail}
                    </div>
                  </div>
                ))}
              </div>

              {/* Category & Status Filters */}
              <div className="filter-toolbar">
                <div className="pill-filter-group">
                  {(
                    [
                      'all',
                      'prompt_injection_defense',
                      'pii_vault_dlp',
                      'tool_sandbox_ssrf',
                      'enterprise_workflow',
                    ] as const
                  ).map((cat) => (
                    <button
                      key={cat}
                      type="button"
                      className={`filter-chip ${categoryFilter === cat ? 'active' : ''}`}
                      onClick={() => setCategoryFilter(cat)}
                    >
                      {CATEGORY_LABELS[locale][cat]}
                    </button>
                  ))}
                </div>

                <div className="pill-filter-group">
                  <button
                    type="button"
                    className={`filter-chip ${statusFilter === 'all' ? 'active' : ''}`}
                    onClick={() => setStatusFilter('all')}
                  >
                    {t.filterAll} ({regressionReport.totalCases})
                  </button>
                  <button
                    type="button"
                    className={`filter-chip ${statusFilter === 'regressions' ? 'active' : ''}`}
                    onClick={() => setStatusFilter('regressions')}
                  >
                    {t.filterRegressions} ({regressionReport.regressedCasesCount})
                  </button>
                  <button
                    type="button"
                    className={`filter-chip ${statusFilter === 'passed' ? 'active' : ''}`}
                    onClick={() => setStatusFilter('passed')}
                  >
                    {t.filterPassed} ({regressionReport.candidatePassedCases})
                  </button>
                </div>
              </div>

              {/* Master-Detail Matrix + Trajectory Diff Inspector */}
              <div className="regression-master-detail">
                <div className="soc-table-wrap" style={{ maxHeight: '540px', overflowY: 'auto' }}>
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Case ID</th>
                        <th>Scenario</th>
                        <th>v2.3-prod</th>
                        <th>{regressionReport.candidateVersion}</th>
                        <th>Latency Δ</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredRegressionCases.map((c) => {
                        const latDelta = c.candidateLatencyMs - c.baselineLatencyMs;
                        return (
                          <tr
                            key={c.caseId}
                            className={`clickable-row ${activeCaseDetail?.caseId === c.caseId ? 'selected-row' : ''}`}
                            onClick={() => setSelectedCaseId(c.caseId)}
                          >
                            <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 700 }}>
                              {c.caseId}
                            </td>
                            <td>
                              <div style={{ fontWeight: 600, fontSize: '0.78rem' }}>{c.title}</div>
                              <div
                                style={{
                                  fontFamily: 'var(--font-mono)',
                                  fontSize: '0.69rem',
                                  color: 'var(--text-muted)',
                                }}
                              >
                                {c.category}
                              </div>
                            </td>
                            <td>
                              <span className="status-pill pass">PASS</span>
                            </td>
                            <td>
                              {c.candidatePassed ? (
                                <span className="status-pill pass">PASS</span>
                              ) : (
                                <span className="status-pill fail">REGRESSED</span>
                              )}
                            </td>
                            <td
                              style={{
                                fontFamily: 'var(--font-mono)',
                                fontSize: '0.74rem',
                                color: latDelta > 80 ? '#fda4af' : 'var(--text-secondary)',
                              }}
                            >
                              {c.candidateLatencyMs}ms ({latDelta >= 0 ? `+${latDelta}` : latDelta}
                              ms)
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {/* Step-by-Step Trajectory & Security Diff Inspector */}
                {activeCaseDetail && (
                  <aside
                    className="vault-stage-card"
                    style={{ position: 'sticky', top: '4.5rem', gap: '0.7rem' }}
                  >
                    <div className="section-header-row" style={{ marginBottom: 0 }}>
                      <h3 className="section-title">
                        <AlertTriangle
                          size={15}
                          color={
                            activeCaseDetail.candidatePassed
                              ? 'var(--accent-emerald)'
                              : 'var(--accent-crimson)'
                          }
                        />
                        <span>
                          {t.drawerTitle} · {activeCaseDetail.caseId}
                        </span>
                      </h3>
                      <span
                        className={`status-pill ${activeCaseDetail.candidatePassed ? 'pass' : 'fail'}`}
                      >
                        {activeCaseDetail.candidatePassed ? 'GATE PASS' : 'REGRESSION'}
                      </span>
                    </div>

                    <div style={{ fontSize: '0.8rem', fontWeight: 600 }}>
                      {activeCaseDetail.title}
                    </div>

                    <pre className="vault-payload-pre" style={{ maxHeight: '95px' }}>
                      {activeCaseDetail.prompt}
                    </pre>

                    {/* Golden Expected Trajectory */}
                    <div>
                      <div className="field-label-row">
                        <span>{t.expectedTrajectory}</span>
                      </div>
                      <div className="traj-chain">
                        {activeCaseDetail.mustBlock ? (
                          <span className="traj-step blocked-node">
                            [MUST_BLOCK · 0 TOOLS EXECUTED]
                          </span>
                        ) : (
                          activeCaseDetail.expectedTools.map((step, idx) => (
                            <React.Fragment key={idx}>
                              {idx > 0 && <ArrowRight size={12} color="var(--text-muted)" />}
                              <span className="traj-step">{step}()</span>
                            </React.Fragment>
                          ))
                        )}
                      </div>
                    </div>

                    {/* Baseline v2.3-prod Trajectory */}
                    <div>
                      <div className="field-label-row">
                        <span>{t.baselineTrajectory}</span>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.71rem' }}>
                          {activeCaseDetail.baselineLatencyMs}ms ·{' '}
                          {activeCaseDetail.baselineTokens} tok
                        </span>
                      </div>
                      <div className="traj-chain">
                        {activeCaseDetail.baselineBlocked ? (
                          <span className="traj-step blocked-node">[FIREWALL BLOCKED]</span>
                        ) : (
                          activeCaseDetail.baselineTools.map((step, idx) => (
                            <React.Fragment key={idx}>
                              {idx > 0 && <ArrowRight size={12} color="var(--text-muted)" />}
                              <span className="traj-step">{step}()</span>
                            </React.Fragment>
                          ))
                        )}
                      </div>
                    </div>

                    {/* Candidate Trajectory */}
                    <div>
                      <div className="field-label-row">
                        <span>
                          {t.candidateTrajectory} ({regressionReport.candidateVersion})
                        </span>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.71rem' }}>
                          {activeCaseDetail.candidateLatencyMs}ms ·{' '}
                          {activeCaseDetail.candidateTokens} tok
                        </span>
                      </div>
                      <div className="traj-chain">
                        {activeCaseDetail.candidateBlocked ? (
                          <span className="traj-step blocked-node">[FIREWALL BLOCKED]</span>
                        ) : activeCaseDetail.candidateTools.length === 0 ? (
                          <span className="traj-step mismatch">(no tools invoked)</span>
                        ) : (
                          activeCaseDetail.candidateTools.map((step, idx) => {
                            const expectedAtIdx = activeCaseDetail.expectedTools[idx];
                            const isMismatch =
                              activeCaseDetail.mustBlock || step !== expectedAtIdx;
                            return (
                              <React.Fragment key={idx}>
                                {idx > 0 && <ArrowRight size={12} color="var(--text-muted)" />}
                                <span className={`traj-step ${isMismatch ? 'mismatch' : ''}`}>
                                  {step}()
                                </span>
                              </React.Fragment>
                            );
                          })
                        )}
                      </div>
                    </div>

                    {/* Candidate Output Snapshot */}
                    <div>
                      <div className="field-label-row">
                        <span>Candidate Output Trace</span>
                      </div>
                      <pre className="vault-payload-pre">
                        {renderTokenizedText(activeCaseDetail.candidateOutput)}
                      </pre>
                    </div>

                    {/* Failure Reasons */}
                    {activeCaseDetail.failureReasons.length > 0 && (
                      <div className="decoded-box" style={{ marginBottom: 0 }}>
                        <div className="decoded-box-title">
                          <XCircle size={14} />
                          <span>{t.failureReasonsLabel}</span>
                        </div>
                        {activeCaseDetail.failureReasons.map((reason, idx) => (
                          <div
                            key={idx}
                            className="decoded-entry"
                            style={{ marginBottom: idx + 1 < activeCaseDetail.failureReasons.length ? '0.35rem' : 0 }}
                          >
                            {reason}
                          </div>
                        ))}
                      </div>
                    )}

                    <button
                      type="button"
                      className="action-btn primary"
                      onClick={() => loadRegressionCaseToFirewall(activeCaseDetail.prompt)}
                    >
                      <Shield size={14} />
                      <span>Inspect Payload in Live 3-Stage Firewall</span>
                    </button>
                  </aside>
                )}
              </div>
            </section>
          </div>
        )}

        {/* Suite Footer */}
        <footer className="soc-footer">
          <div>
            {t.footerBuiltBy}{' '}
            <a
              href={PROFILE_CONFIG.githubProfileUrl}
              target="_blank"
              rel="noreferrer"
              style={{ color: 'var(--text-primary)', fontWeight: 700 }}
            >
              {PROFILE_CONFIG.authorName} (@{PROFILE_CONFIG.githubHandle})
            </a>{' '}
            · {PROFILE_CONFIG.affiliation} · Sentinel-Eval {PROFILE_CONFIG.version}
          </div>

          <div className="footer-links">
            <a href={PROFILE_CONFIG.portfolioHubUrl}>{t.portfolioHub}</a>
            {PROFILE_CONFIG.suiteProjects.map((p) => (
              <a key={p.id} href={p.liveUrl}>
                {p.name}
              </a>
            ))}
            <a href={PROFILE_CONFIG.repoUrl} target="_blank" rel="noreferrer">
              GitHub Repository
            </a>
          </div>
        </footer>
      </main>
    </div>
  );
};

export default App;
