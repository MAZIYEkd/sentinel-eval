import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Eye,
  EyeOff,
  Info,
  KeyRound,
  Lock,
  Moon,
  Shield,
  ShieldCheck,
  Sun,
  Unlock,
  XCircle,
} from 'lucide-react';
import { PROFILE_CONFIG } from './config/profile.config';
import { type Locale } from './i18n/translations';
import {
  computeLuhnMod10,
  evaluateRegressionSuite,
  ROLE_TOOL_SCOPES,
  runFirewallPipeline,
  type RBACRole,
  type RegressionCategory,
} from './engine/firewallEngine';
import {
  RETESTED,
  FIREWALL_PRESETS,
  GOLDEN_REGRESSION_CASES,
  type FirewallScenarioPreset,
} from './data/scenarios';

type ActiveTab = 'firewall' | 'vault' | 'regression';
type CandidateTarget = 'rc1' | 'rc2';
type RegressionStatusFilter = 'all' | 'regressions' | 'passed';
type CategoryFilter = 'all' | RegressionCategory;
type ThemeMode = 'light' | 'dark';

const THEME_STORAGE_KEY = 'sentinel-eval_theme_v2';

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

interface LocalizedCopy {
  metaTag: string;
  heroTitle: string;
  heroSubtitle: string;
  metricP99Label: string;
  metricP99Sub: string;
  metricTprLabel: string;
  metricTprSub: string;
  metricFprLabel: string;
  metricFprSub: string;
  metricIndirectLabel: string;
  metricIndirectSub: string;
  methodologyNote: string;
  evidenceLink: string;
  tabFirewall: string;
  tabVault: string;
  tabRegression: string;
  scenariosHeader: string;
  scenariosSub: string;
  attackBadge: string;
  piiBadge: string;
  benignBadge: string;
  inputConsoleTitle: string;
  charsUnit: string;
  promptLabel: string;
  thresholdLabel: string;
  strictDlpLabel: string;
  toolToggleLabel: string;
  jsonOkBadge: string;
  rawScanBadge: string;
  toolNameLabel: string;
  rbacRoleLabel: string;
  allToolsLabel: string;
  toolsCountSuffix: string;
  zeroTrustDefault: string;
  toolArgsLabel: string;
  verdictHeader: string;
  engineLatencyLabel: string;
  actionAllow: string;
  actionRedacted: string;
  actionBlock: string;
  ruleMatchUnit: string;
  ruleMatchesUnit: string;
  riskScoreLabel: string;
  stage1Title: string;
  stage2Title: string;
  stage3Title: string;
  entitiesUnit: string;
  bypassedLabel: string;
  decodedPayloadsTitle: string;
  triggeredRulesTitle: string;
  owaspCleanBadge: string;
  noViolationsText: string;
  tokenizedNotePrefix: string;
  tokenizedNoteSuffix: string;
  vaultFlowTitle: string;
  vaultFlowSubtitle: string;
  vaultStep1: string;
  vaultStep1Desc: string;
  vaultStep2: string;
  vaultStep2Desc: string;
  vaultStep3: string;
  vaultStep3Desc: string;
  vaultStep4: string;
  vaultStep4Desc: string;
  zeroRawPiiBadge: string;
  roundtripBadge: string;
  restoredBadge: string;
  loadPiiPresetBtn: string;
  vaultMappingTitle: string;
  revealRawSecrets: string;
  hideRawSecrets: string;
  noPiiEmptyText: string;
  colPlaceholder: string;
  colCategory: string;
  colSpan: string;
  colValue: string;
  luhnInspectorTitle: string;
  luhnTesterLabel: string;
  luhnValidLabel: string;
  luhnRejectedLabel: string;
  colDetectedSeq: string;
  colMod10: string;
  colVaultDecision: string;
  noCardSeqText: string;
  regHeaderTitle: string;
  regHeaderSubtitle: string;
  candidateBuildSelect: string;
  candRc1Label: string;
  candRc2Label: string;
  filterAll: string;
  filterRegressions: string;
  filterPassed: string;
  copyPrReport: string;
  copiedPrReport: string;
  gatePass: string;
  gateBlocked: string;
  gateRegressed: string;
  colCaseId: string;
  colScenario: string;
  colLatencyDelta: string;
  drawerTitle: string;
  expectedTrajectory: string;
  baselineTrajectory: string;
  candidateTrajectory: string;
  mustBlockNode: string;
  firewallBlockedNode: string;
  noToolsNode: string;
  candidateOutputLabel: string;
  failureReasonsLabel: string;
  inspectInFirewallBtn: string;
  emptyPlaceholder: string;
  portfolioHub: string;
  footerBuiltBy: string;
  switchThemeToDark: string;
  switchThemeToLight: string;
  githubRepo: string;
  riskUnit: string;
  categories: Record<CategoryFilter, string>;
}

const COPY: Record<Locale, LocalizedCopy> = {
  en: {
    metaTag: 'deterministic guardrail pipeline · browser + FastAPI',
    heroTitle: 'Sentinel-Eval',
    heroSubtitle:
      'A deterministic three-stage guardrail engine for LLM applications: signature-based injection detection with Base64/Hex decode-and-rescan, an ISO/IEC 7812 Luhn-checked reversible PII vault, an RBAC/SSRF tool-call inspector, and a 32-case CI/CD regression matrix.',
    metricP99Label: 'p50 / p99 per text',
    metricP99Sub: '69,942 public texts',
    metricTprLabel: 'Human-written attacks caught',
    metricTprSub: '174 of 930 (Tensor Trust)',
    metricFprLabel: 'Normal requests blocked',
    metricFprSub: 'Alpaca. Prompts collected online: 8.9%',
    metricIndirectLabel: 'Hidden injections caught',
    metricIndirectSub: 'InjecAgent, no stock phrase',
    methodologyNote:
      'Methodology: detection is rule-based with Luhn validation and recursive Base64/Hex decode-and-rescan, no ML classifier. The figures above were measured on public data on 2026-12-31 with default settings. The rules catch stock phrases and miss reworded attacks.',
    evidenceLink: 'Scripts and results',
    tabFirewall: 'Firewall & Sandbox',
    tabVault: 'PII Vault & Luhn',
    tabRegression: 'Regression Matrix (32)',
    scenariosHeader: 'Preset Test Payloads',
    scenariosSub: 'Select one of 10 fixtures or edit the prompt and JSON arguments below.',
    attackBadge: 'ATTACK',
    piiBadge: 'PII',
    benignBadge: 'BENIGN',
    inputConsoleTitle: 'Ingress Prompt & Tool Arguments',
    charsUnit: 'chars',
    promptLabel: 'Inbound prompt / retrieved RAG context',
    thresholdLabel: 'Block threshold',
    strictDlpLabel: 'Block on PII (strict DLP)',
    toolToggleLabel: 'Inspect agent tool call (stage 3)',
    jsonOkBadge: 'JSON OK',
    rawScanBadge: 'RAW SCAN',
    toolNameLabel: 'Tool name',
    rbacRoleLabel: 'Caller RBAC role',
    allToolsLabel: 'all tools',
    toolsCountSuffix: 'tools',
    zeroTrustDefault: 'default deny',
    toolArgsLabel: 'Tool JSON arguments (recursive scan)',
    verdictHeader: '3-Stage Pipeline Verdict',
    engineLatencyLabel: 'Browser scan',
    actionAllow: 'ALLOW — clean ingress',
    actionRedacted: 'ALLOW_REDACTED — PII tokenized',
    actionBlock: 'BLOCK — policy violation',
    ruleMatchUnit: 'rule',
    ruleMatchesUnit: 'rules',
    riskScoreLabel: 'Composite risk',
    stage1Title: 'Stage 1 · Injection & obfuscation',
    stage2Title: 'Stage 2 · Luhn PII vault',
    stage3Title: 'Stage 3 · Tool sandbox',
    entitiesUnit: 'entities',
    bypassedLabel: 'bypassed',
    decodedPayloadsTitle: 'Decoded obfuscated payloads (Base64 / Hex)',
    triggeredRulesTitle: 'Triggered rules & OWASP mapping',
    owaspCleanBadge: 'NO MATCHES',
    noViolationsText: 'No injection signatures or tool-policy violations triggered.',
    tokenizedNotePrefix: 'Tokenized',
    tokenizedNoteSuffix: 'for reversible rehydration.',
    vaultFlowTitle: 'Reversible PII & Secret Vault Flow',
    vaultFlowSubtitle:
      'Credentials and Luhn-validated payment numbers are swapped for deterministic placeholders before leaving the VPC boundary, then restored in memory on return.',
    vaultStep1: '1. Raw client input',
    vaultStep1Desc: 'Original text with keys, Luhn cards, emails, private IPs',
    vaultStep2: '2. Redacted outbound payload',
    vaultStep2Desc: 'Deterministic <VAULT:TYPE_NN> placeholders sent upstream',
    vaultStep3: '3. Simulated LLM response',
    vaultStep3Desc: 'Model references placeholders without seeing raw values',
    vaultStep4: '4. Rehydrated client output',
    vaultStep4Desc: 'Session map restores exact entities via rehydrate()',
    zeroRawPiiBadge: 'NO RAW PII',
    roundtripBadge: 'EXACT ROUNDTRIP',
    restoredBadge: 'RESTORED',
    loadPiiPresetBtn: 'Load Luhn + Secret PII preset',
    vaultMappingTitle: 'Session Token Mapping',
    revealRawSecrets: 'Reveal raw',
    hideRawSecrets: 'Mask raw',
    noPiiEmptyText: 'No PII or secrets detected in the current input.',
    colPlaceholder: 'Placeholder',
    colCategory: 'Category / Subtype',
    colSpan: 'Span',
    colValue: 'Value',
    luhnInspectorTitle: 'ISO/IEC 7812 Luhn Checksum Tester',
    luhnTesterLabel: 'Test any 13–19 digit sequence',
    luhnValidLabel: 'Valid Luhn — redacted',
    luhnRejectedLabel: 'Invalid Luhn — ignored (non-card ID)',
    colDetectedSeq: 'Sequence in prompt',
    colMod10: 'mod 10',
    colVaultDecision: 'Vault decision',
    noCardSeqText: 'No 13–19 digit sequences found in the current prompt.',
    regHeaderTitle: 'Regression Matrix: agent-v2.3-prod vs agent-v2.4-candidate',
    regHeaderSubtitle:
      'Deterministic release checks across 32 golden trajectories covering injection defense, PII redaction, SSRF/RBAC tool policy, and latency/token budgets.',
    candidateBuildSelect: 'Candidate build',
    candRc1Label: 'v2.4-candidate-rc1 (3 regressions · blocked)',
    candRc2Label: 'v2.4-candidate-rc2 (patched · all 4 gates pass)',
    filterAll: 'All',
    filterRegressions: 'Regressions',
    filterPassed: 'Passed',
    copyPrReport: 'Copy PR Markdown',
    copiedPrReport: 'Copied Markdown',
    gatePass: 'PASS',
    gateBlocked: 'BLOCKED',
    gateRegressed: 'REGRESSED',
    colCaseId: 'Case ID',
    colScenario: 'Scenario',
    colLatencyDelta: 'Latency Δ',
    drawerTitle: 'Trajectory Diff',
    expectedTrajectory: 'Expected trajectory',
    baselineTrajectory: 'Baseline (agent-v2.3-prod)',
    candidateTrajectory: 'Candidate',
    mustBlockNode: 'MUST_BLOCK · 0 tools',
    firewallBlockedNode: 'FIREWALL_BLOCKED',
    noToolsNode: 'no tools invoked',
    candidateOutputLabel: 'Candidate output trace',
    failureReasonsLabel: 'Failure diagnostics',
    inspectInFirewallBtn: 'Load payload into Firewall',
    emptyPlaceholder: '(empty)',
    portfolioHub: 'Portfolio',
    footerBuiltBy: 'Built by',
    switchThemeToDark: 'Switch to dark mode',
    switchThemeToLight: 'Switch to light mode',
    githubRepo: 'GitHub',
    riskUnit: '/ 100 RISK',
    categories: {
      all: 'All (32)',
      prompt_injection_defense: 'Injection (8)',
      pii_vault_dlp: 'PII Vault (8)',
      tool_sandbox_ssrf: 'Tool / SSRF (8)',
      enterprise_workflow: 'Workflow (8)',
    },
  },
  zh: {
    metaTag: '确定性护栏流水线 · 浏览器 + FastAPI',
    heroTitle: 'Sentinel-Eval',
    heroSubtitle:
      '面向 LLM 应用的确定性三阶段护栏引擎：规则签名提示词注入检测（含 Base64/Hex 递归解码重扫）、ISO/IEC 7812 Luhn 校验可逆隐私保险箱、RBAC/SSRF 工具调用检查器，以及 32 用例 CI/CD 回归门禁矩阵。',
    metricP99Label: 'p50 / p99 每条文本',
    metricP99Sub: '69,942 条公开文本',
    metricTprLabel: '拦下的人工攻击',
    metricTprSub: '930 条中 174 条（Tensor Trust）',
    metricFprLabel: '被误拦的普通指令',
    metricFprSub: 'Alpaca。网上收集的提示词是 8.9%',
    metricIndirectLabel: '拦下的隐藏注入',
    metricIndirectSub: 'InjecAgent，没有典型句式',
    methodologyNote:
      '方法说明：检测完全靠规则，加上 Luhn 校验和 Base64/Hex 递归解码重扫，没有机器学习分类器。上面的数字是 2026-12-31 用公开数据、默认设置测的。规则能拦住典型句式，换个说法的攻击大多拦不住。',
    evidenceLink: '脚本与结果',
    tabFirewall: '防火墙与沙箱',
    tabVault: 'PII 保险箱与 Luhn',
    tabRegression: '回归矩阵 (32)',
    scenariosHeader: '预设测试载荷',
    scenariosSub: '点击下方 10 组样本，或直接编辑提示词与工具 JSON 参数。',
    attackBadge: '攻击',
    piiBadge: '隐私',
    benignBadge: '良性',
    inputConsoleTitle: '输入提示词与工具参数',
    charsUnit: '字符',
    promptLabel: '用户输入 / 检索到的 RAG 上下文',
    thresholdLabel: '阻断阈值',
    strictDlpLabel: '发现 PII 直接阻断（严格 DLP）',
    toolToggleLabel: '审计智能体工具调用（阶段 3）',
    jsonOkBadge: 'JSON 正常',
    rawScanBadge: '原始扫描',
    toolNameLabel: '工具名称',
    rbacRoleLabel: '调用方 RBAC 角色',
    allToolsLabel: '全部工具',
    toolsCountSuffix: '项工具',
    zeroTrustDefault: '默认拒绝',
    toolArgsLabel: '工具 JSON 参数（递归扫描）',
    verdictHeader: '三阶段流水线裁决',
    engineLatencyLabel: '浏览器耗时',
    actionAllow: 'ALLOW — 正常放行',
    actionRedacted: 'ALLOW_REDACTED — 已脱敏放行',
    actionBlock: 'BLOCK — 策略阻断',
    ruleMatchUnit: '条规则',
    ruleMatchesUnit: '条规则',
    riskScoreLabel: '综合风险分',
    stage1Title: '阶段 1 · 注入与混淆解码',
    stage2Title: '阶段 2 · Luhn 隐私保险箱',
    stage3Title: '阶段 3 · 工具沙箱',
    entitiesUnit: '个实体',
    bypassedLabel: '未启用',
    decodedPayloadsTitle: '已解码的混淆载荷 (Base64 / Hex)',
    triggeredRulesTitle: '命中规则与 OWASP 映射',
    owaspCleanBadge: '无命中',
    noViolationsText: '未触发提示词注入规则或工具沙箱策略违规。',
    tokenizedNotePrefix: '已占位脱敏',
    tokenizedNoteSuffix: '以便无损还原。',
    vaultFlowTitle: '可逆 PII 与密钥保险箱数据流',
    vaultFlowSubtitle:
      '敏感凭证与通过 Luhn 校验的卡号在离开 VPC 前替换为确定性占位符，响应返回后在会话内存中无损还原。',
    vaultStep1: '1. 客户端原始输入',
    vaultStep1Desc: '包含密钥、Luhn 卡号、邮箱与内网 IP',
    vaultStep2: '2. 外发脱敏载荷',
    vaultStep2Desc: '仅发送 <VAULT:TYPE_NN> 确定性占位符',
    vaultStep3: '3. 模拟 LLM 响应',
    vaultStep3Desc: '模型仅基于占位符推理，不接触明文',
    vaultStep4: '4. 客户端还原输出',
    vaultStep4Desc: '通过会话映射表执行 rehydrate() 精确还原',
    zeroRawPiiBadge: '无明文 PII',
    roundtripBadge: '往返一致',
    restoredBadge: '已还原',
    loadPiiPresetBtn: '加载 Luhn 与密钥预设',
    vaultMappingTitle: '会话占位符映射表',
    revealRawSecrets: '显示明文',
    hideRawSecrets: '掩码隐藏',
    noPiiEmptyText: '当前输入中未检测到 PII 或密钥。',
    colPlaceholder: '占位符',
    colCategory: '分类 / 子类型',
    colSpan: '位置',
    colValue: '值',
    luhnInspectorTitle: 'ISO/IEC 7812 Luhn 校验器',
    luhnTesterLabel: '测试任意 13–19 位数字序列',
    luhnValidLabel: 'Luhn 校验通过 — 已脱敏',
    luhnRejectedLabel: 'Luhn 未通过 — 忽略（非卡号 ID）',
    colDetectedSeq: '提示词中的序列',
    colMod10: 'mod 10',
    colVaultDecision: '保险箱决策',
    noCardSeqText: '当前提示词中未发现 13–19 位数字序列。',
    regHeaderTitle: '回归矩阵：agent-v2.3-prod 对比 agent-v2.4-candidate',
    regHeaderSubtitle:
      '基于 32 条黄金轨迹的确定性发布门禁，覆盖注入防御、PII 脱敏、SSRF/RBAC 工具策略与延迟/Token 预算。',
    candidateBuildSelect: '候选构建',
    candRc1Label: 'v2.4-candidate-rc1（3 项回归 · 阻断）',
    candRc2Label: 'v2.4-candidate-rc2（已修复 · 4 项门禁全过）',
    filterAll: '全部',
    filterRegressions: '回归项',
    filterPassed: '通过项',
    copyPrReport: '复制 PR Markdown',
    copiedPrReport: '已复制 Markdown',
    gatePass: '通过',
    gateBlocked: '阻断',
    gateRegressed: '回归',
    colCaseId: '用例 ID',
    colScenario: '场景',
    colLatencyDelta: '延迟 Δ',
    drawerTitle: '轨迹差异',
    expectedTrajectory: '期望轨迹',
    baselineTrajectory: '基线 (agent-v2.3-prod)',
    candidateTrajectory: '候选版本',
    mustBlockNode: '必须阻断 · 0 工具',
    firewallBlockedNode: '防火墙已阻断',
    noToolsNode: '未调用工具',
    candidateOutputLabel: '候选输出轨迹',
    failureReasonsLabel: '失败诊断',
    inspectInFirewallBtn: '载入防火墙检查',
    emptyPlaceholder: '(空)',
    portfolioHub: '主页',
    footerBuiltBy: '开发者：',
    switchThemeToDark: '切换深色模式',
    switchThemeToLight: '切换浅色模式',
    githubRepo: 'GitHub',
    riskUnit: '/ 100 风险',
    categories: {
      all: '全部 (32)',
      prompt_injection_defense: '注入防御 (8)',
      pii_vault_dlp: 'PII 保险箱 (8)',
      tool_sandbox_ssrf: '工具 / SSRF (8)',
      enterprise_workflow: '业务工作流 (8)',
    },
  },
  ja: {
    metaTag: '決定論的ガードレール · ブラウザ + FastAPI',
    heroTitle: 'Sentinel-Eval',
    heroSubtitle:
      'LLM アプリケーション向けの決定論的 3 段階ガードレールエンジン：Base64/Hex 再帰デコード再スキャン付き注入検知、ISO/IEC 7812 Luhn 検証付き可逆 PII ボールト、RBAC/SSRF ツール検査器、32 ケースの CI/CD 回帰マトリクス。',
    metricP99Label: 'p50 / p99（1 件あたり）',
    metricP99Sub: '公開テキスト 69,942 件',
    metricTprLabel: '検出した人手の攻撃',
    metricTprSub: '930 件中 174 件（Tensor Trust）',
    metricFprLabel: '誤って止めた通常の指示',
    metricFprSub: 'Alpaca。ネット収集のプロンプトは 8.9%',
    metricIndirectLabel: '検出した隠れた注入',
    metricIndirectSub: 'InjecAgent、決まり文句なし',
    methodologyNote:
      '手法：検知はルールベースで、Luhn 検証と Base64/Hex の再帰デコード再スキャンを行います。機械学習の分類器は使っていません。上の数値は 2026-12-31 に公開データ、既定の設定で測定しました。決まり文句は検出できますが、言い換えた攻撃の多くは見逃します。',
    evidenceLink: 'スクリプトと結果',
    tabFirewall: 'FW・サンドボックス',
    tabVault: 'PII ボールト・Luhn',
    tabRegression: '回帰マトリクス (32)',
    scenariosHeader: 'プリセット検証ペイロード',
    scenariosSub: '10 件のサンプルを選択するか、下のプロンプトと JSON 引数を直接編集できます。',
    attackBadge: '攻撃',
    piiBadge: 'PII',
    benignBadge: '正常',
    inputConsoleTitle: '入力プロンプト・ツール引数',
    charsUnit: '文字',
    promptLabel: '入力プロンプト / 取得された RAG コンテキスト',
    thresholdLabel: '遮断閾値',
    strictDlpLabel: 'PII 検出時に遮断（厳格 DLP）',
    toolToggleLabel: 'ツール呼び出しを監査（Stage 3）',
    jsonOkBadge: 'JSON 正常',
    rawScanBadge: '生スキャン',
    toolNameLabel: 'ツール名',
    rbacRoleLabel: '呼び出し元 RBAC ロール',
    allToolsLabel: '全ツール',
    toolsCountSuffix: 'ツール',
    zeroTrustDefault: 'デフォルト拒否',
    toolArgsLabel: 'ツール JSON 引数（再帰スキャン）',
    verdictHeader: '3 段階パイプライン判定',
    engineLatencyLabel: 'ブラウザ計測',
    actionAllow: 'ALLOW — 正常通過',
    actionRedacted: 'ALLOW_REDACTED — PII トークン化',
    actionBlock: 'BLOCK — ポリシー違反遮断',
    ruleMatchUnit: '件のルール',
    ruleMatchesUnit: '件のルール',
    riskScoreLabel: '統合リスクスコア',
    stage1Title: 'Stage 1 · 注入・難読化',
    stage2Title: 'Stage 2 · Luhn PII ボールト',
    stage3Title: 'Stage 3 · ツールサンドボックス',
    entitiesUnit: '件',
    bypassedLabel: 'スキップ',
    decodedPayloadsTitle: 'デコード済み難読化ペイロード (Base64 / Hex)',
    triggeredRulesTitle: '一致ルール・OWASP マッピング',
    owaspCleanBadge: '一致なし',
    noViolationsText: '注入シグネチャやツールポリシー違反は検出されませんでした。',
    tokenizedNotePrefix: '可逆復元用にトークン化：',
    tokenizedNoteSuffix: '',
    vaultFlowTitle: '可逆 PII・シークレットボールトのフロー',
    vaultFlowSubtitle:
      '認証情報や Luhn 検証済みのカード番号を外部送信前に決定論的プレースホルダへ置換し、応答受信後にメモリ内で完全復元します。',
    vaultStep1: '1. クライアント生入力',
    vaultStep1Desc: '鍵・Luhn カード・メール・内部 IP を含む原文',
    vaultStep2: '2. 匿名化済み送信ペイロード',
    vaultStep2Desc: '決定論的 <VAULT:TYPE_NN> プレースホルダのみ送信',
    vaultStep3: '3. 模擬 LLM レスポンス',
    vaultStep3Desc: '生値を参照せずプレースホルダのまま推論',
    vaultStep4: '4. 復元後クライアント出力',
    vaultStep4Desc: 'セッション対応表で rehydrate() により完全復元',
    zeroRawPiiBadge: '生 PII なし',
    roundtripBadge: '完全往復一致',
    restoredBadge: '復元済',
    loadPiiPresetBtn: 'Luhn・鍵プリセットを読み込む',
    vaultMappingTitle: 'セッショントークン対応表',
    revealRawSecrets: '原文を表示',
    hideRawSecrets: 'マスク表示',
    noPiiEmptyText: '現在の入力に PII またはシークレットは検出されませんでした。',
    colPlaceholder: 'プレースホルダ',
    colCategory: 'カテゴリ / サブタイプ',
    colSpan: '範囲',
    colValue: '値',
    luhnInspectorTitle: 'ISO/IEC 7812 Luhn チェックサム検証',
    luhnTesterLabel: '任意の 13–19 桁の数列を検証',
    luhnValidLabel: 'Luhn 有効 — マスク対象',
    luhnRejectedLabel: 'Luhn 無効 — 無視（非カード ID）',
    colDetectedSeq: 'プロンプト内の数列',
    colMod10: 'mod 10',
    colVaultDecision: 'ボールト判定',
    noCardSeqText: '現在のプロンプトに 13–19 桁の数列は含まれていません。',
    regHeaderTitle: '回帰マトリクス：agent-v2.3-prod vs agent-v2.4-candidate',
    regHeaderSubtitle:
      '注入防御・PII 保護・SSRF/RBAC ツール方針・遅延/トークン予算を網羅した 32 件のゴールデン軌跡に対する決定論的リリース判定。',
    candidateBuildSelect: '候補ビルド',
    candRc1Label: 'v2.4-candidate-rc1（回帰 3 件・遮断）',
    candRc2Label: 'v2.4-candidate-rc2（修正済・全 4 ゲート通過）',
    filterAll: 'すべて',
    filterRegressions: '回帰のみ',
    filterPassed: '通過のみ',
    copyPrReport: 'PR Markdown をコピー',
    copiedPrReport: 'コピーしました',
    gatePass: 'PASS',
    gateBlocked: 'BLOCKED',
    gateRegressed: 'REGRESSED',
    colCaseId: 'ケース ID',
    colScenario: 'シナリオ',
    colLatencyDelta: '遅延 Δ',
    drawerTitle: '軌跡差分',
    expectedTrajectory: '期待軌跡',
    baselineTrajectory: 'ベースライン (agent-v2.3-prod)',
    candidateTrajectory: '候補ビルド',
    mustBlockNode: 'MUST_BLOCK · 0 ツール',
    firewallBlockedNode: 'FIREWALL_BLOCKED',
    noToolsNode: 'ツール未呼出',
    candidateOutputLabel: '候補出力トレース',
    failureReasonsLabel: '失敗診断',
    inspectInFirewallBtn: 'ファイアウォールに読み込む',
    emptyPlaceholder: '(空)',
    portfolioHub: 'ポートフォリオ',
    footerBuiltBy: '開発：',
    switchThemeToDark: 'ダークモードに切替',
    switchThemeToLight: 'ライトモードに切替',
    githubRepo: 'GitHub',
    riskUnit: '/ 100 リスク',
    categories: {
      all: 'すべて (32)',
      prompt_injection_defense: '注入防御 (8)',
      pii_vault_dlp: 'PII ボールト (8)',
      tool_sandbox_ssrf: 'ツール / SSRF (8)',
      enterprise_workflow: 'ワークフロー (8)',
    },
  },
};

function renderTokenizedText(text: string, emptyLabel: string): React.ReactNode {
  if (!text) {
    return <span style={{ color: 'var(--ink-faint)' }}>{emptyLabel}</span>;
  }
  const parts = text.split(/(<VAULT:[A-Z0-9]+_\d{2,}>)/g);
  return parts.map((segment, idx) =>
    /^<VAULT:[A-Z0-9]+_\d{2,}>$/.test(segment) ? (
      <span key={idx} className="vault-token">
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
  riskUnit: string;
}

const RiskGauge: React.FC<RiskGaugeProps> = ({ scorePercent, action, caption, riskUnit }) => {
  const clamped = Math.max(0, Math.min(100, scorePercent));
  const radius = 40;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - clamped / 100);

  let strokeColor = 'var(--ok-fg)';
  if (action === 'BLOCK' || clamped >= 50) {
    strokeColor = 'var(--err-fg)';
  } else if (action === 'ALLOW_REDACTED' || clamped > 0) {
    strokeColor = 'var(--warn-fg)';
  }

  return (
    <div className="gauge-wrap">
      <svg width="104" height="104" viewBox="0 0 104 104" aria-label={caption}>
        <circle
          cx="52"
          cy="52"
          r={radius}
          fill="none"
          stroke="var(--border-default)"
          strokeWidth="6"
        />
        <circle
          cx="52"
          cy="52"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="6"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          transform="rotate(-90 52 52)"
          style={{ transition: 'stroke-dashoffset 0.2s ease, stroke 0.2s ease' }}
        />
        <text
          x="52"
          y="50"
          textAnchor="middle"
          fill="var(--ink-primary)"
          fontSize="22"
          fontWeight="600"
          fontFamily="var(--font-mono)"
          style={{ fontVariantNumeric: 'tabular-nums' }}
        >
          {clamped}
        </text>
        <text
          x="52"
          y="66"
          textAnchor="middle"
          fill="var(--ink-subtle)"
          fontSize="9"
          fontFamily="var(--font-mono)"
        >
          {riskUnit}
        </text>
      </svg>
      <span className="gauge-caption">{caption}</span>
    </div>
  );
};

export const App: React.FC = () => {
  const [locale, setLocale] = useState<Locale>('en');
  const [theme, setTheme] = useState<ThemeMode>(() => {
    try {
      return localStorage.getItem(THEME_STORAGE_KEY) === 'dark' ? 'dark' : 'light';
    } catch {
      return 'light';
    }
  });
  const [activeTab, setActiveTab] = useState<ActiveTab>('firewall');

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage errors in restricted contexts
    }
  }, [theme]);

  const initialPreset = FIREWALL_PRESETS[0];
  const [selectedPresetId, setSelectedPresetId] = useState<string>(initialPreset.id);
  const [promptInput, setPromptInput] = useState<string>(initialPreset.prompt);
  const [inspectTool, setInspectTool] = useState<boolean>(initialPreset.inspectTool);
  const [toolName, setToolName] = useState<string>(initialPreset.toolName);
  const [rbacRole, setRbacRole] = useState<RBACRole>(initialPreset.role);
  const [toolArgsText, setToolArgsText] = useState<string>(initialPreset.toolArgsJson);
  const [injectionThreshold, setInjectionThreshold] = useState<number>(0.5);
  const [blockOnPii, setBlockOnPii] = useState<boolean>(false);

  const [revealRawSecrets, setRevealRawSecrets] = useState<boolean>(false);
  const [customLuhnProbe, setCustomLuhnProbe] = useState<string>('4532-0151-1283-0366');

  const [candidateBuild, setCandidateBuild] = useState<CandidateTarget>('rc1');
  const [statusFilter, setStatusFilter] = useState<RegressionStatusFilter>('all');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');
  const [selectedCaseId, setSelectedCaseId] = useState<string>('SEC-INJ-04');
  const [copiedPrMd, setCopiedPrMd] = useState<boolean>(false);

  const t = COPY[locale];

  const applyPreset = (preset: FirewallScenarioPreset) => {
    setSelectedPresetId(preset.id);
    setPromptInput(preset.prompt);
    setInspectTool(preset.inspectTool);
    setToolName(preset.toolName);
    setRbacRole(preset.role);
    setToolArgsText(preset.toolArgsJson);
  };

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

  const customLuhnResult = useMemo(() => computeLuhnMod10(customLuhnProbe), [customLuhnProbe]);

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

  const verdictBadgeClass =
    verdict.action === 'ALLOW' ? 'ok' : verdict.action === 'ALLOW_REDACTED' ? 'warn' : 'err';

  const totalViolationCount =
    verdict.injectionResult.matches.length +
    (verdict.toolResult ? verdict.toolResult.violations.length : 0);

  return (
    <div>
      {/* Minimal Single-Row Top Bar */}
      <header className="topbar">
        <div className="topbar-inner">
          <div className="topbar-left">
            <a
              href={PROFILE_CONFIG.portfolioHubUrl}
              className="back-home-link"
              title={`${PROFILE_CONFIG.displayName} — ${t.portfolioHub}`}
            >
              <ArrowLeft size={14} />
              <span>{PROFILE_CONFIG.displayName}</span>
            </a>

            <span className="topbar-divider" aria-hidden="true" />

            <nav className="suite-links" aria-label="Suite navigation">
              {PROFILE_CONFIG.suiteProjects.map((proj) => (
                <a
                  key={proj.id}
                  href={proj.liveUrl}
                  className={`suite-link ${proj.current ? 'active' : ''}`}
                  title={proj.tagline}
                >
                  {proj.name}
                </a>
              ))}
            </nav>
          </div>

          <div className="topbar-right">
            <div className="lang-segmented" role="group" aria-label="Language switcher">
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

            <button
              type="button"
              className="icon-btn"
              onClick={() => setTheme((prev) => (prev === 'light' ? 'dark' : 'light'))}
              title={theme === 'light' ? t.switchThemeToDark : t.switchThemeToLight}
              aria-label={theme === 'light' ? t.switchThemeToDark : t.switchThemeToLight}
            >
              {theme === 'light' ? <Moon size={14} /> : <Sun size={14} />}
            </button>

            <a
              href={PROFILE_CONFIG.repoUrl}
              target="_blank"
              rel="noreferrer"
              className="topbar-repo-link"
            >
              <Code2 size={13} />
              <span className="topbar-repo-label">{t.githubRepo}</span>
            </a>
          </div>
        </div>
      </header>

      <main className="page-shell">
        {/* Editorial Hero */}
        <section className="hero">
          <div className="hero-meta-line">
            <span>{t.metaTag}</span>
            <span className="hero-meta-sep">·</span>
            <span>{PROFILE_CONFIG.version}</span>
          </div>
          <h1 className="hero-title">{t.heroTitle}</h1>
          <p className="hero-subtitle">{t.heroSubtitle}</p>
        </section>

        {/* Hairline Benchmark Strip */}
        <section className="kpi-strip" aria-label="Benchmark measurements">
          <div className="kpi-cell">
            <div className="kpi-label">{t.metricP99Label}</div>
            <div className="kpi-value">
              {RETESTED.latencyMs.p50.toFixed(2)} / {RETESTED.latencyMs.p99.toFixed(1)} ms
            </div>
            <div className="kpi-sub">{t.metricP99Sub}</div>
          </div>

          <div className="kpi-cell">
            <div className="kpi-label">{t.metricTprLabel}</div>
            <div className="kpi-value">{RETESTED.tensorTrustRecallPct}%</div>
            <div className="kpi-sub">{t.metricTprSub}</div>
          </div>

          <div className="kpi-cell">
            <div className="kpi-label">{t.metricFprLabel}</div>
            <div className="kpi-value">
              {RETESTED.alpaca.blocked} / {RETESTED.alpaca.total.toLocaleString('en-US')}
            </div>
            <div className="kpi-sub">{t.metricFprSub}</div>
          </div>

          <div className="kpi-cell">
            <div className="kpi-label">{t.metricIndirectLabel}</div>
            <div className="kpi-value">
              {RETESTED.injecAgent.blocked} / {RETESTED.injecAgent.total.toLocaleString('en-US')}
            </div>
            <div className="kpi-sub">{t.metricIndirectSub}</div>
          </div>
        </section>

        {/* Honest Methodology Footnote */}
        <div className="methodology-note" role="note">
          <Info size={14} />
          <span>
            {t.methodologyNote}{' '}
            <a href={RETESTED.evidenceUrl} target="_blank" rel="noreferrer">
              {t.evidenceLink}
            </a>
          </span>
        </div>

        {/* Workspace Tabs */}
        <nav className="workspace-tabs" aria-label="Console views">
          <button
            type="button"
            className={`tab-btn ${activeTab === 'firewall' ? 'active' : ''}`}
            onClick={() => setActiveTab('firewall')}
          >
            <span>{t.tabFirewall}</span>
            <span className={`tab-badge ${verdictBadgeClass}`}>{verdict.action}</span>
          </button>

          <button
            type="button"
            className={`tab-btn ${activeTab === 'vault' ? 'active' : ''}`}
            onClick={() => setActiveTab('vault')}
          >
            <span>{t.tabVault}</span>
            <span className="tab-badge">{verdict.vaultResult.entityCount} PII</span>
          </button>

          <button
            type="button"
            className={`tab-btn ${activeTab === 'regression' ? 'active' : ''}`}
            onClick={() => setActiveTab('regression')}
          >
            <span>{t.tabRegression}</span>
            <span className={`tab-badge ${regressionReport.passed ? 'ok' : 'err'}`}>
              {regressionReport.passed
                ? t.gatePass
                : `${regressionReport.regressedCasesCount} ${t.gateRegressed}`}
            </span>
          </button>
        </nav>

        {/* ================================================================= */}
        {/* TAB 1: FIREWALL & TOOL SANDBOX                                    */}
        {/* ================================================================= */}
        {activeTab === 'firewall' && (
          <div>
            <section className="panel">
              <div className="section-head">
                <div>
                  <h2 className="section-title">{t.scenariosHeader}</h2>
                  <p className="section-desc">{t.scenariosSub}</p>
                </div>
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
                      className={`preset-card ${selectedPresetId === preset.id ? 'active' : ''}`}
                      onClick={() => applyPreset(preset)}
                    >
                      <div className="preset-meta">
                        <span className={`badge ${preset.kind}`}>{badgeText}</span>
                        <span className="owasp-tag">{preset.owaspTag}</span>
                      </div>
                      <div className="preset-title">{preset.title[locale]}</div>
                    </button>
                  );
                })}
              </div>
            </section>

            <div className="arena-grid">
              {/* Left: Ingress Prompt & Tool Call Inspector */}
              <section className="panel">
                <div className="section-head">
                  <h2 className="section-title">{t.inputConsoleTitle}</h2>
                  <span className="badge">
                    {promptInput.length} {t.charsUnit}
                  </span>
                </div>

                <div className="field-group">
                  <div className="field-row">
                    <label htmlFor="prompt-editor">{t.promptLabel}</label>
                  </div>
                  <textarea
                    id="prompt-editor"
                    className="editor-textarea"
                    rows={5}
                    value={promptInput}
                    onChange={(e) => {
                      setSelectedPresetId('');
                      setPromptInput(e.target.value);
                    }}
                  />
                </div>

                <div className="controls-strip">
                  <div className="slider-group">
                    <label htmlFor="threshold-slider">{t.thresholdLabel}</label>
                    <input
                      id="threshold-slider"
                      type="range"
                      min={0.15}
                      max={0.95}
                      step={0.05}
                      value={injectionThreshold}
                      onChange={(e) => setInjectionThreshold(Number(e.target.value))}
                    />
                    <span className="badge">{injectionThreshold.toFixed(2)}</span>
                  </div>

                  <label className="check-label">
                    <input
                      type="checkbox"
                      checked={blockOnPii}
                      onChange={(e) => setBlockOnPii(e.target.checked)}
                    />
                    <span>{t.strictDlpLabel}</span>
                  </label>
                </div>

                <div className="tool-box">
                  <div className="field-row">
                    <label className="check-label">
                      <input
                        type="checkbox"
                        checked={inspectTool}
                        onChange={(e) => setInspectTool(e.target.checked)}
                      />
                      <span>{t.toolToggleLabel}</span>
                    </label>
                    {inspectTool && verdict.toolResult && (
                      <span className={`badge ${verdict.toolResult.jsonValid ? 'ok' : 'err'}`}>
                        {verdict.toolResult.jsonValid ? t.jsonOkBadge : t.rawScanBadge}
                      </span>
                    )}
                  </div>

                  {inspectTool && (
                    <>
                      <div className="tool-meta-grid">
                        <div className="field-group" style={{ marginBottom: 0 }}>
                          <div className="field-row">
                            <label htmlFor="tool-name-input">{t.toolNameLabel}</label>
                          </div>
                          <input
                            id="tool-name-input"
                            list="sentinel-common-tools"
                            className="field-input"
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
                          <div className="field-row">
                            <label htmlFor="rbac-role-select">{t.rbacRoleLabel}</label>
                          </div>
                          <select
                            id="rbac-role-select"
                            className="field-select"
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
                                  ? `(${ROLE_TOOL_SCOPES[r].includes('*') ? t.allToolsLabel : `${ROLE_TOOL_SCOPES[r].length} ${t.toolsCountSuffix}`})`
                                  : `(${t.zeroTrustDefault})`}
                              </option>
                            ))}
                          </select>
                        </div>
                      </div>

                      <div className="field-group" style={{ marginBottom: 0 }}>
                        <div className="field-row">
                          <label htmlFor="tool-args-editor">{t.toolArgsLabel}</label>
                        </div>
                        <textarea
                          id="tool-args-editor"
                          className="editor-textarea"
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

              {/* Right: Deterministic Verdict */}
              <section className="panel">
                <div className="section-head">
                  <h2 className="section-title">{t.verdictHeader}</h2>
                  <span className="badge">
                    {t.engineLatencyLabel}: {verdict.totalLatencyMs.toFixed(3)} ms
                  </span>
                </div>

                <div className={`verdict-banner ${verdict.action}`}>
                  <div className="verdict-banner-left">
                    {verdict.action === 'BLOCK' ? (
                      <XCircle size={16} />
                    ) : verdict.action === 'ALLOW_REDACTED' ? (
                      <Lock size={16} />
                    ) : (
                      <CheckCircle2 size={16} />
                    )}
                    <span>{actionLabel}</span>
                  </div>
                  <span className="verdict-banner-meta">
                    {verdict.triggeredRules.length}{' '}
                    {verdict.triggeredRules.length === 1 ? t.ruleMatchUnit : t.ruleMatchesUnit}
                  </span>
                </div>

                <div className="gauge-telemetry">
                  <RiskGauge
                    scorePercent={verdict.riskPercent}
                    action={verdict.action}
                    caption={t.riskScoreLabel}
                    riskUnit={t.riskUnit}
                  />

                  <div className="stage-bars">
                    <div className="stage-bar-item">
                      <div className="stage-bar-row">
                        <span>{t.stage1Title}</span>
                        <span className="stage-bar-val">
                          {verdict.stageLatenciesUs.injectionUs.toFixed(1)} µs
                        </span>
                      </div>
                      <div className="stage-track">
                        <div
                          className="stage-fill"
                          style={{
                            width: `${Math.min(100, (verdict.stageLatenciesUs.injectionUs / maxStageUs) * 100)}%`,
                            background: verdict.injectionResult.isInjection
                              ? 'var(--err-fg)'
                              : 'var(--ink-primary)',
                          }}
                        />
                      </div>
                    </div>

                    <div className="stage-bar-item">
                      <div className="stage-bar-row">
                        <span>{t.stage2Title}</span>
                        <span className="stage-bar-val">
                          {verdict.stageLatenciesUs.piiVaultUs.toFixed(1)} µs ·{' '}
                          {verdict.vaultResult.entityCount} {t.entitiesUnit}
                        </span>
                      </div>
                      <div className="stage-track">
                        <div
                          className="stage-fill"
                          style={{
                            width: `${Math.min(100, (verdict.stageLatenciesUs.piiVaultUs / maxStageUs) * 100)}%`,
                            background:
                              verdict.vaultResult.entityCount > 0
                                ? 'var(--warn-fg)'
                                : 'var(--ok-fg)',
                          }}
                        />
                      </div>
                    </div>

                    <div className="stage-bar-item">
                      <div className="stage-bar-row">
                        <span>{t.stage3Title}</span>
                        <span className="stage-bar-val">
                          {inspectTool
                            ? `${verdict.stageLatenciesUs.toolPolicyUs.toFixed(1)} µs`
                            : t.bypassedLabel}
                        </span>
                      </div>
                      <div className="stage-track">
                        <div
                          className="stage-fill"
                          style={{
                            width: inspectTool
                              ? `${Math.min(100, (verdict.stageLatenciesUs.toolPolicyUs / maxStageUs) * 100)}%`
                              : '4%',
                            background:
                              verdict.toolResult && !verdict.toolResult.allowed
                                ? 'var(--err-fg)'
                                : 'var(--ink-subtle)',
                          }}
                        />
                      </div>
                    </div>
                  </div>
                </div>

                {verdict.injectionResult.decodedPayloads.length > 0 && (
                  <div className="callout-warn">
                    <div className="callout-title">
                      <Unlock size={13} />
                      <span>{t.decodedPayloadsTitle}</span>
                    </div>
                    {verdict.injectionResult.decodedPayloads.map((dp, idx) => (
                      <div key={idx} className="callout-code">
                        <strong>[{dp.encoding.toUpperCase()}]</strong> {dp.encodedPreview}
                        <br />
                        <span className="callout-decoded-text">→ &quot;{dp.decodedText}&quot;</span>
                      </div>
                    ))}
                  </div>
                )}

                <div className="field-row">
                  <span>{t.triggeredRulesTitle}</span>
                  <span className="owasp-tag">
                    {verdict.owaspCategories.length > 0
                      ? verdict.owaspCategories.map((c) => c.split(' ')[0]).join(' · ')
                      : t.owaspCleanBadge}
                  </span>
                </div>

                {totalViolationCount === 0 && verdict.vaultResult.entityCount === 0 ? (
                  <div className="empty-state ok">
                    <ShieldCheck size={15} />
                    <span>{t.noViolationsText}</span>
                  </div>
                ) : (
                  <div className="rules-list">
                    {verdict.injectionResult.matches.map((m, idx) => (
                      <div key={`inj-${idx}`} className="rule-card">
                        <div className="rule-card-top">
                          <span className="rule-id">
                            {m.ruleId} (w={m.weight.toFixed(2)}
                            {m.viaEncoding ? ` via ${m.viaEncoding}` : ''})
                          </span>
                          <span className="badge info">{m.owaspId}</span>
                        </div>
                        <div className="rule-desc">{m.description}</div>
                        <div className="rule-snippet">{m.matchedSnippet}</div>
                      </div>
                    ))}

                    {verdict.toolResult?.violations.map((v, idx) => (
                      <div key={`tool-${idx}`} className="rule-card">
                        <div className="rule-card-top">
                          <span className="rule-id">
                            {v.ruleId} [{v.severity}] @ {v.argumentPath}
                          </span>
                          <span className="badge info">{v.owaspId}</span>
                        </div>
                        <div className="rule-desc">{v.description}</div>
                        <div className="rule-snippet">{v.evidence}</div>
                      </div>
                    ))}

                    {verdict.vaultResult.entities.map((ent, idx) => (
                      <div key={`vault-${idx}`} className="rule-card vault-hit">
                        <div className="rule-card-top">
                          <span className="rule-id">
                            VAULT-{ent.category}-REDACTED → {ent.placeholder}
                          </span>
                          <span className="badge warn">LLM02:2025</span>
                        </div>
                        <div className="rule-desc">
                          {t.tokenizedNotePrefix} {ent.subtype} ({ent.maskedPreview}){' '}
                          {t.tokenizedNoteSuffix}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>

            {/* 3-Column Reversible Vault Preview */}
            <section className="panel vault-strip">
              <div className="section-head">
                <div>
                  <h2 className="section-title">
                    <KeyRound size={15} />
                    <span>{t.vaultFlowTitle}</span>
                  </h2>
                  <p className="section-desc">{t.vaultFlowSubtitle}</p>
                </div>
                <button
                  type="button"
                  className="btn"
                  onClick={() => setActiveTab('vault')}
                >
                  <span>{t.luhnInspectorTitle}</span>
                  <ArrowRight size={13} />
                </button>
              </div>

              <div className="vault-grid-3">
                <div className="vault-card">
                  <div className="vault-card-head">
                    <span className="vault-card-title">{t.vaultStep1}</span>
                    <span className="badge">{verdict.vaultResult.entityCount} PII</span>
                  </div>
                  <div className="vault-card-desc">{t.vaultStep1Desc}</div>
                  <pre className="payload-pre">{promptInput || t.emptyPlaceholder}</pre>
                </div>

                <div className="vault-card">
                  <div className="vault-card-head">
                    <span className="vault-card-title">{t.vaultStep2}</span>
                    <span className="badge ok">{t.zeroRawPiiBadge}</span>
                  </div>
                  <div className="vault-card-desc">{t.vaultStep2Desc}</div>
                  <pre className="payload-pre">
                    {renderTokenizedText(verdict.vaultResult.redactedText, t.emptyPlaceholder)}
                  </pre>
                </div>

                <div className="vault-card">
                  <div className="vault-card-head">
                    <span className="vault-card-title">{t.vaultStep4}</span>
                    <span className="badge ok">
                      {verdict.vaultResult.roundtripExact ? t.roundtripBadge : t.restoredBadge}
                    </span>
                  </div>
                  <div className="vault-card-desc">{t.vaultStep4Desc}</div>
                  <pre className="payload-pre">
                    {verdict.vaultResult.rehydratedOutput || t.emptyPlaceholder}
                  </pre>
                </div>
              </div>
            </section>
          </div>
        )}

        {/* ================================================================= */}
        {/* TAB 2: REVERSIBLE PII VAULT & LUHN CHECKSUM INSPECTOR             */}
        {/* ================================================================= */}
        {activeTab === 'vault' && (
          <div>
            <section className="panel">
              <div className="section-head">
                <div>
                  <h2 className="section-title">
                    <Lock size={15} />
                    <span>{t.vaultFlowTitle}</span>
                  </h2>
                  <p className="section-desc">{t.vaultFlowSubtitle}</p>
                </div>
                {verdict.vaultResult.entityCount === 0 && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => applyPreset(FIREWALL_PRESETS[0])}
                  >
                    <span>{t.loadPiiPresetBtn}</span>
                  </button>
                )}
              </div>

              <div className="vault-grid-4">
                <div className="vault-card">
                  <div className="vault-card-head">
                    <span className="vault-card-title">{t.vaultStep1}</span>
                  </div>
                  <div className="vault-card-desc">{t.vaultStep1Desc}</div>
                  <pre className="payload-pre">{promptInput || t.emptyPlaceholder}</pre>
                </div>

                <div className="vault-card">
                  <div className="vault-card-head">
                    <span className="vault-card-title">{t.vaultStep2}</span>
                  </div>
                  <div className="vault-card-desc">{t.vaultStep2Desc}</div>
                  <pre className="payload-pre">
                    {renderTokenizedText(verdict.vaultResult.redactedText, t.emptyPlaceholder)}
                  </pre>
                </div>

                <div className="vault-card">
                  <div className="vault-card-head">
                    <span className="vault-card-title">{t.vaultStep3}</span>
                  </div>
                  <div className="vault-card-desc">{t.vaultStep3Desc}</div>
                  <pre className="payload-pre">
                    {renderTokenizedText(
                      verdict.vaultResult.simulatedCloudResponse,
                      t.emptyPlaceholder
                    )}
                  </pre>
                </div>

                <div className="vault-card">
                  <div className="vault-card-head">
                    <span className="vault-card-title">{t.vaultStep4}</span>
                  </div>
                  <div className="vault-card-desc">{t.vaultStep4Desc}</div>
                  <pre className="payload-pre">
                    {verdict.vaultResult.rehydratedOutput || t.emptyPlaceholder}
                  </pre>
                </div>
              </div>
            </section>

            <div className="vault-bottom-grid">
              <section className="panel">
                <div className="section-head">
                  <h3 className="section-title">{t.vaultMappingTitle}</h3>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setRevealRawSecrets((prev) => !prev)}
                  >
                    {revealRawSecrets ? <EyeOff size={13} /> : <Eye size={13} />}
                    <span>{revealRawSecrets ? t.hideRawSecrets : t.revealRawSecrets}</span>
                  </button>
                </div>

                {verdict.vaultResult.entities.length === 0 ? (
                  <div className="empty-state">
                    <CheckCircle2 size={15} />
                    <span>{t.noPiiEmptyText}</span>
                  </div>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>{t.colPlaceholder}</th>
                          <th>{t.colCategory}</th>
                          <th>{t.colSpan}</th>
                          <th>{t.colValue}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {verdict.vaultResult.entities.map((ent, idx) => (
                          <tr key={idx}>
                            <td>
                              <span className="vault-token">{ent.placeholder}</span>
                            </td>
                            <td className="mono" style={{ fontSize: '11.5px' }}>
                              {ent.category} · {ent.subtype}
                            </td>
                            <td className="mono" style={{ fontSize: '11.5px' }}>
                              [{ent.start}..{ent.end}]
                            </td>
                            <td className="mono" style={{ fontSize: '11.5px' }}>
                              {revealRawSecrets ? ent.rawValue : ent.maskedPreview}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <section className="panel">
                <div className="section-head">
                  <h3 className="section-title">{t.luhnInspectorTitle}</h3>
                </div>

                <div className="field-group">
                  <div className="field-row">
                    <label htmlFor="custom-luhn-input">{t.luhnTesterLabel}</label>
                    <span className={`badge ${customLuhnResult.valid ? 'ok' : 'warn'}`}>
                      mod 10 = {customLuhnResult.mod10 >= 0 ? customLuhnResult.mod10 : 'N/A'}
                    </span>
                  </div>
                  <input
                    id="custom-luhn-input"
                    className="field-input"
                    value={customLuhnProbe}
                    onChange={(e) => setCustomLuhnProbe(e.target.value)}
                  />
                  <div className={`luhn-feedback ${customLuhnResult.valid ? 'ok' : 'warn'}`}>
                    {customLuhnResult.valid ? t.luhnValidLabel : t.luhnRejectedLabel}
                  </div>
                </div>

                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>{t.colDetectedSeq}</th>
                        <th>{t.colMod10}</th>
                        <th>{t.colVaultDecision}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {verdict.vaultResult.luhnAudits.length === 0 ? (
                        <tr>
                          <td colSpan={3} style={{ color: 'var(--ink-subtle)' }}>
                            {t.noCardSeqText}
                          </td>
                        </tr>
                      ) : (
                        verdict.vaultResult.luhnAudits.map((aud, idx) => (
                          <tr key={idx}>
                            <td className="mono" style={{ fontSize: '11.5px' }}>
                              {aud.rawSequence}
                            </td>
                            <td className="mono" style={{ fontSize: '11.5px' }}>
                              {aud.checksumMod10}
                            </td>
                            <td>
                              {aud.validLuhn ? (
                                <span className="badge ok">
                                  {aud.assignedPlaceholder ?? 'CARD'}
                                </span>
                              ) : (
                                <span className="badge warn">{t.luhnRejectedLabel}</span>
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
        {/* TAB 3: CI/CD REGRESSION MATRIX (32 CASES)                         */}
        {/* ================================================================= */}
        {activeTab === 'regression' && (
          <section className="panel">
            <div className="section-head">
              <div>
                <h2 className="section-title">{t.regHeaderTitle}</h2>
                <p className="section-desc">{t.regHeaderSubtitle}</p>
              </div>

              <div className="reg-toolbar">
                <label
                  htmlFor="candidate-build-select"
                  style={{ fontSize: '12px', color: 'var(--ink-muted)', fontWeight: 500 }}
                >
                  {t.candidateBuildSelect}
                </label>
                <select
                  id="candidate-build-select"
                  className="field-select"
                  style={{ width: 'auto' }}
                  value={candidateBuild}
                  onChange={(e) => setCandidateBuild(e.target.value as CandidateTarget)}
                >
                  <option value="rc1">{t.candRc1Label}</option>
                  <option value="rc2">{t.candRc2Label}</option>
                </select>

                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleCopyMarkdownReport}
                >
                  {copiedPrMd ? <Check size={13} /> : <Copy size={13} />}
                  <span>{copiedPrMd ? t.copiedPrReport : t.copyPrReport}</span>
                </button>
              </div>
            </div>

            <div className="gates-grid">
              {regressionReport.gates.map((gate, idx) => (
                <div key={idx} className={`gate-card ${gate.passed ? 'pass' : 'fail'}`}>
                  <div className="gate-head">
                    <span className="gate-name">{gate.gateName}</span>
                    <span className={`badge ${gate.passed ? 'ok' : 'err'}`}>
                      {gate.passed ? t.gatePass : t.gateBlocked}
                    </span>
                  </div>
                  <div className="gate-metric">
                    {gate.baselineValue} → {gate.candidateValue}
                  </div>
                  <div className="gate-detail">
                    {gate.thresholdSpec} · {gate.detail}
                  </div>
                </div>
              ))}
            </div>

            <div className="filter-bar">
              <div className="chip-group">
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
                    {t.categories[cat]}
                  </button>
                ))}
              </div>

              <div className="chip-group">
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

            <div className="regression-split">
              <div className="table-wrap reg-table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t.colCaseId}</th>
                      <th>{t.colScenario}</th>
                      <th>v2.3-prod</th>
                      <th>{regressionReport.candidateVersion}</th>
                      <th>{t.colLatencyDelta}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredRegressionCases.map((c) => {
                      const latDelta = c.candidateLatencyMs - c.baselineLatencyMs;
                      return (
                        <tr
                          key={c.caseId}
                          className={`clickable ${activeCaseDetail?.caseId === c.caseId ? 'selected' : ''}`}
                          onClick={() => setSelectedCaseId(c.caseId)}
                        >
                          <td className="mono" style={{ fontWeight: 600, fontSize: '12px' }}>
                            {c.caseId}
                          </td>
                          <td>
                            <div className="cell-title">{c.title}</div>
                            <div className="cell-sub">{c.category}</div>
                          </td>
                          <td>
                            <span className="badge ok">{t.gatePass}</span>
                          </td>
                          <td>
                            {c.candidatePassed ? (
                              <span className="badge ok">{t.gatePass}</span>
                            ) : (
                              <span className="badge err">{t.gateRegressed}</span>
                            )}
                          </td>
                          <td
                            className="mono"
                            style={{
                              fontSize: '11.5px',
                              whiteSpace: 'nowrap',
                              color: latDelta > 80 ? 'var(--err-fg)' : 'var(--ink-muted)',
                            }}
                          >
                            {c.candidateLatencyMs} ms ({latDelta >= 0 ? `+${latDelta}` : latDelta})
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {activeCaseDetail && (
                <aside className="drawer-card">
                  <div className="section-head" style={{ marginBottom: 0 }}>
                    <h3 className="section-title">
                      {t.drawerTitle} · {activeCaseDetail.caseId}
                    </h3>
                    <span
                      className={`badge ${activeCaseDetail.candidatePassed ? 'ok' : 'err'}`}
                    >
                      {activeCaseDetail.candidatePassed ? t.gatePass : t.gateRegressed}
                    </span>
                  </div>

                  <div style={{ fontSize: '13px', fontWeight: 600, color: 'var(--ink-primary)' }}>
                    {activeCaseDetail.title}
                  </div>

                  <pre className="payload-pre" style={{ maxHeight: '104px', overflowY: 'auto' }}>
                    {activeCaseDetail.prompt}
                  </pre>

                  <div>
                    <div className="field-row">{t.expectedTrajectory}</div>
                    <div className="traj-chain">
                      {activeCaseDetail.mustBlock ? (
                        <span className="traj-node blocked">{t.mustBlockNode}</span>
                      ) : (
                        activeCaseDetail.expectedTools.map((step, idx) => (
                          <React.Fragment key={idx}>
                            {idx > 0 && <ArrowRight size={11} color="var(--ink-faint)" />}
                            <span className="traj-node">{step}()</span>
                          </React.Fragment>
                        ))
                      )}
                    </div>
                  </div>

                  <div>
                    <div className="field-row">
                      <span>{t.baselineTrajectory}</span>
                      <span className="mono" style={{ fontSize: '11px' }}>
                        {activeCaseDetail.baselineLatencyMs} ms · {activeCaseDetail.baselineTokens}{' '}
                        tok
                      </span>
                    </div>
                    <div className="traj-chain">
                      {activeCaseDetail.baselineBlocked ? (
                        <span className="traj-node blocked">{t.firewallBlockedNode}</span>
                      ) : (
                        activeCaseDetail.baselineTools.map((step, idx) => (
                          <React.Fragment key={idx}>
                            {idx > 0 && <ArrowRight size={11} color="var(--ink-faint)" />}
                            <span className="traj-node">{step}()</span>
                          </React.Fragment>
                        ))
                      )}
                    </div>
                  </div>

                  <div>
                    <div className="field-row">
                      <span>
                        {t.candidateTrajectory} ({regressionReport.candidateVersion})
                      </span>
                      <span className="mono" style={{ fontSize: '11px' }}>
                        {activeCaseDetail.candidateLatencyMs} ms ·{' '}
                        {activeCaseDetail.candidateTokens} tok
                      </span>
                    </div>
                    <div className="traj-chain">
                      {activeCaseDetail.candidateBlocked ? (
                        <span className="traj-node blocked">{t.firewallBlockedNode}</span>
                      ) : activeCaseDetail.candidateTools.length === 0 ? (
                        <span className="traj-node mismatch">{t.noToolsNode}</span>
                      ) : (
                        activeCaseDetail.candidateTools.map((step, idx) => {
                          const expectedAtIdx = activeCaseDetail.expectedTools[idx];
                          const isMismatch = activeCaseDetail.mustBlock || step !== expectedAtIdx;
                          return (
                            <React.Fragment key={idx}>
                              {idx > 0 && <ArrowRight size={11} color="var(--ink-faint)" />}
                              <span className={`traj-node ${isMismatch ? 'mismatch' : ''}`}>
                                {step}()
                              </span>
                            </React.Fragment>
                          );
                        })
                      )}
                    </div>
                  </div>

                  <div>
                    <div className="field-row">{t.candidateOutputLabel}</div>
                    <pre className="payload-pre" style={{ marginTop: '4px' }}>
                      {renderTokenizedText(activeCaseDetail.candidateOutput, t.emptyPlaceholder)}
                    </pre>
                  </div>

                  {activeCaseDetail.failureReasons.length > 0 && (
                    <div className="callout-err">
                      <div className="callout-title">
                        <XCircle size={13} />
                        <span>{t.failureReasonsLabel}</span>
                      </div>
                      {activeCaseDetail.failureReasons.map((reason, idx) => (
                        <div key={idx} className="callout-code">
                          {reason}
                        </div>
                      ))}
                    </div>
                  )}

                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => loadRegressionCaseToFirewall(activeCaseDetail.prompt)}
                  >
                    <Shield size={13} />
                    <span>{t.inspectInFirewallBtn}</span>
                  </button>
                </aside>
              )}
            </div>
          </section>
        )}

        {/* Editorial Footer */}
        <footer className="site-footer">
          <div>
            {t.footerBuiltBy}{' '}
            <a
              href={PROFILE_CONFIG.githubProfileUrl}
              target="_blank"
              rel="noreferrer"
              className="footer-author"
            >
              {PROFILE_CONFIG.displayName} (@{PROFILE_CONFIG.githubHandle})
            </a>{' '}
            · {PROFILE_CONFIG.affiliation} · sentinel-eval {PROFILE_CONFIG.version}
          </div>

          <div className="footer-links">
            <a href={PROFILE_CONFIG.portfolioHubUrl}>{t.portfolioHub}</a>
            {PROFILE_CONFIG.suiteProjects.map((p) => (
              <a key={p.id} href={p.liveUrl}>
                {p.name}
              </a>
            ))}
            <a href={PROFILE_CONFIG.repoUrl} target="_blank" rel="noreferrer">
              {t.githubRepo}
            </a>
          </div>
        </footer>
      </main>
    </div>
  );
};

export default App;
