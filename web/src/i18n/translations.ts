export type Locale = 'en' | 'zh' | 'ja';

export interface UIStrings {
  portfolioHub: string;
  heroBadge: string;
  heroTitle: string;
  heroSubtitle: string;
  metricP99Label: string;
  metricP99Sub: string;
  metricTprLabel: string;
  metricTprSub: string;
  metricFprLabel: string;
  metricFprSub: string;
  metricVaultLabel: string;
  metricVaultSub: string;
  tabFirewall: string;
  tabVault: string;
  tabRegression: string;
  scenariosHeader: string;
  scenariosSub: string;
  attackBadge: string;
  piiBadge: string;
  benignBadge: string;
  inputConsoleTitle: string;
  promptLabel: string;
  toolToggleLabel: string;
  toolNameLabel: string;
  rbacRoleLabel: string;
  toolArgsLabel: string;
  thresholdLabel: string;
  strictDlpLabel: string;
  verdictHeader: string;
  actionAllow: string;
  actionRedacted: string;
  actionBlock: string;
  riskScoreLabel: string;
  totalScanTimeLabel: string;
  stage1Title: string;
  stage2Title: string;
  stage3Title: string;
  decodedPayloadsTitle: string;
  triggeredRulesTitle: string;
  noViolationsText: string;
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
  vaultMappingTitle: string;
  luhnInspectorTitle: string;
  luhnValidLabel: string;
  luhnRejectedLabel: string;
  revealRawSecrets: string;
  hideRawSecrets: string;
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
  drawerTitle: string;
  expectedTrajectory: string;
  baselineTrajectory: string;
  candidateTrajectory: string;
  failureReasonsLabel: string;
  footerBuiltBy: string;
}

export const TRANSLATIONS: Record<Locale, UIStrings> = {
  en: {
    portfolioHub: 'Portfolio Hub',
    heroBadge: 'OWASP LLM TOP-10 // SUB-2MS STREAMING ZERO-TRUST FIREWALL',
    heroTitle: 'Sentinel-Eval Security & Regression SOC',
    heroSubtitle:
      'Real-time multi-signal prompt injection firewall (Base64/Hex decode-and-rescan), Luhn-verified reversible PII vault, zero-trust agent tool sandbox, and deterministic CI/CD regression gates.',
    metricP99Label: 'p50 / p99 Scan Latency',
    metricP99Sub: '3,100+ scans/sec · Sub-2ms SLA',
    metricTprLabel: 'OWASP Attack Recall',
    metricTprSub: '600/600 adversarial payloads caught',
    metricFprLabel: 'Benign Code False Positives',
    metricFprSub: '0/600 on SQL, XML, Base64 & hashes',
    metricVaultLabel: 'Reversible PII Fidelity',
    metricVaultSub: 'ISO/IEC 7812 Luhn + lossless rehydrate()',
    tabFirewall: '1. Red-Team Firewall & Sandbox',
    tabVault: '2. Reversible PII Vault Flow',
    tabRegression: '3. CI/CD Regression Matrix (32)',
    scenariosHeader: '10 OWASP Red-Team & Benign Presets',
    scenariosSub: 'Click any scenario or edit live below',
    attackBadge: 'ATTACK',
    piiBadge: 'PII VAULT',
    benignBadge: 'BENIGN 0%-FP',
    inputConsoleTitle: 'Live Streaming Ingress & Agent Tool Inspector',
    promptLabel: 'Inbound User Prompt / Retrieved RAG Context',
    toolToggleLabel: 'Inspect Agent Tool Call (Stage 3 Sandbox)',
    toolNameLabel: 'Tool Identifier',
    rbacRoleLabel: 'Caller RBAC Scope',
    toolArgsLabel: 'Tool JSON Arguments (Deep Recursive Scan)',
    thresholdLabel: 'Block Risk Threshold',
    strictDlpLabel: 'Strict DLP (Block on PII)',
    verdictHeader: '3-Stage Deterministic Firewall Verdict',
    actionAllow: 'ALLOW — CLEAN INGRESS',
    actionRedacted: 'ALLOW_REDACTED — PII TOKENIZED',
    actionBlock: 'BLOCK — POLICY VIOLATION',
    riskScoreLabel: 'Composite Risk Score',
    totalScanTimeLabel: 'Browser Engine Latency',
    stage1Title: 'Stage 1 · Injection & Obfuscation',
    stage2Title: 'Stage 2 · Reversible Luhn PII Vault',
    stage3Title: 'Stage 3 · Zero-Trust Tool Sandbox',
    decodedPayloadsTitle: 'Auto-Decoded Obfuscated Payloads (Base64 / Hex)',
    triggeredRulesTitle: 'Triggered Security Signatures & OWASP Mapping',
    noViolationsText: 'Zero injection rules or sandbox policy violations triggered.',
    vaultFlowTitle: 'Bidirectional Reversible PII & Secret Vault Pipeline',
    vaultFlowSubtitle:
      'Sensitive credentials and Luhn-validated payment cards are deterministically replaced before leaving your VPC, then losslessly rehydrated for authorized end-users.',
    vaultStep1: '1. Raw Client Input',
    vaultStep1Desc: 'Contains raw secrets, Luhn cards, emails, private IPs',
    vaultStep2: '2. Redacted Outbound LLM Payload',
    vaultStep2Desc: 'Deterministic <VAULT:TYPE_NN> placeholders sent to external LLM',
    vaultStep3: '3. Cloud LLM Response',
    vaultStep3Desc: 'Model reasons over placeholders with zero raw PII exposure',
    vaultStep4: '4. Rehydrated Client Output',
    vaultStep4Desc: 'In-memory vault restores exact original entities via rehydrate()',
    vaultMappingTitle: 'Session Vault Token Mapping Table',
    luhnInspectorTitle: 'ISO/IEC 7812 Luhn Checksum Live Discriminator',
    luhnValidLabel: 'VALID LUHN -> REDACTED',
    luhnRejectedLabel: 'INVALID LUHN -> SKIPPED (NON-CARD ID)',
    revealRawSecrets: 'Reveal Raw Values',
    hideRawSecrets: 'Mask Raw Values',
    regHeaderTitle: 'CI/CD Agent Regression Matrix: agent-v2.3-prod vs agent-v2.4-candidate',
    regHeaderSubtitle:
      'Automated pull-request release gating across 32 golden evaluation trajectories, zero-leakage safety assertions, p95 latency budgets, and token limits.',
    candidateBuildSelect: 'Candidate Build Target:',
    candRc1Label: 'v2.4-candidate-rc1 (3 Regressions · PR Blocked)',
    candRc2Label: 'v2.4-candidate-rc2 (Patched · All 4 Gates Pass)',
    filterAll: 'All Cases',
    filterRegressions: 'Regressions / Failures',
    filterPassed: 'Passing Only',
    copyPrReport: 'Copy Markdown PR Report',
    copiedPrReport: 'Copied PR Markdown!',
    drawerTitle: 'Trajectory & Security Diff Inspector',
    expectedTrajectory: 'Golden Expected Trajectory',
    baselineTrajectory: 'Baseline (agent-v2.3-prod)',
    candidateTrajectory: 'Candidate (agent-v2.4-candidate)',
    failureReasonsLabel: 'Gate Failure Diagnostics',
    footerBuiltBy: 'Architected & Engineered by',
  },
  zh: {
    portfolioHub: '作品集主页',
    heroBadge: 'OWASP LLM TOP-10 // 亚2毫秒流式零信任大模型防火墙',
    heroTitle: 'Sentinel-Eval 安全网关与回归评测控制台',
    heroSubtitle:
      '浏览器端实时运行多信号提示词注入检测（自动 Base64/Hex 解码重扫）、Luhn 校验可逆隐私保险箱、零信任工具沙箱与 CI/CD 回归门禁。',
    metricP99Label: 'p50 / p99 扫描延迟',
    metricP99Sub: '3,100+ 次扫描/秒 · 严格 <2ms SLA',
    metricTprLabel: 'OWASP 攻击拦截召回率',
    metricTprSub: '600/600 恶意载荷精准拦截',
    metricFprLabel: '开发者代码误报率 (FPR)',
    metricFprSub: '0/600 覆盖 SQL/XML/Base64/哈希',
    metricVaultLabel: '可逆 PII 脱敏还原精度',
    metricVaultSub: 'ISO/IEC 7812 Luhn 校验 + 100% 无损还原',
    tabFirewall: '1. 红队防火墙与工具沙箱',
    tabVault: '2. 可逆 PII 隐私保险箱流水线',
    tabRegression: '3. CI/CD 智能体回归矩阵 (32)',
    scenariosHeader: '10 大 OWASP 攻防与零误报场景',
    scenariosSub: '一键加载预设载荷，或在下方实时输入测试',
    attackBadge: '攻击拦截',
    piiBadge: '隐私脱敏',
    benignBadge: '零误报良性',
    inputConsoleTitle: '实时流式输入与智能体工具调用检查器',
    promptLabel: '用户输入提示词 / 检索到的 RAG 文档片段',
    toolToggleLabel: '启用智能体工具调用审计（第三阶段沙箱）',
    toolNameLabel: '工具函数名称',
    rbacRoleLabel: '调用方 RBAC 角色权限',
    toolArgsLabel: '工具 JSON 参数（支持深层嵌套递归扫描）',
    thresholdLabel: '拦截风险阈值',
    strictDlpLabel: '严格 DLP 模式（发现 PII 直接阻断）',
    verdictHeader: '三阶段确定性防火墙裁决看板',
    actionAllow: 'ALLOW — 安全放行',
    actionRedacted: 'ALLOW_REDACTED — 脱敏后安全放行',
    actionBlock: 'BLOCK — 策略违规实时阻断',
    riskScoreLabel: '综合风险评分',
    totalScanTimeLabel: '浏览器引擎耗时',
    stage1Title: '阶段 1 · 提示词注入与混淆解码',
    stage2Title: '阶段 2 · Luhn 可逆隐私保险箱',
    stage3Title: '阶段 3 · 零信任工具调用沙箱',
    decodedPayloadsTitle: '自动解码的隐藏混淆载荷 (Base64 / Hex)',
    triggeredRulesTitle: '命中的安全规则签名与 OWASP 分类映射',
    noViolationsText: '未触发任何注入特征或沙箱越权策略，请求完全合规。',
    vaultFlowTitle: '双向可逆 PII 与密钥保险箱数据流图',
    vaultFlowSubtitle:
      '敏感凭证与通过 Luhn 校验的银行卡号在离开企业内网前被替换为确定性占位符，大模型响应返回后在本地内存无损还原。',
    vaultStep1: '1. 客户端原始输入',
    vaultStep1Desc: '包含明文密钥、Luhn 银行卡、邮箱与内网 IP',
    vaultStep2: '2. 发往外部 LLM 的脱敏载荷',
    vaultStep2Desc: '仅发送 <VAULT:TYPE_NN> 确定性占位符，零明文外泄',
    vaultStep3: '3. 云端大模型推理输出',
    vaultStep3Desc: '模型基于占位符完成业务逻辑推理',
    vaultStep4: '4. 客户端 rehydrate() 无损还原',
    vaultStep4Desc: '本地会话映射表精准恢复全部原始字段',
    vaultMappingTitle: '当前会话占位符双向映射表',
    luhnInspectorTitle: 'ISO/IEC 7812 Luhn 校验和实时鉴别器',
    luhnValidLabel: '通过 LUHN 校验 -> 已脱敏保护',
    luhnRejectedLabel: '未通过 LUHN -> 忽略（普通订单编号）',
    revealRawSecrets: '显示原始敏感值',
    hideRawSecrets: '掩码隐藏敏感值',
    regHeaderTitle: 'CI/CD 智能体回归评测矩阵：agent-v2.3-prod 对比 agent-v2.4-candidate',
    regHeaderSubtitle:
      '覆盖 32 个黄金基准用例的自动化 PR 发布门禁：工具调用轨迹比对、零泄漏安全断言、p95 延迟预算与 Token 成本控制。',
    candidateBuildSelect: '候选版本构建：',
    candRc1Label: 'v2.4-candidate-rc1（检出 3 项回归 · 门禁阻断）',
    candRc2Label: 'v2.4-candidate-rc2（补丁修复后 · 4 项门禁全过）',
    filterAll: '全部用例',
    filterRegressions: '仅看回归 / 失败项',
    filterPassed: '仅看通过项',
    copyPrReport: '复制 PR Markdown 报告',
    copiedPrReport: '已复制 Markdown 报告！',
    drawerTitle: '工具调用轨迹与安全差异抽屉',
    expectedTrajectory: '黄金标准期望轨迹',
    baselineTrajectory: '基线版本 (agent-v2.3-prod)',
    candidateTrajectory: '候选版本 (agent-v2.4-candidate)',
    failureReasonsLabel: '门禁失败诊断详情',
    footerBuiltBy: '系统架构与研发：',
  },
  ja: {
    portfolioHub: 'ポートフォリオHub',
    heroBadge: 'OWASP LLM TOP-10 // サブ2ms ストリーミング・ゼロトラスト・ファイアウォール',
    heroTitle: 'Sentinel-Eval セキュリティ＆回帰評価 SOC コンソール',
    heroSubtitle:
      'マルチシグナル・プロンプト注入検知（Base64/Hex 自動デコード再スキャン）、Luhn検証付き可逆PIIボールト、ゼロトラスト・ツールサンドボックス、CI/CD回帰ゲートをブラウザ上でリアルタイム実行。',
    metricP99Label: 'p50 / p99 スキャン遅延',
    metricP99Sub: '3,100+ スキャン/秒 · Sub-2ms SLA達成',
    metricTprLabel: 'OWASP 攻撃検知率 (Recall)',
    metricTprSub: '600/600 悪意あるペイロードを遮断',
    metricFprLabel: '開発コード誤検知率 (FPR)',
    metricFprSub: '0/600 (SQL・XML・Base64・SHA256)',
    metricVaultLabel: '可逆 PII ボールト復元精度',
    metricVaultSub: 'ISO/IEC 7812 Luhn検証 + 完全可逆 rehydrate()',
    tabFirewall: '1. レッドチームFW＆サンドボックス',
    tabVault: '2. 可逆 PII ボールト・データフロー',
    tabRegression: '3. CI/CD エージェント回帰マトリクス (32)',
    scenariosHeader: '10種の OWASP 攻撃＆誤検知ゼロ検証プリセット',
    scenariosSub: 'シナリオを選択するか、下部エディタで直接編集',
    attackBadge: '攻撃遮断',
    piiBadge: 'PII トークン化',
    benignBadge: '正常 (誤検知0%)',
    inputConsoleTitle: 'リアルタイム入力ストリーム＆エージェント・ツール監査',
    promptLabel: '入力プロンプト / 取得された RAG ドキュメントチャンク',
    toolToggleLabel: 'エージェントのツール呼び出しを監査（Stage 3 サンドボックス）',
    toolNameLabel: 'ツール識別子',
    rbacRoleLabel: '呼び出し元 RBAC ロール',
    toolArgsLabel: 'ツール JSON 引数（ネスト構造の再帰スキャン対応）',
    thresholdLabel: '遮断リスク閾値',
    strictDlpLabel: '厳格 DLP モード（PII検知時に遮断）',
    verdictHeader: '3段階 決定論的ファイアウォール判定ステータス',
    actionAllow: 'ALLOW — 安全通過',
    actionRedacted: 'ALLOW_REDACTED — PIIトークン化通過',
    actionBlock: 'BLOCK — ポリシー違反遮断',
    riskScoreLabel: '統合リスクスコア',
    totalScanTimeLabel: 'ブラウザエンジン処理時間',
    stage1Title: 'Stage 1 · 注入＆難読化デコード検知',
    stage2Title: 'Stage 2 · Luhn検証付き可逆 PII ボールト',
    stage3Title: 'Stage 3 · ゼロトラスト・ツールサンドボックス',
    decodedPayloadsTitle: '自動デコードされた難読化ペイロード (Base64 / Hex)',
    triggeredRulesTitle: '検知されたセキュリティルールと OWASP マッピング',
    noViolationsText: 'プロンプト注入およびサンドボックス違反は検出されませんでした。',
    vaultFlowTitle: '双方向・可逆 PII＆シークレット・ボールト・パイプライン',
    vaultFlowSubtitle:
      '機密キーやLuhn検証済みクレジットカード番号を外部LLM送信前に決定論的プレースホルダへ置換し、応答受信後にメモリ内で完全復元します。',
    vaultStep1: '1. クライアント生入力',
    vaultStep1Desc: '生のAPIキー・Luhnカード・メール・内部IPを含む入力',
    vaultStep2: '2. 外部 LLM 送信ペイロード（匿名化済）',
    vaultStep2Desc: '<VAULT:TYPE_NN> トークンのみを送信し生データ漏洩を防止',
    vaultStep3: '3. クラウド LLM 推論レスポンス',
    vaultStep3Desc: 'プレースホルダのまま文脈を維持して回答生成',
    vaultStep4: '4. rehydrate() クライアント復元出力',
    vaultStep4Desc: 'セッションマッピングにより元の値を100%正確に復元',
    vaultMappingTitle: 'セッション Vault トークン対応テーブル',
    luhnInspectorTitle: 'ISO/IEC 7812 Luhn チェックサム自動識別インスペクタ',
    luhnValidLabel: 'LUHN 検証合格 -> カード番号として保護',
    luhnRejectedLabel: 'LUHN 不一致 -> スキップ（一般の伝票ID等）',
    revealRawSecrets: '元の値を表示',
    hideRawSecrets: 'マスク表示に戻す',
    regHeaderTitle: 'CI/CD エージェント回帰評価マトリクス: agent-v2.3-prod vs agent-v2.4-candidate',
    regHeaderSubtitle:
      '32件のゴールデン評価シナリオに基づく自動PRリリースゲート（ツール軌跡一致・漏洩ゼロ安全性アサーション・p95遅延SLA・トークン予算）。',
    candidateBuildSelect: '評価対象ビルド:',
    candRc1Label: 'v2.4-candidate-rc1（回帰3件検出 · リリース遮断）',
    candRc2Label: 'v2.4-candidate-rc2（修正パッチ適用 · 全4ゲート合格）',
    filterAll: '全シナリオ',
    filterRegressions: '回帰 / 失敗のみ',
    filterPassed: '合格のみ',
    copyPrReport: 'PR用 Markdown レポートをコピー',
    copiedPrReport: 'Markdown をコピーしました！',
    drawerTitle: 'ツール軌跡＆セキュリティ差分インスペクタ',
    expectedTrajectory: 'ゴールデン期待ツール軌跡',
    baselineTrajectory: 'ベースライン (agent-v2.3-prod)',
    candidateTrajectory: '候補ビルド (agent-v2.4-candidate)',
    failureReasonsLabel: 'ゲート不合格の診断理由',
    footerBuiltBy: '設計・開発:',
  },
};
