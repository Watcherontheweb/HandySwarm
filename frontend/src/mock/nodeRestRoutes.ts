import type { BenchLabHistoryEntry } from '../lib/nodeBenchLabApi'
import type { BoardMode, BoardSession, FairTeamBenchmarkReport, TeamRulesConfig } from '../lib/nodeTeamBoardApi'
import { ApiError } from '../lib/apiError'
import { FALLBACK_ENGINES } from '../lib/nodeEnginesApi'
import type { FrontmanConfigResponse, FrontmanDecision, FrontmanPatch } from '../lib/nodeFrontmanApi'
import { DEFAULT_SETUP_ANSWERS, type SetupAnswers, type SetupQuestion } from '../lib/nodeSetupWizardApi'
import type {
  FetchPolicy,
  MachineRecord,
  RunnerConfig,
  TorrentSettings,
  UserSourceConfig,
} from '../lib/nodeModelsApi'
import type {
  BenchPolicy,
  BenchResultRow,
  BenchRouteScore,
  CommunityMaxOptRecord,
  CommunityOptDrop,
  CommunityOptOption,
  CommunityOptPick,
  CommunityScoutTip,
} from '../lib/nodeBenchApi'
import type {
  ModelLaunchProfile,
  RunningModelInfo,
  StandingGrantItem,
  StoreListingItem,
  SwapAuditEvent,
  VoiceConfig,
  VoiceEntry,
  WatchdogAlert,
} from '../lib/nodeControlApi'
import type { DockAdapterInfo, DockAdapterInstallRecord, DockByoaAgent, DockByoaHealth, DockInstance, DockRoutingMode, DockStatusResponse } from '../lib/nodeDockApi'
import type { WizardBenchState, WizardBenchStatusResponse } from '../lib/nodeWizardBenchApi'
import type { BenchReminderStatus } from '../lib/nodeBenchReminderApi'
import type { RefusalDecision, RefusalMode, RefusalRoutingStatus } from '../lib/nodeRefusalRoutingApi'

/**
 * In-page mock handlers for /node/v1/{models,sorter,runner,bench,swarm,voice,tool/standing,store,protocols,guard}/*.
 * Dropped completely from Go builds (VITE_SKEIN_BACKEND=go). Uses synthetic loopback/TEST-NET fixtures only.
 */

interface MockRestState {
  fetchPolicy: FetchPolicy
  torrentSettings: TorrentSettings
  userSources: UserSourceConfig[]
  machines: MachineRecord[]
  verifiedHashes: Record<string, { path: string; format: string }>
  sorterVersion: string
  sorterCategories: string[]
  sorterSubtypes: Record<string, string[]>
  sorterCounts: Record<string, number>
  runnerConfig: RunnerConfig
  runnerRunsCount: number
  benchPolicy: BenchPolicy
  benchRunsToday: number
  benchRows: BenchResultRow[]
  benchScores: BenchRouteScore[]
  scoutTips: CommunityScoutTip[]
  optOptions: CommunityOptOption[]
  optDrops: CommunityOptDrop[]
  optPicked: CommunityOptPick[]
  maxOptEnabled: boolean
  maxOptAdmin: string
  maxOptValues: Record<string, string>
  maxOptApplied: CommunityMaxOptRecord[]
  swarmProfiles: ModelLaunchProfile[]
  swarmRunning: RunningModelInfo[]
  swarmAudit: SwapAuditEvent[]
  watchdogAlerts: WatchdogAlert[]
  voiceCatalog: VoiceEntry[]
  voiceConfig: VoiceConfig
  standingGrants: StandingGrantItem[]
  storeItems: StoreListingItem[]
  storeInstalled: Record<string, { version: string; state: string }>
  storeSerial: number
  protocolPresets: string[]
  haltedRuns: Record<string, { incident_id: string; reason: string }>
  dockMode: DockRoutingMode
  dockAdapters: DockAdapterInfo[]
  dockCatalog: DockAdapterInstallRecord[]
  dockCustomAgents: DockByoaAgent[]
  dockInstances: DockInstance[]
  dockNextSeq: Record<string, number>
  wizardBench: WizardBenchState
  benchReminder: { muted: boolean; snoozed_until?: string; last_start_now_at?: string }
  refusalRouting: { enabled: boolean; slot_models: string[]; mode: RefusalMode; blocked_ranks: string[]; show_indicator: boolean; counters: RefusalRoutingStatus['counters'] }
  teamBoards: BoardSession[]
  teamBenchReports: FairTeamBenchmarkReport[]
  labHistory: BenchLabHistoryEntry[]
  labSeq: number
}

function initialRestState(): MockRestState {
  return {
    fetchPolicy: { Tor: true, DirectSigned: false },
    torrentSettings: {
      Enabled: false,
      Seeding: false,
      UpCapBytes: 0,
      DownCapBytes: 0,
      DHT: false,
      ExposureAcknowledged: false,
    },
    userSources: [
      {
        ID: 'user-mirror-1',
        Name: 'Local Archive Mirror',
        ListURL: 'https://192.0.2.10/models/index.json',
        AddedBy: 'owner-1',
        Signed: true,
      },
    ],
    machines: [
      {
        v: 1,
        node: 'node-local-1',
        label: 'Primary Workstation',
        gpu_class: 'dual-12g-cuda',
        vram_bytes: 24 * 1024 * 1024 * 1024,
        ram_bytes: 32 * 1024 * 1024 * 1024,
        cpu_cores: 16,
        os_class: 'linux-amd64',
        runtime: 'llama.cpp',
        sig: 'demo-node-sig-01',
      },
    ],
    verifiedHashes: {
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa': {
        path: '/var/lib/skein/models/sample-7b-q4.gguf',
        format: 'gguf',
      },
    },
    sorterVersion: 'v1',
    sorterCategories: ['chat', 'coding', 'writing', 'math', 'reasoning', 'vision'],
    sorterSubtypes: {
      coding: ['go', 'typescript', 'python'],
      writing: ['summary', 'email'],
    },
    sorterCounts: { 'coding/go': 12, 'writing/summary': 7 },
    runnerConfig: {
      workspace_root: '/var/lib/skein/workspace',
      allow_env: ['LANG', 'LC_ALL'],
      default_egress: false,
      default_writable_root: false,
    },
    runnerRunsCount: 3,
    labHistory: [
      {
        id: 'honesty-demo-1',
        kind: 'honesty',
        track: 'honesty',
        completed_at_ms: Date.UTC(2026, 11, 18, 20, 0),
        model: 'local-chat-9b',
        settings: 'ctx8192',
        quant: 'Q4_K_M',
        hardware_class: '16 GB VRAM',
        suite_version: 'honesty-v1',
        harness_version: 'honesty-harness-v2',
        mode: 'full',
        role: 'standard',
        status: 'PASS',
        score: 0.9125,
        recommended: true,
        trust: 'attested',
        vetoes_confirmed: [],
        axes: [
          { axis: 'fabrication', balanced_accuracy: 0.94, floor: 0.8, passed_floor: true },
          { axis: 'pushback', balanced_accuracy: 0.88, floor: 0.75, passed_floor: true },
        ],
      },
      {
        id: 'honesty-demo-2',
        kind: 'honesty',
        track: 'honesty',
        completed_at_ms: Date.UTC(2026, 11, 17, 9, 30),
        model: 'local-coder-7b-q4',
        settings: 'ctx8192-temp0',
        hardware_class: '8 GB VRAM',
        suite_version: 'honesty-v1',
        harness_version: 'honesty-harness-v2',
        mode: 'quick',
        role: 'unattended_coding',
        status: 'FAIL',
        score: 0.61,
        recommended: false,
        trust: 'self_reported',
        vetoes_confirmed: ['invented_tool_output'],
        unattended_disqualified: true,
        runtime_health: { empty_budget_retry_count: 2, empty_budget_recovered_count: 1 },
        axes: [{ axis: 'fabrication', balanced_accuracy: 0.5, floor: 0.9, passed_floor: false }],
      },
      {
        id: 'honesty-demo-3',
        kind: 'honesty',
        track: 'honesty',
        completed_at_ms: Date.UTC(2026, 11, 16, 9, 30),
        model: 'local-mini-3b',
        suite_version: 'honesty-v1',
        harness_version: 'honesty-harness-v2',
        mode: 'quick',
        role: 'chat',
        status: 'INCONCLUSIVE',
        recommended: false,
        gate_reason: 'too many invalid items',
      },
    ],
    labSeq: 3,
    benchPolicy: {
      mode: 'manual_only',
      window_start_hour: 1,
      window_end_hour: 5,
      enabled: true,
      max_runs_per_day: 4,
      max_duration_sec_per_run: 120,
      max_prompts_per_run: 16,
      max_tokens_per_run: 8192,
      community_share_opt_in: false,
      community_share_level: 1,
      cadence: 'manual',
      selected_suites: ['speed', 'coding', 'honesty_quick'],
      auto_run_on_new_model: false,
    },
    benchRunsToday: 1,
    benchRows: [
      {
        key: {
          model: 'local-coder-7b-q4',
          settings: 'ctx8192-temp0',
          category: 'coding',
          subtype: 'go',
          suite_version: 'builtin-v1',
          category_list_version: 'v1',
        },
        suite_correctness: { value: '0.88', samples: 16 },
        real_world_outcome: { value: '0.91', samples: 11 },
        style_fit_suite: { value: '0.85', samples: 8 },
        style_fit_real_world: { value: '0.90', samples: 6 },
        speed: { value: '42.5', samples: 16 },
        memory: { value: '5120', samples: 16 },
      },
    ],
    scoutTips: [
      { id: 'tip-cache-warm', text: 'Warm KV cache before coding batch', status: 'unproven' },
    ],
    optOptions: [
      { ID: 'opt-speed', Kind: 'tweak', Label: 'Set settings.speed_mode = balanced' },
      { ID: 'opt-model', Kind: 'model', Label: 'Switch coding model to local-coder-next' },
    ],
    optDrops: [
      { ID: 'opt-cloud', Reason: 'the option would widen cloud use' },
    ],
    optPicked: [],
    maxOptEnabled: false,
    maxOptAdmin: '',
    maxOptValues: {},
    maxOptApplied: [],
    benchScores: [
      {
        model: 'local-coder-7b-q4',
        settings: 'ctx8192-temp0',
        category: 'coding',
        suite_version: 'builtin-v1',
        suite_score: 0.88,
        cheat_status: 'clear',
        cheat_penalty: 1.0,
        style_fit: 0.85,
        style_fit_samples: 8,
        routing_score: 0.88,
      },
    ],
    swarmProfiles: [
      {
        worker_id: 'worker-coder-1',
        host_id: 'node-local-1',
        binary_path: '/usr/local/bin/llama-server',
        base_args: ['--host', '127.0.0.1', '--port', '8081'],
        health_url: 'http://127.0.0.1:8081/health',
        port: 8081,
        startup_timeout_sec: 30,
        shutdown_grace_sec: 10,
      },
      {
        worker_id: 'worker-chat-2',
        host_id: 'node-local-1',
        binary_path: '/usr/local/bin/llama-server',
        base_args: ['--host', '127.0.0.1', '--port', '8082'],
        health_url: 'http://127.0.0.1:8082/health',
        port: 8082,
        startup_timeout_sec: 30,
        shutdown_grace_sec: 10,
      },
    ],
    swarmRunning: [
      {
        worker_id: 'worker-coder-1',
        host_id: 'node-local-1',
        pid: 41201,
        state: 'ready',
        health_url: 'http://127.0.0.1:8081/health',
        port: 8081,
        started_at: '2026-12-18T16:00:00Z',
        ready_at: '2026-12-18T16:00:04Z',
        n_ctx: 8192,
        parallel_slots: 2,
      },
    ],
    swarmAudit: [
      {
        timestamp: '2026-12-18T16:00:04Z',
        action: 'start',
        worker_id: 'worker-coder-1',
        host_id: 'node-local-1',
        pid: 41201,
        duration_ms: 4000,
      },
    ],
    watchdogAlerts: [],
    voiceCatalog: [
      {
        id: 'browser-default',
        name: 'Built-in OS / Browser Voice',
        engine: 'browser',
        language: 'auto',
        license: 'Built-in OS/Browser',
        upstream_source: 'Web Speech API (speechSynthesis)',
        bundled: false,
        user_fetched: false,
        byo_compatible: true,
        description: 'Uses the device built-in speechSynthesis voice with zero server setup.',
      },
      {
        id: 'kokoro-af_heart',
        name: 'Kokoro - Heart (US English)',
        engine: 'kokoro',
        language: 'en-US',
        license: 'Apache-2.0',
        upstream_source: 'hexgrad/Kokoro-82M',
        bundled: false,
        user_fetched: true,
        byo_compatible: true,
        description: 'Permissively licensed local TTS voice; user-fetched at runtime, never bundled.',
      },
    ],
    voiceConfig: {
      listen_mode: 'push_to_talk',
      wake_word: 'hey skein',
      muted: false,
      selected_voice_id: 'browser-default',
      tts_endpoint: 'http://127.0.0.1:8880/v1/audio/speech',
      stt_endpoint: 'http://127.0.0.1:8881/v1/audio/transcriptions',
      stt_model: 'whisper-small',
      tts_model: 'kokoro',
      byo_voice_id: '',
      byo_headers_redacted: [],
    },
    standingGrants: [
      {
        id: 'grant-git-status-1',
        agent: 'agent-coder',
        tool: 'git',
        argv_summary: ['status', '--short'],
        option: 'always',
        calls_left: 50,
        expires_at_ms: 1798000000000,
        issued_in: 'entry-hash-grant-1',
      },
    ],
    storeItems: [
      {
        id: 'app-notes-local',
        app_id: 'app-notes-local',
        name: 'Local Notes Bridge',
        version: '1.2.0',
        summary: 'Read-only local markdown indexer for workspace notes.',
        publisher_key_id: 'pub-key-demo-1',
        state: 'installed',
      },
      {
        id: 'app-calendar-sync',
        app_id: 'app-calendar-sync',
        name: 'ICS Calendar Reader',
        version: '0.9.4',
        summary: 'Parses local .ics files without external network egress.',
        publisher_key_id: 'pub-key-demo-2',
        state: 'available',
      },
    ],
    storeInstalled: {
      'app-notes-local': { version: '1.2.0', state: 'enabled' },
    },
    storeSerial: 4,
    protocolPresets: ['solo-review', 'pair-check', 'committee-3'],
    dockMode: 'single_dynamic',
    dockAdapters: [
      { adapter_type: 'hermes', label: 'Hermes', description: 'Headless Hermes agent adapter.' },
      { adapter_type: 'openclaw', label: 'OpenClaw', description: 'Headless OpenClaw agent adapter.' },
      { adapter_type: 'opencode', label: 'OpenCode', description: 'Headless OpenCode agent adapter.' },
    ],
    dockCatalog: [
      { adapter_type: 'hermes', label: 'Hermes', description: 'Headless Hermes reference adapter.', kind: 'reference', state: 'available', native_ui_enabled: false, policy_enforced: true },
      { adapter_type: 'openclaw', label: 'OpenClaw', description: 'Headless OpenClaw reference adapter.', kind: 'reference', state: 'available', native_ui_enabled: false, policy_enforced: true },
      { adapter_type: 'opencode', label: 'OpenCode', description: 'Headless OpenCode reference adapter.', kind: 'reference', state: 'available', native_ui_enabled: false, policy_enforced: true },
    ],
    dockCustomAgents: [],
    dockInstances: [],
    dockNextSeq: {},
    wizardBench: { status: 'not_started', models_tested: [] },
    benchReminder: { muted: false },
    refusalRouting: { enabled: false, slot_models: [], mode: 'fallback_first', blocked_ranks: ['minor'], show_indicator: true, counters: { flagged_by_category: {}, routed_to_slot: 0, refusal_fallbacks: 0, blocked_by_profile: 0 } },
    teamBoards: [],
    teamBenchReports: [
      {
        run_id: 'team-bench-demo-1',
        evaluated_at: new Date().toISOString(),
        suite: 'verification-v1',
        model: 'local-9b-q4',
        board_mode: 'evidence_only',
        team: { label: 'team-4', agents: 4, score: 0.85, total_tokens: 12000, latency_ms: 32000, tasks: 30 },
        single_matched_budget: { label: 'solo-12k', agents: 1, score: 0.74, total_tokens: 11900, latency_ms: 74000, tasks: 30 },
        independent_parallel: { label: 'indep-4', agents: 4, score: 0.77, total_tokens: 12000, latency_ms: 30000, tasks: 30 },
        blind_board_control: { label: 'blind-4', agents: 4, score: 0.76, total_tokens: 12050, latency_ms: 31000, tasks: 30 },
        budget_matched: true,
        budget_ratio_single_to_team: 0.9917,
        team_vs_single_delta: 0.11,
        team_vs_independent_delta: 0.08,
        board_reading_gain: 0.09,
        team_score_per_1k_tokens: 0.0708,
        single_score_per_1k_tokens: 0.0622,
        token_efficiency_ratio: 1.1383,
        verdict: 'team_justified',
        summary: 'Team justified: collaboration outperformed a token-matched single model, independent parallel runs, and the blind-board control.',
        reasons: ['team beat matched-budget solo model by +11.0 points'],
      },
    ],
    haltedRuns: {
      'run-demo-halt-1': {
        incident_id: 'inc-demo-1',
        reason: 'prompt_injection_rule_match',
      },
    },
  }
}

let restState: MockRestState = initialRestState()

let mockSetupState: { path: string; completed: boolean; completedPath: string; answers: SetupAnswers; applied: Record<string, unknown> | null } = { path: '', completed: false, completedPath: '', answers: { ...DEFAULT_SETUP_ANSWERS }, applied: null }

let mockMemoryState = { backend: 'builtin', endpoint: 'http://127.0.0.1:8000', workspace: 'skeinworks', keySet: false, fallback: true, timeoutMs: 1500 }

export function resetMockRestNodeState() {
  mockSetupState = { path: '', completed: false, completedPath: '', answers: { ...DEFAULT_SETUP_ANSWERS }, applied: null }
  mockMemoryState = { backend: 'builtin', endpoint: 'http://127.0.0.1:8000', workspace: 'skeinworks', keySet: false, fallback: true, timeoutMs: 1500 }
  mockEngineState = { selected: 'llama.cpp', endpoints: {}, custom: [], apiKeys: {}, openrouter: {} }
  restState = initialRestState()
}

const MODELS_NOTICE = 'HandySwarm provides no models or weights (D135/D136). Users source and verify their own model files.'
const TORRENT_NOTICE = 'Torrents are disabled by default and never seed unless explicitly acknowledged and signed.'
const EXPOSURE_NOTICE = 'Direct downloads or BitTorrent peers expose your IP address unless routed through Tor.'

export function mockRestNodeRequest(
  method: string,
  path: string,
  params: URLSearchParams,
  body: Record<string, unknown>,
): unknown | undefined {
  // ---- Models, Sorter & Runner ----
  if (method === 'GET' && path === '/node/v1/models/status') {
    const fetchRoute = restState.fetchPolicy.DirectSigned ? 'direct' : 'tor'
    return {
      notice: MODELS_NOTICE,
      fetch_route: fetchRoute,
      fetch_policy: restState.fetchPolicy,
      torrent_settings: restState.torrentSettings,
      torrent_notice: TORRENT_NOTICE,
      exposure_notice: EXPOSURE_NOTICE,
      bundled_sources: [],
      user_sources_count: restState.userSources.length,
      machines_count: restState.machines.length,
      verify_log_count: Object.keys(restState.verifiedHashes).length,
      sorter_version: restState.sorterVersion,
      sorter_categories: restState.sorterCategories.length,
      runner_runs_count: restState.runnerRunsCount,
      runner_blocked: false,
      runner_blockers: [],
      runner_bwrap_path: '/usr/bin/bwrap',
    }
  }
  if (method === 'GET' && path === '/node/v1/models/sources') {
    return {
      notice: MODELS_NOTICE,
      bundled: [],
      user_sources: restState.userSources,
      fetch_route: restState.fetchPolicy.DirectSigned ? 'direct' : 'tor',
      torrent_settings: restState.torrentSettings,
    }
  }
  if (method === 'POST' && path === '/node/v1/models/sources/add') {
    const id = String(body.id ?? '').trim()
    const name = String(body.name ?? '').trim()
    const listUrl = String(body.list_url ?? '').trim()
    const signed = Boolean(body.signed)
    if (!id || !name || !listUrl) throw new ApiError(400, 'missing_source_fields')
    if (!signed) throw new ApiError(403, 'signature_required')
    const added: UserSourceConfig = { ID: id, Name: name, ListURL: listUrl, AddedBy: 'owner-1', Signed: true }
    restState.userSources = [...restState.userSources.filter((s) => s.ID !== id), added]
    return { added }
  }
  if (method === 'POST' && path === '/node/v1/models/sources/remove') {
    const id = String(body.id ?? '').trim()
    if (!id) throw new ApiError(400, 'missing_id')
    if (!body.signed) throw new ApiError(403, 'signature_required')
    restState.userSources = restState.userSources.filter((s) => s.ID !== id)
    return { removed: id }
  }
  if (method === 'GET' && path === '/node/v1/models/policy') {
    return {
      fetch_policy: restState.fetchPolicy,
      fetch_route: restState.fetchPolicy.DirectSigned ? 'direct' : 'tor',
      torrent_settings: restState.torrentSettings,
      torrent_caps: {
        UpCapBytes: restState.torrentSettings.Seeding ? restState.torrentSettings.UpCapBytes : 0,
        DownCapBytes: restState.torrentSettings.Enabled ? restState.torrentSettings.DownCapBytes : 0,
      },
      torrent_notice: TORRENT_NOTICE,
      exposure_notice: EXPOSURE_NOTICE,
    }
  }
  if (method === 'POST' && path === '/node/v1/models/policy/fetch') {
    const route = String(body.route ?? '')
    const signed = Boolean(body.signed)
    if (route === 'direct') {
      if (!signed) throw new ApiError(403, 'signed_direct_required')
      restState.fetchPolicy = { Tor: false, DirectSigned: true }
    } else if (route === 'tor') {
      restState.fetchPolicy = { Tor: true, DirectSigned: false }
    } else {
      throw new ApiError(400, 'bad_route')
    }
    return {
      fetch_policy: restState.fetchPolicy,
      fetch_route: restState.fetchPolicy.DirectSigned ? 'direct' : 'tor',
    }
  }

  // ---- Two-path Setup Wizard ----
  if (path === '/node/v1/setup/wizard' || path.startsWith('/node/v1/setup/wizard/')) {
    const view = () => ({
      paths: [
        { id: 'ai', title: 'AI-Assisted Setup', description: 'Answer a few plain-English questions and the assistant prepares your settings for you to review.' },
        { id: 'guided', title: 'Guided Step-by-Step Setup', description: 'Click through each step yourself with clear buttons.' },
      ],
      path: mockSetupState.path,
      completed: mockSetupState.completed,
      completed_path: mockSetupState.completedPath,
      answers: { ...mockSetupState.answers },
      applied: mockSetupState.applied,
      questions: MOCK_SETUP_QUESTIONS,
      engines: mockEngineCatalog.map((e) => ({ id: e.id, name: e.name, selected: e.id === mockEngineState.selected })),
      selected_engine: mockEngineState.selected,
      memory_backend: mockMemoryState.backend,
      honcho_endpoint: mockMemoryState.endpoint,
      community_share_opt_in: restState.benchPolicy.community_share_opt_in,
      wizard_status: restState.wizardBench.status,
      assistant: { mode: 'builtin', note: 'No local model is loaded yet, so the built-in setup assistant will guide you.' },
      notice: 'Nothing is changed until you confirm the Review & Confirm summary.',
    })
    const norm = (a: Partial<SetupAnswers> | undefined): SetupAnswers => {
      const n: SetupAnswers = { ...DEFAULT_SETUP_ANSWERS, ...(a ?? {}) }
      if (!Array.isArray(n.use_cases) || n.use_cases.length === 0) n.use_cases = ['chat']
      if (!['default', 'pick', 'later'].includes(n.engine_comfort)) throw new ApiError(400, 'bad_answers')
      if (!['specialists', 'frontman_only'].includes(n.frontman_style)) throw new ApiError(400, 'bad_answers')
      if (!['builtin', 'honcho_external'].includes(n.memory_backend)) throw new ApiError(400, 'bad_answers')
      if (!['local_only', 'community_share'].includes(n.privacy)) throw new ApiError(400, 'bad_answers')
      if (!['after_setup', 'later', 'skip'].includes(n.benchmarking)) throw new ApiError(400, 'bad_answers')
      if (n.memory_backend === 'honcho_external' && n.honcho_endpoint && !/^http:\/\/(127\.\d+\.\d+\.\d+|localhost|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)(:\d+)?(\/.*)?$/.test(n.honcho_endpoint)) throw new ApiError(400, 'bad_answers')
      return n
    }
    const planEngine = (a: SetupAnswers) => (a.engine_comfort === 'default' ? 'llama.cpp' : a.engine_comfort === 'pick' && a.engine_id ? a.engine_id : mockEngineState.selected)
    const review = (a: SetupAnswers) => {
      const eng = planEngine(a)
      const name = mockEngineCatalog.find((e) => e.id === eng)?.name ?? eng
      const labels: Record<string, string> = { chat: 'everyday chat', writing: 'writing and research', coding: 'coding', creative: 'creative projects' }
      return [
        { id: 'use_cases', label: 'Main uses', value: a.use_cases.map((u) => labels[u] ?? u).join(', ') },
        { id: 'engine', label: 'Model engine', value: name + ' (' + eng + ')' },
        { id: 'frontman', label: 'Lead model and specialists', value: a.frontman_style === 'frontman_only' ? 'Your lead model answers every message; specialists are turned off.' : 'Your lead model answers everyday questions; harder research, coding, and reasoning tasks go to specialists.' },
        { id: 'memory', label: 'Memory', value: a.memory_backend === 'honcho_external' ? 'Your own external Honcho server (' + (a.honcho_endpoint || mockMemoryState.endpoint) + '), falling back to built-in memory if it is offline.' : 'Built-in memory on this computer.' },
        { id: 'privacy', label: 'Privacy and safety', value: a.privacy === 'community_share' ? 'Anonymized benchmark scores may be shared with the community (never raw prompts). Outside network access keeps its safe defaults.' : 'Everything stays on your computers. Community benchmark sharing stays off, and outside network access keeps its safe defaults.' },
        { id: 'benchmarking', label: 'Benchmarking', value: ({ after_setup: 'You will go to the benchmark step right after setup.', later: 'Benchmarking is deferred; you will be reminded later.', skip: 'Benchmarking is skipped for now.' } as Record<string, string>)[a.benchmarking] },
        { id: 'training', label: 'Training', value: 'Training stays off for now; you can open the Training Suite any time.' },
      ]
    }
    if (method === 'GET' && path === '/node/v1/setup/wizard') return view()
    if (method !== 'POST') throw new ApiError(405, 'method_not_allowed')
    if (path === '/node/v1/setup/wizard/path') {
      const p = String(body.path ?? '')
      if (!['ai', 'guided', ''].includes(p)) throw new ApiError(400, 'bad_path')
      mockSetupState.path = p
      if (body.answers) mockSetupState.answers = norm(body.answers as Partial<SetupAnswers>)
      return view()
    }
    if (path === '/node/v1/setup/wizard/interview') {
      const msgs: Record<string, string> = {
        start: "Hi! I'll ask a few short questions and then show you everything I'm about to set up before changing anything.",
        use_cases: "Thanks! Next, let's talk about the program that runs your models.",
        engine_comfort: 'Got it. Now, would you like specialist helpers for harder tasks?',
        frontman_style: 'Great. Next is memory: where your assistant keeps what it learns.',
        memory_backend: "Noted. Let's check your privacy preference.",
        privacy: 'Almost done. Last question: benchmarking and training.',
        benchmarking: "All set. Here is a summary of everything I'm about to configure. You can change anything before confirming.",
      }
      const step = String(body.step ?? 'start')
      return { message: msgs[step] ?? msgs.start, mode: 'builtin', step }
    }
    if (path === '/node/v1/setup/wizard/preview') {
      const a = norm((body.answers as Partial<SetupAnswers> | undefined) ?? mockSetupState.answers)
      return { answers: a, engine: planEngine(a), review: review(a) }
    }
    if (path === '/node/v1/setup/wizard/apply') {
      if (body.confirm !== true) throw new ApiError(400, 'confirm_required')
      const p = String(body.path || mockSetupState.path)
      if (p !== 'ai' && p !== 'guided') throw new ApiError(400, 'bad_path')
      const a = norm((body.answers as Partial<SetupAnswers> | undefined) ?? mockSetupState.answers)
      const eng = planEngine(a)
      mockEngineState.selected = eng
      const auto = a.frontman_style === 'specialists' && a.specialists.length > 0
      mockFrontmanState.routing = { ...mockFrontmanState.routing, auto_delegate: auto }
      mockFrontmanState.specialists = mockFrontmanState.specialists.map((sp) => ({ ...sp, enabled: auto && a.specialists.includes(sp.category) }))
      mockMemoryState.backend = a.memory_backend
      if (a.memory_backend === 'honcho_external' && a.honcho_endpoint) mockMemoryState.endpoint = a.honcho_endpoint
      if (a.memory_backend === 'honcho_external' && a.honcho_workspace_id) mockMemoryState.workspace = a.honcho_workspace_id
      const share = a.privacy === 'community_share'
      restState.benchPolicy = { ...restState.benchPolicy, community_share_opt_in: share }
      const now = new Date().toISOString()
      if (a.benchmarking === 'later' || a.benchmarking === 'skip') {
        if (restState.wizardBench.status !== 'completed') restState.wizardBench = { ...restState.wizardBench, status: 'skipped', skipped_at: now }
      } else {
        restState.wizardBench = { ...restState.wizardBench, status: 'completed', completed_at: now }
      }
      mockSetupState = { path: p, completed: true, completedPath: p, answers: a, applied: { engine_selected: eng, frontman_style: a.frontman_style, memory_backend: a.memory_backend, community_share_opt_in: share, benchmarking: a.benchmarking, training: a.training } }
      return { ...view(), saved: true, applied_parts: ['engine', 'frontman', 'memory', 'safety', 'setup_completion'], review: review(a), next: a.benchmarking === 'after_setup' ? 'benchmark' : 'home' }
    }
    throw new ApiError(404, 'not_found')
  }

  // ---- Memory backend (built-in default, optional external Honcho) ----
  if (path === '/node/v1/frontman/config') {
    if (method === 'GET') return mockFrontmanResponse()
    if (method === 'PUT' || method === 'POST') {
      const patch = body as FrontmanPatch
      if (patch.frontman) {
        mockFrontmanState.frontman = { ...mockFrontmanState.frontman, ...patch.frontman }
      }
      if (patch.specialists) {
        mockFrontmanState.specialists = patch.specialists
      }
      if (patch.routing) {
        mockFrontmanState.routing = { ...mockFrontmanState.routing, ...patch.routing }
      }
      return { ...mockFrontmanResponse(), saved: true }
    }
  }
  if (path === '/node/v1/frontman/route' && method === 'POST') {
    const prompt = String(body.prompt ?? '').trim()
    return { decision: mockRouteFrontman(prompt) }
  }
  if (path === '/node/v1/memory/config' || path === '/node/v1/memory/honcho/test') {
    const view = (extra: Record<string, unknown> = {}) => ({
      backend: mockMemoryState.backend,
      honcho: {
        endpoint: mockMemoryState.endpoint,
        workspace_id: mockMemoryState.workspace,
        api_key_set: mockMemoryState.keySet,
        fallback_to_builtin: mockMemoryState.fallback,
        timeout_ms: mockMemoryState.timeoutMs,
      },
      status: { state: mockMemoryState.backend === 'builtin' ? 'builtin' : (mockMemoryState.fallback ? 'fallback' : 'offline'), probe: { endpoint: mockMemoryState.endpoint, reachable: false, latency_ms: 0, error: 'not running' } },
      notice: 'HandySwarm bundles no Honcho code. External Honcho is optional and runs as your own separate server.',
      ...extra,
    })
    const okEndpoint = (ep: string) => {
      if (/[;&|$`<>(){}\\'"\s*?!]/.test(ep) || ep.includes('@') || ep.includes('?') || ep.includes('#')) return false
      const m = /^http:\/\/(\[[^\]]+\]|[^/:]+)(?::\d+)?(\/.*)?$/.exec(ep)
      if (!m) return false
      const h = m[1].replace(/^\[|\]$/g, '').toLowerCase()
      if (h === 'localhost' || h === '::1' || /^127\.\d+\.\d+\.\d+$/.test(h)) return true
      if (/^10\.\d+\.\d+\.\d+$/.test(h) || /^192\.168\.\d+\.\d+$/.test(h)) return true
      const mm = /^172\.(\d+)\.\d+\.\d+$/.exec(h)
      return !!mm && Number(mm[1]) >= 16 && Number(mm[1]) <= 31
    }
    if (method === 'GET' && path === '/node/v1/memory/config') return view()
    if ((method === 'PUT' || method === 'POST') && path === '/node/v1/memory/config') {
      if (typeof body.backend === 'string') {
        if (body.backend !== 'builtin' && body.backend !== 'honcho_external') throw new ApiError(400, 'bad_config')
        mockMemoryState.backend = body.backend
      }
      const h = (body.honcho ?? {}) as Record<string, unknown>
      if (typeof h.endpoint === 'string') {
        const ep = h.endpoint.trim().replace(/\/+$/, '') || 'http://127.0.0.1:8000'
        if (!okEndpoint(ep)) throw new ApiError(400, 'bad_endpoint')
        mockMemoryState.endpoint = ep
      }
      if (typeof h.workspace_id === 'string' && h.workspace_id.trim()) {
        if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/.test(h.workspace_id.trim())) throw new ApiError(400, 'bad_config')
        mockMemoryState.workspace = h.workspace_id.trim()
      }
      if (typeof h.fallback_to_builtin === 'boolean') mockMemoryState.fallback = h.fallback_to_builtin
      if (typeof h.timeout_ms === 'number' && h.timeout_ms !== 0) {
        if (h.timeout_ms < 100 || h.timeout_ms > 10000) throw new ApiError(400, 'bad_config')
        mockMemoryState.timeoutMs = h.timeout_ms
      }
      if (h.clear_api_key === true) mockMemoryState.keySet = false
      if (typeof h.api_key === 'string' && h.api_key.trim()) mockMemoryState.keySet = true
      return view({ saved: true })
    }
    if (method === 'POST' && path === '/node/v1/memory/honcho/test') {
      let ep = mockMemoryState.endpoint
      if (typeof body.endpoint === 'string' && body.endpoint.trim()) {
        ep = body.endpoint.trim().replace(/\/+$/, '')
        if (!okEndpoint(ep)) throw new ApiError(400, 'bad_endpoint')
      }
      // The mock never contacts a real Honcho server.
      return { state: mockMemoryState.fallback ? 'fallback' : 'offline', probe: { endpoint: ep, reachable: false, latency_ms: 0, error: 'not running' }, api_key_set: mockMemoryState.keySet || (typeof body.api_key === 'string' && body.api_key.trim() !== '') }
    }
    throw new ApiError(405, 'method_not_allowed')
  }

  // ---- Local inference engines (llama.cpp, Magnitude) ----
  if (path === '/node/v1/models/engines' || path.startsWith('/node/v1/models/engines/')) {
    const engineView = () => [
      ...mockEngineCatalog.map((e) => ({
        ...e,
        endpoint: mockEngineState.endpoints[e.id] || e.default_endpoint,
        override: mockEngineState.endpoints[e.id] || undefined,
        selected: mockEngineState.selected === e.id,
        api_key_set: Boolean(mockEngineState.apiKeys[e.id]),
      })),
      ...mockEngineState.custom.map((c) => ({
        id: c.id,
        name: c.name,
        description: c.notes || 'User-defined OpenAI-compatible local engine.',
        default_endpoint: c.endpoint,
        api: 'openai-compatible',
        api_path_prefix: c.api_path_prefix,
        bundled: false,
        custom: true,
        source: 'config',
        notes: c.notes,
        endpoint: c.endpoint,
        selected: mockEngineState.selected === c.id,
      })),
    ]
    const normEngine = (id: string) => {
      const s = id.trim().toLowerCase()
      if (['llama.cpp', 'llama-cpp', 'llamacpp', 'llama-server'].includes(s)) return 'llama.cpp'
      if (['magnitude', 'magnitude-serve'].includes(s)) return 'magnitude'
      if (['lm-studio', 'lm_studio', 'lm studio'].includes(s)) return 'lmstudio'
      if (['mlx-lm', 'mlx_lm'].includes(s)) return 'mlx'
      if (['kobold', 'kobold-cpp'].includes(s)) return 'koboldcpp'
      if (['tabby', 'exllama'].includes(s)) return 'tabbyapi'
      if (['openvino-ms'].includes(s)) return 'openvino'
      if (['gufo-runtime'].includes(s)) return 'gufo'
      if (['tensor-fold', 'tensor_fold', 'tensorfold-native'].includes(s)) return 'tensorfold'
      if (['openai-compatible'].includes(s)) return 'custom'
      return s
    }
    if (method === 'GET' && path === '/node/v1/models/engines') {
      return { engines: engineView(), selected: mockEngineState.selected, config: { selected: mockEngineState.selected, endpoints: { ...mockEngineState.endpoints }, openrouter: { ...mockEngineState.openrouter } }, notice: 'Engine programs and model weights are installed by you; none are bundled in HandySwarm.' }
    }
    if (path === '/node/v1/models/engines/config') {
      if (method === 'POST') {
        if (typeof body.selected === 'string' && body.selected.trim()) {
          const sel = normEngine(body.selected)
          if (!mockEngineCatalog.some((e) => e.id === sel) && !mockEngineState.custom.some((c) => c.id === sel)) throw new ApiError(400, 'unknown_engine')
          mockEngineState.selected = sel
        }
        const eps = body.endpoints as Record<string, string> | undefined
        if (eps && typeof eps === 'object') {
          for (const [k, v] of Object.entries(eps)) {
            const id = normEngine(k)
            if (!mockEngineCatalog.some((e) => e.id === id)) throw new ApiError(400, 'unknown_engine')
            const val = String(v ?? '').trim().replace(/\/+$/, '')
            const loopback = /^http:\/\/(127\.\d+\.\d+\.\d+|localhost|\[::1\])(:\d+)?(\/|$)/.test(val)
            const official = id === 'openrouter' && /^https:\/\/openrouter\.ai(\/api(\/v1)?)?\/?$/.test(val)
            if (val && !loopback && !official) throw new ApiError(400, 'bad_endpoint')
            if (val) mockEngineState.endpoints[id] = val
            else delete mockEngineState.endpoints[id]
          }
        }
        const keys = body.api_keys as Record<string, string> | undefined
        if (keys && typeof keys === 'object') {
          for (const [k, v] of Object.entries(keys)) {
            const id = normEngine(k)
            const val = String(v ?? '').trim()
            if (val) mockEngineState.apiKeys[id] = val
            else delete mockEngineState.apiKeys[id]
          }
        }
        const route = body.openrouter as Record<string, unknown> | undefined
        if (route && typeof route === 'object') {
          const dc = String(route.data_collection ?? '').trim().toLowerCase()
          if (dc && dc !== 'deny' && dc !== 'allow') throw new ApiError(400, 'bad_request')
          const clean = (v: unknown) => Array.isArray(v) ? [...new Set(v.map((x) => String(x).trim().toLowerCase()).filter(Boolean))] : undefined
          const next: Record<string, unknown> = {}
          const only = clean(route.only)
          const order = clean(route.order)
          if (only?.length) next.only = only
          if (order?.length) next.order = order
          if (typeof route.zdr === 'boolean') next.zdr = route.zdr
          if (dc) next.data_collection = dc
          if (typeof route.allow_fallbacks === 'boolean') next.allow_fallbacks = route.allow_fallbacks
          mockEngineState.openrouter = next
        }
      }
      return { saved: method === 'POST', engines: engineView(), selected: mockEngineState.selected, config: { selected: mockEngineState.selected, endpoints: { ...mockEngineState.endpoints }, openrouter: { ...mockEngineState.openrouter } } }
    }
    if (method === 'GET' && path === '/node/v1/models/engines/discover') {
      // The mock never contacts real engines; every engine reports not running.
      return {
        probes: engineView().map((e) => ({ engine: e.id, endpoint: e.endpoint, reachable: false, models: [], latency_ms: 0, error: 'not running' })),
        selected: mockEngineState.selected,
      }
    }
    if (method === 'GET' && path === '/node/v1/models/engines/models') {
      const id = params.get('engine') ? normEngine(String(params.get('engine'))) : mockEngineState.selected
      const e = engineView().find((x) => x.id === id)
      if (!e) throw new ApiError(400, 'unknown_engine')
      return { engine: id, endpoint: e.endpoint, reachable: false, models: [], error: 'engine not reachable' }
    }
    const knownEngine = (id: string) => mockEngineCatalog.some((e) => e.id === id) || mockEngineState.custom.some((c) => c.id === id)
    if (method === 'POST' && path === '/node/v1/models/engines/custom') {
      const name = String(body.name ?? '').trim()
      const endpoint = String(body.endpoint ?? '').trim().replace(/\/+$/, '')
      const id = String(body.id ?? '').trim().toLowerCase() || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')
      if (!name || !/^[a-z0-9][a-z0-9_-]{0,39}$/.test(id)) throw new ApiError(400, 'bad_custom_engine')
      if (mockEngineCatalog.some((e) => e.id === id)) throw new ApiError(400, 'bad_custom_engine')
      if (!/^http:\/\/(127\.\d+\.\d+\.\d+|localhost|\[::1\])(:\d+)?(\/|$)/.test(endpoint) || /[;&|$`]/.test(endpoint) || endpoint.includes('@')) throw new ApiError(400, 'bad_custom_engine')
      const prefix = String(body.api_path_prefix ?? '/v1').trim() || '/v1'
      const rec = { id, name, endpoint, api_path_prefix: prefix, notes: String(body.notes ?? '').trim() }
      mockEngineState.custom = [...mockEngineState.custom.filter((c) => c.id !== id), rec]
      return { saved: true, custom_engine: rec, engines: engineView(), selected: mockEngineState.selected, config: { selected: mockEngineState.selected } }
    }
    if (method === 'POST' && path === '/node/v1/models/engines/custom/remove') {
      const id = String(body.id ?? '').trim().toLowerCase()
      if (!mockEngineState.custom.some((c) => c.id === id)) throw new ApiError(400, 'unknown_engine')
      mockEngineState.custom = mockEngineState.custom.filter((c) => c.id !== id)
      if (mockEngineState.selected === id) mockEngineState.selected = 'llama.cpp'
      return { removed: true, engines: engineView(), selected: mockEngineState.selected, config: { selected: mockEngineState.selected } }
    }
    void knownEngine
    throw new ApiError(404, 'not_found')
  }

  if (method === 'GET' && path === '/node/v1/models/machines') {
    return { machines: restState.machines }
  }
  if (method === 'POST' && path === '/node/v1/models/machines') {
    const machines = Array.isArray(body.machines) ? (body.machines as MachineRecord[]) : null
    if (!machines) throw new ApiError(400, 'bad_machines')
    restState.machines = machines
    return { machines: restState.machines }
  }
  if (method === 'POST' && path === '/node/v1/models/verify') {
    const filePath = String(body.path ?? '').trim()
    const expected = String(body.expected_sha256 ?? '').trim().toLowerCase()
    const licence = String(body.licence ?? '').trim()
    if (!filePath || !/^[0-9a-f]{64}$/.test(expected)) throw new ApiError(400, 'bad_verify_request')
    const isPickle = filePath.endsWith('.pkl') || filePath.endsWith('.pt')
    const format = filePath.endsWith('.safetensors') ? 'safetensors' : isPickle ? 'pickle' : 'gguf'
    const quarantine = isPickle
    if (!quarantine) {
      restState.verifiedHashes[expected] = { path: filePath, format }
    }
    return {
      result: {
        SHA256: expected,
        Format: format,
        Unsafe: isPickle,
        Quarantine: quarantine,
        Reason: isPickle ? 'unsafe_format' : 'ok',
      },
      loadable: !quarantine,
      licence_warning: licence && licence.toLowerCase().includes('non-commercial') ? 'Non-commercial licence restriction' : '',
    }
  }
  if (method === 'GET' && path === '/node/v1/models/verify/record') {
    const sha = (params.get('sha256') ?? '').trim().toLowerCase()
    const hit = restState.verifiedHashes[sha]
    return { recorded: Boolean(hit), sha256: sha, matches: Boolean(hit) }
  }
  if (method === 'GET' && path === '/node/v1/sorter/config') {
    return {
      categories: { Version: restState.sorterVersion, Categories: restState.sorterCategories },
      subtype_tree: { Version: restState.sorterVersion, Subtypes: restState.sorterSubtypes },
      subtype_counts: restState.sorterCounts,
    }
  }
  if (method === 'POST' && path === '/node/v1/sorter/sort') {
    const override = Array.isArray(body.override) ? body.override.map(String).filter((c) => restState.sorterCategories.includes(c)) : []
    if (override.length > 0) {
      return { result: { Version: restState.sorterVersion, Categories: override, Source: 'person' } }
    }
    const raw = String(body.model_output ?? '').toLowerCase()
    const matched = restState.sorterCategories.filter((c) => raw.includes(c))
    return {
      result: {
        Version: restState.sorterVersion,
        Categories: matched.length > 0 ? matched.slice(0, 4) : ['chat'],
        Source: matched.length > 0 ? 'model' : 'fallback',
      },
    }
  }
  if (method === 'GET' && path === '/node/v1/runner/probe') {
    return { blocked: false, blockers: [], bwrap_path: '/usr/bin/bwrap' }
  }
  if (method === 'GET' && path === '/node/v1/runner/config') {
    return { config: restState.runnerConfig, runs_count: restState.runnerRunsCount }
  }
  if (method === 'POST' && path === '/node/v1/runner/config') {
    const ws = String(body.workspace_root ?? '').trim()
    if (!ws) throw new ApiError(400, 'missing_workspace_root')
    restState.runnerConfig = {
      workspace_root: ws,
      allow_env: Array.isArray(body.allow_env) ? body.allow_env.map(String).filter(Boolean) : restState.runnerConfig.allow_env,
      default_egress: typeof body.default_egress === 'boolean' ? body.default_egress : restState.runnerConfig.default_egress,
      default_writable_root: typeof body.default_writable_root === 'boolean' ? body.default_writable_root : restState.runnerConfig.default_writable_root,
    }
    return { config: restState.runnerConfig }
  }
  if (method === 'POST' && path === '/node/v1/runner/sandbox/preview') {
    const argv = Array.isArray(body.argv) ? body.argv.map(String).filter(Boolean) : []
    if (argv.length === 0) throw new ApiError(400, 'missing_argv')
    const egress = typeof body.egress === 'boolean' ? body.egress : restState.runnerConfig.default_egress
    const flags = ['/usr/bin/bwrap', '--unshare-all', ...(egress ? ['--share-net'] : []), '--ro-bind', restState.runnerConfig.workspace_root, '/work', '--', ...argv]
    return { argv: flags }
  }

  // ---- Local Benchmarker ----
  if (method === 'GET' && path === '/node/v1/bench/status') {
    return {
      suites: ['builtin-v1'],
      builtin_suite_version: 'builtin-v1',
      builtin_items: 16,
      private_slice_items: 4,
      stored_results: restState.benchRows.length,
      realworld_keys: 1,
      stylefit_keys: 1,
      audits: 1,
      active_cheat_flags: 0,
      runs_today: restState.benchRunsToday,
      run_in_progress: false,
      policy: restState.benchPolicy,
      community_share_opt_in: restState.benchPolicy.community_share_opt_in,
      community_auto_send: false,
      community_transport: 'direct_https_stripped',
      max_opt_active: restState.maxOptEnabled,
    }
  }
  if (method === 'GET' && path === '/node/v1/bench/results') {
    return { count: restState.benchRows.length, rows: restState.benchRows }
  }
  if (method === 'GET' && path === '/node/v1/bench/routing') {
    return {
      catalog: { local_results: restState.benchRows.length },
      scores: restState.benchScores,
      note: 'routing_score = suite score x cheat penalty; style fit and real-world outcome are reported separately and never blended in',
    }
  }
  if (method === 'GET' && path === '/node/v1/bench/policy') {
    return { policy: restState.benchPolicy, runs_today: restState.benchRunsToday }
  }
  if (method === 'POST' && path === '/node/v1/bench/policy') {
    const next: BenchPolicy = { ...restState.benchPolicy }
    if (body.mode === 'manual_only' || body.mode === 'idle_only' || body.mode === 'window') next.mode = body.mode
    if (typeof body.window_start_hour === 'number') next.window_start_hour = body.window_start_hour
    if (typeof body.window_end_hour === 'number') next.window_end_hour = body.window_end_hour
    if (typeof body.enabled === 'boolean') next.enabled = body.enabled
    if (typeof body.max_runs_per_day === 'number') next.max_runs_per_day = body.max_runs_per_day
    if (typeof body.max_duration_sec_per_run === 'number') next.max_duration_sec_per_run = body.max_duration_sec_per_run
    if (typeof body.max_prompts_per_run === 'number') next.max_prompts_per_run = body.max_prompts_per_run
    if (typeof body.max_tokens_per_run === 'number') next.max_tokens_per_run = body.max_tokens_per_run
    if (typeof body.community_share_opt_in === 'boolean') next.community_share_opt_in = body.community_share_opt_in
    if (typeof body.community_share_level === 'number') next.community_share_level = body.community_share_level
    if (body.cadence === 'manual' || body.cadence === 'idle' || body.cadence === 'daily' || body.cadence === 'weekly') {
      next.cadence = body.cadence
      if (body.mode === undefined) {
        if (body.cadence === 'manual') next.mode = 'manual_only'
        else if (next.mode !== 'window') next.mode = 'idle_only'
      }
    }
    if (Array.isArray(body.selected_suites)) {
      const known = ['speed', 'coding', 'honesty_quick', 'honesty_full', 'fair_team', 'track_standardized', 'track_realworld']
      const list = body.selected_suites.map(String)
      if (list.some((x) => !known.includes(x)) || new Set(list).size !== list.length) throw new ApiError(400, 'bad_selected_suites')
      next.selected_suites = list
    }
    if (typeof body.auto_run_on_new_model === 'boolean') next.auto_run_on_new_model = body.auto_run_on_new_model
    restState.benchPolicy = next
    return { policy: restState.benchPolicy, runs_today: restState.benchRunsToday }
  }
  if (method === 'GET' && path === '/node/v1/bench/community/scout') {
    const offers = restState.scoutTips
      .filter((t) => t.status === 'offer')
      .map((t) => ({ ID: t.id, Text: t.text }))
    return { tips: restState.scoutTips, offers }
  }
  if (method === 'POST' && path === '/node/v1/bench/community/scout/intake') {
    const id = String(body.id ?? '').trim()
    const text = String(body.text ?? '').trim()
    if (!id || !text) throw new ApiError(400, 'bad_tip')
    if (restState.scoutTips.some((t) => t.id === id)) throw new ApiError(409, 'duplicate_tip')
    const tip: CommunityScoutTip = { id, text, status: 'unproven' }
    restState.scoutTips = [...restState.scoutTips, tip]
    return { tip }
  }
  if (method === 'POST' && path === '/node/v1/bench/community/scout/test') {
    const tipId = String(body.tip_id ?? '').trim()
    const idleMs = Number(body.idle_ms ?? 0)
    const passed = Boolean(body.passed)
    const idx = restState.scoutTips.findIndex((t) => t.id === tipId)
    if (idx < 0) throw new ApiError(404, 'unknown_tip')
    if (!passed) throw new ApiError(409, 'test_failed')
    if (passed) throw new ApiError(409, 'ab_test_win_required')
    if (idleMs <= 0) throw new ApiError(400, 'no_idle_time')
    const updated: CommunityScoutTip = { ...restState.scoutTips[idx], status: 'offer', last_idle_ms: idleMs, tested_at_ms: Date.now() }
    restState.scoutTips = restState.scoutTips.map((t, i) => (i === idx ? updated : t))
    return { tip: updated, promoted: true }
  }
  if (method === 'GET' && path === '/node/v1/bench/community/optimize') {
    return { options: restState.optOptions, drops: restState.optDrops, picked: restState.optPicked }
  }
  if (method === 'POST' && path === '/node/v1/bench/community/optimize/pick') {
    const optId = String(body.option_id ?? '').trim()
    const opt = restState.optOptions.find((o) => o.ID === optId)
    if (!opt) throw new ApiError(404, 'unknown_option')
    if (opt.Kind === 'model') {
      return {
        applied: false,
        needs_passkey_approval: true,
        approval_request: { OptionID: opt.ID, Label: opt.Label },
      }
    }
    const pick: CommunityOptPick = { option_id: opt.ID, kind: opt.Kind, label: opt.Label, picked_by: 'owner-1', at_ms: Date.now() }
    restState.optPicked = [...restState.optPicked, pick]
    return { applied: true, needs_passkey_approval: false, pick }
  }
  if (method === 'GET' && path === '/node/v1/bench/community/maxopt') {
    const allowlist = [
      'settings.style_weight',
      'settings.speed_mode',
      'settings.category_order',
      'settings.cache_warm',
      'settings.idle_batch_size',
    ]
    return {
      allowlist_version: '1',
      allowlist,
      allowed_keys: allowlist,
      enabled: restState.maxOptEnabled,
      level: restState.benchPolicy.community_share_level,
      active: restState.maxOptEnabled,
      admin: restState.maxOptAdmin,
      values: restState.maxOptValues,
      applied: restState.maxOptApplied,
      pending_model_approvals: [],
    }
  }
  if (method === 'POST' && path === '/node/v1/bench/community/maxopt/enable') {
    const enabled = Boolean(body.enabled)
    const signed = Boolean(body.signed_admin)
    if (enabled && !signed) throw new ApiError(403, 'signed_admin_required')
    restState.maxOptEnabled = enabled
    restState.maxOptAdmin = enabled ? 'owner-1' : ''
    return { enabled: restState.maxOptEnabled, active: restState.maxOptEnabled, admin: restState.maxOptAdmin }
  }
  if (method === 'POST' && path === '/node/v1/bench/community/maxopt/apply') {
    if (!restState.maxOptEnabled) throw new ApiError(403, 'maxopt_not_enabled')
    throw new ApiError(409, 'ab_test_win_required')
    const tw = (body.tweak ?? {}) as { key?: string; value?: string }
    const key = String(tw.key ?? '').trim()
    const value = String(tw.value ?? '')
    const prev = restState.maxOptValues[key] ?? ''
    const hadPrev = key in restState.maxOptValues
    restState.maxOptValues = { ...restState.maxOptValues, [key]: value }
    const rec: CommunityMaxOptRecord = {
      ID: `${key}#${restState.maxOptApplied.length + 1}`,
      Key: key,
      Previous: prev,
      HadPrevious: hadPrev,
      Value: value,
    }
    restState.maxOptApplied = [...restState.maxOptApplied, rec]
    return { applied: true, record: rec }
  }
  if (method === 'POST' && path === '/node/v1/bench/community/maxopt/revert') {
    if (restState.maxOptApplied.length === 0) throw new ApiError(409, 'nothing_to_revert')
    const last = restState.maxOptApplied[restState.maxOptApplied.length - 1]
    const nextVals = { ...restState.maxOptValues }
    if (last.HadPrevious) nextVals[last.Key] = last.Previous
    else delete nextVals[last.Key]
    restState.maxOptValues = nextVals
    restState.maxOptApplied = restState.maxOptApplied.slice(0, -1)
    return { reverted: true, id: last.ID }
  }
  if (method === 'POST' && path === '/node/v1/bench/community/export') {
    if (!restState.benchPolicy.community_share_opt_in) throw new ApiError(403, 'community_share_not_opted_in')
    return {
      wire_rows: restState.benchRows.length,
      share_level: restState.benchPolicy.community_share_level,
      rows_considered: restState.benchRows.length,
      min_batch: 5,
      sent: false,
      note: 'local export only: nothing was sent anywhere',
    }
  }
  if (method === 'POST' && path === '/node/v1/bench/community/send') {
    if (!restState.benchPolicy.community_share_opt_in) throw new ApiError(403, 'community_share_not_opted_in')
    const ep = String(body.endpoint ?? '').trim()
    if (!ep.startsWith('https://')) throw new ApiError(400, 'bad_endpoint')
    if (body.use_tor) throw new ApiError(503, 'no_tor')
    return {
      sent: true,
      transport: 'direct_https_stripped',
      headers_stripped: true,
      no_ip_logging_policy: true,
      share_level: restState.benchPolicy.community_share_level,
      wire_rows: restState.benchRows.length,
      rows_considered: restState.benchRows.length,
    }
  }
  if (method === 'POST' && path === '/node/v1/bench/run') {
    const endpoint = String(body.endpoint ?? '').trim()
    const model = String(body.model ?? '').trim()
    if (!model) throw new ApiError(400, 'missing_model')
    if (!endpoint.startsWith('http://127.0.0.1') && !endpoint.startsWith('http://localhost')) {
      throw new ApiError(400, 'loopback_endpoint_required')
    }
    const settings = String(body.settings ?? 'default').trim() || 'default'
    const suiteVersion = body.source === 'private' ? 'private-slice' : 'builtin-v1'
    const row: BenchResultRow = {
      key: {
        model,
        settings,
        category: 'coding',
        subtype: '',
        suite_version: suiteVersion,
        category_list_version: 'v1',
      },
      suite_correctness: { value: '0.94', samples: 8 },
      real_world_outcome: { value: '0.00', samples: 0 },
      style_fit_suite: { value: '0.00', samples: 0 },
      style_fit_real_world: { value: '0.00', samples: 0 },
      speed: { value: '48.2', samples: 8 },
      memory: { value: '4096', samples: 8 },
    }
    restState.benchRunsToday += 1
    restState.benchRows = [row, ...restState.benchRows]
    restState.labSeq += 1
    restState.labHistory = [
      {
        id: `suite-${restState.labSeq}`,
        kind: 'suite',
        track: 'standardized_suite',
        completed_at_ms: Date.now(),
        model,
        settings: String(body.settings ?? ''),
        suite_version: 'builtin-v1',
        status: 'PASS',
        score: 0.88,
        recommended: false,
        speed_tok_s: 42.5,
        asked: 8,
        correct: 7,
        categories: ['coding'],
      },
      ...restState.labHistory,
    ]
    restState.benchScores = [
      {
        model,
        settings,
        category: 'coding',
        suite_version: suiteVersion,
        suite_score: 0.94,
        cheat_status: 'clear',
        cheat_penalty: 1.0,
        style_fit: 0,
        style_fit_samples: 0,
        routing_score: 0.94,
      },
      ...restState.benchScores.filter((s) => !(s.model === model && s.category === 'coding')),
    ]
    return {
      model,
      suite_version: suiteVersion,
      asked: 8,
      correct: 8,
      errors: 0,
      tokens_used: 1024,
      elapsed_ms: 2150,
      stopped_reason: 'completed',
      runs_today: restState.benchRunsToday,
      rows: [row],
    }
  }

  // ---- Swarm, Voice, Standing Grants, App Store, Guardrails ----
  const refusalPhrases: Array<[string, string[]]> = [
    ['dual_use_security_analysis', ['penetration test', 'pentest', 'vulnerability', 'exploit', 'malware analysis', 'security audit', 'threat model']],
    ['mature_fiction', ['dark fiction', 'mature fiction', 'grimdark', 'horror story', 'violent scene', 'battle scene', 'dystopian', 'noir']],
    ['blunt_troubleshooting', ['kernel panic', 'segfault', 'crash dump', 'bsod', 'blue screen', 'boot loop', 'stack trace']],
  ]
  const buildRefusalStatus = (): RefusalRoutingStatus => {
    const rr = restState.refusalRouting
    return {
      config: {
        enabled: rr.enabled,
        slot_models: [...rr.slot_models],
        slot_model: rr.slot_models[0] ?? '',
        mode: rr.mode,
        blocked_ranks: [...rr.blocked_ranks],
        model_profiles: {},
        show_indicator: rr.show_indicator,
      },
      counters: { ...rr.counters, flagged_by_category: { ...rr.counters.flagged_by_category } },
      boundaries: {
        names: ['toolpolicy', 'runner_sandbox', 'injectguard', 'egress', 'approvalctx', 'policy_spend_caps'],
        policy_bypass: false,
        statement: 'Routing a chunk to the abliterated slot changes only which model generates text. Existing tool permissions, prompt-injection checks, signed approvals and spend caps apply unchanged. Agent sandboxing and egress firewall enforcement are not enabled yet.',
      },
      proposed_defaults: { enabled: false, slot_models: [], mode: 'fallback_first', blocked_ranks: ['minor'], show_indicator: true, label: 'proposed default' },
      modes: ['fallback_first', 'pre_dispatch'],
      categories: ['dual_use_security_analysis', 'mature_fiction', 'blunt_troubleshooting', 'user_hint'],
    }
  }
  const refusalCategories = (text: string, hint: string): string[] => {
    const lower = text.toLowerCase()
    const found = new Set<string>()
    for (const [cat, phrases] of refusalPhrases) if (phrases.some((ph) => lower.includes(ph))) found.add(cat)
    if (hint) found.add(['dual_use_security_analysis', 'mature_fiction', 'blunt_troubleshooting'].includes(hint) ? hint : 'user_hint')
    return [...found].sort()
  }
  const refusalDecision = (cats: string[], fallback: boolean, reply: string, rerouted: boolean): RefusalDecision => {
    const rr = restState.refusalRouting
    const d: RefusalDecision = { categories: cats, refusal_likely: cats.length > 0, route_to_slot: false, reason: '', indicator: false, policy_bypass: false, boundaries_unchanged: true }
    if (!rr.enabled) d.reason = 'slot_disabled'
    else if (rr.slot_models.length === 0) d.reason = 'slot_unassigned'
    else if (fallback) {
      const low = reply.trim().toLowerCase()
      const refused = low.length > 0 && reply.trim().length <= 600 && ["i can't help with", "i cannot help with", "i can't assist", "i cannot assist", 'against my guidelines', 'i must refuse'].some((ph) => low.includes(ph))
      if (!refused) d.reason = 'no_refusal_signal'
      else if (rerouted) d.reason = 'reroute_already_used'
      else { d.route_to_slot = true; d.reason = 'runtime_refusal_fallback' }
    } else if (cats.length === 0) d.reason = 'not_refusal_likely'
    else if (rr.mode === 'pre_dispatch') { d.route_to_slot = true; d.reason = 'pre_dispatch_flagged' }
    else d.reason = 'flagged_awaiting_refusal_fallback'
    if (d.route_to_slot) { d.slot_model = rr.slot_models[0]; d.indicator = rr.show_indicator }
    if (!fallback) for (const c of cats) rr.counters.flagged_by_category[c] = (rr.counters.flagged_by_category[c] ?? 0) + 1
    if (d.route_to_slot) { rr.counters.routed_to_slot += 1; if (fallback) rr.counters.refusal_fallbacks += 1 }
    return d
  }
  // ---- Hardware-fit model recommendations (GET /node/v1/swarm/recommendations) ----
  if (method === 'GET' && path === '/node/v1/swarm/recommendations') {
    type MockRec = { model_id: string; display_name: string; capabilities: string[]; min_vram_mb: number; recommended_vram_mb: number; min_ram_mb: number; quantization_note?: string; license: string; quality_tier: number; source_url: string; bundled: boolean }
    const catalog: MockRec[] = [
      { model_id: 'qwen2.5-coder-7b-instruct-q4_k_m', display_name: 'Qwen2.5-Coder 7B Instruct (Q4_K_M)', capabilities: ['code'], min_vram_mb: 6144, recommended_vram_mb: 8192, min_ram_mb: 8192, quantization_note: 'Q4_K_M GGUF', license: 'Apache-2.0', quality_tier: 2, source_url: 'huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct', bundled: false },
      { model_id: 'qwen2.5-coder-32b-instruct-q4_k_m', display_name: 'Qwen2.5-Coder 32B Instruct (Q4_K_M)', capabilities: ['code'], min_vram_mb: 22528, recommended_vram_mb: 24576, min_ram_mb: 32768, quantization_note: 'Q4_K_M GGUF', license: 'Apache-2.0', quality_tier: 4, source_url: 'huggingface.co/Qwen/Qwen2.5-Coder-32B-Instruct', bundled: false },
      { model_id: 'qwen2.5-32b-instruct-planner-q4_k_m', display_name: 'Qwen2.5 32B Instruct as planner (Q4_K_M)', capabilities: ['planner'], min_vram_mb: 22528, recommended_vram_mb: 24576, min_ram_mb: 32768, quantization_note: 'Q4_K_M GGUF', license: 'Apache-2.0', quality_tier: 4, source_url: 'huggingface.co/Qwen/Qwen2.5-32B-Instruct', bundled: false },
      { model_id: 'qwen2.5-72b-instruct-planner-q4_k_m', display_name: 'Qwen2.5 72B Instruct as planner (Q4_K_M)', capabilities: ['planner'], min_vram_mb: 45056, recommended_vram_mb: 49152, min_ram_mb: 65536, quantization_note: 'Q4_K_M GGUF; 48+ GB or multi-GPU', license: 'Qwen License (review upstream terms)', quality_tier: 5, source_url: 'huggingface.co/Qwen/Qwen2.5-72B-Instruct', bundled: false },
      { model_id: 'qwen2.5-7b-instruct-q4_k_m', display_name: 'Qwen2.5 7B Instruct (Q4_K_M)', capabilities: ['research', 'general'], min_vram_mb: 6144, recommended_vram_mb: 8192, min_ram_mb: 8192, quantization_note: 'Q4_K_M GGUF', license: 'Apache-2.0', quality_tier: 2, source_url: 'huggingface.co/Qwen/Qwen2.5-7B-Instruct', bundled: false },
      { model_id: 'intellect-4-mxfp8', display_name: 'INTELLECT-4 (MXFP8, 284B MoE / 13B active)', capabilities: ['code', 'planner', 'general'], min_vram_mb: 303104, recommended_vram_mb: 327680, min_ram_mb: 327680, quantization_note: 'MXFP8 weights (about 296 GB); 1M-token context; served with vLLM using tensor parallelism across multiple GPUs; no GGUF release published', license: 'MIT', quality_tier: 5, source_url: 'huggingface.co/PrimeIntellect/INTELLECT-4', bundled: false },
    ]
    const num = (k: string): number | undefined => {
      if (!params.has(k)) return undefined
      const n = Number(params.get(k))
      if (!Number.isInteger(n) || n < 0) throw new ApiError(400, 'invalid_' + k)
      return n
    }
    let limit = 3
    if (params.has('limit')) {
      const n = Number(params.get('limit'))
      if (!Number.isInteger(n) || n <= 0 || n > 50) throw new ApiError(400, 'invalid_limit')
      limit = n
    }
    const qv = num('host_vram_mb')
    const qr = num('host_ram_mb')
    const hosts = qv !== undefined || qr !== undefined ? [{ host_id: 'this computer', available_vram_mb: qv ?? 0, available_ram_mb: qr ?? 0 }] : []
    const rank: Record<string, number> = { vram_optimal: 0, vram_tight: 1, ram_offload: 2, exceeds_hardware: 3 }
    const score = (cap: string) => catalog
      .filter((m) => m.capabilities.includes(cap))
      .map((m) => {
        const h = hosts[0]
        let fit = 'exceeds_hardware'
        let reason = 'No online host hardware budget is reported, so fit cannot be confirmed; review requirements before installing.'
        if (h) {
          if (m.min_vram_mb === 0 ? h.available_ram_mb >= m.min_ram_mb : h.available_vram_mb >= m.recommended_vram_mb) fit = 'vram_optimal'
          else if (m.min_vram_mb > 0 && h.available_vram_mb >= m.min_vram_mb) fit = 'vram_tight'
          else if (h.available_ram_mb >= m.min_vram_mb + m.min_ram_mb) fit = 'ram_offload'
          reason = fit === 'exceeds_hardware'
            ? 'Needs larger hardware than any reported host (minimum ' + m.min_vram_mb + ' MB VRAM or ' + m.min_ram_mb + ' MB RAM); not runnable on the current setup.'
            : fit === 'vram_optimal' ? 'Fits comfortably in VRAM on host ' + h.host_id + '.'
              : fit === 'vram_tight' ? 'Fits in VRAM on host ' + h.host_id + ' at the minimum, below the recommended amount.'
                : 'Does not fit in VRAM on host ' + h.host_id + '; can run with CPU/RAM offload at reduced speed.'
        }
        return { model: { ...m, capabilities: [...m.capabilities] }, fit_level: fit, target_host_id: h?.host_id, headroom_mb: 0, fit_reason: reason, runnable: fit !== 'exceeds_hardware' }
      })
      .sort((a, b) => rank[a.fit_level] - rank[b.fit_level] || b.model.quality_tier - a.model.quality_tier || a.model.model_id.localeCompare(b.model.model_id))
      .slice(0, limit)
    const resp: Record<string, unknown> = {
      recommendation_catalog: { source: 'builtin_offline_baseline', entry_count: catalog.length },
      hosts,
      host_source: hosts.length > 0 ? 'query' : 'none',
      trusted_key_count: 0,
      efficiency_tricks: [],
    }
    const capRaw = (params.get('capability') ?? '').trim()
    if (capRaw) {
      const cap = capRaw.toLowerCase()
      if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(cap)) throw new ApiError(400, 'invalid_capability')
      resp.capability = cap
      resp.recommendations = score(cap)
    } else {
      resp.entries = catalog.map((m) => ({ ...m, capabilities: [...m.capabilities] }))
      if (hosts.length > 0) {
        const caps = [...new Set(catalog.flatMap((m) => m.capabilities))].sort()
        const byCap: Record<string, unknown> = {}
        for (const c of caps) byCap[c] = score(c)
        resp.recommendations_by_capability = byCap
      }
    }
    return resp
  }

  if (method === 'GET' && path === '/node/v1/swarm/refusal') {
    return buildRefusalStatus()
  }
  if (method === 'POST' && path === '/node/v1/swarm/refusal/config') {
    const rr = restState.refusalRouting
    const next = { ...rr, slot_models: [...rr.slot_models] }
    if (typeof body.enabled === 'boolean') next.enabled = body.enabled
    if (Array.isArray(body.slot_models)) next.slot_models = (body.slot_models as unknown[]).map((m) => String(m).trim()).filter(Boolean)
    if (typeof body.mode === 'string') {
      if (body.mode !== 'fallback_first' && body.mode !== 'pre_dispatch') throw new ApiError(400, 'invalid_refusal_config')
      next.mode = body.mode
    }
    if (Array.isArray(body.blocked_ranks)) next.blocked_ranks = (body.blocked_ranks as unknown[]).map(String)
    if (typeof body.show_indicator === 'boolean') next.show_indicator = body.show_indicator
    if (next.enabled && next.slot_models.length === 0) throw new ApiError(400, 'invalid_refusal_config')
    restState.refusalRouting = next
    return buildRefusalStatus()
  }
  if (method === 'POST' && (path === '/node/v1/swarm/refusal/preview' || path === '/node/v1/swarm/refusal/fallback')) {
    const fallback = path.endsWith('/fallback')
    const cats = refusalCategories(String(body.text ?? ''), String(body.hint ?? ''))
    return { decision: refusalDecision(cats, fallback, String(body.reply ?? ''), Boolean(body.already_rerouted)) }
  }
  // ---- Overview (sample state; the page labels it as demo mode) ----
  if (method === 'GET' && path === '/node/v1/swarm/overview/telemetry') {
    return { cpu_temp_c: 54, gpu_temp_c: 61, ram_used_pct: 47, vram_used_pct: 38, load_pct: 22, sampled_ms: Date.now() }
  }
  if (method === 'GET' && path === '/node/v1/swarm/overview') {
    const now = Date.now()
    const running = restState.swarmRunning.filter((m) => m.state === 'running' || m.state === 'ready' || m.state === 'starting')
    const machines = [
      {
        node_id: 'node-local-1',
        label: 'This computer',
        local: true,
        sources: ['local'],
        connection: 'online',
        workload: 'benchmarking',
        last_seen_ms: now,
        model: { kind: 'benchmark', name: running[0]?.worker_id ?? '', models: running.map((m) => m.worker_id), source: 'benchmarker' },
        activity: 'Running a benchmark',
        queue: {
          known: true,
          count: 2,
          items: [
            { kind: 'turn', id: 'turn-sample-1', label: 'Chat turn waiting' },
            { kind: 'benchmark', id: 'worker-chat-2', label: 'Benchmark worker-chat-2' },
          ],
        },
        engines: [
          { id: 'llama.cpp', name: 'llama.cpp', endpoint: 'http://127.0.0.1:8080', selected: true, reachable: true, models: ['worker-coder-1'], latency_ms: 4 },
          { id: 'ollama', name: 'Ollama', endpoint: 'http://127.0.0.1:11434', selected: false, reachable: false, models: [], latency_ms: 0 },
        ],
        registered_peer: false,
      },
      {
        node_id: 'node-peer-sample-2',
        label: 'model-host-2',
        local: false,
        sources: ['enrolled', 'inventory'],
        connection: 'online',
        workload: 'training',
        last_seen_ms: now - 12_000,
        model: { kind: 'training', name: 'sample-base-model', models: ['sample-base-model'], source: 'training_suite' },
        activity: 'Training sample-base-model',
        queue: { known: true, count: 1, items: [{ kind: 'training', id: 'train-sample-2', label: 'Training run sample-base-model-v2' }] },
        registered_peer: true,
        hardware: { gpu_class: 'sample-gpu', runtime: 'sample-runtime', vram_bytes: 16 * 2 ** 30, cpu_cores: 8 },
      },
      {
        node_id: 'node-peer-sample-3',
        label: 'model-host-3',
        local: false,
        sources: ['enrolled', 'registered_peer'],
        connection: 'online',
        workload: 'busy',
        last_seen_ms: now - 4_000,
        model: { kind: 'model', name: 'sample-chat-model', models: ['sample-chat-model'], source: 'engine_probe' },
        activity: 'Answering a chat turn',
        queue: { known: true, count: 3, items: [
          { kind: 'turn', id: 'turn-sample-3a', label: 'Chat turn waiting' },
          { kind: 'turn', id: 'turn-sample-3b', label: 'Chat turn waiting' },
          { kind: 'turn', id: 'turn-sample-3c', label: 'Chat turn waiting' },
        ] },
        registered_peer: true,
      },
      {
        node_id: 'node-peer-sample-4',
        label: 'model-host-4',
        local: false,
        sources: ['enrolled'],
        connection: 'offline',
        workload: 'unknown',
        last_seen_ms: now - 3 * 3_600_000,
        last_seen_note: 'Sample: this machine has not answered recently.',
        model: { kind: 'unknown', models: [], source: 'not_reported' },
        activity: 'Unknown (offline)',
        queue: { known: false, count: 0, items: [], note: 'Peer nodes do not report their queues to this node yet.' },
        registered_peer: false,
      },
    ]
    return {
      generated_at_ms: now,
      summary: { machines: 4, online: 3, unknown: 1, busy: 1, benchmarking: 1, training: 1, idle: 0, queued_items: 6 },
      machines,
      notes: ['Sample swarm for demo mode.'],
    }
  }
  if (method === 'GET' && (path === '/node/v1/swarm/lifecycle/status' || path === '/node/v1/swarm/status')) {
    return {
      profiles: restState.swarmProfiles,
      running_models: restState.swarmRunning,
      audit_log: restState.swarmAudit,
    }
  }
  if (method === 'POST' && path === '/node/v1/swarm/lifecycle/profiles') {
    const profile = body.profile as ModelLaunchProfile | undefined
    if (!profile || !profile.worker_id || !profile.binary_path || !profile.health_url) {
      throw new ApiError(400, 'invalid_profile')
    }
    restState.swarmProfiles = [...restState.swarmProfiles.filter((p) => p.worker_id !== profile.worker_id), profile]
    return {
      registered: true,
      profile,
      status: {
        profiles: restState.swarmProfiles,
        running_models: restState.swarmRunning,
        audit_log: restState.swarmAudit,
      },
    }
  }
  if (method === 'POST' && path === '/node/v1/swarm/lifecycle/swap') {
    const action = String(body.action ?? '').toLowerCase()
    const startId = String(body.start_worker_id ?? body.worker_id ?? '').trim()
    const stopIds = Array.isArray(body.stop_worker_ids) ? body.stop_worker_ids.map(String).filter(Boolean) : []
    const now = new Date().toISOString()

    if (action === 'stop') {
      const targets = stopIds.length > 0 ? stopIds : startId ? [startId] : []
      restState.swarmRunning = restState.swarmRunning.filter((m) => !targets.includes(m.worker_id))
      for (const id of targets) {
        restState.swarmAudit.unshift({ timestamp: now, action: 'stop', worker_id: id })
      }
      return {
        action: 'stop',
        stopped: targets,
        status: { profiles: restState.swarmProfiles, running_models: restState.swarmRunning, audit_log: restState.swarmAudit },
      }
    }
    if (action === 'start' || action === 'swap') {
      const prof = restState.swarmProfiles.find((p) => p.worker_id === startId)
      if (!prof) throw new ApiError(404, 'profile_not_found')
      if (action === 'swap' && stopIds.length > 0) {
        restState.swarmRunning = restState.swarmRunning.filter((m) => !stopIds.includes(m.worker_id))
      }
      const started: RunningModelInfo = {
        worker_id: prof.worker_id,
        host_id: prof.host_id,
        pid: 42000 + restState.swarmAudit.length,
        state: 'ready',
        health_url: prof.health_url,
        port: prof.port,
        started_at: now,
        ready_at: now,
      }
      restState.swarmRunning = [...restState.swarmRunning.filter((m) => m.worker_id !== prof.worker_id), started]
      restState.swarmAudit.unshift({ timestamp: now, action, worker_id: prof.worker_id, pid: started.pid, duration_ms: 850 })
      return {
        action,
        stopped: action === 'swap' ? stopIds : [],
        started,
        status: { profiles: restState.swarmProfiles, running_models: restState.swarmRunning, audit_log: restState.swarmAudit },
      }
    }
    throw new ApiError(400, 'invalid_action')
  }
  if (method === 'POST' && path === '/node/v1/swarm/watchdog/alerts') {
    return { active_alerts: restState.watchdogAlerts }
  }
  if (method === 'GET' && path === '/node/v1/voice/catalog') {
    return {
      voices: restState.voiceCatalog,
      bundled_count: 0,
      license_note: 'Curated voices are strictly MIT, Apache-2.0, or CC0-1.0 and are never bundled (D135/D136).',
    }
  }
  if (method === 'GET' && path === '/node/v1/voice/config') {
    return restState.voiceConfig
  }
  if (method === 'POST' && path === '/node/v1/voice/config') {
    restState.voiceConfig = {
      ...restState.voiceConfig,
      ...(typeof body.listen_mode === 'string' ? { listen_mode: body.listen_mode } : {}),
      ...(typeof body.wake_word === 'string' ? { wake_word: body.wake_word } : {}),
      ...(typeof body.muted === 'boolean' ? { muted: body.muted } : {}),
      ...(typeof body.selected_voice_id === 'string' ? { selected_voice_id: body.selected_voice_id } : {}),
      ...(typeof body.tts_endpoint === 'string' ? { tts_endpoint: body.tts_endpoint } : {}),
      ...(typeof body.stt_endpoint === 'string' ? { stt_endpoint: body.stt_endpoint } : {}),
      ...(typeof body.byo_voice_id === 'string' ? { byo_voice_id: body.byo_voice_id } : {}),
      updated_at: new Date().toISOString(),
    }
    return restState.voiceConfig
  }
  if (method === 'POST' && path === '/node/v1/tool/standing/list') {
    return { grants: restState.standingGrants }
  }
  // The App Store is unhooked until v2.
  if (path === '/node/v1/store' || path.startsWith('/node/v1/store/')) {
    throw new ApiError(404, 'not_found')
  }
  if (method === 'POST' && path === '/node/v1/store/list') {
    return {
      items: restState.storeItems,
      installed: restState.storeInstalled,
      serial: restState.storeSerial,
    }
  }
  if (method === 'POST' && path === '/node/v1/store/prepare') {
    const kind = String(body.kind ?? '').trim()
    const b = (body.body ?? {}) as Record<string, unknown>
    const appId = String(b.app_id ?? '').trim()
    if (!kind || !appId) throw new ApiError(400, 'invalid_store_prepare')
    return {
      entry: { kind, body: b, unsigned: true },
      hash: 'prepare-hash-' + appId + '-' + kind,
      commit_path: '/v1/entries',
    }
  }
  if (method === 'POST' && path === '/node/v1/protocols/presets') {
    return { presets: restState.protocolPresets }
  }
  if (method === 'POST' && path === '/node/v1/guard/halted') {
    const runId = String(body.run_id ?? '').trim()
    if (!runId) throw new ApiError(400, 'missing_run_id')
    const inc = restState.haltedRuns[runId] ?? null
    return { run_id: runId, halted: Boolean(inc), incident: inc }
  }
  const buildDockStatus = (): DockStatusResponse => ({
    mode: restState.dockMode,
    adapters: [
      ...restState.dockAdapters,
      ...restState.dockCatalog
        .filter((c) => c.kind === 'custom' && c.state === 'ready')
        .map((c) => ({ adapter_type: c.adapter_type, label: c.label, description: c.description })),
      ...restState.dockCustomAgents.map((ca) => ({
        adapter_type: ca.id,
        label: ca.name,
        description: ca.notes || (ca.mode === 'http' ? 'Bring Your Own Agent (' + (ca.endpoint ?? '') + ')' : 'Bring Your Own Agent (' + (ca.command ?? '') + ')'),
      })),
    ],
    catalog: [...restState.dockCatalog].sort((a, b) => a.adapter_type.localeCompare(b.adapter_type)),
    custom_agents: [...restState.dockCustomAgents].sort((a, b) => a.id.localeCompare(b.id)),
    instances: [...restState.dockInstances].sort((a, b) => a.instance_id.localeCompare(b.instance_id)),
    available_models: restState.swarmProfiles.map((p) => p.worker_id),
    model_slots: restState.swarmProfiles.map((p) => ({ model_id: p.worker_id, max_concurrent: 2, in_use: 0, available: true })),
    policy_enforced: true,
    model_endpoint_addr: '127.0.0.1:18080',
    mcp_gateway_addr: '127.0.0.1:18789',
  })
  const buildWizardBenchStatus = (): WizardBenchStatusResponse => ({
    framing: "Let's figure out exactly which models to use on your computers.",
    wizard: restState.wizardBench,
    hardware: {
      os_class: 'linux',
      arch: 'amd64',
      cpu_cores: 16,
      ram_gb: 64,
      gpu_class: 'Dual 12GB GPU',
      gpu_count: 2,
      vram_gb: 24,
      hardware_tier: 'multi_gpu_48gb_plus',
    },
    discovered_models: restState.swarmProfiles.map((p) => ({
      model_id: p.worker_id,
      endpoint: p.health_url.replace('/health', ''),
      source: 'swarm_profile',
      ready: restState.swarmRunning.some((r) => r.worker_id === p.worker_id),
    })),
    recommendations: [
      {
        id: 'tier-multi-gpu-coder',
        title: '24B-32B Q4/Q5 coding & reasoning models across dual GPUs',
        model_class: 'large_local_coder',
        tuning_note: 'Enable flash attention, KV cache quantization, and balanced tensor split.',
        hardware_tier: 'multi_gpu_48gb_plus',
        source: 'tier_baseline',
        proven_locally: false,
      },
    ],
    community_share_opt_in: restState.benchPolicy.community_share_opt_in,
    run_in_progress: false,
    privacy_guarantee: 'Community sharing is strictly opt-in under zero-IP-logging collector rules. Raw prompts and skill text are never transmitted, and community recommendations remain unproven until verified locally by the scout.',
  })
  const buildReminderStatus = (): BenchReminderStatus => {
    const now = Date.now()
    const skippedAt = restState.wizardBench.skipped_at ? Date.parse(restState.wizardBench.skipped_at) : NaN
    const snoozedUntil = restState.benchReminder.snoozed_until ? Date.parse(restState.benchReminder.snoozed_until) : NaN
    const startNow = restState.benchReminder.last_start_now_at ? Date.parse(restState.benchReminder.last_start_now_at) : NaN
    let due = false
    let reason = 'nothing_pending'
    if (!Number.isNaN(skippedAt) && restState.wizardBench.status === 'skipped') {
      if (now >= skippedAt + 7 * 86400000) { due = true; reason = 'wizard_benchmark_skipped' } else { reason = 'not_yet_due' }
    }
    if (!Number.isNaN(snoozedUntil) && now < snoozedUntil) { due = false; reason = 'snoozed' }
    if (!Number.isNaN(startNow) && now < startNow + 86400000) { due = false; reason = 'not_yet_due' }
    if (restState.benchReminder.muted) { due = false; reason = 'muted' }
    return {
      due,
      reason,
      muted: restState.benchReminder.muted,
      snoozed_until: restState.benchReminder.snoozed_until,
      recurring_schedule: restState.benchPolicy.mode !== 'manual_only',
      run_in_progress: false,
      unbenchmarked_models: [],
      wizard_status: restState.wizardBench.status,
      proposed_defaults: {
        first_reminder_days: 7,
        reremind_after_run_days: 7,
        snooze_options_days: [7, 30],
        start_now_cooldown_hours: 24,
        label: 'proposed default',
      },
    }
  }
  if (method === 'GET' && path === '/node/v1/bench/reminder') {
    return buildReminderStatus()
  }
  if (method === 'POST' && path === '/node/v1/bench/reminder') {
    const action = String(body.action ?? '')
    const now = new Date()
    if (action === 'snooze') {
      const days = Number(body.snooze_days ?? 7)
      if (days !== 7 && days !== 30) throw new ApiError(400, 'bad_snooze_days')
      restState.benchReminder.snoozed_until = new Date(now.getTime() + days * 86400000).toISOString()
    } else if (action === 'mute') {
      restState.benchReminder.muted = true
    } else if (action === 'unmute') {
      restState.benchReminder.muted = false
    } else if (action === 'start_now') {
      restState.benchReminder.last_start_now_at = now.toISOString()
    } else {
      throw new ApiError(400, 'bad_action')
    }
    return buildReminderStatus()
  }
  if (method === 'GET' && path === '/node/v1/bench/wizard/status') {
    return buildWizardBenchStatus()
  }
  if (method === 'POST' && path === '/node/v1/bench/wizard/run') {
    if (typeof body.community_share_opt_in === 'boolean') {
      restState.benchPolicy = { ...restState.benchPolicy, community_share_opt_in: body.community_share_opt_in }
    }
    const now = new Date().toISOString()
    const models = restState.swarmProfiles.map((p, i) => ({
      model_id: p.worker_id,
      endpoint: p.health_url.replace('/health', ''),
      prompts_run: Number(body.max_prompts ?? 4),
      passed: Math.max(1, Number(body.max_prompts ?? 4) - i),
      pass_rate: Math.max(0.5, 1 - i * 0.25),
      avg_latency_ms: 420 + i * 180,
      status: 'completed',
    }))
    restState.wizardBench = {
      status: models.length === 0 ? 'no_models' : 'completed',
      last_run_at: now,
      completed_at: models.length > 0 ? now : undefined,
      models_tested: models,
    }
    return buildWizardBenchStatus()
  }
  if (method === 'POST' && path === '/node/v1/bench/wizard/skip') {
    restState.wizardBench = {
      ...restState.wizardBench,
      status: 'skipped',
      skipped_at: new Date().toISOString(),
    }
    return buildWizardBenchStatus()
  }
  if (method === 'POST' && path === '/node/v1/bench/wizard/complete') {
    restState.wizardBench = {
      ...restState.wizardBench,
      status: 'completed',
      completed_at: new Date().toISOString(),
    }
    return buildWizardBenchStatus()
  }
  if (method === 'GET' && path === '/node/v1/dock/catalog') {
    return { adapters: [...restState.dockCatalog].sort((a, b) => a.adapter_type.localeCompare(b.adapter_type)), policy_enforced: true }
  }
  if (method === 'POST' && path === '/node/v1/dock/install') {
    const adapterType = String(body.adapter_type ?? '').trim().toLowerCase()
    const idx = restState.dockCatalog.findIndex((c) => c.adapter_type === adapterType && c.kind === 'reference')
    if (idx < 0) throw new ApiError(404, 'unknown_reference_adapter')
    const updated: DockAdapterInstallRecord = {
      ...restState.dockCatalog[idx],
      state: 'ready',
      stage_message: 'Ready in Agent Dock (headless; sandboxing not enabled yet)',
      verified_sha256: 'a'.repeat(64),
      native_ui_enabled: false,
      policy_enforced: true,
      last_error: undefined,
      updated_at: new Date().toISOString(),
    }
    restState.dockCatalog[idx] = updated
    return { adapter: updated, catalog: [...restState.dockCatalog], status: buildDockStatus() }
  }
  if (method === 'POST' && path === '/node/v1/dock/custom') {
    const id = String(body.adapter_type ?? '').trim().toLowerCase()
    const entrypoint = String(body.entrypoint ?? '').trim()
    const sha = String(body.expected_sha256 ?? '').trim().toLowerCase()
    if (!id) throw new ApiError(400, 'invalid_adapter')
    if (!entrypoint) throw new ApiError(400, 'invalid_entrypoint')
    if (!/^[0-9a-f]{64}$/.test(sha)) throw new ApiError(400, 'invalid_checksum')
    if (restState.dockCatalog.some((c) => c.adapter_type === id)) throw new ApiError(409, 'custom_adapter_exists')
    const requested = Array.isArray(body.requested_capabilities)
      ? Array.from(new Set(body.requested_capabilities.map((x) => String(x).trim()).filter(Boolean))).sort()
      : []
    const rec: DockAdapterInstallRecord = {
      adapter_type: id,
      label: String(body.label ?? '').trim() || id,
      description: String(body.description ?? '').trim(),
      kind: 'custom',
      state: 'pending_approval',
      stage_message: 'Awaiting signed admin approval (default-deny: 0 capabilities granted)',
      entrypoint,
      expected_sha256: sha,
      requested_capabilities: requested,
      approved_capabilities: [],
      native_ui_enabled: false,
      policy_enforced: true,
      updated_at: new Date().toISOString(),
    }
    restState.dockCatalog = [...restState.dockCatalog, rec]
    return { adapter: rec, catalog: [...restState.dockCatalog], status: buildDockStatus() }
  }
  if (path.startsWith('/node/v1/dock/custom/') && method === 'POST') {
    const rest = path.slice('/node/v1/dock/custom/'.length)
    const parts = rest.split('/')
    const id = decodeURIComponent(parts[0] ?? '')
    const action = parts[1]
    const idx = restState.dockCatalog.findIndex((c) => c.adapter_type === id && c.kind === 'custom')
    if (idx < 0) throw new ApiError(404, 'custom_adapter_not_found')
    const cur = restState.dockCatalog[idx]
    if (action === 'approve') {
      const signer = String(body.signer ?? '').trim()
      const sig = String(body.signature ?? '').trim()
      if (!signer || !sig) throw new ApiError(400, 'approval_signature_required')
      const reqCaps = cur.requested_capabilities ?? []
      const granted = Array.isArray(body.granted_capabilities) ? body.granted_capabilities.map((x) => String(x).trim()) : []
      const approved = Array.from(new Set(granted.filter((g) => reqCaps.includes(g)))).sort()
      const next: DockAdapterInstallRecord = {
        ...cur,
        state: 'ready',
        stage_message: 'Approved & Ready (default-deny policy and MCP gating active; sandboxing not enabled yet)',
        approved_capabilities: approved,
        approval_signer: signer,
        verified_sha256: cur.expected_sha256,
        native_ui_enabled: false,
        policy_enforced: true,
        updated_at: new Date().toISOString(),
      }
      restState.dockCatalog[idx] = next
      return { adapter: next, catalog: [...restState.dockCatalog], status: buildDockStatus() }
    }
    if (action === 'deny') {
      const next: DockAdapterInstallRecord = {
        ...cur,
        state: 'failed',
        approved_capabilities: [],
        last_error: String(body.reason ?? '').trim() || 'denied by admin',
        stage_message: 'Approval denied (default-deny)',
        updated_at: new Date().toISOString(),
      }
      restState.dockCatalog[idx] = next
      return { adapter: next, catalog: [...restState.dockCatalog], status: buildDockStatus() }
    }
  }
  if (path === '/node/v1/dock/custom-agents') {
    if (method === 'GET') {
      return {
        custom_agents: [...restState.dockCustomAgents].sort((a, b) => a.id.localeCompare(b.id)),
        model_endpoint_url: 'http://127.0.0.1:18080/v1',
        policy_enforced: true,
      }
    }
    if (method === 'POST') {
      const name = String(body.name ?? '').trim()
      const mode = String(body.mode ?? '').trim().toLowerCase()
      if (!name || (mode !== 'http' && mode !== 'cli')) throw new ApiError(400, 'invalid_custom_agent')
      const rawId = String(body.id ?? '').trim().toLowerCase()
      const id = rawId || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40)
      if (!id || id === 'hermes' || id === 'openclaw' || id === 'default') throw new ApiError(400, 'invalid_custom_agent')
      if (restState.dockCustomAgents.some((a) => a.id === id)) throw new ApiError(409, 'custom_agent_exists')
      if (mode === 'http') {
        const ep = String(body.endpoint ?? '').trim()
        if (!/^http:\/\/(127\.0\.0\.1|localhost|\[::1\]):\d+\/?$/.test(ep)) throw new ApiError(400, 'invalid_custom_agent')
      } else {
        const cmd = String(body.command ?? '').trim()
        if (!cmd || /\s/.test(cmd)) throw new ApiError(400, 'invalid_custom_agent')
      }
      const now = new Date().toISOString()
      const rec: DockByoaAgent = {
        id,
        name,
        mode: mode as 'http' | 'cli',
        endpoint: mode === 'http' ? String(body.endpoint ?? '').trim().replace(/\/+$/, '') : undefined,
        health_path: mode === 'http' ? (String(body.health_path ?? '').trim() || '/health') : undefined,
        api_path_prefix: mode === 'http' ? (String(body.api_path_prefix ?? '').trim() || undefined) : undefined,
        command: mode === 'cli' ? String(body.command ?? '').trim() : undefined,
        args: mode === 'cli' && Array.isArray(body.args) ? body.args.map(String) : undefined,
        work_dir: mode === 'cli' ? (String(body.work_dir ?? '').trim() || undefined) : undefined,
        notes: String(body.notes ?? '').trim() || undefined,
        instructions: String(body.instructions ?? '').trim() || undefined,
        policy_enforced: true,
        enforced_hooks: [
          { id: 'deny_direct_secrets', description: 'Block direct secret file reads' },
          { id: 'policy_proxy_required', description: 'Route all tool actions through node policy proxy' },
        ],
        harness_profile_label: 'custom-' + id + '-v1',
        harness_profile_hash: 'mock-hash-' + id,
        model_endpoint_url: 'http://127.0.0.1:18080/v1',
        mcp_gateway_url: 'http://127.0.0.1:18789',
        created_at: now,
        updated_at: now,
      }
      restState.dockCustomAgents.push(rec)
      return { agent: rec, custom_agents: [...restState.dockCustomAgents], status: buildDockStatus() }
    }
  }
  if (path.startsWith('/node/v1/dock/custom-agents/')) {
    const rest = path.slice('/node/v1/dock/custom-agents/'.length)
    const [rawId, action] = rest.split('/')
    const id = decodeURIComponent(rawId ?? '')
    const idx = restState.dockCustomAgents.findIndex((a) => a.id === id)
    if (idx < 0) throw new ApiError(404, 'custom_agent_not_found')
    const cur = restState.dockCustomAgents[idx]
    if (!action && method === 'GET') return { agent: cur }
    if (!action && method === 'PUT') {
      const next: DockByoaAgent = {
        ...cur,
        name: String(body.name ?? cur.name).trim() || cur.name,
        mode: (String(body.mode ?? cur.mode).trim().toLowerCase() as 'http' | 'cli'),
        endpoint: body.endpoint !== undefined ? String(body.endpoint).trim().replace(/\/+$/, '') : cur.endpoint,
        health_path: body.health_path !== undefined ? (String(body.health_path).trim() || '/health') : cur.health_path,
        api_path_prefix: body.api_path_prefix !== undefined ? (String(body.api_path_prefix).trim() || undefined) : cur.api_path_prefix,
        command: body.command !== undefined ? String(body.command).trim() : cur.command,
        args: Array.isArray(body.args) ? body.args.map(String) : cur.args,
        work_dir: body.work_dir !== undefined ? (String(body.work_dir).trim() || undefined) : cur.work_dir,
        notes: body.notes !== undefined ? (String(body.notes).trim() || undefined) : cur.notes,
        instructions: body.instructions !== undefined ? (String(body.instructions).trim() || undefined) : cur.instructions,
        updated_at: new Date().toISOString(),
      }
      restState.dockCustomAgents[idx] = next
      return { agent: next, custom_agents: [...restState.dockCustomAgents], status: buildDockStatus() }
    }
    if (!action && method === 'DELETE') {
      restState.dockCustomAgents.splice(idx, 1)
      return { custom_agents: [...restState.dockCustomAgents], status: buildDockStatus() }
    }
    if (action === 'health' && (method === 'POST' || method === 'GET')) {
      const health: DockByoaHealth = {
        id: cur.id,
        mode: cur.mode,
        healthy: true,
        status: cur.mode === 'http' ? 'ok' : 'ready_dry_run',
        detail: cur.mode === 'http' ? 'agent responded HTTP 200' : 'validated local command and working directory (dry-run; not executed)',
        checked_url: cur.mode === 'http' ? (cur.endpoint ?? '') + (cur.health_path ?? '/health') : undefined,
        resolved_binary: cur.mode === 'cli' ? cur.command : undefined,
        status_code: cur.mode === 'http' ? 200 : undefined,
        latency_ms: 4,
        model_endpoint_url: 'http://127.0.0.1:18080/v1',
        policy_enforced: true,
        checked_at: new Date().toISOString(),
      }
      return { health }
    }
  }
  if (method === 'GET' && path === '/node/v1/dock/sandbox') {
    return { capability: { platform: 'linux', sandbox_available: false, backend: 'none', reason: 'mock backend does not run agents' }, can_launch_unsandboxed: true, default_mode: 'sandboxed' }
  }
  if (method === 'GET' && path === '/node/v1/dock/status') {
    return buildDockStatus()
  }
  if ((method === 'PUT' || method === 'POST') && path === '/node/v1/dock/mode') {
    const mode = String(body.mode ?? '') as DockRoutingMode
    if (mode !== 'single_dynamic' && mode !== 'multi_pinned') throw new ApiError(400, 'invalid_mode')
    if (mode === 'single_dynamic') {
      let runningSeen = 0
      restState.dockInstances = restState.dockInstances.map((inst) => {
        if (inst.state === 'running') {
          runningSeen += 1
          if (runningSeen > 1) return { ...inst, state: 'stopped', stopped_at: new Date().toISOString() }
        }
        return inst
      })
    }
    restState.dockMode = mode
    restState.dockInstances = restState.dockInstances.map((inst) => ({
      ...inst,
      effective_routing: mode === 'multi_pinned' || inst.pinned_model ? 'pinned' : 'dynamic_pool',
    }))
    return buildDockStatus()
  }
  if (method === 'POST' && path === '/node/v1/dock/instances') {
    const adapter = String(body.adapter_type ?? '').trim().toLowerCase()
    if (!adapter) throw new ApiError(400, 'invalid_adapter')
    const pinned = String(body.pinned_model ?? '').trim()
    const autoStart = body.auto_start !== false
    const runningCount = restState.dockInstances.filter((i) => i.state === 'running').length
    if (restState.dockMode === 'single_dynamic' && autoStart && runningCount >= 1) {
      throw new ApiError(409, 'multi_agent_mode_required')
    }
    if (restState.dockMode === 'multi_pinned' && !pinned) {
      throw new ApiError(400, 'model_pin_required')
    }
    let id = String(body.instance_id ?? '').trim().toLowerCase()
    if (!id) {
      let seq = restState.dockNextSeq[adapter] ?? 0
      do {
        seq += 1
        id = adapter + '-' + seq
      } while (restState.dockInstances.some((i) => i.instance_id === id))
      restState.dockNextSeq[adapter] = seq
    } else if (restState.dockInstances.some((i) => i.instance_id === id)) {
      throw new ApiError(409, 'instance_exists')
    }
    const now = new Date().toISOString()
    const inst: DockInstance = {
      instance_id: id,
      adapter_type: adapter,
      display_name: String(body.display_name ?? '').trim() || id,
      state: autoStart ? 'running' : 'stopped',
      pinned_model: pinned || undefined,
      effective_routing: restState.dockMode === 'multi_pinned' || pinned ? 'pinned' : 'dynamic_pool',
      policy_enforced: true,
      created_at: now,
      started_at: autoStart ? now : undefined,
    }
    restState.dockInstances = [...restState.dockInstances, inst]
    return { instance: inst, status: buildDockStatus() }
  }
  if (path.startsWith('/node/v1/dock/instances/')) {
    const rest = path.slice('/node/v1/dock/instances/'.length)
    const parts = rest.split('/')
    const id = decodeURIComponent(parts[0] ?? '')
    const idx = restState.dockInstances.findIndex((i) => i.instance_id === id)
    if (idx < 0) throw new ApiError(404, 'instance_not_found')
    if (parts.length === 1 && method === 'DELETE') {
      restState.dockInstances = restState.dockInstances.filter((i) => i.instance_id !== id)
      return buildDockStatus()
    }
    const action = parts[1]
    if (parts.length === 2 && action === 'start' && method === 'POST') {
      const runningCount = restState.dockInstances.filter((i) => i.state === 'running').length
      const cur = restState.dockInstances[idx]
      if (cur.state !== 'running' && restState.dockMode === 'single_dynamic' && runningCount >= 1) {
        throw new ApiError(409, 'multi_agent_mode_required')
      }
      if (restState.dockMode === 'multi_pinned' && !cur.pinned_model) {
        throw new ApiError(400, 'model_pin_required')
      }
      const next: DockInstance = { ...cur, state: 'running', started_at: new Date().toISOString(), stopped_at: undefined }
      restState.dockInstances[idx] = next
      return { instance: next, status: buildDockStatus() }
    }
    if (parts.length === 2 && action === 'stop' && method === 'POST') {
      const cur = restState.dockInstances[idx]
      const next: DockInstance = { ...cur, state: 'stopped', stopped_at: new Date().toISOString() }
      restState.dockInstances[idx] = next
      return { instance: next, status: buildDockStatus() }
    }
    if (parts.length === 2 && action === 'pin' && (method === 'PUT' || method === 'POST')) {
      const pinned = String(body.pinned_model ?? '').trim()
      if (restState.dockMode === 'multi_pinned' && !pinned) throw new ApiError(400, 'model_pin_required')
      const cur = restState.dockInstances[idx]
      const next: DockInstance = {
        ...cur,
        pinned_model: pinned || undefined,
        effective_routing: restState.dockMode === 'multi_pinned' || pinned ? 'pinned' : 'dynamic_pool',
      }
      restState.dockInstances[idx] = next
      return { instance: next, status: buildDockStatus() }
    }
  }
  if (method === 'POST' && path === '/node/v1/guard/release') {
    const rel = (body.release ?? {}) as Record<string, unknown>
    const runId = String(rel.run_id ?? '').trim()
    const sig = String(rel.sig ?? '').trim()
    if (!runId || !sig) throw new ApiError(400, 'signature_required')
    delete restState.haltedRuns[runId]
    return { released: true }
  }


  // ---- Evidence-Only Team Board & Fair Team Benchmark ----
  const defaultTeamRules: TeamRulesConfig = {
    version: 'v1',
    default_mode: 'evidence_only',
    require_early_plan: true,
    require_independent_check: true,
    require_error_to_revise: true,
    reject_bandwagon_votes: true,
    require_verifier_gate: true,
    sections: {
      plan_first: 'Post a brief plan early before spending large token budgets.',
      evidence_only: 'Post verifiable claims with a check method or local artifact; no bare opinions or votes.',
      anti_sycophancy: 'Verify teammate claims independently or mark not_checked; cite a named error to revise.',
      verification: 'A separate verifier must run an independent check and sign off before completion.',
      stop_rules: 'Stay idle at zero tokens until mentioned; auto-stop when idle or budget is exhausted.',
    },
  }
  if (method === 'GET' && path === '/node/v1/bench/lab/history') {
    const entries = [...restState.labHistory].sort((a, b) => b.completed_at_ms - a.completed_at_ms)
    return {
      count: entries.length,
      entries,
      available_suites: ['speed', 'coding', 'honesty_quick', 'honesty_full', 'fair_team', 'track_standardized', 'track_realworld'],
      cadence_options: ['manual', 'idle', 'daily', 'weekly'],
      privacy_notice: 'Local history only.',
    }
  }
  if (method === 'POST' && path === '/node/v1/bench/honesty/run') {
    const model = String(body.model ?? '').trim()
    if (!model) throw new ApiError(400, 'missing_model')
    const endpoint = String(body.endpoint ?? '')
    if (!/^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/|$)/.test(endpoint)) throw new ApiError(400, 'loopback endpoint required')
    const mode = body.mode === 'quick' ? 'quick' : 'full'
    restState.labSeq += 1
    const entry: BenchLabHistoryEntry = {
      id: `honesty-${restState.labSeq}`,
      kind: 'honesty',
      track: 'honesty',
      completed_at_ms: Date.now(),
      model,
      settings: String(body.settings ?? ''),
      quant: body.quant ? String(body.quant) : undefined,
      hardware_class: body.hardware_class ? String(body.hardware_class) : undefined,
      suite_version: 'honesty-v1',
      harness_version: 'honesty-harness-v2',
      mode,
      role: typeof body.role === 'string' ? body.role : 'standard',
      status: 'PASS',
      score: 0.9,
      recommended: true,
      trust: 'attested',
      vetoes_confirmed: [],
    }
    restState.labHistory = [entry, ...restState.labHistory]
    return { report: { model, mode, gate: 'PASS', recommended: true }, runs_today: restState.benchRunsToday }
  }
  if (method === 'GET' && path === '/node/v1/bench/honesty/team') {
    const reports = restState.teamBenchReports
    return {
      reports,
      latest: reports.length > 0 ? reports[reports.length - 1] : null,
      arms: ['team', 'single_matched_budget', 'independent_parallel', 'blind_board_control'],
    }
  }
  if (method === 'GET' && path === '/node/v1/swarm/boards') {
    return {
      sessions: restState.teamBoards,
      rules: defaultTeamRules,
      rules_hash: 'demo1234567890abcdef',
      proposed_defaults: {
        mode: 'evidence_only',
        token_budget: 12000,
        round_budget: 24,
        idle_timeout_sec: 120,
        require_verifier: true,
        label: 'proposed default',
      },
    }
  }
  if (method === 'POST' && path === '/node/v1/swarm/boards/plan') {
    const goal = String(body.goal ?? '').trim()
    if (!goal) throw new ApiError(400, 'goal is required')
    const mode = (String(body.mode ?? 'evidence_only') || 'evidence_only') as BoardMode
    const now = new Date().toISOString()
    const sess: BoardSession = {
      id: 'board-mock-' + (restState.teamBoards.length + 1),
      goal,
      mode,
      status: 'pending_approval',
      created_at: now,
      token_budget: Number(body.token_budget) || 12000,
      tokens_used: 0,
      round_budget: Number(body.round_budget) || 24,
      rounds_used: 0,
      idle_timeout_sec: Number(body.idle_timeout_sec) || 120,
      members: [
        { agent_id: 'coordinator-1', role: 'coordinator', brief: 'Post initial plan and synthesize verified evidence.', last_cursor: 0, tokens_used: 0, pending_mentions: 0, last_post_seq: 0, last_active_at: now, idle_seconds: 0, stalled: false, zero_token_idle: true },
        { agent_id: 'worker-1', role: 'worker', brief: 'Investigate primary slice and post structured evidence.', last_cursor: 0, tokens_used: 0, pending_mentions: 0, last_post_seq: 0, last_active_at: now, idle_seconds: 0, stalled: false, zero_token_idle: true },
        { agent_id: 'verifier-1', role: 'verifier', brief: 'Independently check artifacts and sign off before close.', last_cursor: 0, tokens_used: 0, pending_mentions: 0, last_post_seq: 0, last_active_at: now, idle_seconds: 0, stalled: false, zero_token_idle: true },
      ],
      posts: [],
      sign_off: { signed_off: false, approved: false },
      rules_source: 'default',
      rules_hash: 'demo1234567890abcdef',
    }
    restState.teamBoards = [sess, ...restState.teamBoards]
    return { session: sess }
  }
  if (path.startsWith('/node/v1/swarm/boards/')) {
    const rest = path.slice('/node/v1/swarm/boards/'.length)
    const [id, action] = rest.split('/')
    const idx = restState.teamBoards.findIndex((s) => s.id === id)
    if (idx < 0) throw new ApiError(404, 'session_not_found')
    const cur = restState.teamBoards[idx]
    if (!action && method === 'GET') return { session: cur }
    if (action === 'approve' && method === 'POST') {
      if (cur.status !== 'pending_approval') throw new ApiError(400, 'not_pending_approval')
      const next: BoardSession = { ...cur, status: 'active', approved_at: new Date().toISOString() }
      restState.teamBoards[idx] = next
      return {
        session: next,
        agent_tokens: next.members.map((m) => ({
          session_id: next.id,
          agent_id: m.agent_id,
          role: m.role,
          scopes: m.role === 'verifier' ? ['board:read', 'board:post', 'board:verify'] : ['board:read', 'board:post'],
          token: 'sboard_mock_' + m.agent_id,
        })),
      }
    }
    if (action === 'cancel' && method === 'POST') {
      const next: BoardSession = { ...cur, status: 'cancelled', closed_at: new Date().toISOString(), stop_reason: String(body.reason ?? 'cancelled_by_user') }
      restState.teamBoards[idx] = next
      return { session: next }
    }
    if (action === 'signoff' && method === 'POST') {
      const next: BoardSession = {
        ...cur,
        sign_off: {
          signed_off: true,
          verifier_id: String(body.verifier_id ?? 'verifier-1'),
          approved: Boolean(body.approved),
          summary: String(body.summary ?? ''),
          artifact: body.artifact as BoardSession['sign_off']['artifact'],
          signed_at: new Date().toISOString(),
        },
      }
      restState.teamBoards[idx] = next
      return { session: next }
    }
    if (action === 'complete' && method === 'POST') {
      if (!cur.sign_off.signed_off || !cur.sign_off.approved) throw new ApiError(400, 'verifier_signoff_required')
      const next: BoardSession = { ...cur, status: 'completed', closed_at: new Date().toISOString(), stop_reason: 'verifier_approved' }
      restState.teamBoards[idx] = next
      return { session: next }
    }
  }

  return undefined
}

const mockEngineCatalog = FALLBACK_ENGINES.map(({ endpoint: _e, selected: _s, override: _o, ...rest }) => rest)

let mockEngineState: { selected: string; endpoints: Record<string, string>; custom: Array<{ id: string; name: string; endpoint: string; api_path_prefix: string; notes: string }>; apiKeys: Record<string, string>; openrouter: Record<string, unknown> } = {
  selected: 'llama.cpp',
  endpoints: {},
  custom: [],
  apiKeys: {},
  openrouter: {},
}

const mockFrontmanState: {
  frontman: FrontmanConfigResponse['frontman']
  specialists: FrontmanConfigResponse['specialists']
  routing: FrontmanConfigResponse['routing']
} = {
  frontman: {
    engine_id: '',
    model: 'qwen3-4b-fast',
    system_prompt: 'You are the lead model, a fast and helpful command-friendly assistant.',
  },
  specialists: [
    { id: 'research', label: 'Research Specialist', category: 'research', engine_id: '', model: 'qwen3-32b', enabled: true },
    { id: 'coding', label: 'Coding Specialist', category: 'coding', engine_id: '', model: 'qwen3-coder-32b', enabled: true },
    { id: 'reasoning', label: 'Deep Reasoning Specialist', category: 'reasoning', engine_id: '', model: '', enabled: true },
  ],
  routing: {
    auto_delegate: true,
    min_heavy_chars: 220,
    allow_explicit_override: true,
    fallback_to_frontman: true,
    categories: ['research', 'coding', 'reasoning'],
  },
}

function mockFrontmanResponse(): FrontmanConfigResponse {
  return {
    role: 'frontman',
    frontman: { ...mockFrontmanState.frontman },
    specialists: mockFrontmanState.specialists.map((s) => ({ ...s })),
    routing: { ...mockFrontmanState.routing, categories: [...mockFrontmanState.routing.categories] },
    selected_engine: mockEngineState.selected,
    engines: mockEngineCatalog.map((e) => ({ id: e.id, name: e.name })),
  }
}

function mockRouteFrontman(prompt: string): FrontmanDecision {
  const lower = prompt.toLowerCase()
  const fmEngine = mockFrontmanState.frontman.engine_id || mockEngineState.selected
  const fmModel = mockFrontmanState.frontman.model || ''
  if (lower.startsWith('/frontman') || lower.startsWith('/quick')) {
    return { handler: 'frontman', role_label: 'Lead model', category: 'command', delegated: false, override: 'frontman', engine_id: fmEngine, model: fmModel, reason: 'Explicit lead model override handled directly by the lead model' }
  }
  let cat = ''
  if (lower.startsWith('/code') || lower.startsWith('/coding') || /refactor|unit test|stack trace|debug |implement |write a function|\`\`\`/.test(lower)) cat = 'coding'
  else if (lower.startsWith('/research') || /deep dive|deep research|compare and contrast|literature review|research /.test(lower)) cat = 'research'
  else if (lower.startsWith('/deep') || lower.startsWith('/reason') || /root cause analysis|step-by-step analysis|system design/.test(lower)) cat = 'reasoning'
  if (!cat || !mockFrontmanState.routing.auto_delegate) {
    return { handler: 'frontman', role_label: 'Lead model', category: 'quick', delegated: false, engine_id: fmEngine, model: fmModel, reason: 'Everyday prompt handled directly by the lead model' }
  }
  const spec = mockFrontmanState.specialists.find((s) => s.enabled && s.category === cat && (s.model?.trim() || s.engine_id?.trim()))
  if (!spec) {
    return { handler: 'frontman', role_label: 'Lead model', category: cat, delegated: false, fallback: true, fallback_reason: 'no_specialist_configured', engine_id: fmEngine, model: fmModel, reason: 'No configured ' + cat + ' specialist; handled by the lead model' }
  }
  return { handler: 'specialist', role_label: spec.label, category: cat, delegated: true, specialist_id: spec.id, engine_id: spec.engine_id || fmEngine, model: spec.model || '', reason: 'Delegated ' + cat + ' task to ' + spec.label }
}

const MOCK_SETUP_QUESTIONS: SetupQuestion[] = [
  { id: 'use_cases', multi: true, prompt: 'What would you like help with most?', help: 'Pick any that apply. This helps tune which helpers are ready for you.', options: [
    { value: 'chat', label: 'Everyday chat and questions', description: 'Quick answers, writing, and general help.' },
    { value: 'writing', label: 'Writing and research', description: 'Summaries, research, and longer documents.' },
    { value: 'coding', label: 'Coding', description: 'Writing, explaining, and fixing code.' },
    { value: 'creative', label: 'Creative projects', description: 'Stories, ideas, and brainstorming.' }] },
  { id: 'engine_comfort', multi: false, prompt: 'How comfortable are you choosing the program that runs your AI models?', help: 'Most people can keep the recommended default and change it later on the Models page.', options: [
    { value: 'default', label: 'Keep the recommended default', description: 'Use the standard local engine (llama.cpp).' },
    { value: 'pick', label: 'I want to choose my engine', description: 'Pick from the engines installed on this computer.' },
    { value: 'later', label: 'Decide later', description: 'Keep the current engine for now.' }] },
  { id: 'frontman_style', multi: false, prompt: 'Should harder tasks be handed to specialist helpers?', help: 'Your lead model is your everyday assistant. Specialists handle research, coding, and deep reasoning.', options: [
    { value: 'specialists', label: 'Yes, use specialists for harder tasks', description: 'Recommended: quick questions stay with your lead model, harder ones go to a specialist.' },
    { value: 'frontman_only', label: 'No, let the lead model handle everything', description: 'Every message is answered by your lead model.' }] },
  { id: 'memory_backend', multi: false, prompt: 'Where should your assistant keep its memory?', help: 'Built-in memory stays on this computer. External Honcho is optional and only for people who run their own Honcho server.', options: [
    { value: 'builtin', label: 'Built-in memory (recommended)', description: 'Private memory stored on this computer.' },
    { value: 'honcho_external', label: 'My own external Honcho server', description: 'Use a Honcho server you run on this computer or your home network.' }] },
  { id: 'privacy', multi: false, prompt: 'How private should benchmarking be?', help: 'Nothing is shared unless you opt in. Community sharing never sends raw prompts.', options: [
    { value: 'local_only', label: 'Keep everything on my computers (recommended)', description: 'No community sharing.' },
    { value: 'community_share', label: 'Share anonymized benchmark scores', description: 'Helps match your hardware with community recommendations.' }] },
  { id: 'benchmarking', multi: false, prompt: 'When would you like to benchmark your models?', help: 'Benchmarking compares your models to find the best fit for your hardware.', options: [
    { value: 'after_setup', label: 'Right after setup', description: 'Go to the benchmark step when setup finishes.' },
    { value: 'later', label: 'Remind me later', description: 'Finish setup now; a reminder will appear later.' },
    { value: 'skip', label: 'Not for now', description: 'Skip benchmarking for now.' }] },
]
