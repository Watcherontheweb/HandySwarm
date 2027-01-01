import { api } from './api'

/**
 * Two-path Setup Wizard for /api/node/v1/setup/wizard*.
 * Matches backend/cmd/skein-node/setupwizard.go.
 */

export type SetupPath = 'ai' | 'guided' | ''

export interface SetupAnswers {
  use_cases: string[]
  engine_comfort: 'default' | 'pick' | 'later' | string
  engine_id: string
  frontman_style: 'specialists' | 'frontman_only' | string
  specialists: string[]
  memory_backend: 'builtin' | 'honcho_external' | string
  honcho_endpoint?: string
  honcho_workspace_id?: string
  privacy: 'local_only' | 'community_share' | string
  benchmarking: 'after_setup' | 'later' | 'skip' | string
  training: 'later' | 'interested' | 'skip' | string
}

export interface SetupQuestion {
  id: string
  prompt: string
  help: string
  multi: boolean
  options: Array<{ value: string; label: string; description: string }>
}

export interface SetupReviewLine {
  id: string
  label: string
  value: string
}

export interface SetupWizardResponse {
  paths: Array<{ id: string; title: string; description: string }>
  path: SetupPath
  completed: boolean
  completed_at?: string
  completed_path?: string
  answers: SetupAnswers
  applied?: Record<string, unknown> | null
  questions: SetupQuestion[]
  engines: Array<{ id: string; name: string; selected: boolean }>
  selected_engine: string
  memory_backend: string
  honcho_endpoint: string
  community_share_opt_in: boolean
  wizard_status: string
  assistant: { mode: 'local_model' | 'builtin'; engine?: string; model?: string; note: string }
  notice: string
  saved?: boolean
  applied_parts?: string[]
  review?: SetupReviewLine[]
  next?: 'home' | 'benchmark'
}

export interface SetupInterviewResponse {
  message: string
  mode: 'local_model' | 'builtin'
  step: string
  engine?: string
  model?: string
  fallback?: boolean
}

export interface SetupPreviewResponse {
  answers: SetupAnswers
  engine: string
  review: SetupReviewLine[]
}

export const DEFAULT_SETUP_ANSWERS: SetupAnswers = {
  use_cases: ['chat'],
  engine_comfort: 'default',
  engine_id: '',
  frontman_style: 'specialists',
  specialists: ['research', 'coding', 'reasoning'],
  memory_backend: 'builtin',
  privacy: 'local_only',
  benchmarking: 'later',
  training: 'later',
}

export function fetchSetupWizard(): Promise<SetupWizardResponse> {
  return api.get<SetupWizardResponse>('/node/v1/setup/wizard')
}

export function chooseSetupPath(path: SetupPath, answers?: SetupAnswers): Promise<SetupWizardResponse> {
  return api.post<SetupWizardResponse>('/node/v1/setup/wizard/path', answers ? { path, answers } : { path })
}

export function askSetupAssistant(step: string, answers?: SetupAnswers): Promise<SetupInterviewResponse> {
  return api.post<SetupInterviewResponse>('/node/v1/setup/wizard/interview', answers ? { step, answers } : { step })
}

export function previewSetup(answers: SetupAnswers): Promise<SetupPreviewResponse> {
  return api.post<SetupPreviewResponse>('/node/v1/setup/wizard/preview', { answers })
}

export function applySetup(path: SetupPath, answers: SetupAnswers): Promise<SetupWizardResponse> {
  return api.post<SetupWizardResponse>('/node/v1/setup/wizard/apply', { path, confirm: true, answers })
}
