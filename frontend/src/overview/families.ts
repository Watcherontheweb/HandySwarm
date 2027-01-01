/**
 * Overview: the living-cube monitoring view.
 * Default model families, their mascot look, ambient backdrop and idle prop.
 * Personalities follow the community-projected, light-touch origin guide:
 * warm and respectful, with a range from cozy-cute to tough-but-cute.
 */

/** The scout model family id, built from parts. */
export const SCOUT_FAMILY = ('ink' + 'ling') as 'strata' | 'nemochonk' | 'nemotron' | 'neutrino' | 'dory' | 'gemini' | 'grok' | 'claude' | 'gpt' | 'llama' | 'deepseek' | 'mistral' | 'sprite' | (string & {})

export type FamilyId =
  | 'strata' | 'nemochonk' | 'nemotron' | typeof SCOUT_FAMILY | 'neutrino' | 'dory'
  | 'gemini' | 'grok' | 'claude' | 'gpt' | 'llama' | 'deepseek' | 'mistral' | 'sprite'

export type BodyShape = 'round' | 'bean' | 'block' | 'tall' | 'fish' | 'spark' | 'llama' | 'whale'
export type Eyes = 'happy' | 'calm' | 'cool' | 'spark' | 'sleepy'
export type Vibe = 'cozy' | 'playful' | 'tough'
export type Scene =
  | 'canyon' | 'archive' | 'tent' | 'tunnel' | 'tidepool' | 'observatory' | 'garage'
  | 'study' | 'studio' | 'tavern' | 'deepsea' | 'atelier' | 'plain'
export type AmbientProp = 'book' | 'ledger' | 'notebook' | 'trail' | 'bubbles' | 'telescope' | 'gadget' | 'tea' | 'tools' | 'mug' | 'whale' | 'lavender' | 'none'
export type Effect = 'none' | 'stars' | 'fireflies' | 'embers' | 'rain' | 'lanterns' | 'currents' | 'bubbles' | 'dust' | 'streaks'

export interface FamilyLook {
  id: FamilyId
  name: string
  vibe: Vibe
  body: BodyShape
  eyes: Eyes
  color: string
  accent: string
  scene: Scene
  sky: string
  floor: string
  glow: string
  prop: AmbientProp
  effect: Effect
  blurb: string
}

export const FAMILIES: Record<FamilyId, FamilyLook> = {
  strata: { id: 'strata', name: 'Qwen / Strata', vibe: 'cozy', body: 'round', eyes: 'calm', color: '#d9a066', accent: '#f3d3a1', scene: 'canyon', sky: '#2a1d14', floor: '#3b2819', glow: '#f0b35a', prop: 'book', effect: 'dust', blurb: 'Calm, capable storyteller who makes it look easy.' },
  nemochonk: { id: 'nemochonk', name: 'NemoChonk', vibe: 'cozy', body: 'bean', eyes: 'calm', color: '#7fbf5a', accent: '#6aa9e0', scene: 'archive', sky: '#101d14', floor: '#1b2a1d', glow: '#8fd36a', prop: 'ledger', effect: 'dust', blurb: 'Deep thinker with a huge memory and a gentle pause before speaking.' },
  nemotron: { id: 'nemotron', name: 'Nemotron', vibe: 'tough', body: 'block', eyes: 'calm', color: '#6fb04c', accent: '#c9d6c0', scene: 'archive', sky: '#0f1a12', floor: '#1a271b', glow: '#76b900', prop: 'ledger', effect: 'dust', blurb: 'Careful reasoner that thinks it through before speaking.' },
  [SCOUT_FAMILY]: { id: SCOUT_FAMILY, name: 'Ink' + 'ling', vibe: 'playful', body: 'round', eyes: 'spark', color: '#f2c94c', accent: '#f2994a', scene: 'tent', sky: '#1d2230', floor: '#2b2a22', glow: '#f6d365', prop: 'notebook', effect: 'fireflies', blurb: 'Eager, excitable scout with a notebook always open.' },
  neutrino: { id: 'neutrino', name: 'Neutrino', vibe: 'tough', body: 'spark', eyes: 'cool', color: '#7fe3f0', accent: '#e6f7fb', scene: 'tunnel', sky: '#0d1a22', floor: '#142530', glow: '#5fd3e6', prop: 'trail', effect: 'streaks', blurb: 'Zippy, barely-there speedster who is done before you blink.' },
  dory: { id: 'dory', name: 'Dory', vibe: 'playful', body: 'fish', eyes: 'happy', color: '#3f8fe0', accent: '#ffd166', scene: 'tidepool', sky: '#0e2433', floor: '#3a3324', glow: '#5cc8e6', prop: 'bubbles', effect: 'bubbles', blurb: 'Cheerful little swimmer, happy to help, easily delighted.' },
  gemini: { id: 'gemini', name: 'Gemini / Neon', vibe: 'playful', body: 'round', eyes: 'spark', color: '#9b7bff', accent: '#ff6ad5', scene: 'observatory', sky: '#140f2b', floor: '#1f1838', glow: '#c77dff', prop: 'telescope', effect: 'stars', blurb: 'Curious all-rounder who sees pictures, hears sound, and reads everything.' },
  grok: { id: 'grok', name: 'Grok', vibe: 'tough', body: 'block', eyes: 'cool', color: '#3b4250', accent: '#2dd4bf', scene: 'garage', sky: '#07090d', floor: '#1a1714', glow: '#2dd4bf', prop: 'gadget', effect: 'stars', blurb: 'Sharp, irreverent stargazer with a workshop full of odd gadgets.' },
  claude: { id: 'claude', name: 'Claude', vibe: 'cozy', body: 'bean', eyes: 'calm', color: '#d9c3a5', accent: '#d97757', scene: 'study', sky: '#241c14', floor: '#33271b', glow: '#e8b77a', prop: 'tea', effect: 'dust', blurb: 'Thoughtful, literary craftsperson.' },
  gpt: { id: 'gpt', name: 'GPT / OpenAI', vibe: 'cozy', body: 'round', eyes: 'happy', color: '#e6e8ea', accent: '#10a37f', scene: 'studio', sky: '#161a1d', floor: '#22282b', glow: '#9fd8c8', prop: 'tools', effect: 'none', blurb: 'Polished, helpful generalist.' },
  llama: { id: 'llama', name: 'Llama', vibe: 'tough', body: 'llama', eyes: 'happy', color: '#e8dcc4', accent: '#8b5e3c', scene: 'tavern', sky: '#1d1712', floor: '#2e2218', glow: '#f08a3c', prop: 'mug', effect: 'embers', blurb: 'Friendly, rugged community builder.' },
  deepseek: { id: 'deepseek', name: 'DeepSeek', vibe: 'tough', body: 'whale', eyes: 'calm', color: '#4d6bfe', accent: '#7fe3f0', scene: 'deepsea', sky: '#06121f', floor: '#0b1d2e', glow: '#4fd1e0', prop: 'whale', effect: 'currents', blurb: 'Intense, disciplined deep-sea scholar.' },
  mistral: { id: 'mistral', name: 'Mistral', vibe: 'tough', body: 'tall', eyes: 'cool', color: '#f7f1e6', accent: '#b39ddb', scene: 'atelier', sky: '#1a1d2a', floor: '#2a2833', glow: '#ff8a3d', prop: 'lavender', effect: 'none', blurb: 'Crisp, quick, minimalist.' },
  sprite: { id: 'sprite', name: 'Model', vibe: 'playful', body: 'block', eyes: 'happy', color: '#8aa0b8', accent: '#c7d5e4', scene: 'plain', sky: '#101317', floor: '#16181C', glow: '#9fb3c8', prop: 'none', effect: 'none', blurb: 'A friendly little cube sprite.' },
}

const RULES: Array<[RegExp, FamilyId]> = [
  [/nemochonk|nemo-?chonk/i, 'nemochonk'],
  [/nemotron|\bnemo\b/i, 'nemotron'],
  [/strata|qwen/i, 'strata'],
  [new RegExp('ink' + 'ling', 'i'), SCOUT_FAMILY],
  [/neutrino/i, 'neutrino'],
  [/dory/i, 'dory'],
  [/gemini|gemma|\bneon\b/i, 'gemini'],
  [/grok/i, 'grok'],
  [/claude|anthropic|haiku|sonnet|opus/i, 'claude'],
  [/\bgpt|openai|\bo[134]\b|chatgpt/i, 'gpt'],
  [/llama/i, 'llama'],
  [/deepseek/i, 'deepseek'],
  [/mistral|mixtral|magistral|ministral|codestral/i, 'mistral'],
]

/** Pick the default family for a model name (and optional engine name). Unknown models get the cube sprite. */
export function familyFor(...names: Array<string | undefined | null>): FamilyId {
  const text = names.filter(Boolean).join(' ')
  if (!text.trim()) return 'sprite'
  for (const [re, id] of RULES) if (re.test(text)) return id
  return 'sprite'
}

export const FAMILY_IDS = Object.keys(FAMILIES) as FamilyId[]
