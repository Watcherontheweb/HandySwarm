/**
 * Pre-release v1 overview characters: every model uses one shared base character (a boy),
 * and the only per-model difference is a chest logo for the model's maker, with a neutral
 * fallback logo for unknown makers.
 *
 * The base art is a set of whole images in overview-art/base-boy (idle, blink, sleeping,
 * greet). States whose new art did not pass review (working, heavy, thinking, error,
 * benchmark) keep the current per-model rig art.
 */

/** Folder of the shared base character images. */
export const BASE_BOY_RIG = 'base-boy'

/** Base-boy images are 832 x 1216. */
export const BASE_BOY_IMAGE = { width: 832, height: 1216 }

/**
 * Chest logo box on the base-boy idle image, in image pixels (x, y = top-left corner).
 * Chosen between the two checker estimates (316,462,192x189 and 333,511,166x243) and
 * checked by eye against the art. Change these numbers to move or resize the logo.
 */
export const BASE_BOY_CHEST_BOX = { x: 320, y: 480, w: 180, h: 200 }

/** Turn a pixel box on the base image into a chest slot (centre point and width, as fractions). */
export function slotFromBox(box: { x: number; y: number; w: number; h: number }, img = BASE_BOY_IMAGE): ChestSlot {
  // The logo is square; fit it inside the box with a little margin.
  const side = Math.min(box.w, box.h) * 0.8
  return {
    x: (box.x + box.w / 2) / img.width,
    y: (box.y + box.h / 2) / img.height,
    size: side / img.width,
  }
}

/** States drawn with the new base-boy images. Other states keep the current rig art. */
export const BASE_BOY_STATES: Record<string, string> = {
  idle: 'idle',
  sleeping: 'sleeping',
  greet: 'greet',
}

/** Per-pose chest box overrides, in image pixels, if a pose's chest sits elsewhere. */
export const BASE_BOY_POSE_BOXES: Record<string, { x: number; y: number; w: number; h: number }> = {}

export function baseBoySlot(pose: string): ChestSlot {
  return slotFromBox(BASE_BOY_POSE_BOXES[pose] ?? BASE_BOY_CHEST_BOX)
}

/** Where the chest logo sits, as fractions of the character box (0..1), plus its width as a fraction of the box width. */
export interface ChestSlot { x: number; y: number; size: number }

/** Default chest slot. Override per rig in CHEST_SLOTS once the base art's chest position is known. */
export const DEFAULT_CHEST_SLOT: ChestSlot = { x: 0.5, y: 0.47, size: 0.17 }

/** Per-rig chest slot overrides, e.g. { 'base-boy': { x: 0.52, y: 0.45, size: 0.16 } }. */
export const CHEST_SLOTS: Record<string, ChestSlot> = {}

export function chestSlotFor(rig: string): ChestSlot {
  return CHEST_SLOTS[rig] ?? CHEST_SLOTS[rig.replace(/-living$/, '')] ?? DEFAULT_CHEST_SLOT
}

export type MakerId =
  | 'meta' | 'qwen' | 'nvidia' | 'google' | 'mistral' | 'deepseek' | 'openai' | 'grok' | 'microsoft' | 'neutral'

/** Maker for each overview family. Families without a known maker use the neutral logo. */
const FAMILY_MAKER: Record<string, MakerId> = {
  llama: 'meta',
  strata: 'qwen',
  nemochonk: 'nvidia',
  nemotron: 'nvidia',
  gemini: 'google',
  mistral: 'mistral',
  deepseek: 'deepseek',
  gpt: 'openai',
  grok: 'grok',
}

const NAME_MAKERS: Array<[RegExp, MakerId]> = [
  [/llama|\bmeta\b/i, 'meta'],
  [/qwen|strata/i, 'qwen'],
  [/nemotron|nemochonk|nemo-?chonk|nvidia/i, 'nvidia'],
  [/gemma|gemini|google/i, 'google'],
  [/mistral|mixtral|magistral|ministral|codestral/i, 'mistral'],
  [/deepseek/i, 'deepseek'],
  [/\bgpt|openai|\bo[134]\b|chatgpt/i, 'openai'],
  [/grok|xai/i, 'grok'],
  [/phi|microsoft/i, 'microsoft'],
]

/** Pick the maker logo for a family, falling back to the model name, then to the neutral logo. */
export function makerFor(family: string | undefined | null, ...names: Array<string | undefined | null>): MakerId {
  if (family && FAMILY_MAKER[family]) return FAMILY_MAKER[family]
  const text = names.filter(Boolean).join(' ')
  for (const [re, id] of NAME_MAKERS) if (re.test(text)) return id
  return 'neutral'
}
