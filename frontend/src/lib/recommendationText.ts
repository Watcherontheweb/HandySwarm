import { getLocale, t } from './i18n'
import { fitBadge, memoryNeed, type FitLevel, type ModelRecommendationEntry } from './nodeRecommendationsApi'

const ZH: Record<string, string> = {
  "Q4_K_M GGUF; CPU-only viable": "Q4_K_M GGUF；可仅使用 CPU 运行",
  "Q5_K_M GGUF for review fidelity": "Q5_K_M GGUF；保证审阅结果的准确性",
  "Q4_K_M GGUF; 48+ GB or multi-GPU": "Q4_K_M GGUF；需要 48 GB 以上显存或多块 GPU",
  "Q4_K_M GGUF plus vision projector": "Q4_K_M GGUF 及视觉投影器",
  "fp16 or GGML; CPU-only viable": "fp16 或 GGML；可仅使用 CPU 运行",
  "fp16 or q5 GGML": "fp16 或 q5 GGML",
  "ONNX; CPU real-time": "ONNX；CPU 实时运行",
  "fp32/fp16; CPU-only viable": "fp32/fp16；可仅使用 CPU 运行",
  "ONNX/JIT; CPU real-time": "ONNX/JIT；CPU 实时运行",
  "CPU real-time; optional GPU": "CPU 实时运行；可选使用 GPU",
  "Training workload; single 12 GB GPU typical": "训练任务；通常需要一块 12 GB GPU",
  "Training workload; 24 GB GPU recommended": "训练任务；建议使用 24 GB GPU",
  "Download/demux on CPU; optional GPU Whisper": "使用 CPU 下载和分离媒体；可选使用 GPU 运行 Whisper",
  "GPU Whisper for bulk transcription": "使用 GPU 运行 Whisper 进行批量转录",
}

const NOTES: Array<[string, string]> = [
  ["Q4_K_M GGUF (about 18 GB)", "Q4_K_M GGUF（约 18 GB）；MoE 模型共 300 亿参数，激活约 30 亿参数，支持级联推理；可在单块 24 GB GPU 上运行，也可通过将 MoE 专家卸载到内存，在 8–12 GB GPU 上运行"],
  ["MXFP8 weights (about 296 GB)", "MXFP8 权重（约 296 GB）；100 万个词元的上下文；使用 vLLM 在多块 GPU 上进行张量并行推理；尚未发布 GGUF 版本"],
  ["Native MXFP4 experts (about 58-63 GB)", "原生 MXFP4 专家模型（约 58–63 GB）；Unsloth UD-Q4_K_XL GGUF 约 53.4 GB；MoE 模型共 952 亿参数，激活 67 亿参数；100 万个词元的上下文；支持文本和图像输入；支持多词元预测（MTP）。可在一块 80 GB GPU 或具有至少 64 GB 统一内存的计算机上运行；若有约 64 GB 系统内存，可在 8–12 GB GPU 上通过混合卸载 MoE 专家运行（llama.cpp --moe-cache-fit）"],
]

const TRICKS: Record<string, string> = {
  "Flash Attention": "Flash Attention",
  "Q8_0 KV cache quantization": "Q8_0 KV 缓存量化",
  "Q4_0 KV cache quantization": "Q4_0 KV 缓存量化",
  "BasinKV adaptive KV-cache compression": "BasinKV 自适应 KV 缓存压缩",
  "MoE expert CPU offload": "将 MoE 专家卸载到 CPU",
  "Shared-prefix KV reuse": "复用共享前缀的 KV 缓存",
  "Multi-token prediction / speculative decoding": "多词元预测／推测解码",
}

function zhTricks(s: string): string {
  return s.split(' + ').map((x) => TRICKS[x] ?? x).join(' + ')
}

const ZH_NAMES: Array<[string, string]> = [
  [" (30B MoE / 3B active, Q4_K_M)", "（MoE 模型，共 300 亿参数，激活 30 亿，Q4_K_M）"],
  ["(MXFP8, 284B MoE / 13B active)", "（MXFP8，MoE 模型，共 2840 亿参数，激活 130 亿）"],
  ["(MXFP4, 95B MoE / 7B active)", "（MXFP4，MoE 模型，共 950 亿参数，激活 70 亿）"],
  [" as checker ", "（检查用）"],
  [" as planner ", "（规划用）"],
  [" for research ", "（研究用）"],
  ["(speech-in)", "（语音识别）"],
  ["(talk-back)", "（语音合成）"],
  ["(audio cleanup / segmentation)", "（音频清理／分段）"],
  ["(noise suppression)", "（降噪）"],
  ["(voice training)", "（语音训练）"],
  ["(VITS medium voice)", "（VITS 中等质量语音）"],
  [" fine-tune ", " 微调 "],
  [" training ", " 训练 "],
]

export function recommendationName(name: string): string {
  const nameLocale = getLocale()
  if (nameLocale !== 'en' && nameLocale !== 'zh') return localizedName(name)
  if (getLocale() !== 'zh') return name
  const pipeline = /^(CPU|GPU) media harvest \+ (.+) transcription pipeline$/.exec(name)
  if (pipeline) return pipeline[1] + ' 媒体采集 + ' + pipeline[2] + ' 转录流程'
  let out = name
  for (const [a, b] of ZH_NAMES) out = out.replace(a, b)
  return out
}

export function recommendationNote(note: string): string {
  const noteLocale = getLocale()
  if (noteLocale !== 'en' && noteLocale !== 'zh') {
    if (Object.prototype.hasOwnProperty.call(ZH, note)) return t(note)
    for (const [prefix, , full] of NOTE_KEYS) if (note.startsWith(prefix)) return t(full)
    return note
  }
  if (getLocale() !== 'zh') return note
  if (ZH[note]) return ZH[note]
  for (const [prefix, translated] of NOTES) if (note.startsWith(prefix)) return translated
  return note
}

export function recommendationMemory(m: ModelRecommendationEntry): string {
  const memoryLocale = getLocale()
  if (memoryLocale !== 'en' && memoryLocale !== 'zh') {
    const text = memoryNeed(m)
    let found = /^Runs on CPU; needs about (.+) RAM$/.exec(text)
    if (found) return t('Runs on CPU; needs about {ram} RAM', { ram: unit(found[1]) })
    found = /^Needs at least (.+) GPU memory(?: \(recommended (.+)\))?$/.exec(text)
    if (found) return found[2]
      ? t('Needs at least {min} GPU memory (recommended {rec})', { min: unit(found[1]), rec: unit(found[2]) })
      : t('Needs at least {min} GPU memory', { min: unit(found[1]) })
    return text
  }
  const raw = memoryNeed(m)
  if (getLocale() !== 'zh') return raw
  let match = /^Runs on CPU; needs about (.+) RAM$/.exec(raw)
  if (match) return '可使用 CPU 运行；约需 ' + match[1] + ' 内存'
  match = /^Needs at least (.+) GPU memory(?: \(recommended (.+)\))?$/.exec(raw)
  if (match) return '至少需要 ' + match[1] + ' 显存' + (match[2] ? '（建议 ' + match[2] + '）' : '')
  return raw
}

function nativeLabel(level: string): string {
  if (getLocale() === 'zh') {
    const labels: Record<string, string> = {
      vram_optimal: '可轻松运行',
      vram_tight: '勉强可运行',
      ram_offload: '需将部分数据卸载到内存',
      exceeds_hardware: '需要更高配置的硬件',
    }
    return labels[level] ?? level
  }
  const labels: Record<string, string> = {
    vram_optimal: 'fits comfortably',
    vram_tight: 'fits (tight)',
    ram_offload: 'runs with RAM offload',
    exceeds_hardware: 'needs larger hardware',
  }
  return labels[level] ?? level
}

function hostName(host: string): string {
  if (host === 'this computer') return '此计算机'
  if (host === 'the hardware you entered') return '您输入的硬件'
  return host
}

export function recommendationFitLabel(level: FitLevel, t: (s: string) => string): string {
  return t(fitBadge(level))
}

/** Localize server explanations without changing the recommendation data itself. */
export function recommendationReason(reason: string): string {
  const reasonLocale = getLocale()
  if (reasonLocale !== 'en' && reasonLocale !== 'zh') return localizedReason(reason)
  const plain = reason.replace(/(native fit was )(vram_optimal|vram_tight|ram_offload|exceeds_hardware)/g, (_all, prefix: string, level: string) => prefix + nativeLabel(level))
  if (getLocale() !== 'zh') return plain
  let main = reason
  let suffix = ''
  const extra = / Enabling (.+) gives about ([\d.]+)x KV\/context headroom\.$/.exec(main)
  if (extra) {
    suffix = ' 启用' + zhTricks(extra[1]) + '可使 KV 缓存和上下文容量增加到约 ' + extra[2] + ' 倍。'
    main = main.slice(0, extra.index)
  }
  type Build = (m: RegExpExecArray) => string
  const patterns: Array<[RegExp, Build]> = [
    [/^Fits comfortably in VRAM on (.+) at the recommended (\d+) MB with (-?\d+) MB headroom\.$/,
      (m) => '在' + hostName(m[1]) + '上，模型可轻松装入显存（建议占用 ' + m[2] + ' MB），剩余 ' + m[3] + ' MB。'],
    [/^Fits in VRAM on (.+) at the minimum (\d+) MB \(below the recommended (\d+) MB\), with (-?\d+) MB headroom; expect reduced context or batch size\.$/,
      (m) => '在' + hostName(m[1]) + '上，模型可按最低需求 ' + m[2] + ' MB 装入显存（低于建议的 ' + m[3] + ' MB），剩余 ' + m[4] + ' MB；可能需要缩短上下文或减小批处理大小。'],
    [/^Runs on CPU using system RAM on (.+) \(needs (\d+) MB RAM\), with (-?\d+) MB headroom\.$/,
      (m) => '在' + hostName(m[1]) + '上可使用 CPU 和系统内存运行（需要 ' + m[2] + ' MB 内存），剩余 ' + m[3] + ' MB。'],
    [/^Does not fit in VRAM on (.+); can run with CPU\/RAM offload \(needs about (\d+) MB RAM\), with (-?\d+) MB headroom, at reduced speed\.$/,
      (m) => '在' + hostName(m[1]) + '上，模型无法完全装入显存；可将部分数据卸载到 CPU 和内存运行（约需 ' + m[2] + ' MB 内存），剩余 ' + m[3] + ' MB，但速度会降低。'],
    [/^Needs larger hardware than any reported host \(minimum (\d+) MB VRAM or (\d+) MB RAM\); not runnable on the current setup\.$/,
      (m) => '所需硬件超出所有已知计算机的配置（至少需要 ' + m[1] + ' MB 显存或 ' + m[2] + ' MB 内存）；当前无法运行。'],
    [/^Fits (.+?) VRAM on (.+?) with (.+) \(about ([\d.]+)x KV\/context headroom; native fit was ([a-z_]+)\), with (-?\d+) MB headroom\.$/,
      (m) => '在' + hostName(m[2]) + '上，启用' + zhTricks(m[3]) + '后可装入 ' + m[1] + ' 显存（KV 缓存和上下文容量约为 ' + m[4] + ' 倍；未优化时：' + nativeLabel(m[5]) + '），剩余 ' + m[6] + ' MB。'],
    [/^Fits (.+?) GPU \+ (.+?) RAM on (.+?) with MoE expert CPU offload \(about (\d+) MB active in VRAM, (\d+) MB cold experts in RAM; native fit was ([a-z_]+)\), with (-?\d+) MB VRAM headroom\.$/,
      (m) => '在' + hostName(m[3]) + '上，将 MoE 专家卸载到 CPU 后可使用 ' + m[1] + ' 显存和 ' + m[2] + ' 内存运行（约 ' + m[4] + ' MB 常用数据位于显存，' + m[5] + ' MB 不常用专家位于内存；未优化时：' + nativeLabel(m[6]) + '），剩余 ' + m[7] + ' MB 显存。'],
    [/^No online host hardware budget is reported/, () => '目前没有在线计算机报告可用硬件资源，因此无法确认模型是否适用；请在安装前查看硬件需求。'],
  ]
  for (const [pattern, build] of patterns) {
    const m = pattern.exec(main)
    if (m) return build(m) + suffix
  }
  return plain
}
const FULL_NOTES = [
  "Q4_K_M GGUF (about 18 GB); 30B total / ~3B active MoE with cascade reasoning; fits a single 24 GB GPU or 8-12 GB GPU with MoE offload",
  "MXFP8 weights (about 296 GB); 1M-token context; served with vLLM using tensor parallelism across multiple GPUs; no GGUF release published",
  "Native MXFP4 experts (about 58-63 GB); Unsloth UD-Q4_K_XL GGUF about 53.4 GB; 95.2B total / 6.7B active MoE; 1M-token context; text and image input; MTP drafting head. Fits one 80 GB GPU or a 64+ GB unified-memory machine; on an 8-12 GB GPU it runs with hybrid MoE expert offload (llama.cpp --moe-cache-fit) when about 64 GB system RAM is available"
]
const NOTE_KEYS: Array<[string, string, string]> = NOTES.map(([prefix, value], i) => [prefix, value, FULL_NOTES[i] ?? prefix])


function unit(value: string): string {
  if (getLocale() === 'fr') return value.replace(/(\d)\s*(GB|MB|TB|KB)\b/g, (_all, n: string, u: string) => n + ' ' + ({ GB: 'Go', MB: 'Mo', TB: 'To', KB: 'Ko' } as Record<string, string>)[u])
  return value
}

function localizedName(name: string): string {
  const pipeline = /^(CPU|GPU) media harvest \+ (.+) transcription pipeline$/.exec(name)
  if (pipeline) return t('{device} media harvest + {model} transcription pipeline', { device: pipeline[1], model: pipeline[2] })
  if (name === 'Piper training (VITS medium voice)') return t(name)
  let out = name
  const role = /^(.+) (as checker|as planner|for research) (\([^()]+\))$/.exec(out)
  if (role) {
    const vars = { name: role[1], quant: role[3] }
    if (role[2] === 'as checker') return t('{name} — as checker {quant}', vars)
    if (role[2] === 'as planner') return t('{name} — as planner {quant}', vars)
    return t('{name} — for research {quant}', vars)
  }
  out = out.replace(/\((?:(MXFP8|MXFP4), )?(\d+)B MoE \/ (\d+)B active(?:, (Q4_K_M))?\)/g,
    (_all, quant: string | undefined, total: string, active: string, tail: string | undefined) =>
      '(' + (quant ? quant + ', ' : '') + 'MoE, ' + t('{total} total / {active} active', { total, active }) + (tail ? ', ' + tail : '') + ')')
  const fine = /^(.+) fine-tune \((.+)\)$/.exec(out)
  if (fine) out = t('{name} fine-tune', { name: fine[1] }) + ' (' + fine[2] + ')'
  return out.replace(/\((speech-in|talk-back|audio cleanup \/ segmentation|noise suppression|voice training|VITS medium voice)\)$/,
    (_all, label: string) => '(' + t(label) + ')')
}

function localizedReason(reason: string): string {
  let main = reason
  let suffix = ''
  const tricks = (s: string) => s.split(' + ').map((x) => Object.prototype.hasOwnProperty.call(TRICKS, x) ? t(x) : x).join(' + ')
  const host = (h: string) => h === 'this computer' ? t('This computer') : h === 'the hardware you entered' ? t('The hardware you entered') : h
  const native = (level: string) => {
    const labels: Record<string, string> = {
      vram_optimal: 'fits comfortably', vram_tight: 'fits (tight)',
      ram_offload: 'runs with RAM offload', exceeds_hardware: 'needs larger hardware',
    }
    return Object.prototype.hasOwnProperty.call(labels, level) ? t(labels[level]) : level
  }
  const extra = / Enabling (.+) gives about ([\d.]+)x KV\/context headroom\.$/.exec(main)
  if (extra) {
    suffix = (getLocale() === 'ja' ? '' : ' ') + t('Enabling {tricks} gives about {factor}x KV/context headroom.', { tricks: tricks(extra[1]), factor: extra[2] })
    main = main.slice(0, extra.index)
  }
  const unknown = 'No online host hardware budget is reported, so fit cannot be confirmed; review requirements before installing.'
  if (main === unknown) return t(unknown) + suffix
  const patterns: Array<[RegExp, string, string[]]> = [
    [/^Fits comfortably in VRAM on (.+) at the recommended (\d+) MB with (-?\d+) MB headroom\.$/,
      'Fits comfortably in VRAM on {host} at the recommended {mem} MB with {head} MB headroom.', ['host', 'mem', 'head']],
    [/^Fits in VRAM on (.+) at the minimum (\d+) MB \(below the recommended (\d+) MB\), with (-?\d+) MB headroom; expect reduced context or batch size\.$/,
      'Fits in VRAM on {host} at the minimum {mem} MB (below the recommended {rec} MB), with {head} MB headroom; expect reduced context or batch size.', ['host', 'mem', 'rec', 'head']],
    [/^Runs on CPU using system RAM on (.+) \(needs (\d+) MB RAM\), with (-?\d+) MB headroom\.$/,
      'Runs on CPU using system RAM on {host} (needs {mem} MB RAM), with {head} MB headroom.', ['host', 'mem', 'head']],
    [/^Does not fit in VRAM on (.+); can run with CPU\/RAM offload \(needs about (\d+) MB RAM\), with (-?\d+) MB headroom, at reduced speed\.$/,
      'Does not fit in VRAM on {host}; can run with CPU/RAM offload (needs about {mem} MB RAM), with {head} MB headroom, at reduced speed.', ['host', 'mem', 'head']],
    [/^Needs larger hardware than any reported host \(minimum (\d+) MB VRAM or (\d+) MB RAM\); not runnable on the current setup\.$/,
      'Needs larger hardware than any reported host (minimum {vram} MB VRAM or {ram} MB RAM); not runnable on the current setup.', ['vram', 'ram']],
    [/^Fits (.+?) VRAM on (.+?) with (.+) \(about ([\d.]+)x KV\/context headroom; native fit was ([a-z_]+)\), with (-?\d+) MB headroom\.$/,
      'Fits {vram} VRAM on {host} with {tricks} (about {factor}x KV/context headroom; native fit was {native}), with {head} MB headroom.', ['vram', 'host', 'tricks', 'factor', 'native', 'head']],
    [/^Fits (.+?) GPU \+ (.+?) RAM on (.+?) with MoE expert CPU offload \(about (\d+) MB active in VRAM, (\d+) MB cold experts in RAM; native fit was ([a-z_]+)\), with (-?\d+) MB VRAM headroom\.$/,
      'Fits {vram} GPU + {ram} RAM on {host} with MoE expert CPU offload (about {active} MB active in VRAM, {cold} MB cold experts in RAM; native fit was {native}), with {head} MB VRAM headroom.', ['vram', 'ram', 'host', 'active', 'cold', 'native', 'head']],
  ]
  for (const [pattern, key, names] of patterns) {
    const m = pattern.exec(main)
    if (!m) continue
    const vars: Record<string, string> = {}
    names.forEach((n, i) => {
      const v = m[i + 1]
      vars[n] = n === 'host' ? host(v) : n === 'tricks' ? tricks(v) : n === 'native' ? native(v) : unit(v)
    })
    return t(key, vars) + suffix
  }
  return reason.replace(/(native fit was )(vram_optimal|vram_tight|ram_offload|exceeds_hardware)/g, (_all, prefix: string, level: string) => prefix + nativeLabel(level))
}
